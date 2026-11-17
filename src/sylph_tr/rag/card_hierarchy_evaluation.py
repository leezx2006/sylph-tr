"""Development-only paired routing and whole-card previews; no runtime admission.

Uses the existing premise, source-diversity, phase-quota and projection helpers.
The pending corpus is never substituted for an independently reviewed release.
"""
from copy import deepcopy
from collections import Counter
import time

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_development_eval import compare_development_retrieval, CHANNELS, _provisional_metrics
from sylph_tr.rag.knowledge_hierarchy import KnowledgeHierarchySnapshot
from sylph_tr.rag.knowledge_hierarchy_routing import plan_hierarchy_routes, select_hierarchy_cards
from sylph_tr.rag.public_knowledge import knowledge_eligibility, select_relevant

SCHEMA = "sylph-tr.rag-development-hierarchy-comparison/1.0"


def compare_development_hierarchy(*, queries, views, documents, knowledge_hierarchy,
        hierarchy_routing, dense_search, flat_dense_search=None, phase="initial",
        top_k=5, min_dense_score=0.0, max_preview_cards=8, delivery_byte_budget=16000,
        query_module_ids=None, requirement_environment=None):
    if (not isinstance(knowledge_hierarchy, KnowledgeHierarchySnapshot)
            or knowledge_hierarchy.namespace != "development" or knowledge_hierarchy.formal_admission
            or phase not in {"initial", "retry", "repair"}
            or type(max_preview_cards) is not int or not 1 <= max_preview_cards <= 8
            or type(delivery_byte_budget) is not int or not 64 <= delivery_byte_budget <= 16000):
        raise ValueError("development hierarchy preview requires pending classification and bounded phase/budgets")
    if (not isinstance(documents, (list, tuple)) or not documents
            or any(not isinstance(card, dict) or "operator_id" in card for card in documents)
            or len(documents) != len(knowledge_hierarchy.entries)
            or {card["document_id"]: canonical_sha256(card) for card in documents} != {
                entry["document_id"]: entry["content_sha256"] for entry in knowledge_hierarchy.entries}):
        raise ValueError("development hierarchy current complete catalog/body classification must match")
    from sylph_tr.generation.search.signature_operator_search import signature_atomic_operator_catalog, SIGNATURE_TYPED_CONTRACT_VERSION
    from sylph_tr.generation.search.retrieval_search import _prompt_projection
    operators = signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)
    compatibility = {card["document_id"]: knowledge_eligibility(card, requirement_environment, phase=phase,
        operator_ids=[row["operator_id"] for row in operators["operators"]], allow_dependency_completion=False)
        for card in documents}
    eligible = [card for card in documents if compatibility[card["document_id"]]["status"] != "excluded"]
    if not isinstance(queries, (list, tuple)) or not queries:
        raise ValueError("development hierarchy requires proposed queries")
    modules = ({query["query_id"]: [query.get("module")] for query in queries} if query_module_ids is None
        else query_module_ids)
    if not isinstance(modules, dict) or set(modules) != {query.get("query_id") for query in queries}:
        raise ValueError("development hierarchy query modules must cover every proposed query")
    routes = {query["query_id"]: plan_hierarchy_routes(hierarchy=knowledge_hierarchy, documents=eligible,
        query_modules={query["query_id"]: modules[query["query_id"]]}, phase=phase, config=hierarchy_routing)
        for query in queries}
    allowed = {card["document_id"] for card in documents}
    flat_allowed = {query["query_id"]: sorted(card["document_id"] for card in eligible) for query in queries}
    hierarchical_allowed = {identity: route["query_allowed_document_ids"][identity] for identity, route in routes.items()}
    started = time.perf_counter()
    flat = compare_development_retrieval(queries=queries, views=views,
        dense_search=flat_dense_search if flat_dense_search is not None else dense_search,
        allowed_document_ids=allowed, query_allowed_document_ids=flat_allowed,
        top_k=top_k, min_dense_score=min_dense_score)
    hierarchical = compare_development_retrieval(queries=queries, views=views, dense_search=dense_search,
        allowed_document_ids=allowed, query_allowed_document_ids=hierarchical_allowed,
        top_k=top_k, min_dense_score=min_dense_score)
    cards = {card["document_id"]: card for card in documents}
    layers = {entry["document_id"]: entry["primary_layer"] for entry in knowledge_hierarchy.entries}
    labels = {query["query_id"]: set(query["expected_evidence_document_ids"]) for query in queries}
    for arm_name, arm in (("flat", flat), ("hierarchical", hierarchical)):
        for row in arm["queries"]:
            previews = {}
            for channel in CHANNELS:
                identifiers = row["ranked_card_ids"][channel]
                tuples = [(rank, identity, cards[identity]) for rank, identity in enumerate(identifiers)]
                # Selection depends on positive ranking presence and order, not score magnitude.
                selection_ranking = {"ranked_candidates": [{"id": identity, "score": 1.0 / (60 + rank)}
                    for rank, identity in enumerate(identifiers, 1)]}
                if arm_name == "hierarchical":
                    chosen, selection = select_hierarchy_cards(route=routes[row["query_id"]], collections={
                        "units": {"rows": tuples, "ranking": selection_ranking, "limit": max_preview_cards}})
                    selected = chosen["units"]
                else:
                    selected = select_relevant(tuples, selection_ranking, identity="document_id", limit=max_preview_cards)
                    selection = {"selected_ids": {"units": [item[2]["document_id"] for item in selected]},
                        "max_per_source_per_collection": 2, "scope": "flat_positive_rank_with_same_collection_budget"}
                packet = {"retrieved_units": [item[2] for item in selected],
                    "retrieved_executable_operators": [], "retrieved_atomic_operators": []}
                prompt, delivery = _prompt_projection(packet, enabled=channel != "no_rag", dependencies=None,
                    compatibility=compatibility, max_utf8_bytes=delivery_byte_budget, hierarchy_layers=layers)
                preview_ids = [card["document_id"] for card in prompt["retrieved_cross_family_semantics"]]
                metrics = _provisional_metrics(preview_ids, labels[row["query_id"]], top_k)
                metrics["proposed_evidence_recall_at_k"] = (len(set(preview_ids[:top_k]) & labels[row["query_id"]]) /
                    len(labels[row["query_id"]]) if labels[row["query_id"]] else None)
                previews[channel] = {"preview_document_ids": preview_ids, "selection": selection,
                    "prompt_context": prompt, "delivery": delivery, "provisional_metrics": metrics,
                    "formal_admission": False, "actual_model_delivery_executed": False}
            row["delivery_preview"] = previews
            row["hierarchy_route"] = routes[row["query_id"]] if arm_name == "hierarchical" else None
        answerable = [row for row in arm["queries"] if row["proposed_answer_in_corpus"]]
        no_answer = [row for row in arm["queries"] if not row["proposed_answer_in_corpus"]]
        arm["post_budget_provisional_aggregates"] = {channel: {
            "answerable_denominator": len(answerable), "proposed_no_answer_denominator": len(no_answer),
            **{metric: sum(float(row["delivery_preview"][channel]["provisional_metrics"][metric]) for row in answerable) /
                len(answerable) if answerable else None for metric in (
                    "any_expected_at_1", "any_expected_at_k", "all_expected_at_k", "reciprocal_rank", "proposed_evidence_recall_at_k")},
            "proposed_no_answer_recommendation_rate": sum(bool(row["delivery_preview"][channel]["preview_document_ids"])
                for row in no_answer) / len(no_answer) if no_answer else None}
            for channel in CHANNELS}
    paired = []
    for left, right in zip(flat["queries"], hierarchical["queries"], strict=True):
        expected = labels[left["query_id"]]
        paired.append({"query_id": left["query_id"], "module": left["module"],
            "query_modules": deepcopy(modules[left["query_id"]]),
            "proposed_evidence_excluded_by_route": sorted(expected - set(right["allowed_document_ids"])),
            "channels": {channel: {"flat_preview": left["delivery_preview"][channel]["preview_document_ids"],
                "hierarchical_preview": right["delivery_preview"][channel]["preview_document_ids"],
                "preview_changed": left["delivery_preview"][channel]["preview_document_ids"] !=
                    right["delivery_preview"][channel]["preview_document_ids"]} for channel in CHANNELS}})
    return {"schema_version": SCHEMA, "label_status": "machine_proposed_unverified", "formal_admission": False,
        "actual_model_delivery_executed": False, "answer_quality_evaluated": False,
        "hierarchy_sha256": knowledge_hierarchy.hierarchy_sha256,
        "routing_sha256": next(iter(routes.values()))["routing_sha256"], "phase": phase,
        "query_count": len(queries), "query_module_ids": deepcopy(modules),
        "modules": dict(Counter(query["module"] for query in queries)), "max_preview_cards": max_preview_cards,
        "delivery_byte_budget": delivery_byte_budget, "requirement_environment_sha256": canonical_sha256(requirement_environment),
        "compatibility": compatibility, "flat": flat, "hierarchical": hierarchical, "paired": paired,
        "elapsed_seconds": time.perf_counter() - started,
        "scope": "Development ranking and whole-card preview; same queries/views/encoder/conditions, no gold or model message. Both previews include identical class/applicability annotations; flat has no module/layer routing or phase priority. Empty/unknown premises stay conditional, no dependency completion, pending source/content/classification review prevents formal admission. No actual Layer1 handoff or private goal is synthesized from these question labels."}
