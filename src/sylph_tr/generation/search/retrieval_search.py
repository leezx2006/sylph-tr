"""Shared advisory boundary for the canonical semantic-action workflow.

Retrieval ranks public knowledge, while existing search proposes typed action
plans. Neither can certify a candidate. This module deliberately does not load
the legacy full-corpus retriever, frozen properties, or reference protocols.
The caller owns task authorization and must supply the host-resolved policy.
"""
from copy import deepcopy
from collections import Counter
import json
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import (RANKING_SCHEMA, PROJECTED_RANKING_SCHEMA,
                                  PROJECTED_RANKING_SCHEMA_12,
                                  LEGACY_RANKING_SCHEMA, analyzer_identity)
from sylph_tr.rag.crypto_lexical import (PUBLIC_CARD_TEXT_PROJECTION_VERSION,
                                         PUBLIC_CARD_TEXT_PROJECTION_VERSION_12)
from sylph_tr.rag.benchmark_rag_isolation import TrustedRagPolicy
from sylph_tr.rag.benchmark_rag_isolation import validate_retrieval_for_task
from sylph_tr.rag.benchmark_rag_isolation import filter_public_documents
from sylph_tr.rag.public_knowledge import TASK_BOUND_KNOWLEDGE_SCHEMAS
from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
from sylph_tr.rag.semantic_action_rag import atomic_prompt_guidance
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.rag.card_ranking import CARD_RANKING_SCHEMA, validate_card_ranking
from sylph_tr.rag.knowledge_hierarchy import KnowledgeHierarchySnapshot
from sylph_tr.rag.knowledge_hierarchy_routing import validate_hierarchy_route
from sylph_tr.generation.search.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.generation.search.search_budget import SearchBudget

CONTEXT_VERSION = "sylph-tr.retrieval-search-context/1.0"
SEARCH_VERSION = "sylph-tr.retrieval-guided-search-receipt/1.0"
PROMPT_CONTEXT_MAX_CHARS = 60000


def _prompt_projection(retrieval, *, enabled, dependencies, compatibility=None,
                       max_utf8_bytes=None,hierarchy_layers=None):
    # Under a host delivery ceiling, reserve space for retrieved knowledge
    # before adding optional code-owned operator advice. Both are emitted only
    # as whole contracts; the omission ledgers remain part of the receipt.
    reserve_for_cards = enabled and max_utf8_bytes is not None
    prompt = {"atomic_guidance": atomic_prompt_guidance(
                  retrieval, enabled=enabled,
                  max_chars=2 if reserve_for_cards else 32000),
              "retrieved_cross_family_semantics": [], "retrieved_executable_operators": []}
    if dependencies is not None:
        prompt["dependency_context"] = deepcopy(dependencies)
    if compatibility is not None:
        prompt['knowledge_applicability'] = {}
    if hierarchy_layers is not None:
        prompt['knowledge_content_layers'] = {}
    omitted = []
    def size():
        serialized = json.dumps(prompt, ensure_ascii=False, sort_keys=True)
        return len(serialized), len(serialized.encode("utf-8"))

    chars, utf8_bytes = size()
    if chars > PROMPT_CONTEXT_MAX_CHARS or max_utf8_bytes is not None and utf8_bytes > max_utf8_bytes:
        if not enabled:
            raise ValueError("public dependency and operator context exceeds fixed budget")
        reserve_for_cards = True
        prompt["atomic_guidance"] = atomic_prompt_guidance(
            retrieval, enabled=True, max_chars=2)
        base_chars, base_bytes = size()
        if (base_chars > PROMPT_CONTEXT_MAX_CHARS or
                max_utf8_bytes is not None and base_bytes > max_utf8_bytes):
            raise ValueError("public dependency and operator context exceeds fixed budget")
    for prompt_key, source_key in (("retrieved_cross_family_semantics", "retrieved_units"),
                                    ("retrieved_executable_operators", "retrieved_executable_operators")):
        for row in retrieval[source_key] if enabled else []:
            prompt[prompt_key].append(deepcopy(row))
            if hierarchy_layers is not None:
                prompt['knowledge_content_layers'][row['document_id']]=hierarchy_layers[row['document_id']]
            if compatibility is not None and row['document_id'] in compatibility:
                prompt['knowledge_applicability'][row['document_id']] = deepcopy(compatibility[row['document_id']]['applicability'])
            chars, utf8_bytes = size()
            if chars > PROMPT_CONTEXT_MAX_CHARS or max_utf8_bytes is not None and utf8_bytes > max_utf8_bytes:
                prompt[prompt_key].pop()
                prompt.get('knowledge_applicability', {}).pop(row['document_id'], None)
                prompt.get('knowledge_content_layers', {}).pop(row['document_id'], None)
                omitted.append(row["document_id"])
    if reserve_for_cards:
        guidance_cap = 32000
        while True:
            prompt["atomic_guidance"] = atomic_prompt_guidance(
                retrieval, enabled=True, max_chars=guidance_cap)
            chars, utf8_bytes = size()
            if (chars <= PROMPT_CONTEXT_MAX_CHARS and
                    (max_utf8_bytes is None or utf8_bytes <= max_utf8_bytes)):
                break
            if guidance_cap == 2:
                raise ValueError("public dependency and operator context exceeds fixed budget")
            excess = max(chars - PROMPT_CONTEXT_MAX_CHARS,
                         utf8_bytes - max_utf8_bytes if max_utf8_bytes is not None else 0)
            guidance_cap = max(2, guidance_cap - max(256, excess))
    chars, utf8_bytes = size()
    return prompt, {"max_chars": PROMPT_CONTEXT_MAX_CHARS,
                    "actual_chars": chars,
                    **({"max_utf8_bytes": max_utf8_bytes, "actual_utf8_bytes": utf8_bytes,
                        "budget_semantics": "UTF-8 byte ceiling as conservative token upper bound"}
                       if max_utf8_bytes is not None else {}),
                    "omitted_document_ids": omitted, "truncation": "whole_public_documents_only",
                    **({"hierarchy_card_layers":{"delivered":deepcopy(prompt['knowledge_content_layers']),
                        "omitted":{identity:hierarchy_layers[identity] for identity in omitted}}}
                        if hierarchy_layers is not None else {}),
                    "prompt_context_sha256": canonical_sha256(prompt)}


def prepare_retrieval_search_context(
    *, natural_language: str, candidate_id: str, phase: str,
    rag_enabled: bool, requirement_environment=None, plan=None,
    failed_step_id: str | None = None, atomic_only: bool = False,
    related_step_ids: Sequence[str] = (), search_root: Mapping[str, Any] | None = None,
    excluded_family_ids: Sequence[str] = (),
    benchmark_policy: TrustedRagPolicy | None = None,
    trusted_catalog: Sequence[Mapping[str, Any]] | None = None,
    ranking_mode: str = "bm25_rrf",
    layer1_output=None, layer1_query_strategy: str = "A",
    layer1_query_revision: str = "1.5",
    query_analysis_revision: str = "1.0",
    document_analysis_revision: str = "1.0",
    relation_review=None,
    card_query_engine=None,
    dense_candidate_limit: int = 20,
    min_dense_score: float = 0.4,
    delivery_token_budget: int | None = None,
    knowledge_hierarchy=None,
    hierarchy_routing=None,
) -> dict[str, Any]:
    """One public projection feeds ranking, prompts and search tie-breaks.

    Feedback is reconstructed from the current candidate by the host, not
    accepted as free-form text that might contain hidden goals or proof hints.
    A diagnostic class is advisory; only the verifier caller may block graphs.
    """
    if phase not in {"initial", "retry", "repair"} or type(rag_enabled) is not bool:
        raise ValueError("invalid retrieval/search phase or RAG switch")
    if (knowledge_hierarchy is not None or hierarchy_routing is not None) and (
            layer1_output is None or not rag_enabled):
        raise ValueError("hierarchy.runtime: enabled retrieval and structured six-module handoff required")
    if (knowledge_hierarchy is not None or hierarchy_routing is not None) and (
            not isinstance(knowledge_hierarchy, KnowledgeHierarchySnapshot)
            or not knowledge_hierarchy.formal_admission):
        raise ValueError("hierarchy.runtime: formal reviewed classification required")
    if delivery_token_budget is not None and (type(delivery_token_budget) is not int
                                             or not 64 <= delivery_token_budget <= 16000):
        raise ValueError("public delivery budget must be a bounded host integer")
    if not isinstance(candidate_id, str) or not candidate_id or len(candidate_id) > 256:
        raise ValueError("candidate identity is required and bounded")
    if not isinstance(layer1_query_revision, str) or layer1_query_revision not in {"1.5", "1.6", "1.7", "1.8"}:
        raise ValueError("unsupported runtime layer1 query revision")
    if layer1_output is None and layer1_query_revision != "1.5":
        raise ValueError("layer1 query revision requires a structured handoff")
    if layer1_output is None and relation_review is not None:
        raise ValueError("relation review requires a structured handoff")
    if (query_analysis_revision not in {"1.0", "1.1"}
            or query_analysis_revision == "1.1" and (layer1_output is None or not rag_enabled)):
        raise ValueError("query analysis revision requires enabled structured retrieval")
    if query_analysis_revision == "1.1" and layer1_query_revision not in {"1.7", "1.8"}:
        raise ValueError("query analysis 1.1 requires compact Layer1 query revision 1.7 or 1.8")
    if (document_analysis_revision not in {"1.0", "1.1", "1.2"}
            or document_analysis_revision in {"1.1", "1.2"} and (not rag_enabled or ranking_mode not in {"bm25_rrf", "dense", "bm25_dense_rrf"})):
        raise ValueError("document analysis revision requires enabled BM25 retrieval")
    if rag_enabled and ranking_mode in {"dense", "bm25_dense_rrf"} and card_query_engine is None:
        raise ValueError("dense retrieval requires the host-validated card query engine")
    if plan is not None and not requirement_environment:
        raise ValueError("candidate context requires its requirement environment")
    if benchmark_policy is not None:
        benchmark_policy = benchmark_policy.adding_exclusions(excluded_family_ids)
    include_operation_bindings = False
    include_declaration_bindings = False
    if rag_enabled and not atomic_only and trusted_catalog is not None and benchmark_policy is not None:
        permitted_cards, _ = filter_public_documents(trusted_catalog, benchmark_policy)
        include_operation_bindings = any(
            isinstance(row.get("knowledge"), Mapping)
            and row["knowledge"].get("schema_version") in TASK_BOUND_KNOWLEDGE_SCHEMAS
            for row in permitted_cards)
        include_declaration_bindings = any(
            isinstance(row.get("knowledge"), Mapping)
            and row["knowledge"].get("schema_version") == "sylph-tr.public-knowledge/1.4"
            for row in permitted_cards)
    public, dependencies = None, None
    if requirement_environment:
        public = public_requirement_environment(requirement_environment)
        # Public analysis is advisory, not the full candidate acceptance gate.
        # Do not expose a private-goal-dependent IR or schedule hash to LLMs.
        analysis_input = {**public, "security_goals": []}
        # Bounded profiles constrain complete security-goal sets. Their
        # acceptance gate cannot be evaluated on a goal-free public view.
        analysis_input.pop("translation_profile", None)
        dependencies = dependency_context(analysis_input, plan=plan,
            candidate_id=candidate_id, failed_step_id=failed_step_id,
            include_operation_bindings=include_operation_bindings,
            include_declaration_bindings=include_declaration_bindings)
        dependencies["analysis_scope"] = "public_interface_only_not_full_candidate_acceptance"
        dependencies["declared_public_requirement_sha256"] = canonical_sha256(public)
        dependencies["excluded_from_advisory_analysis"] = ["security_goals", "translation_profile"]
    if not isinstance(related_step_ids, (tuple, list)) or any(not isinstance(s, str) for s in related_step_ids):
        raise ValueError("related steps must be an explicit candidate-local list")
    related = set(related_step_ids)
    available_steps = {s.get("step_id") for s in (plan or {}).get("steps", []) if isinstance(s, Mapping)}
    if related - available_steps:
        raise ValueError("related scope contains a step outside the current candidate")
    kinds = sorted({row["kind"] for rows in (dependencies or {}).get("relations", {}).values()
                    for row in rows if isinstance(row.get("kind"), str)
                    and (not related or row.get("step_id") in related)
                    and (failed_step_id is None or row.get("step_id") == failed_step_id)})
    query_context = {"phase": phase, "operation_kinds": kinds,
                     "related_step_ids": sorted(related),
                     "provenance": "host_dependency_analysis"}
    query = natural_language
    if plan is not None:
        # No raw failure message, goal name, formula, attack text or reference
        # answer is admitted into the shared retriever's query.
        query += "\nCurrent public operations: " + " ".join(kinds)
    layer1_query, query_channels = None, None
    if layer1_output is not None:
        from sylph_tr.requirements.layer1_queries import build_layer1_queries
        from sylph_tr.requirements.layer1_gaps import build_gap_view
        gaps = build_gap_view(layer1_output, candidate_id=candidate_id, phase=phase,
                              dependencies=dependencies, relation_review=relation_review)
        dependencies = {**(dependencies or {}), 'requirement_gaps': gaps}
        layer1_query = build_layer1_queries(layer1_output, strategy=layer1_query_strategy,
                                            gap_view=gaps, query_revision=layer1_query_revision)
        query_context["layer1"] = layer1_query
        if rag_enabled:
            query_channels = {q["id"]: q["text"] for q in layer1_query["queries"]}
            if kinds:
                query_context["candidate_operations_query_policy"] = "candidate_operations_in_dependencies_not_extra_query_slots"
    ranked = build_ranked_semantic_action_retrieval(
        natural_language=query, requirement_environment=public,
        atomic_only=atomic_only or not rag_enabled or trusted_catalog == [],
        excluded_family_ids=excluded_family_ids, benchmark_policy=benchmark_policy,
        trusted_catalog=trusted_catalog,
        phase=phase,
        retrieval_enabled=rag_enabled,
        ranking_mode=ranking_mode if rag_enabled else "overlap",
        query_channels=query_channels,
        query_analysis_revision=query_analysis_revision,
        document_analysis_revision=document_analysis_revision,
        dependency_context=dependencies,
        allow_dependency_completion=bool(layer1_output is not None
            and layer1_output['binding']['task_mode'] == 'synthesize_new' and plan is None),
        card_query_engine=card_query_engine if rag_enabled else None,
        dense_candidate_limit=dense_candidate_limit,
        min_dense_score=min_dense_score,
        knowledge_hierarchy=knowledge_hierarchy,hierarchy_routing=hierarchy_routing,
        query_module_ids=({q["id"]:q["modules"] for q in layer1_query["queries"]}
            if knowledge_hierarchy is not None and layer1_query is not None else None),
    )
    retrieval = ranked["retrieval"]
    hierarchy_audit=ranked["ranking"].get("knowledge_hierarchy")
    hierarchy_layers=({e["document_id"]:e["primary_layer"] for e in hierarchy_audit["route"]["entries"]}
        if hierarchy_audit is not None else None)
    prompt, delivery = _prompt_projection(retrieval, enabled=rag_enabled, dependencies=dependencies,
                                         compatibility=ranked['ranking']['compatibility'],
                                         max_utf8_bytes=delivery_token_budget,hierarchy_layers=hierarchy_layers)
    binding = {"candidate_id": candidate_id, "candidate_sha256": canonical_sha256(plan) if plan is not None else None,
               "phase": phase, "natural_language_sha256": canonical_sha256(natural_language),
               "public_requirement_sha256": canonical_sha256(public) if public is not None else None,
               "search_root_sha256": canonical_sha256(search_root) if search_root is not None else None,
               "policy_sha256": benchmark_policy.policy_sha256 if benchmark_policy else None,
               "additional_excluded_family_ids": list(excluded_family_ids),
               "rag_enabled": rag_enabled}
    if delivery_token_budget is not None:
        binding["delivery_token_budget"] = delivery_token_budget
    if hierarchy_audit is not None:
        binding.update(knowledge_hierarchy_sha256=hierarchy_audit["route"]["hierarchy_sha256"],
            knowledge_hierarchy_routing_sha256=hierarchy_audit["route"]["routing_sha256"])
    if layer1_query is not None:
        binding.update(layer1_output_sha256=layer1_query["layer1_output_sha256"], layer1_query_strategy=layer1_query_strategy)
        if relation_review is not None:
            binding['relation_review_sha256'] = relation_review['review_sha256']
        if layer1_query_revision != "1.5":
            binding["layer1_query_revision"] = layer1_query_revision
    if query_analysis_revision != "1.0":
        binding["query_analysis_revision"] = query_analysis_revision
    if document_analysis_revision != "1.0":
        binding["document_analysis_revision"] = document_analysis_revision
    if rag_enabled and ranking_mode in {"dense", "bm25_dense_rrf"}:
        binding["card_index_manifest_sha256"] = canonical_sha256(card_query_engine.index.manifest)
    body = {"schema_version": CONTEXT_VERSION, "binding": binding,
            "query_context": query_context, "retrieval": retrieval,
            "ranking": ranked["ranking"], "prompt_context": prompt, "delivery": delivery,
            "operator_priority": [r["operator_id"] for r in prompt["atomic_guidance"]["operators"]],
            "proof_authority": "none"}
    return {**body, "context_sha256": canonical_sha256(body)}


def validate_retrieval_search_context(context, *, benchmark_policy=None):
    if not isinstance(context, Mapping) or context.get("schema_version") != CONTEXT_VERSION:
        raise ValueError("unknown retrieval/search context version")
    if context.get("context_sha256") != canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"}):
        raise ValueError("retrieval/search context checksum mismatch")
    packet = context["retrieval"]
    if packet.get("retrieval_sha256") != canonical_sha256({k: v for k, v in packet.items() if k != "retrieval_sha256"}):
        raise ValueError("retrieval packet checksum mismatch")
    ranking = context.get("ranking", {})
    layer1_query = context.get("query_context", {}).get("layer1")
    analysis_revision = context.get("binding", {}).get("query_analysis_revision", "1.0")
    document_revision = context.get("binding", {}).get("document_analysis_revision", "1.0")
    public_query = ranking.get("public_query", {})
    if analysis_revision not in {"1.0", "1.1"} or (
            public_query.get("query_analysis_revision", "1.0") != analysis_revision):
        raise ValueError("query analysis revision differs from the ranked query")
    if (document_revision not in {"1.0", "1.1", "1.2"}
            or public_query.get("document_analysis_revision", "1.0") != document_revision
            or ranking.get("document_analysis_revision", "1.0") != document_revision):
        raise ValueError("document analysis revision differs from the ranked cards")
    if layer1_query is not None:
        from sylph_tr.requirements.layer1_queries import (
            QUERY_VERSION, QUERY_VERSION_16, QUERY_VERSION_17, QUERY_VERSION_18,
            validate_layer1_query_plan,
        )
        validate_layer1_query_plan(layer1_query)
        if (context["binding"].get("layer1_output_sha256") != layer1_query["layer1_output_sha256"]
                or context["binding"].get("layer1_query_strategy") != layer1_query["strategy"]):
            raise ValueError("structured query differs from the handoff binding")
        declared_revision = context["binding"].get("layer1_query_revision")
        expected_revision = {QUERY_VERSION: "1.5", QUERY_VERSION_16: "1.6",
                             QUERY_VERSION_17: "1.7", QUERY_VERSION_18: "1.8"}.get(
            layer1_query["schema_version"])
        if (layer1_query["schema_version"] in {QUERY_VERSION_16, QUERY_VERSION_17, QUERY_VERSION_18}
                and declared_revision != expected_revision
                or declared_revision is not None and declared_revision != expected_revision):
            raise ValueError("structured query revision differs from the handoff binding")
        gaps = context['prompt_context'].get('dependency_context', {}).get('requirement_gaps')
        if gaps is not None:
            if (gaps.get('gap_view_sha256') != canonical_sha256({k:v for k,v in gaps.items() if k != 'gap_view_sha256'})
                    or any(gaps['binding'].get(k) != context['binding'].get(k)
                           for k in ('layer1_output_sha256', 'candidate_id', 'candidate_sha256', 'phase'))
                or layer1_query['strategy'] == 'D' and layer1_query.get('gap_view_sha256') != gaps['gap_view_sha256']):
                raise ValueError('structured gap query differs from current candidate binding')
            if 'relation_review_sha256' in gaps['binding']:
                raise ValueError('relation review metadata must not enter the prompt gap view')
        elif layer1_query['strategy'] == 'D':
            raise ValueError('structured gap query is missing its gap view')
        elif context['binding'].get('relation_review_sha256') is not None:
            raise ValueError('reviewed relation context requires a gap view')
        expected_queries = {q["id"]: q["text"] for q in layer1_query["queries"]}
        if context["binding"]["rag_enabled"] and ranking.get("public_query", {}).get("query_channels") != expected_queries:
            raise ValueError("structured query differs from the actual ranked queries")
        if analysis_revision == "1.1":
            from sylph_tr.rag.crypto_lexical import project_layer1_query_text
            common = {key: value for key, value in public_query.items() if key != "query_channels"}
            projected = {key: {"semantic_intent": project_layer1_query_text(value), **common}
                         for key, value in expected_queries.items()}
            for collection in ranking.get("collections", {}).values():
                audits = collection.get("query_channels", {})
                if (set(audits) != set(projected) or any(
                        audits[key].get("query_sha256") != canonical_sha256(value)
                        for key, value in projected.items())):
                    raise ValueError("query analysis differs from the structured source projection")
    elif analysis_revision != "1.0":
        raise ValueError("query analysis requires a structured handoff")
    mode = ranking.get("mode")
    dense_mode = mode in {"dense", "bm25_dense_rrf"}
    hierarchy_audit=ranking.get("knowledge_hierarchy")
    hierarchical=hierarchy_audit is not None or any(key in context["binding"] for key in
        ("knowledge_hierarchy_sha256","knowledge_hierarchy_routing_sha256"))
    route=None;entries={}
    if hierarchical:
        if (not isinstance(hierarchy_audit,dict) or set(hierarchy_audit)!={"route","selection"}
                or layer1_query is None or not context["binding"]["rag_enabled"]):
            raise ValueError("hierarchy.context: bound structured route and selection required")
        route=hierarchy_audit["route"];validate_hierarchy_route(route)
        if (route["namespace"]!="formal" or route["hierarchy_sha256"]!=context["binding"].get("knowledge_hierarchy_sha256")
                or route["routing_sha256"]!=context["binding"].get("knowledge_hierarchy_routing_sha256")
                or route["phase"]!=context["binding"]["phase"] or ranking["phase"]!=route["phase"]
                or route["query_modules"]!={q["id"]:q["modules"] for q in layer1_query["queries"]}
                or any(json.loads(q["text"]).get("modules")!=q["modules"] for q in layer1_query["queries"])):
            raise ValueError("hierarchy.context: classification, routing, phase or source query modules differ")
        entries={e["document_id"]:e for e in route["entries"]}
    expected_version = ("sylph-tr.semantic-action-ranking/4.0" if hierarchical else
                        "sylph-tr.semantic-action-ranking/3.0" if dense_mode else
                        "sylph-tr.semantic-action-ranking/1.0" if mode == "overlap" else
                        "sylph-tr.semantic-action-ranking/2.2" if document_revision == "1.2" else
                        "sylph-tr.semantic-action-ranking/2.1" if document_revision == "1.1" else
                        "sylph-tr.semantic-action-ranking/2.0")
    if mode not in {"overlap", "bm25_rrf", "dense", "bm25_dense_rrf"} or ranking.get("schema_version") != expected_version or ranking.get("ranking_sha256") != canonical_sha256({k: v for k, v in ranking.items() if k != "ranking_sha256"}):
        raise ValueError("ranking checksum or version mismatch")
    if any(ranking.get(key) != packet.get(key) for key in ("query_sha256", "retrieval_sha256", "policy_sha256")):
        raise ValueError("ranking belongs to a different retrieval packet")
    for collection, field, key in (("units", "retrieved_units", "document_id"),
                                    ("operators", "retrieved_executable_operators", "document_id"),
                                    ("atomic_operators", "retrieved_atomic_operators", "operator_id")):
        collection_ranking = ranking.get("collections", {}).get(collection, {})
        projected = document_revision in {"1.1", "1.2"} and collection != "atomic_operators"
        collection_mode = "bm25_rrf" if dense_mode and collection == "atomic_operators" else mode
        collection_version = (CARD_RANKING_SCHEMA if dense_mode and collection != "atomic_operators" else
                              LEGACY_RANKING_SCHEMA if mode == "overlap" else
                              PROJECTED_RANKING_SCHEMA_12 if projected and document_revision == "1.2" else
                              PROJECTED_RANKING_SCHEMA if projected else RANKING_SCHEMA)
        if collection_ranking.get("mode") != collection_mode or collection_ranking.get("schema_version") != collection_version:
            raise ValueError("ranking collection mode or version mismatch")
        if (collection_ranking.get("document_analysis_revision", "1.0") !=
                (document_revision if projected else "1.0")
                or projected and collection_ranking.get("document_projection_version") !=
                (PUBLIC_CARD_TEXT_PROJECTION_VERSION_12 if document_revision == "1.2" else
                 PUBLIC_CARD_TEXT_PROJECTION_VERSION)):
            raise ValueError("document ranking projection differs from bound revision")
        if mode in {"bm25_rrf", "dense", "bm25_dense_rrf"} and collection_ranking.get("analyzer") != analyzer_identity():
            raise ValueError("ranking analyzer identity is missing or unsupported; rerank current public input")
        query_allowed=None
        if hierarchical and collection!="atomic_operators":
            identifiers=set(collection_ranking["ordered_ids"])
            query_allowed={q:sorted(set(ids)&identifiers) for q,ids in route["query_allowed_document_ids"].items()}
            lexical=collection_ranking.get("lexical_ranking") if dense_mode else collection_ranking
            if not isinstance(lexical,Mapping):
                raise ValueError("hierarchy.context: lexical per-query audit is missing")
            if (identifiers-{i for ids in route["query_allowed_document_ids"].values() for i in ids}
                    or collection_ranking.get("query_allowed_document_ids")!=query_allowed
                    or lexical.get("query_allowed_document_ids")!=query_allowed
                    or set(lexical.get("query_channels",{}))!=set(query_allowed)
                    or any(set(lexical["query_channels"][q]["ordered_ids"])!=set(ids) for q,ids in query_allowed.items())
                    or any(r["content_sha256"]!=entries[r["id"]]["content_sha256"]
                        for r in collection_ranking["ranked_candidates"])):
                raise ValueError("hierarchy.context: collection statistics or candidates differ from per-query route")
        if dense_mode and collection != "atomic_operators":
            lexical = collection_ranking.get("lexical_ranking")
            if not isinstance(lexical, Mapping):
                raise ValueError("dense card ranking has no lexical control audit")
            validate_card_ranking(collection_ranking, lexical=lexical,
                                  allowed_document_ids=set(lexical.get("ordered_ids", [])),
                                  query_allowed_document_ids=query_allowed)
            if (collection_ranking.get("dense_evidence", {}).get("index_manifest_sha256")
                    != context["binding"].get("card_index_manifest_sha256")):
                raise ValueError("dense card ranking belongs to another index")
        if collection_ranking.get("selected_ids") != [r[key] for r in packet[field]]:
            raise ValueError("ranking selection differs from retrieved material")
    if hierarchical:
        selected={name:[r["document_id"] for r in packet[field]] for name,field in
            (("units","retrieved_units"),("operators","retrieved_executable_operators"))}
        layers=Counter(entries[i]["primary_layer"] for ids in selected.values() for i in ids)
        audit=hierarchy_audit["selection"]
        priority_order=route["routing"]["phase_layer_order"][route["phase"]]
        expected_priority={name:[identity for _,_,identity in sorted(
            (priority_order.index(entries[r["id"]]["primary_layer"]),index,r["id"])
            for index,r in enumerate(ranking["collections"][name]["ranked_candidates"]) if r["score"]>0)]
            for name in selected}
        if (not isinstance(audit,dict) or audit.get("selected_ids")!=selected
                or audit.get("selected_layer_counts")!={layer:layers[layer] for layer in ("K1","K2","K3","K4")}
                or audit.get("per_layer_card_limit")!=route["routing"]["per_layer_card_limit"]
                or audit.get("phase_layer_order")!=route["routing"]["phase_layer_order"][route["phase"]]
                or audit.get("priority_ordered_ids")!=expected_priority
                or any(layers[layer]>limit for layer,limit in route["routing"]["per_layer_card_limit"].items())
                or any(audit.get("collection_limits",{}).get(name)!=ranking["collections"][name]["selection_limit"]
                    or len(ids)>ranking["collections"][name]["selection_limit"] for name,ids in selected.items())):
            raise ValueError("hierarchy.context: shared layer selection or whole-card budgets differ")
        delivery_order=route["routing"].get("delivery_order")
        selection_ordered={name:[identity for identity in expected_priority[name] if identity in set(ids)]
            for name,ids in selected.items()}
        expected_delivery=selection_ordered
        if delivery_order == "retrieval_rank":
            expected_delivery={name:[row["id"] for row in ranking["collections"][name]["ranked_candidates"]
                if row["id"] in set(ids)] for name,ids in selected.items()}
        if (audit.get("delivery_order") != delivery_order or selected != expected_delivery
                or delivery_order == "retrieval_rank" and audit.get("selection_ordered_ids") != selection_ordered):
            raise ValueError("hierarchy.context: selected delivery order differs from bound routing")
    if benchmark_policy is not None:
        benchmark_policy = benchmark_policy.adding_exclusions(context["binding"]["additional_excluded_family_ids"])
        if context["binding"]["policy_sha256"] != benchmark_policy.policy_sha256:
            raise ValueError("retrieval/search context belongs to another host policy")
        validate_retrieval_for_task(packet, benchmark_policy, phase=context["binding"]["phase"])
    elif context["binding"]["policy_sha256"] is not None or packet.get("retrieval_scope") != "atomic_only":
        raise ValueError("host policy is required to reuse this retrieval/search context")
    enabled = context["binding"]["rag_enabled"]
    expected_prompt, delivery = _prompt_projection(packet, enabled=enabled,
        dependencies=context["prompt_context"].get("dependency_context"),
        compatibility=ranking.get('compatibility') if 'knowledge_applicability' in context['prompt_context'] else None,
        max_utf8_bytes=context["binding"].get("delivery_token_budget"),
        hierarchy_layers={i:e["primary_layer"] for i,e in entries.items()} if hierarchical else None)
    guide = expected_prompt["atomic_guidance"]
    if context["operator_priority"] != [r["operator_id"] for r in guide["operators"]]:
        raise ValueError("search priority differs from delivered code-owned guidance")
    if context["prompt_context"] != expected_prompt or context["delivery"] != delivery:
        raise ValueError("prompt content differs from bounded host-validated retrieval")
    if context["proof_authority"] != "none":
        raise ValueError("retrieval/search cannot grant proof authority")


def search_with_retrieval_context(
    search_input: Mapping[str, Any], *, context: Mapping[str, Any] | None = None,
    benchmark_policy: TrustedRagPolicy | None = None,
    max_candidates: int = 128, synthesis_constraints: Mapping[str, Any] | None = None,
    search_budget: SearchBudget | None = None,
) -> dict[str, Any]:
    """Dispatch existing goal/environment search without a fallback algorithm.

    A context-free call is the explicit structural-admission path: no retrieval
    is performed and no guidance is invented. Native search budgets are passed
    unchanged. Retrieval never supplies counterexample blocking constraints.
    """
    if type(max_candidates) is not int or max_candidates < 1:
        raise ValueError("max_candidates must be a positive integer")
    priority = []
    if context is not None:
        validate_retrieval_search_context(context, benchmark_policy=benchmark_policy)
        root_hash = context["binding"].get("search_root_sha256")
        if root_hash is not None:
            if root_hash != canonical_sha256(search_input):
                raise ValueError("search input differs from frozen search root")
        elif not str(search_input.get("schema_version", "")).startswith("sylph-tr.signature-goal/"):
            public_hash = canonical_sha256(public_requirement_environment(search_input))
            if context["binding"]["public_requirement_sha256"] != public_hash:
                raise ValueError("search input differs from context public requirement")
        priority = list(context["operator_priority"])
    budget = search_budget if search_budget is not None else SearchBudget.for_candidates(max_candidates)
    composition = synthesize_signature_operator_graph(search_input, max_candidates=max_candidates,
        synthesis_constraints=deepcopy(synthesis_constraints), operator_priority=priority, search_budget=budget)
    receipt = {"schema_version": SEARCH_VERSION,
        "strategy": "signature_goal" if str(search_input.get("schema_version", "")).startswith("sylph-tr.signature-goal/") else "signature_environment",
        "input_sha256": canonical_sha256(search_input),
        "synthesis_constraints_sha256": canonical_sha256(synthesis_constraints or {}),
        "context_sha256": context["context_sha256"] if context is not None else None,
        "retrieval_sha256": context["retrieval"]["retrieval_sha256"] if context is not None else None,
        "native_budget": {"max_candidates": max_candidates, "unit": "existing strategy-native candidate budget; not LLM calls or Tamarin seconds"},
        "operator_priority": priority, "composition_sha256": canonical_sha256(composition),
        "supported": composition.get("supported") is True,
        "budget_report": budget.report(),
        "strict_acceptance_granted": False, "proof_authority": "none"}
    return {"composition": composition, "search_receipt": {**receipt, "receipt_sha256": canonical_sha256(receipt)}}
