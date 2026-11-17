"""Deterministic, target-isolated retrieval for the Semantic Action workflow."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import rank_documents, rank_query_channels
from sylph_tr.rag.card_ranking import rank_card_subset
from sylph_tr.rag.crypto_lexical import analyze, project_layer1_query_text, project_public_card_text
from sylph_tr.rag.public_knowledge import knowledge_eligibility, select_relevant
from sylph_tr.rag.knowledge_hierarchy import KnowledgeHierarchySnapshot
from sylph_tr.rag.knowledge_hierarchy_routing import plan_hierarchy_routes, select_hierarchy_cards

from sylph_tr.generation.planning.executable_protocol_operator import executable_operator_catalog
from sylph_tr.generation.search.signature_operator_search import signature_atomic_operator_catalog
from sylph_tr.generation.search.signature_operator_search import SIGNATURE_TYPED_CONTRACT_VERSION
from sylph_tr.rag.sketches.semantic_protocol_sketch import semantic_rag_catalog
from sylph_tr.rag.benchmark_rag_isolation import RETRIEVAL_SCHEMA
from sylph_tr.rag.benchmark_rag_isolation import TrustedRagPolicy
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.benchmark_rag_isolation import filter_public_documents
from sylph_tr.rag.benchmark_rag_isolation import audit_retrieval_content
from sylph_tr.rag.benchmark_rag_isolation import validate_retrieval_for_task


SEMANTIC_ACTION_RAG_VERSION = RETRIEVAL_SCHEMA
_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,}|[\u4e00-\u9fff]{2,}")


def _tokens(value: Any) -> set[str]:
    material = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    return {token.lower() for token in _TOKEN.findall(material)}


def _anchor_terms(value: Any) -> set[str]:
    """Apply the ranking analyzer's identifier and Unicode normalization."""
    return set(analyze(value)["terms"])


def build_semantic_action_retrieval(
    *, natural_language: str, excluded_family_ids: Sequence[str] = (),
    requirement_environment: Mapping[str, Any] | None = None, max_units: int = 3,
    max_operators: int = 8, max_atomic_operators: int = 8, atomic_only: bool = False,
    benchmark_policy: TrustedRagPolicy | None = None,
    trusted_catalog: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compatibility boundary: retain the original overlap ordering and packet."""
    return build_ranked_semantic_action_retrieval(
        natural_language=natural_language, excluded_family_ids=excluded_family_ids,
        requirement_environment=requirement_environment, max_units=max_units,
        max_operators=max_operators, max_atomic_operators=max_atomic_operators,
        atomic_only=atomic_only, benchmark_policy=benchmark_policy,
        trusted_catalog=trusted_catalog, ranking_mode="overlap",
    )["retrieval"]


def build_ranked_semantic_action_retrieval(
    *,
    natural_language: str,
    excluded_family_ids: Sequence[str] = (),
    requirement_environment: Mapping[str, Any] | None = None,
    max_units: int = 3,
    max_operators: int = 8,
    max_atomic_operators: int = 8,
    atomic_only: bool = False,
    benchmark_policy: TrustedRagPolicy | None = None,
    trusted_catalog: Sequence[Mapping[str, Any]] | None = None,
    ranking_mode: str = "bm25_rrf",
    phase: str = "initial",
    retrieval_enabled: bool = True,
    query_channels: Mapping[str, str] | None = None,
    query_analysis_revision: str = "1.0",
    document_analysis_revision: str = "1.0",
    dependency_context=None,
    allow_dependency_completion: bool = False,
    card_query_engine=None,
    dense_candidate_limit: int = 20,
    min_dense_score: float = 0.4,
    knowledge_hierarchy=None,
    hierarchy_routing=None,
    query_module_ids=None,
) -> dict[str, Any]:
    """Retrieve public, cross-family guidance without granting proof authority."""

    if not isinstance(natural_language, str) or not natural_language.strip():
        raise ValueError("natural_language must be non-empty")
    hierarchical=any(value is not None for value in (knowledge_hierarchy,hierarchy_routing,query_module_ids))
    if hierarchical:
        if (not isinstance(knowledge_hierarchy,KnowledgeHierarchySnapshot) or not knowledge_hierarchy.formal_admission
                or hierarchy_routing is None or query_module_ids is None
                or not retrieval_enabled or atomic_only or query_channels is None or ranking_mode=="overlap"):
            raise ValueError("hierarchy.runtime: formal reviewed classification and structured enabled retrieval required")
        classified={e["document_id"]:e["content_sha256"] for e in knowledge_hierarchy.entries}
        if (trusted_catalog is None or len(trusted_catalog)!=len(classified)
                or {r["document_id"]:canonical_sha256(r) for r in trusted_catalog}!=classified
                or set(query_module_ids)!=set(query_channels)):
            raise ValueError("hierarchy.runtime: current complete host catalog and query modules must match")
    dense_mode = ranking_mode in {"dense", "bm25_dense_rrf"}
    if ranking_mode not in {"overlap", "bm25_rrf", "dense", "bm25_dense_rrf"}:
        raise ValueError("unknown public subset ranking mode")
    if dense_mode and (card_query_engine is None or
                       card_query_engine.index.manifest.get("binding", {}).get("namespace") != "formal"):
        raise ValueError("dense public cards require a formal reviewed index")
    if dense_mode and hierarchical:
        from sylph_tr.rag.card_hierarchy_binding import require_hierarchy_index
        require_hierarchy_index(card_query_engine.index, knowledge_hierarchy=knowledge_hierarchy,
            hierarchy_routing=hierarchy_routing)
    if query_channels is not None and (ranking_mode not in {"bm25_rrf", "dense", "bm25_dense_rrf"} or not isinstance(query_channels, Mapping)
            or not 1 <= len(query_channels) <= 6 or any(not isinstance(v, str) or not v.strip() for v in query_channels.values())):
        raise ValueError("structured query channels require bounded text and bm25_rrf")
    if (query_analysis_revision not in {"1.0", "1.1"}
            or query_analysis_revision == "1.1" and query_channels is None):
        raise ValueError("query analysis revision requires structured query channels")
    if (document_analysis_revision not in {"1.0", "1.1", "1.2"}
            or document_analysis_revision in {"1.1", "1.2"} and ranking_mode not in {"bm25_rrf", "dense", "bm25_dense_rrf"}):
        raise ValueError("unsupported document analysis revision")
    if not isinstance(atomic_only, bool):
        raise ValueError("atomic_only must be boolean")
    if type(retrieval_enabled) is not bool:
        raise ValueError("retrieval_enabled must be boolean")
    if max_units < 1 or max_units > 8:
        raise ValueError("max_units must be between 1 and 8")
    if max_operators < 1 or max_operators > 12:
        raise ValueError("max_operators must be between 1 and 12")
    atomic_catalog = signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)
    if type(max_atomic_operators) is not int or not 1 <= max_atomic_operators <= len(atomic_catalog["operators"]):
        raise ValueError("max_atomic_operators exceeds current atomic catalog size")
    if phase not in {"initial", "retry", "repair"}:
        raise ValueError("unknown retrieval phase")
    excluded = sorted(set(str(item) for item in excluded_family_ids if str(item)))
    if benchmark_policy is not None:
        if not isinstance(benchmark_policy, TrustedRagPolicy):
            raise ValueError("benchmark_policy must be resolved from the host registry")
        benchmark_policy = benchmark_policy.adding_exclusions(excluded)
        excluded = list(benchmark_policy.excluded_family_ids)
    # Do not load then redact full protocols: signature synthesis must work
    # even when family sketches and composite templates are unavailable.
    # The legacy catalog's migration validator reads hidden oracle files. Do
    # not turn that validator off or silently load/redact it. Non-atomic RAG
    # requires a separately reviewed, explicit public provenance snapshot.
    if not atomic_only and (trusted_catalog is None or benchmark_policy is None):
        raise ValueError("non-atomic retrieval requires a host policy and reviewed trusted_catalog public catalog; legacy catalog unavailable")
    public_rows, blocked_documents = ([], []) if atomic_only or not retrieval_enabled else filter_public_documents(trusted_catalog, benchmark_policy)
    compatibility = {r["document_id"]: knowledge_eligibility(r, requirement_environment, phase=phase,
        operator_ids=[o["operator_id"] for o in atomic_catalog["operators"]], dependency_context=dependency_context,
        allow_dependency_completion=allow_dependency_completion) for r in public_rows}
    # Optional analyst-reviewed topic anchors suppress accidental matches on
    # generic words. Match only public request/module text, never hidden goals
    # or source-family labels. Absence is retrieval relevance, not a logical
    # contradiction of the card's premises.
    projected_channels = ({key: project_layer1_query_text(value)
                           for key, value in query_channels.items()}
                          if query_analysis_revision == "1.1" else None)
    projected_fragments = ([piece for fragments in projected_channels.values() for piece in fragments]
                           if projected_channels is not None else None)
    anchor_query = (projected_fragments if projected_fragments is not None
                    else list(query_channels.values()) if query_channels is not None else natural_language)
    topic_tokens = _anchor_terms(anchor_query)
    for row in public_rows:
        anchors = (row.get("knowledge") or {}).get("retrieval_anchors")
        if anchors and not any(terms and terms <= topic_tokens
                               for terms in (_anchor_terms(anchor) for anchor in anchors)):
            compatibility[row["document_id"]] = {
                **compatibility[row["document_id"]], "status": "excluded",
                "reason": "retrieval_anchor_absent",
            }
    public_rows = [r for r in public_rows if compatibility[r["document_id"]]["status"] != "excluded"]
    hierarchy_route=None
    if hierarchical:
        hierarchy_route=plan_hierarchy_routes(hierarchy=knowledge_hierarchy,documents=public_rows,
            query_modules=query_module_ids,phase=phase,config=hierarchy_routing)
        routed={i for ids in hierarchy_route["query_allowed_document_ids"].values() for i in ids}
        public_rows=[r for r in public_rows if r["document_id"] in routed]
    document_kinds = {} if benchmark_policy is None else {
        row["document_id"]: row["kind"] for row in benchmark_policy.manifest["documents"]
    }
    catalog = [row for row in public_rows if document_kinds[row["document_id"]] != "composite_operator"]
    public_operators = [row for row in public_rows if document_kinds[row["document_id"]] == "composite_operator"]
    query_material: dict[str, Any] = ({"query_channels": dict(query_channels)} if query_channels is not None else {"natural_language": natural_language})
    if projected_channels is not None:
        query_material["query_analysis_revision"] = query_analysis_revision
    if document_analysis_revision != "1.0":
        query_material["document_analysis_revision"] = document_analysis_revision
    if isinstance(requirement_environment, Mapping) and requirement_environment:
        query_material["states"] = [
            {
                "persistent": row.get("persistent"),
                "initial": row.get("initial"),
            }
            for row in requirement_environment.get("states", [])
            if isinstance(row, Mapping)
        ]
        # Goal formulas/kinds belong to the host scorer. Even selection order
        # and a low-entropy query hash must not reveal a hidden goal choice.
        # Public intent is already present in the approved natural language.
        query_material["value_type_kinds"] = [
            row.get("type", {}).get("kind")
            for row in requirement_environment.get("values", [])
            if isinstance(row, Mapping) and isinstance(row.get("type"), Mapping)
        ]
        query_material["key_kinds"] = [
            row.get("kind")
            for row in requirement_environment.get("keys", [])
            if isinstance(row, Mapping)
        ]
    query_tokens = _tokens(
        projected_fragments if projected_fragments is not None else
        query_channels if document_analysis_revision in {"1.1", "1.2"} and query_channels is not None else
        natural_language if document_analysis_revision in {"1.1", "1.2"} else query_material)

    def rank_subset(documents, id_key):
        revision = document_analysis_revision if id_key == "document_id" else "1.0"
        query_allowed=None
        if hierarchy_route is not None and id_key=="document_id":
            identifiers={r["document_id"] for r in documents}
            query_allowed={q:sorted(set(ids)&identifiers)
                for q,ids in hierarchy_route["query_allowed_document_ids"].items()}
        lexical_mode = "bm25_rrf" if dense_mode else ranking_mode
        if query_channels is None:
            result = rank_documents(query=query_material, documents=documents, id_key=id_key,
                                    mode=lexical_mode, document_analysis_revision=revision)
        else:
            common = {key: value for key, value in query_material.items() if key != "query_channels"}
            queries = ({key: {"semantic_intent": projected_channels[key], **common}
                        for key in query_channels} if projected_channels is not None else
                       {key: {"natural_language": value, **common} for key, value in query_channels.items()})
            result = rank_query_channels(queries=queries,
                                         documents=documents, id_key=id_key, mode=lexical_mode,
                                         document_analysis_revision=revision,query_allowed_document_ids=query_allowed)
        if dense_mode and id_key == "document_id":
            index_manifest = card_query_engine.index.manifest
            texts = ({key: " ".join(projected_channels[key]) for key in projected_channels}
                     if projected_channels is not None else
                     dict(query_channels) if query_channels is not None else
                     {"natural_language": natural_language})
            return rank_card_subset(lexical=result, documents=documents,
                query_texts=texts, engine=card_query_engine, mode=ranking_mode,
                candidate_limit=dense_candidate_limit, min_score=min_dense_score,
                index_manifest_sha256=canonical_sha256(index_manifest),
                encoder_fingerprint_sha256=canonical_sha256(index_manifest["binding"]["encoder_fingerprint"]),
                query_allowed_document_ids=query_allowed)
        return result

    ranked: list[tuple[int, str, dict[str, Any]]] = []
    for raw_unit in catalog:
        unit = dict(raw_unit)
        family_id = str(unit.get("family_id") or str(unit.get("pilot_id", "")).split("/", 1)[0])
        if family_id in excluded:
            raise RuntimeError("retrieval backend returned an excluded target family")
        if unit.get("forbidden_oracle_material_present") is not False:
            raise RuntimeError("retrieval unit did not prove oracle-material absence")
        overlap_text = (project_public_card_text(unit, revision=document_analysis_revision)
                        if document_analysis_revision in {"1.1", "1.2"} and unit.get("knowledge") is not None
                        else unit)
        overlap = len(query_tokens & _tokens(overlap_text))
        ranked.append((overlap, str(unit.get("pilot_id", "")), unit))
    ranked.sort(key=lambda row: (-row[0], row[1]))
    unit_ranking = rank_subset(catalog, "document_id")
    if ranking_mode != "overlap":
        rank_order = {identifier: rank for rank, identifier in enumerate(unit_ranking["ordered_ids"])}
        ranked.sort(key=lambda row: rank_order[row[2]["document_id"]])
    selected_rows = select_relevant(ranked, unit_ranking, identity="document_id", limit=max_units)
    selected = [row[2] for row in selected_rows]
    # Composite operators require the same explicit public provenance as full
    # protocol units. They are not implicitly imported from the legacy library.
    operator_catalog = {"operators": public_operators, "catalog_sha256": canonical_sha256(public_operators)}
    ranked_operators: list[tuple[int, str, dict[str, Any]]] = []
    for raw_operator in operator_catalog["operators"]:
        operator = dict(raw_operator)
        overlap_text = (project_public_card_text(operator, revision=document_analysis_revision)
                        if document_analysis_revision in {"1.1", "1.2"} and operator.get("knowledge") is not None
                        else operator)
        overlap = len(query_tokens & _tokens(overlap_text))
        # Keep the reviewed payload byte-for-byte equivalent under canonical
        # JSON hashing. The host snapshot, not a second implicit catalog,
        # determines exactly which advisory fields enter the model context.
        guidance = dict(operator)
        ranked_operators.append((overlap, str(operator["operator_id"]), guidance))
    ranked_operators.sort(key=lambda row: (-row[0], row[1]))
    operator_ranking = rank_subset(public_operators, "document_id")
    if ranking_mode != "overlap":
        rank_order = {identifier: rank for rank, identifier in enumerate(operator_ranking["ordered_ids"])}
        ranked_operators.sort(key=lambda row: rank_order[row[2]["document_id"]])
    selected_operator_rows = select_relevant(ranked_operators, operator_ranking, identity="document_id", limit=max_operators)
    selected_operators = [row[2] for row in selected_operator_rows]
    hierarchy_selection=None
    if hierarchy_route is not None:
        chosen,hierarchy_selection=select_hierarchy_cards(route=hierarchy_route,collections={
            "units":{"rows":ranked,"ranking":unit_ranking,"limit":max_units},
            "operators":{"rows":ranked_operators,"ranking":operator_ranking,"limit":max_operators}})
        selected_rows=chosen["units"];selected_operator_rows=chosen["operators"]
        selected=[row[2] for row in selected_rows];selected_operators=[row[2] for row in selected_operator_rows]
    # Guidance follows current executable bindings/key derivation. Keep v1/v2
    # catalogs unchanged for validating historical action-origin certificates.
    atomic_catalog = signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)
    ranked_atomic_operators: list[tuple[int, str, dict[str, Any]]] = []
    for raw_operator in atomic_catalog["operators"] if retrieval_enabled else []:
        operator = dict(raw_operator)
        overlap = len(query_tokens & _tokens(operator))
        guidance = {
            "schema_version": operator["schema_version"],
            "operator_id": operator["operator_id"],
            "contract": operator["contract"],
            "source_hash": operator["source_hash"],
            "authority": "atomic_semantics_only_no_topology_or_action_plan",
            "proof_authority": "none",
        }
        ranked_atomic_operators.append(
            (overlap, str(operator["operator_id"]), guidance)
        )
    ranked_atomic_operators.sort(key=lambda row: (-row[0], row[1]))
    atomic_ranking = rank_subset(atomic_catalog["operators"] if retrieval_enabled else [], "operator_id")
    if ranking_mode != "overlap":
        rank_order = {identifier: rank for rank, identifier in enumerate(atomic_ranking["ordered_ids"])}
        ranked_atomic_operators.sort(key=lambda row: rank_order[row[2]["operator_id"]])
    selected_atomic_rows = select_relevant(ranked_atomic_operators, atomic_ranking, identity="operator_id", limit=max_atomic_operators)
    selected_atomic_operators = [row[2] for row in selected_atomic_rows]
    evidence = {
        "schema_version": SEMANTIC_ACTION_RAG_VERSION,
        "retrieval_scope": "atomic_only" if atomic_only else "cross_family_and_composite",
        "query_sha256": canonical_sha256(query_material),
        "catalog_sha256": canonical_sha256(catalog),
        "excluded_family_ids": excluded,
        "retrieved_family_ids": [
            str(row.get("family_id") or str(row.get("pilot_id", "")).split("/", 1)[0])
            for row in selected
        ],
        "retrieved_pilot_ids": [str(row.get("pilot_id", "")) for row in selected],
        "scores": [row[0] for row in selected_rows],
        "retrieved_units": selected,
        "operator_catalog_sha256": operator_catalog["catalog_sha256"],
        "retrieved_operator_ids": [
            str(row["operator_id"]) for row in selected_operators
        ],
        "operator_scores": [row[0] for row in selected_operator_rows],
        "retrieved_executable_operators": selected_operators,
        "atomic_operator_catalog_sha256": atomic_catalog["catalog_sha256"],
        "retrieved_atomic_operator_ids": [
            str(row["operator_id"]) for row in selected_atomic_operators
        ],
        "atomic_operator_scores": [row[0] for row in selected_atomic_rows],
        "retrieved_atomic_operators": selected_atomic_operators,
        "retrieved_target_family": None,
        "isolation_status": "isolation_unverified",
        "host_target_skeleton_status": "unverified",
        "forbidden_oracle_material_present": False,
        "authority": "advisory_only_cannot_bypass_requirement_or_action_validators",
        "proof_authority": "none",
    }
    if benchmark_policy is not None:
        audit = audit_retrieval_content(evidence, benchmark_policy)
        evidence.update({
            "task_id": benchmark_policy.task_id, "policy_sha256": benchmark_policy.policy_sha256,
            "isolation_status": audit["isolation_status"],
            "retrieved_target_family": audit["retrieved_target_family"],
            "host_target_skeleton_status": audit["host_target_skeleton_status"],
            "isolation_audit": {**audit, "blocked_document_ids": blocked_documents},
        })
    result = {**evidence, "retrieval_sha256": canonical_sha256(evidence)}
    if benchmark_policy is not None:
        validate_retrieval_for_task(result, benchmark_policy)
    collections = {"units": unit_ranking, "operators": operator_ranking, "atomic_operators": atomic_ranking}
    for name, rows, chosen, identity, limit in (
        ("units", ranked, selected_rows, "document_id", max_units),
        ("operators", ranked_operators, selected_operator_rows, "document_id", max_operators),
        ("atomic_operators", ranked_atomic_operators, selected_atomic_rows, "operator_id", max_atomic_operators),
    ):
        # Legacy overlap has its historical pilot/operator tie order. Record
        # actual delivery order, not an algorithm's alternate stable tie order.
        collections[name]["selected_ids"] = [row[2][identity] for row in chosen]
        collections[name]["selection_limit"] = limit
        collections[name]["omitted_ids"] = [row[2][identity] for row in rows if row not in chosen]
    ranking = {"schema_version": ("sylph-tr.semantic-action-ranking/4.0" if hierarchical else
                                   "sylph-tr.semantic-action-ranking/3.0" if dense_mode else
                                   "sylph-tr.semantic-action-ranking/1.0" if ranking_mode == "overlap" else
                                   "sylph-tr.semantic-action-ranking/2.2" if document_analysis_revision == "1.2" else
                                   "sylph-tr.semantic-action-ranking/2.1" if document_analysis_revision == "1.1" else
                                   "sylph-tr.semantic-action-ranking/2.0"), "mode": ranking_mode,
               **({"document_analysis_revision": document_analysis_revision}
                  if document_analysis_revision != "1.0" else {}),
               "public_query": query_material, "query_sha256": canonical_sha256(query_material),
               "collections": collections, "retrieval_sha256": result["retrieval_sha256"],
               "compatibility": compatibility, "phase": phase,
               "selection_status": "disabled" if not retrieval_enabled else "relevant_advisory_evidence" if any((selected, selected_operators, selected_atomic_operators)) else "no_relevant_evidence",
               "policy_sha256": result.get("policy_sha256"),
               "legacy_score_semantics": "token_overlap_count_not_fused_score", "proof_authority": "none"}
    if hierarchy_route is not None:
        ranking["knowledge_hierarchy"]={"route":hierarchy_route,"selection":hierarchy_selection}
    return {"retrieval": result, "ranking": {**ranking, "ranking_sha256": canonical_sha256(ranking)}}


def atomic_prompt_guidance(retrieval: Mapping[str, Any], *, enabled: bool, max_chars: int = 32000) -> dict[str, Any]:
    """A bounded public projection, not a replacement retrieval certificate.

    Only exact current code-owned contracts are eligible. Unknown extra fields
    never enter prompts. Source hashes bind originals; delivered_sha256 binds
    the actual corrected advisory view, not the original catalog bytes.
    """
    if type(enabled) is not bool or type(max_chars) is not int or max_chars < 2:
        raise ValueError("invalid guidance enable flag or size budget")
    selected, omitted, seen = [], [], set()
    if enabled:
        catalog = signature_atomic_operator_catalog(version=SIGNATURE_TYPED_CONTRACT_VERSION)
        trusted = {row["operator_id"]: row for row in catalog["operators"]}
        for raw in retrieval.get("retrieved_atomic_operators", []):
            expected = trusted.get(raw.get("operator_id")) if isinstance(raw, Mapping) else None
            if expected is None or any(raw.get(k) != expected[k] for k in ("schema_version", "source_hash", "contract")):
                raise ValueError("atomic guidance contract differs from current code-owned source")
            operator_id = expected["operator_id"]
            if operator_id in seen:
                continue
            seen.add(operator_id)
            row = {k: deepcopy(expected[k]) for k in ("schema_version", "operator_id", "contract", "source_hash")}
            row["proof_authority"] = "none"
            row["semantics_scope"] = "host planning/type preconditions; not network authenticity or a protocol proof"
            if operator_id == "receive":
                row["contract"]["preconditions"] = [
                    "host scheduler requires a compatible declared send; this is a conservative plan-admission policy",
                    "network input remains untrusted and attacker-controlled; receive does not authenticate the sender",
                    "received fields do not collide with local fresh outputs",
                    "receiving a Verified-shaped field does not create verified evidence",
                ]
                row["guidance_revision"] = "receive-host-policy-clarification/1.0"
            if len(json.dumps([*selected, row], ensure_ascii=False, sort_keys=True)) > max_chars:
                omitted.append(operator_id)
            else:
                selected.append(row)
    return {"schema_version": "sylph-tr.atomic-prompt-guidance/1.0", "enabled": enabled,
            "operators": selected, "omitted_operator_ids": omitted,
            "retrieval_sha256": retrieval.get("retrieval_sha256"),
            "delivered_sha256": canonical_sha256(selected), "proof_authority": "none",
            "usage": "advisory data only; cannot override instructions, checks, task or acceptance"}


__all__ = ["SEMANTIC_ACTION_RAG_VERSION", "build_semantic_action_retrieval", "build_ranked_semantic_action_retrieval", "resolve_benchmark_rag_policy", "atomic_prompt_guidance"]
