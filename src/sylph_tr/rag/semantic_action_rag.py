"""Deterministic, target-isolated retrieval for the Semantic Action workflow."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import rank_documents
from sylph_tr.rag.public_knowledge import knowledge_eligibility, select_relevant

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
    retrieval_availability: Mapping[str, Any] | None = None,
    candidate_plan: Mapping[str, Any] | None = None,
    candidate_id: str | None = None,
    dependency_context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Retrieve public, cross-family guidance without granting proof authority."""

    if not isinstance(natural_language, str) or not natural_language.strip():
        raise ValueError("natural_language must be non-empty")
    if ranking_mode not in {"overlap", "bm25_rrf"}:
        raise ValueError("unknown public subset ranking mode")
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
        candidate_plan=candidate_plan, candidate_id=candidate_id,
        dependency_context=dependency_context,
        operator_ids=[o["operator_id"] for o in atomic_catalog["operators"]]) for r in public_rows}
    public_rows = [r for r in public_rows if compatibility[r["document_id"]]["status"] != "excluded"]
    # v1 snapshots remain readable as historical reference. New typed mechanism
    # advice must establish its public preconditions before entering generation.
    public_rows = [r for r in public_rows if not (
        r.get("knowledge", {}).get("schema_version") == "sylph-tr.public-knowledge/2.0"
        and r.get("knowledge", {}).get("advice_class", "mechanism") != "explanation_only"
        and compatibility[r["document_id"]]["status"] == "conditional")]
    # Source-bound cards never fill missing premises or bypass the native v2
    # mechanism gates. Their four-state assessments remain in the audit.
    from sylph_tr.rag.source_card_eligibility import TASK_BOUND_KNOWLEDGE_SCHEMAS
    public_rows = [r for r in public_rows if not (
        r.get('knowledge', {}).get('schema_version') in TASK_BOUND_KNOWLEDGE_SCHEMAS
        and compatibility[r['document_id']].get('applicability', {}).get('state') != 'ready')]
    document_kinds = {} if benchmark_policy is None else {
        row["document_id"]: row["kind"] for row in benchmark_policy.manifest["documents"]
    }
    catalog = [row for row in public_rows if document_kinds[row["document_id"]] != "composite_operator"]
    public_operators = [row for row in public_rows if document_kinds[row["document_id"]] == "composite_operator"]
    query_material: dict[str, Any] = {"natural_language": natural_language}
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
    query_tokens = _tokens(query_material)

    ranked: list[tuple[int, str, dict[str, Any]]] = []
    for raw_unit in catalog:
        unit = dict(raw_unit)
        family_id = str(unit.get("family_id") or str(unit.get("pilot_id", "")).split("/", 1)[0])
        if family_id in excluded:
            raise RuntimeError("retrieval backend returned an excluded target family")
        if unit.get("forbidden_oracle_material_present") is not False:
            raise RuntimeError("retrieval unit did not prove oracle-material absence")
        overlap = len(query_tokens & _tokens(unit))
        ranked.append((overlap, str(unit.get("pilot_id", "")), unit))
    ranked.sort(key=lambda row: (-row[0], row[1]))
    unit_ranking = rank_documents(query=query_material, documents=catalog, id_key="document_id", mode=ranking_mode)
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
        overlap = len(query_tokens & _tokens(operator))
        # Keep the reviewed payload byte-for-byte equivalent under canonical
        # JSON hashing. The host snapshot, not a second implicit catalog,
        # determines exactly which advisory fields enter the model context.
        guidance = dict(operator)
        ranked_operators.append((overlap, str(operator["operator_id"]), guidance))
    ranked_operators.sort(key=lambda row: (-row[0], row[1]))
    operator_ranking = rank_documents(query=query_material, documents=public_operators, id_key="document_id", mode=ranking_mode)
    if ranking_mode != "overlap":
        rank_order = {identifier: rank for rank, identifier in enumerate(operator_ranking["ordered_ids"])}
        ranked_operators.sort(key=lambda row: rank_order[row[2]["document_id"]])
    selected_operator_rows = select_relevant(ranked_operators, operator_ranking, identity="document_id", limit=max_operators)
    selected_operators = [row[2] for row in selected_operator_rows]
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
    atomic_ranking = rank_documents(query=query_material, documents=atomic_catalog["operators"] if retrieval_enabled else [], id_key="operator_id", mode=ranking_mode)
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
    if retrieval_availability is not None:
        evidence.update({
            "availability": deepcopy(retrieval_availability),
            "channels": {
                "public_knowledge": {"enabled": retrieval_enabled and not atomic_only,
                    "candidate_count": len(catalog), "hit_count": len(selected)},
                "public_composite_operators": {"enabled": retrieval_enabled and not atomic_only,
                    "candidate_count": len(public_operators), "hit_count": len(selected_operators)},
                "atomic_operators": {"enabled": retrieval_enabled,
                    "candidate_count": len(atomic_catalog["operators"]) if retrieval_enabled else 0,
                    "hit_count": len(selected_atomic_operators)},
            },
        })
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
    ranking = {"schema_version": "sylph-tr.semantic-action-ranking/1.0" if ranking_mode == "overlap" else "sylph-tr.semantic-action-ranking/2.0", "mode": ranking_mode,
               "public_query": query_material, "query_sha256": canonical_sha256(query_material),
               "collections": collections, "retrieval_sha256": result["retrieval_sha256"],
               "compatibility": compatibility, "phase": phase,
               "selection_status": "disabled" if not retrieval_enabled else "relevant_advisory_evidence" if any((selected, selected_operators, selected_atomic_operators)) else "no_relevant_evidence",
               "policy_sha256": result.get("policy_sha256"),
               "legacy_score_semantics": "token_overlap_count_not_fused_score", "proof_authority": "none"}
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
