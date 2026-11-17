"""Project a validated host retrieval context into one offline scoring row.

The caller must still prove where and when the context was captured. This
projection verifies the native receipt and binds its cards to a reviewed
release and host policy; it never admits or activates that release.
"""

from __future__ import annotations

import math
import re
from typing import Any, Mapping

from sylph_tr.generation.search.retrieval_search import validate_retrieval_search_context
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import (
    TrustedRagPolicy, filter_public_documents, resolve_benchmark_rag_policy,
    resolve_public_rag_policy,
)
from sylph_tr.rag.formal_retrieval_eval import CHANNELS, RESULT_SCHEMA, _validate_spec
from sylph_tr.rag.knowledge_release import ReviewedPublicRelease, RELEASE_SCHEMA_V2


_CHANNEL_MODE = {"no_rag": "overlap", "bm25": "bm25_rrf",
                 "dense": "dense", "bm25_dense_rrf": "bm25_dense_rrf"}
_HEX = re.compile(r"[0-9a-f]{64}\Z")


def project_retrieval_context(*, context: Mapping[str, Any],
                              benchmark_policy: TrustedRagPolicy,
                              reviewed_release: ReviewedPublicRelease,
                              query_text: str, channel: str,
                              allowed_document_ids: set[str], top_k: int,
                              delivery_k: int, latency_ms: float,
                              expected_index_manifest_sha256: str | None = None) -> dict[str, Any]:
    """Record real ranked and delivered card IDs from one native host context."""
    if not isinstance(reviewed_release, ReviewedPublicRelease) or \
            reviewed_release.schema_version != RELEASE_SCHEMA_V2:
        raise ValueError("formal context projection needs a validated 2.0 release")
    if not isinstance(benchmark_policy, TrustedRagPolicy):
        raise ValueError("formal context requires a host-resolved policy")
    expected_policy = (resolve_public_rag_policy(
        host_manifest=reviewed_release.manifest,
        additional_excluded_family_ids=benchmark_policy.additional_excluded_family_ids)
        if benchmark_policy.task_id == "ordinary" else
        resolve_benchmark_rag_policy(
            benchmark_policy.task_id, host_manifest=reviewed_release.manifest,
            additional_excluded_family_ids=benchmark_policy.additional_excluded_family_ids))
    if expected_policy.policy_sha256 != benchmark_policy.policy_sha256:
        raise ValueError("formal context policy differs from reviewed release")
    if not isinstance(query_text, str) or not query_text.strip():
        raise ValueError("formal context query text is required")
    if not isinstance(channel, str) or channel not in _CHANNEL_MODE:
        raise ValueError("formal context channel is unknown")
    if (not isinstance(allowed_document_ids, set)
            or any(not isinstance(identifier, str) or not identifier
                   for identifier in allowed_document_ids)):
        raise ValueError("formal context allowed document set is invalid")
    if (type(top_k) is not int or not 20 <= top_k <= 100
            or type(delivery_k) is not int or not 5 <= delivery_k <= top_k):
        raise ValueError("formal context ranking or delivery limit is invalid")
    if (type(latency_ms) not in (int, float) or not math.isfinite(latency_ms)
            or latency_ms < 0):
        raise ValueError("formal context latency is invalid")
    safe, _blocked = filter_public_documents(reviewed_release.documents, benchmark_policy)
    if {row["document_id"] for row in safe} != allowed_document_ids:
        raise ValueError("formal context allowed document set differs from host policy")
    indexed = channel in {"dense", "bm25_dense_rrf"}
    if indexed:
        if (not isinstance(expected_index_manifest_sha256, str)
                or _HEX.fullmatch(expected_index_manifest_sha256) is None):
            raise ValueError("formal context index manifest pin is required")
    elif expected_index_manifest_sha256 is not None:
        raise ValueError("lexical/no-RAG context must not depend on an index manifest")

    validate_retrieval_search_context(context, benchmark_policy=benchmark_policy)
    binding = context["binding"]
    if binding.get("natural_language_sha256") != canonical_sha256(query_text):
        raise ValueError("formal context query text differs from native receipt")
    if binding.get("policy_sha256") != benchmark_policy.policy_sha256:
        raise ValueError("formal context host policy differs from native receipt")
    if (context["ranking"].get("mode") != _CHANNEL_MODE[channel]
            or binding.get("rag_enabled") is not (channel != "no_rag")):
        raise ValueError("formal context channel differs from native ranking mode")
    if indexed and binding.get("card_index_manifest_sha256") != expected_index_manifest_sha256:
        raise ValueError("formal context index manifest differs from host pin")
    collections = context["ranking"]["collections"]
    if (collections["operators"].get("ordered_ids")
            or context["prompt_context"]["retrieved_executable_operators"]):
        raise ValueError("formal card-only scoring cannot silently discard operator documents")
    release_by_id = {row["document_id"]: row for row in reviewed_release.documents}
    candidates = collections["units"]["ranked_candidates"]
    ranked: list[str] = []
    for row in candidates:
        identifier = row["id"]
        if (identifier not in allowed_document_ids
                or identifier not in release_by_id
                or row["content_sha256"] != canonical_sha256(release_by_id[identifier])):
            raise ValueError("formal context ranked card differs from allowed document release")
        if row["score"] > 0:
            ranked.append(identifier)
    if len(ranked) != len(set(ranked)):
        raise ValueError("formal context ranked cards are repeated")
    hierarchy=context["ranking"].get("knowledge_hierarchy")
    if hierarchy is not None:
        priority=hierarchy["selection"]["priority_ordered_ids"]["units"]
        if len(priority)!=len(ranked) or set(priority)!=set(ranked):
            raise ValueError("formal hierarchy priority order differs from relevant ranked cards")
        if hierarchy["route"]["routing"].get("delivery_order") != "retrieval_rank":
            ranked=list(priority)
    ranked = ranked[:top_k]
    delivered_rows = context["prompt_context"]["retrieved_cross_family_semantics"]
    delivered = [row["document_id"] for row in delivered_rows]
    if len(delivered) > delivery_k or not set(delivered) <= set(ranked):
        raise ValueError("formal context delivered cards exceed ranking or delivery limit")
    for row in delivered_rows:
        identifier = row["document_id"]
        if identifier not in release_by_id or canonical_sha256(row) != canonical_sha256(release_by_id[identifier]):
            raise ValueError("formal context delivered card differs from reviewed release")
    applicability = context["prompt_context"].get("knowledge_applicability", {})
    ready = [identifier for identifier in delivered
             if applicability.get(identifier, {}).get("state") == "ready"]
    warnings = [row["document_id"] for row in delivered_rows
                if row.get("knowledge", {}).get("negative_conditions")
                or row.get("knowledge", {}).get("abstractions")]
    return {"status": ("ranked_not_delivered" if ranked and not delivered else
                       "no_match" if not delivered else
                       "ready_evidence" if ready else "conditional_evidence"),
            "ranked_document_ids": ranked,
            "delivered_document_ids": delivered,
            "ready_document_ids": ready,
            "warning_present_document_ids": warnings,
            "latency_ms": float(latency_ms),
            "native_context_sha256": context["context_sha256"],
            "reviewed_release_sha256": reviewed_release.release_sha256,
            "policy_sha256": benchmark_policy.policy_sha256,
            "index_manifest_sha256": expected_index_manifest_sha256,
            "projection_scope": "native_context_card_only_no_runtime_origin_attestation"}


def project_frozen_retrieval_results(*, spec: Mapping[str, Any],
                                     reviewed_release: ReviewedPublicRelease,
                                     index_manifest_sha256: str,
                                     contexts: Mapping[str, Mapping[str, Mapping[str, Any]]]
                                     ) -> dict[str, Any]:
    """Bind one native host context per query/channel to a frozen scoring spec.

    The caller must separately attest that the supplied contexts came from the
    actual runtime after the spec was frozen. This function verifies their
    structure, card content, host policy, release, query and index bindings.
    """
    if not isinstance(spec, Mapping):
        raise ValueError("formal run spec must be an object")
    queries = _validate_spec(spec)
    if (not isinstance(reviewed_release, ReviewedPublicRelease)
            or reviewed_release.schema_version != RELEASE_SCHEMA_V2
            or reviewed_release.release_sha256 != spec["reviewed_release_sha256"]):
        raise ValueError("formal results reviewed release differs from pinned run spec")
    if (not isinstance(index_manifest_sha256, str)
            or _HEX.fullmatch(index_manifest_sha256) is None
            or index_manifest_sha256 != spec["index_manifest_sha256"]):
        raise ValueError("formal results index manifest differs from pinned run spec")
    if not isinstance(contexts, Mapping) or set(contexts) != set(queries):
        raise ValueError("formal results context query set differs from run spec")

    result_rows: list[dict[str, Any]] = []
    for identifier, query in queries.items():
        task_id = query["task_id"]
        exclusions = query["additional_excluded_family_ids"]
        policy = (resolve_public_rag_policy(
                      host_manifest=reviewed_release.manifest,
                      additional_excluded_family_ids=exclusions)
                  if task_id == "ordinary" else resolve_benchmark_rag_policy(
                      task_id, host_manifest=reviewed_release.manifest,
                      additional_excluded_family_ids=exclusions))
        if policy.policy_sha256 != query["policy_sha256"]:
            raise ValueError("formal results host policy differs from pinned run spec")
        channels = contexts[identifier]
        if not isinstance(channels, Mapping) or set(channels) != set(CHANNELS):
            raise ValueError("formal results context channel set differs from run spec")
        projected: dict[str, dict[str, Any]] = {}
        for channel in CHANNELS:
            row = channels[channel]
            if not isinstance(row, Mapping):
                raise ValueError("formal results context row must be an object")
            if set(row) == {"error_type", "error_message_sha256", "latency_ms"}:
                error_type, latency = row["error_type"], row["latency_ms"]
                if (not isinstance(error_type, str) or
                        re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,127}", error_type) is None or
                        not isinstance(row["error_message_sha256"], str) or
                        _HEX.fullmatch(row["error_message_sha256"]) is None or
                        type(latency) not in (int, float) or
                        not math.isfinite(latency) or latency < 0):
                    raise ValueError("formal results retrieval error row is invalid")
                projected[channel] = {
                    "status": "retrieval_error", "ranked_document_ids": [],
                    "delivered_document_ids": [], "ready_document_ids": [],
                    "warning_present_document_ids": [], "latency_ms": float(latency),
                    "error_type": error_type,
                    "error_message_sha256": row["error_message_sha256"],
                    "native_context_sha256": None,
                    "reviewed_release_sha256": reviewed_release.release_sha256,
                    "policy_sha256": policy.policy_sha256,
                    "index_manifest_sha256": (index_manifest_sha256 if channel in
                                              {"dense", "bm25_dense_rrf"} else None),
                    "projection_scope": "reported_query_error_without_native_context_attestation"}
                continue
            if set(row) != {"context", "latency_ms"}:
                raise ValueError("formal results context row needs context and latency_ms")
            projected[channel] = project_retrieval_context(
                context=row["context"], benchmark_policy=policy,
                reviewed_release=reviewed_release, query_text=query["query_text"],
                channel=channel,
                allowed_document_ids=set(query["allowed_document_ids"]),
                top_k=spec["top_k"], delivery_k=spec["delivery_k"],
                latency_ms=row["latency_ms"],
                expected_index_manifest_sha256=(index_manifest_sha256 if channel in
                                                {"dense", "bm25_dense_rrf"} else None))
            binding = row["context"]["binding"]
            if query["input_kind"] == "layer1_handoff":
                if (binding.get("layer1_output_sha256") !=
                        query["layer1_output_sha256"] or
                        binding.get("layer1_query_strategy") !=
                        query["layer1_query_strategy"]):
                    raise ValueError("formal results Layer1 output or query strategy differs from run spec")
            elif (binding.get("layer1_output_sha256") is not None or
                  binding.get("layer1_query_strategy") is not None):
                raise ValueError("formal results public text query contains a Layer1 handoff")
        result_rows.append({"query_id": identifier,
                            "query_sha256": query["query_sha256"],
                            "channels": projected})
    return {"schema_version": RESULT_SCHEMA,
            "run_spec_sha256": canonical_sha256(spec),
            "reviewed_release_sha256": reviewed_release.release_sha256,
            "index_manifest_sha256": index_manifest_sha256,
            "origin_scope": "native_context_projection_without_runtime_attestation",
            "queries": result_rows}


__all__ = ["project_retrieval_context", "project_frozen_retrieval_results"]
