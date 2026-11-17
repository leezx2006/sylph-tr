"""Offline capture of native retrieval contexts from a pinned Layer1 handoff.

This calls the same retrieval entry used by the host, but is not a live-service
or model-message attestation. Runtime admission and freeze timing remain
external to this module.
"""

from __future__ import annotations

import hashlib
import math
from time import perf_counter_ns
from typing import Any, Mapping

from sylph_tr.generation.search.retrieval_search import (
    prepare_retrieval_search_context, validate_retrieval_search_context,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import (
    filter_public_documents, resolve_benchmark_rag_policy, resolve_public_rag_policy,
)
from sylph_tr.rag.formal_retrieval_eval import CHANNELS, _validate_spec
from sylph_tr.rag.knowledge_release import RELEASE_SCHEMA_V2
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.layer1_queries import build_layer1_queries


_BACKEND = {"no_rag": "bm25", "bm25": "bm25", "dense": "dense",
            "bm25_dense_rrf": "bm25_dense_rrf"}
_MODE = {"no_rag": "bm25_rrf", "bm25": "bm25_rrf", "dense": "dense",
         "bm25_dense_rrf": "bm25_dense_rrf"}


def capture_frozen_channel(*, spec: Mapping[str, Any], handoffs: Mapping[str, Any],
                           channel: str, runtime) -> dict[str, dict[str, Any]]:
    """Run one channel for every frozen query, retaining per-query failures."""
    if not isinstance(spec, Mapping):
        raise ValueError("formal capture run spec must be an object")
    queries = _validate_spec(spec)
    if not isinstance(channel, str) or channel not in CHANNELS:
        raise ValueError("formal capture channel is invalid")
    if not isinstance(handoffs, Mapping) or set(handoffs) != set(queries):
        raise ValueError("formal capture Layer1 handoff query set differs from run spec")
    if runtime.backend != _BACKEND[channel]:
        raise ValueError("formal capture backend differs from frozen channel")
    config = runtime.config
    if (not isinstance(config, Mapping)
            or runtime.config_sha256 != canonical_sha256(config)
            or runtime.config_sha256 != spec["host_config_sha256"][_BACKEND[channel]]):
        raise ValueError("formal capture host config differs from run spec")
    release = runtime.snapshot.release
    if (release is None or release.schema_version != RELEASE_SCHEMA_V2
            or release.release_sha256 != spec["reviewed_release_sha256"]
            or config.get("expected_release_sha256") != release.release_sha256
            or canonical_sha256(runtime.snapshot.documents) !=
               canonical_sha256(release.documents)):
        raise ValueError("formal capture reviewed release differs from host pin")
    indexed = channel in {"dense", "bm25_dense_rrf"}
    if indexed:
        if (runtime.index is None or runtime.query_engine is None
                or canonical_sha256(runtime.index.manifest) != spec["index_manifest_sha256"]
                or config.get("expected_index_manifest_sha256") !=
                   spec["index_manifest_sha256"]):
            raise ValueError("formal capture index differs from host pin")
    elif runtime.index is not None or runtime.query_engine is not None:
        raise ValueError("formal BM25/no-RAG channel cannot load a dense index")
    if (config.get("fallback") != "error"
            or type(config.get("candidate_limit")) is not int
            or config["candidate_limit"] < spec["top_k"]
            or type(config.get("delivery_token_budget")) is not int
            or not 64 <= config["delivery_token_budget"] <= 16000
            or type(config.get("min_dense_score")) not in (int, float)
            or not math.isfinite(config["min_dense_score"])
            or not -1 <= config["min_dense_score"] <= 1):
        raise ValueError("formal capture budget, dense threshold or fallback is invalid")
    if (config.get("layer1_query_revision") not in {"1.5", "1.6", "1.7", "1.8"}
            or config.get("query_analysis_revision") not in {"1.0", "1.1"}
            or config.get("document_analysis_revision") not in {"1.0", "1.1", "1.2"}):
        raise ValueError("formal capture query or document revision is invalid")
    query_strategy = config.get("layer1_query_strategy", "A")
    if (not isinstance(query_strategy, str) or query_strategy not in {"A", "B", "C", "D"}
            or query_strategy == "D" and config["layer1_query_revision"] in {"1.7", "1.8"}):
        raise ValueError("formal capture host query strategy is invalid")

    output: dict[str, dict[str, Any]] = {}
    for identifier, query in queries.items():
        if query["input_kind"] != "layer1_handoff":
            raise ValueError("formal capture requires a reviewed Layer1 handoff per query")
        handoff = validate_handoff(handoffs[identifier])
        if handoff["content_sha256"] != query["layer1_output_sha256"]:
            raise ValueError("formal capture Layer1 handoff differs from run spec")
        if query["layer1_query_strategy"] != query_strategy:
            raise ValueError("formal capture query strategy differs from the host pin")
        build_layer1_queries(handoff, strategy=query["layer1_query_strategy"],
                             query_revision=config["layer1_query_revision"])
        exclusions = query["additional_excluded_family_ids"]
        policy = (resolve_public_rag_policy(
            host_manifest=release.manifest,
            additional_excluded_family_ids=exclusions)
            if query["task_id"] == "ordinary" else resolve_benchmark_rag_policy(
                query["task_id"], host_manifest=release.manifest,
                additional_excluded_family_ids=exclusions))
        allowed, _blocked = filter_public_documents(release.documents, policy)
        if (policy.policy_sha256 != query["policy_sha256"]
                or {row["document_id"] for row in allowed} !=
                   set(query["allowed_document_ids"])):
            raise ValueError("formal capture task policy or allowed document set differs")
        started = perf_counter_ns()
        runtime.revalidate()
        try:
            context = prepare_retrieval_search_context(
                natural_language=query["query_text"],
                candidate_id="formal:" + canonical_sha256(identifier) + ":" + channel,
                phase="initial", rag_enabled=channel != "no_rag",
                layer1_output=handoff,
                layer1_query_strategy=query["layer1_query_strategy"],
                layer1_query_revision=config["layer1_query_revision"],
                query_analysis_revision=(config["query_analysis_revision"]
                                         if channel != "no_rag" else "1.0"),
                document_analysis_revision=(config["document_analysis_revision"]
                                            if channel != "no_rag" else "1.0"),
                benchmark_policy=policy, trusted_catalog=runtime.snapshot.documents,
                ranking_mode=_MODE[channel],
                card_query_engine=runtime.query_engine if indexed else None,
                dense_candidate_limit=config["candidate_limit"],
                min_dense_score=config["min_dense_score"],
                delivery_token_budget=config["delivery_token_budget"],
                knowledge_hierarchy=getattr(runtime,"knowledge_hierarchy",None) if channel!="no_rag" else None,
                hierarchy_routing=config.get("knowledge_hierarchy_routing") if channel!="no_rag" else None)
        except Exception as exc:
            output[identifier] = {
                "error_type": type(exc).__name__,
                "error_message_sha256": hashlib.sha256(str(exc).encode("utf-8")).hexdigest(),
                "latency_ms": (perf_counter_ns() - started) / 1_000_000}
            continue
        validate_retrieval_search_context(context, benchmark_policy=policy)
        output[identifier] = {"context": context,
                              "latency_ms": (perf_counter_ns() - started) / 1_000_000}
    return output


__all__ = ["capture_frozen_channel"]
