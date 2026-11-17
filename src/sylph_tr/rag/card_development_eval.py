"""Provisional retrieval comparison on one identical development-card view set.

These measurements use machine-proposed expected evidence, never gold labels or
answer-quality judgments. Formal algorithm selection needs independent qrels.
"""
from __future__ import annotations

import math
import time
from typing import Any, Callable, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import rank_documents, weighted_reciprocal_rank_fusion


SCHEMA = "sylph-tr.rag-development-retrieval-comparison/1.0"
CHANNELS = ("no_rag", "bm25", "dense", "bm25_dense_rrf")


def _provisional_metrics(ranking: list[str], expected: set[str], cutoff: int) -> dict[str, Any]:
    if not expected:
        return {"any_expected_at_1": None, "any_expected_at_k": None,
                "all_expected_at_k": None, "first_expected_rank": None,
                "reciprocal_rank": None,
                "proposed_no_answer_recommended_at_k": bool(ranking[:cutoff])}
    first = next((rank for rank, identifier in enumerate(ranking, 1)
                  if identifier in expected), None)
    return {"any_expected_at_1": bool(ranking and ranking[0] in expected),
            "any_expected_at_k": bool(set(ranking[:cutoff]) & expected),
            "all_expected_at_k": expected <= set(ranking[:cutoff]),
            "first_expected_rank": first,
            "reciprocal_rank": 1.0 / first if first is not None else 0.0,
            "proposed_no_answer_recommended_at_k": None}


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def compare_development_retrieval(*, queries: Sequence[Mapping[str, Any]],
                                  views: Sequence[Mapping[str, str]],
                                  dense_search: Callable[..., list[dict[str, Any]]],
                                  allowed_document_ids: set[str], top_k: int = 5,
                                  min_dense_score: float = 0.0,
                                  query_allowed_document_ids=None) -> dict[str, Any]:
    """Compare no retrieval, lexical, exact dense and equal-weight RRF.

    BM25 and dense see the same query and permitted semantic views. View scores
    collapse to a card before fusion. No private artifact enters either channel.
    """
    if (not isinstance(allowed_document_ids, set) or not allowed_document_ids
            or any(not isinstance(value, str) or not value for value in allowed_document_ids)
            or type(top_k) is not int or not 1 <= top_k <= 64
            or type(min_dense_score) not in (int, float)
            or not math.isfinite(min_dense_score) or not -1 <= min_dense_score <= 1):
        raise ValueError("development comparison requires a bounded explicit allowed set")
    if not isinstance(queries, (list, tuple)) or not queries:
        raise ValueError("development comparison requires proposed queries")
    if not isinstance(views, (list, tuple)) or not views:
        raise ValueError("development comparison requires encoding views")
    lexical_views: list[dict[str, str]] = []
    parent: dict[str, str] = {}
    for row in views:
        if not isinstance(row, Mapping) or any(not isinstance(row.get(key), str) or not row[key]
                                               for key in ("document_id", "view_id", "text")):
            raise ValueError("development comparison view metadata is incomplete")
        document_id = row["document_id"]
        key = f"{document_id}::{row['view_id']}"
        if document_id not in allowed_document_ids or key in parent:
            raise ValueError("development comparison view outside allowed set or duplicate")
        parent[key] = document_id
        lexical_views.append({"view_key": key, "text": row["text"]})
    if {row["document_id"] for row in views} != allowed_document_ids:
        raise ValueError("development comparison view corpus differs from allowed set")
    routed = query_allowed_document_ids is not None
    if routed:
        identifiers = [q.get("query_id") if isinstance(q, Mapping) else None for q in queries]
        if (any(not isinstance(q, str) or not q for q in identifiers)
                or len(identifiers) != len(set(identifiers))
                or not isinstance(query_allowed_document_ids, Mapping)
                or set(query_allowed_document_ids) != set(identifiers)
                or any(not isinstance(ids, (list, tuple))
                    or any(not isinstance(i, str) or i not in allowed_document_ids for i in ids)
                    or len(ids) != len(set(ids)) for ids in query_allowed_document_ids.values())):
            raise ValueError("development query allowed sets must completely map queries to unique corpus subsets")

    results = []
    seen_queries: set[str] = set()
    for query in queries:
        if (not isinstance(query, Mapping) or query.get("label_status") !=
                "machine_proposed_pending_independent_review"
                or query.get("split") != "development"
                or query.get("answer_in_corpus") is not None):
            raise ValueError("comparison accepts only unreviewed development queries")
        query_id, text = query.get("query_id"), query.get("text")
        proposed = query.get("expected_evidence_document_ids")
        if (not isinstance(query_id, str) or not query_id or query_id in seen_queries
                or not isinstance(text, str) or not text.strip()
                or not isinstance(proposed, list)
                or any(not isinstance(value, str) or not value for value in proposed)
                or len(set(proposed)) != len(proposed)
                or not set(proposed) <= allowed_document_ids
                or not proposed and query.get("proposed_answer_in_corpus") is not False
                or proposed and query.get("proposed_answer_in_corpus") is False):
            raise ValueError("development query identity or proposed evidence is invalid")
        seen_queries.add(query_id)
        query_allowed = set(query_allowed_document_ids[query_id]) if routed else allowed_document_ids
        started = time.perf_counter()
        scoped_views = [view for view in lexical_views if parent[view["view_key"]] in query_allowed]
        lexical_audit = rank_documents(query=text, documents=scoped_views,
            id_key="view_key", mode="bm25_rrf", text_key="text")
        lexical_ids: list[str] = []
        for hit in lexical_audit["ranked_candidates"]:
            document_id = parent[hit["id"]]
            if hit["score"] > 0 and document_id not in lexical_ids:
                lexical_ids.append(document_id)
        lexical_done = time.perf_counter()
        raw_dense = (dense_search(text, allowed_document_ids=set(query_allowed),
                                 limit=len(query_allowed), min_score=min_dense_score) if query_allowed else [])
        if not isinstance(raw_dense, list):
            raise ValueError("dense comparison returned no ranked list")
        dense_ids = []
        for hit in raw_dense:
            document_id = hit.get("document_id") if isinstance(hit, Mapping) else None
            score = hit.get("score") if isinstance(hit, Mapping) else None
            if (document_id not in query_allowed or document_id in dense_ids
                    or type(score) not in (int, float) or not math.isfinite(score)
                    or score < min_dense_score or score > 1):
                raise ValueError("dense comparison hit outside allowed set or invalid")
            dense_ids.append(document_id)
        dense_done = time.perf_counter()
        fused = weighted_reciprocal_rank_fusion(
            {"bm25": lexical_ids, "dense": dense_ids},
            weights={"bm25": 1.0, "dense": 1.0}, rrf_k=60)
        rankings = {"no_rag": [], "bm25": lexical_ids[:top_k],
                    "dense": dense_ids[:top_k],
                    "bm25_dense_rrf": [row["id"] for row in fused[:top_k]]}
        fusion_done = time.perf_counter()
        timing = {"bm25": (lexical_done - started) * 1000,
                  "dense": (dense_done - lexical_done) * 1000,
                  "rrf_fusion": (fusion_done - dense_done) * 1000,
                  "total": (fusion_done - started) * 1000}
        expected = set(proposed)
        results.append({"query_id": query_id, "module": query.get("module"),
                        "query_sha256": canonical_sha256(text),
                        "source_passage_id": query.get("source_passage_id"),
                        "proposed_answer_in_corpus": bool(proposed),
                        "proposed_expected_evidence_document_ids": proposed,
                        "rankings": rankings,
                        "retrieval_timing_ms": timing,
                        "provisional_metrics": {channel: _provisional_metrics(rankings[channel], expected, top_k)
                                                for channel in CHANNELS},
                        "lexical_view_ranking_sha256": canonical_sha256(lexical_audit)})
        if routed:
            results[-1].update(allowed_document_ids=sorted(query_allowed), allowed_view_count=len(scoped_views),
                ranked_card_ids={"no_rag": [], "bm25": lexical_ids, "dense": dense_ids,
                    "bm25_dense_rrf": [row["id"] for row in fused]},
                lexical_view_ranking=lexical_audit, dense_evidence=raw_dense,
                dense_execution="encoded_query" if query_allowed else "skipped_empty_allowed_set")
    answerable = [row for row in results if row["proposed_answer_in_corpus"]]
    proposed_no_answer = [row for row in results if not row["proposed_answer_in_corpus"]]
    aggregates = {}
    for channel in CHANNELS:
        aggregates[channel] = {
            metric: (sum(float(row["provisional_metrics"][channel][metric]) for row in answerable) /
                     len(answerable) if answerable else None)
            for metric in ("any_expected_at_1", "any_expected_at_k", "all_expected_at_k", "reciprocal_rank")}
        aggregates[channel].update(answerable_denominator=len(answerable),
            proposed_no_answer_denominator=len(proposed_no_answer),
            proposed_no_answer_recommendation_rate=(sum(bool(row["provisional_metrics"][channel][
                "proposed_no_answer_recommended_at_k"]) for row in proposed_no_answer) /
                len(proposed_no_answer) if proposed_no_answer else None))
    timings = {stage: [row["retrieval_timing_ms"][stage] for row in results]
               for stage in ("bm25", "dense", "rrf_fusion", "total")}
    timing_summary = {"scope": "in_process_retrieval_only;first_dense_query_may_include_lazy_encoder_load",
                      "query_count": len(results),
                      "first_dense_query_ms": timings["dense"][0],
                      "subsequent_dense_query_count": len(results) - 1,
                      "subsequent_dense_p50": _percentile(timings["dense"][1:], 0.50),
                      "subsequent_dense_p95": _percentile(timings["dense"][1:], 0.95),
                      "stages": {stage: {"p50": _percentile(values, 0.50),
                                         "p95": _percentile(values, 0.95)}
                                 for stage, values in timings.items()}}
    return {"schema_version": "sylph-tr.rag-development-retrieval-comparison/1.1" if routed else SCHEMA,
            **({"query_allowed_document_ids": {q: sorted(ids) for q, ids in query_allowed_document_ids.items()},
                "formal_admission": False} if routed else {}), "label_status": "machine_proposed_unverified",
            "answer_quality_evaluated": False, "allowed_document_ids": sorted(allowed_document_ids),
            "view_count": len(views), "query_count": len(results), "top_k": top_k,
            "min_dense_score": float(min_dense_score),
            "fusion": {"algorithm": "equal_weight_rrf", "rrf_k": 60,
                       "weights": {"bm25": 1.0, "dense": 1.0}},
            "view_collapse": "best_rank_per_card_for_bm25;max_cosine_per_card_for_dense",
            "comparability": "same_query_same_allowed_card_views;no_rag_has_no_retrieved_evidence",
            "queries": results, "provisional_aggregates": aggregates,
            "timing_summary_ms": timing_summary}
