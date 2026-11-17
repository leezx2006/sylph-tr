from __future__ import annotations

import pytest

from sylph_tr.rag.card_development_eval import compare_development_retrieval


def _queries():
    return [{"query_id": "q1", "module": "interaction", "text": "nonce replay protection",
             "expected_evidence_document_ids": ["nonce"],
             "source_passage_id": "source-1", "answer_in_corpus": None,
             "label_status": "machine_proposed_pending_independent_review",
             "split": "development"}]


def _views():
    return [{"document_id": "nonce", "view_id": "v000", "text": "nonce replay protection"},
            {"document_id": "other", "view_id": "v000", "text": "certificate validation"}]


def test_development_comparison_uses_same_view_text_and_allowed_ids() -> None:
    calls = []
    def dense(query, *, allowed_document_ids, limit, min_score):
        calls.append((query, allowed_document_ids, limit, min_score))
        return [{"document_id": "other", "score": 0.8, "view_id": "v000"},
                {"document_id": "nonce", "score": 0.7, "view_id": "v000"}]

    report = compare_development_retrieval(queries=_queries(), views=_views(),
        dense_search=dense, allowed_document_ids={"nonce", "other"}, top_k=2,
        min_dense_score=0.0)
    assert calls == [("nonce replay protection", {"nonce", "other"}, 2, 0.0)]
    row = report["queries"][0]
    assert row["rankings"]["no_rag"] == []
    assert row["rankings"]["bm25"][0] == "nonce"
    assert row["rankings"]["dense"][0] == "other"
    assert row["rankings"]["bm25_dense_rrf"][0] == "nonce"
    assert row["provisional_metrics"]["bm25"]["any_expected_at_1"] is True
    assert report["label_status"] == "machine_proposed_unverified"
    assert report["answer_quality_evaluated"] is False
    assert set(row["retrieval_timing_ms"]) == {"bm25", "dense", "rrf_fusion", "total"}
    assert all(value >= 0 for value in row["retrieval_timing_ms"].values())
    assert report["timing_summary_ms"]["query_count"] == 1
    assert report["timing_summary_ms"]["first_dense_query_ms"] == row["retrieval_timing_ms"]["dense"]


def test_development_comparison_rejects_unsupported_gold_claim() -> None:
    queries = _queries()
    queries[0]["label_status"] = "independently_reviewed_gold"
    with pytest.raises(ValueError, match="unreviewed development"):
        compare_development_retrieval(queries=queries, views=_views(),
            dense_search=lambda *a, **k: [], allowed_document_ids={"nonce", "other"})


def test_development_comparison_rejects_dense_leakage() -> None:
    with pytest.raises(ValueError, match="outside allowed"):
        compare_development_retrieval(queries=_queries(), views=_views(),
            dense_search=lambda *a, **k: [{"document_id": "private", "score": 0.9}],
            allowed_document_ids={"nonce", "other"})


def test_proposed_no_answer_query_has_no_vacuous_recall_success() -> None:
    queries = _queries()
    queries[0]["expected_evidence_document_ids"] = []
    queries[0]["proposed_answer_in_corpus"] = False
    report = compare_development_retrieval(queries=queries, views=_views(),
        dense_search=lambda *a, **k: [{"document_id": "other", "score": 0.7}],
        allowed_document_ids={"nonce", "other"})
    metrics = report["queries"][0]["provisional_metrics"]
    assert metrics["dense"]["all_expected_at_k"] is None
    assert metrics["dense"]["proposed_no_answer_recommended_at_k"] is True
    assert metrics["no_rag"]["proposed_no_answer_recommended_at_k"] is False
    assert report["provisional_aggregates"]["dense"]["answerable_denominator"] == 0
    assert report["provisional_aggregates"]["dense"]["proposed_no_answer_denominator"] == 1
