from __future__ import annotations

from sylph_tr.generation.search.retrieval_search import (
    prepare_retrieval_search_context, validate_retrieval_search_context,
)
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from unit.test_reviewed_public_release import candidate


class FakeReviewedEngine:
    def __init__(self, target):
        self.target = target
        self.allowed = []
        self.index = type("Index", (), {"manifest": {"binding": {
            "namespace": "formal", "encoder_fingerprint": {"fixture": True}}}})()
        self.fingerprint = {"fixture": True}

    def search(self, query, *, allowed_document_ids, limit, min_score):
        self.allowed.append(set(allowed_document_ids))
        return ([{"document_id": self.target, "view_id": "v000",
                  "score": 0.75, "vector_id": 0}]
                if self.target in allowed_document_ids else [])


def test_formal_dense_ranking_flows_through_existing_retrieval_receipt_and_prompt():
    release = candidate()
    policy = resolve_benchmark_rag_policy("totp-development", host_manifest=release["manifest"])
    target = release["documents"][0]["document_id"]
    engine = FakeReviewedEngine(target)
    context = prepare_retrieval_search_context(
        natural_language="JWS signature key validation", candidate_id="dense-fixture:initial:0",
        phase="initial", rag_enabled=True, benchmark_policy=policy,
        trusted_catalog=release["documents"], ranking_mode="bm25_dense_rrf",
        card_query_engine=engine, dense_candidate_limit=5, min_dense_score=0.4)
    validate_retrieval_search_context(context, benchmark_policy=policy)
    assert context["ranking"]["mode"] == "bm25_dense_rrf"
    assert target in [row["document_id"] for row in context["retrieval"]["retrieved_units"]]
    assert engine.allowed and target in engine.allowed[0]
    assert context["delivery"]["prompt_context_sha256"]
