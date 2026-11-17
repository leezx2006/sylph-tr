from __future__ import annotations

import pytest

from sylph_tr.rag.ranking import rank_documents
from sylph_tr.rag.card_ranking import rank_card_subset, validate_card_ranking


def _fixture():
    cards = [{"document_id": "a", "text": "signature transcript"},
             {"document_id": "b", "text": "nonce replay protection"},
             {"document_id": "c", "text": "unrelated state"}]
    lexical = rank_documents(query="signature transcript", documents=cards,
                             id_key="document_id", mode="bm25_rrf")
    return cards, lexical


class FakeEngine:
    def __init__(self):
        self.allowed = []
        self.index = type("Index", (), {"manifest": {"binding": {"namespace": "formal"}}})()

    def search(self, query, *, allowed_document_ids, limit, min_score):
        self.allowed.append(set(allowed_document_ids))
        return [{"document_id": "b", "view_id": "v001", "score": 0.72,
                 "vector_id": 3}]


def test_dense_and_hybrid_rank_only_allowed_cards_and_keep_receipt() -> None:
    cards, lexical = _fixture()
    engine = FakeEngine()
    dense = rank_card_subset(lexical=lexical, documents=cards,
        query_texts={"A": "nonce replay"}, engine=engine, mode="dense",
        candidate_limit=3, min_score=0.4,
        index_manifest_sha256="1" * 64, encoder_fingerprint_sha256="2" * 64)
    assert engine.allowed == [{"a", "b", "c"}]
    assert dense["ordered_ids"][0] == "b"
    assert dense["ranked_candidates"][0]["score"] > 0
    assert validate_card_ranking(dense, lexical=lexical, allowed_document_ids={"a", "b", "c"})
    hybrid = rank_card_subset(lexical=lexical, documents=cards,
        query_texts={"A": "nonce replay"}, engine=engine, mode="bm25_dense_rrf",
        candidate_limit=3, min_score=0.4,
        index_manifest_sha256="1" * 64, encoder_fingerprint_sha256="2" * 64)
    assert hybrid["mode"] == "bm25_dense_rrf"
    assert validate_card_ranking(hybrid, lexical=lexical, allowed_document_ids={"a", "b", "c"})


def test_dense_ranking_rejects_index_hit_outside_allowed_set() -> None:
    cards, lexical = _fixture()
    class Bad(FakeEngine):
        def search(self, query, *, allowed_document_ids, limit, min_score):
            return [{"document_id": "forbidden", "view_id": "v000", "score": 0.9,
                     "vector_id": 0}]
    with pytest.raises(ValueError, match="allowed"):
        rank_card_subset(lexical=lexical, documents=cards,
            query_texts={"A": "test"}, engine=Bad(), mode="dense",
            candidate_limit=3, min_score=0.4,
            index_manifest_sha256="1" * 64, encoder_fingerprint_sha256="2" * 64)
