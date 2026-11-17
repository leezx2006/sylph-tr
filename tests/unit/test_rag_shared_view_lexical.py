from __future__ import annotations

from sylph_tr.rag.ranking import rank_documents


def test_explicit_text_key_excludes_identity_and_metadata_from_bm25_body() -> None:
    rows = [{"view_key": "secret-nonce-v0", "text": "signed transcript"},
            {"view_key": "ordinary-v0", "text": "nonce replay protection"}]
    ranking = rank_documents(query="nonce", documents=rows, id_key="view_key",
                             mode="bm25_rrf", text_key="text")
    assert ranking["ordered_ids"][0] == "ordinary-v0"
    secret = next(row for row in ranking["ranked_candidates"] if row["id"] == "secret-nonce-v0")
    assert secret["score"] == 0
    assert ranking["text_key"] == "text"
