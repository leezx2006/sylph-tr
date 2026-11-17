from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from sylph_tr.rag.card_vector_index import CardVectorIndex, persist_card_vector_index
from sylph_tr.rag.card_query import CardIndexQueryEngine


def _vector(axis: int) -> np.ndarray:
    value = np.zeros(384, dtype="float32")
    value[axis] = 1
    return value


def _index(tmp_path: Path) -> CardVectorIndex:
    binding = {"namespace": "development", "catalog_sha256": "a" * 64,
               "release_sha256": None, "source_ledger_sha256": "b" * 64,
               "encoder_fingerprint": {"model": "fixture", "max_input_tokens": 12,
                                        "view_version": "fixture/1", "dimensions": 384}}
    root = tmp_path / "index"
    persist_card_vector_index(output_dir=root,
        rows=[{"document_id": "a", "view_id": "v000", "text_sha256": "1" * 64,
               "token_count": 9, "card_sha256": "2" * 64},
              {"document_id": "b", "view_id": "v000", "text_sha256": "3" * 64,
               "token_count": 7, "card_sha256": "4" * 64}],
        vectors=np.stack([_vector(0), _vector(1)]), binding=binding,
        temporary_parent=tmp_path)
    return CardVectorIndex(root, expected_catalog_sha256="a" * 64,
                           expected_encoder_fingerprint=binding["encoder_fingerprint"])


def test_query_engine_binds_encoder_filters_before_scoring_and_rejects_truncation(tmp_path: Path) -> None:
    index = _index(tmp_path)
    class Encoder:
        def embed(self, texts, batch_size=1):
            assert texts == ["find b"]
            yield _vector(1)
    engine = CardIndexQueryEngine(index, model_cache=tmp_path,
        encoder=Encoder(), token_count=lambda text: len(text.split()),
        encoder_contract={"model": "fixture", "max_input_tokens": 12,
                          "view_version": "fixture/1", "dimensions": 384})
    assert [hit["document_id"] for hit in engine.search("find b", allowed_document_ids={"b"})] == ["b"]
    assert engine.search("find b", allowed_document_ids=set()) == []
    with pytest.raises(ValueError, match="token limit"):
        engine.search(" ".join(["word"] * 13), allowed_document_ids={"b"})
    with pytest.raises(ValueError, match="encoder fingerprint"):
        CardIndexQueryEngine(index, model_cache=tmp_path,
            encoder=Encoder(), token_count=lambda text: 2,
            encoder_contract={"model": "wrong", "max_input_tokens": 12})
    index.close()
