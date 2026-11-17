from __future__ import annotations

import copy
import hashlib
from pathlib import Path
import sqlite3

import numpy as np
import pytest

from sylph_tr.rag.card_vector_index import build_card_vector_index


class _Encoder:
    def __init__(self, fail_after: int | None = None) -> None:
        self.calls: list[str] = []
        self.fail_after = fail_after

    def embed(self, texts, batch_size=8):
        if self.fail_after is not None and len(self.calls) >= self.fail_after:
            raise RuntimeError("injected encoding interruption")
        for text in texts:
            self.calls.append(text)
            seed = int.from_bytes(hashlib.sha256(text.encode()).digest()[:4], "little")
            yield np.random.default_rng(seed).normal(size=384).astype("float32")


def _inputs(tmp_path: Path):
    cards = [{"document_id": f"card-{name}", "semantic_intent": f"Check {name}",
              "knowledge": {"preconditions": ["Input is available"],
                            "negative_conditions": ["Do not infer missing trust"],
                            "reference_fragment": f"Source for {name}"}}
             for name in ("alpha", "beta", "gamma")]
    return {"catalog": {"documents": cards}, "namespace": "development",
            "output_dir": tmp_path / "index", "checkpoint_dir": tmp_path / "checkpoint",
            "model_cache": tmp_path / "unused", "source_ledger_sha256": "e" * 64,
            "token_count": lambda text: len(text.split()),
            "encoder_contract": {"model": "fixture", "dimensions": 384,
                                 "max_input_tokens": 128},
            "temporary_parent": tmp_path, "batch_size": 1}


def test_card_checkpoint_resumes_completed_vectors_without_normalizing_them_again(tmp_path):
    inputs = _inputs(tmp_path)
    with pytest.raises(RuntimeError, match="interruption"):
        build_card_vector_index(**inputs, encoder=_Encoder(fail_after=1))
    assert not (inputs["output_dir"] / "manifest.json").exists()
    with sqlite3.connect(inputs["checkpoint_dir"] / "checkpoint.sqlite3") as connection:
        assert connection.execute("SELECT count(*) FROM vectors").fetchone()[0] == 1

    resumed_encoder = _Encoder()
    resumed = build_card_vector_index(**inputs, encoder=resumed_encoder)
    assert resumed["build_stats"] == {"embedded_vectors": 2, "reused_vectors": 0,
                                       "resumed_vectors": 1}
    assert len(resumed_encoder.calls) == 2
    fresh_inputs = {key: value for key, value in inputs.items() if key != "checkpoint_dir"}
    fresh_inputs["output_dir"] = tmp_path / "fresh"
    build_card_vector_index(**fresh_inputs, encoder=_Encoder())
    assert (tmp_path / "index/vectors.faiss").read_bytes() == (tmp_path / "fresh/vectors.faiss").read_bytes()
    assert (tmp_path / "index/metadata.sqlite3").read_bytes() == (tmp_path / "fresh/metadata.sqlite3").read_bytes()


@pytest.mark.parametrize("change", ("card", "encoder", "source", "namespace"))
def test_card_checkpoint_rejects_changed_binding_before_encoding(tmp_path, change):
    inputs = _inputs(tmp_path)
    with pytest.raises(RuntimeError, match="interruption"):
        build_card_vector_index(**inputs, encoder=_Encoder(fail_after=1))
    checkpoint = inputs["checkpoint_dir"] / "checkpoint.sqlite3"
    original = checkpoint.read_bytes()
    changed = copy.deepcopy(inputs)
    if change == "card":
        changed["catalog"]["documents"][0]["semantic_intent"] = "A changed condition"
    elif change == "encoder":
        changed["encoder_contract"]["model"] = "different-model"
    elif change == "source":
        changed["source_ledger_sha256"] = "f" * 64
    else:
        changed["namespace"] = "formal"
        changed["release_sha256"] = "a" * 64
    encoder = _Encoder()
    with pytest.raises(ValueError, match="checkpoint.*contract"):
        build_card_vector_index(**changed, encoder=encoder)
    assert encoder.calls == []
    assert checkpoint.read_bytes() == original


def test_card_checkpoint_rejects_rehashed_zero_vector(tmp_path):
    inputs = _inputs(tmp_path)
    with pytest.raises(RuntimeError, match="interruption"):
        build_card_vector_index(**inputs, encoder=_Encoder(fail_after=1))
    bad = np.zeros(384, dtype="float32").tobytes()
    with sqlite3.connect(inputs["checkpoint_dir"] / "checkpoint.sqlite3") as connection:
        connection.execute("UPDATE vectors SET vector=?,vector_sha256=? WHERE position=0",
                           (bad, hashlib.sha256(bad).hexdigest()))
        connection.commit()
    encoder = _Encoder()
    with pytest.raises(ValueError, match="checkpoint.*vector"):
        build_card_vector_index(**inputs, encoder=encoder)
    assert encoder.calls == []


def test_card_checkpoint_requires_a_separate_unused_directory(tmp_path):
    inputs = _inputs(tmp_path)
    inputs["checkpoint_dir"].mkdir()
    sentinel = inputs["checkpoint_dir"] / "existing.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    with pytest.raises(ValueError, match="checkpoint.*directory"):
        build_card_vector_index(**inputs, encoder=_Encoder())
    assert sentinel.read_text(encoding="utf-8") == "preserve"
    assert not (inputs["checkpoint_dir"] / "checkpoint.sqlite3").exists()
