"""Guard the isolated E5 development experiment's encoding and ranking rules."""

import importlib
import numpy as np
import pytest
from tokenizers import Tokenizer
from tokenizers.models import WordLevel
from tokenizers.pre_tokenizers import Whitespace
from tokenizers.processors import TemplateProcessing


def _candidate():
    return importlib.import_module("tools.rag.evaluate_e5_candidate")


def _small_tokenizer() -> Tokenizer:
    tokenizer = Tokenizer(WordLevel({"<s>": 0, "<pad>": 1, "</s>": 2,
                                     "[UNK]": 3, "query": 4, ":": 5,
                                     "ok": 6, "long": 7}, unk_token="[UNK]"))
    tokenizer.pre_tokenizer = Whitespace()
    tokenizer.post_processor = TemplateProcessing(
        single="<s> $A </s>", special_tokens=[("<s>", 0), ("</s>", 2)])
    return tokenizer


def test_e5_batch_uses_prefix_and_rejects_implicit_truncation():
    make_e5_batch = _candidate().make_e5_batch
    tokenizer = _small_tokenizer()
    expected_ids = tokenizer.encode("query: ok").ids
    batch, counts = make_e5_batch(["ok"], prefix="query: ", tokenizer=tokenizer,
                                  max_tokens=len(expected_ids), pad_token_id=1)
    assert batch["input_ids"].tolist() == [expected_ids]
    assert counts == [len(expected_ids)]
    with pytest.raises(ValueError, match="exceeds"):
        make_e5_batch(["ok"], prefix="query: ", tokenizer=tokenizer,
                      max_tokens=len(expected_ids) - 1, pad_token_id=1)


def test_e5_mean_pool_excludes_padding_before_normalization():
    masked_mean_l2 = _candidate().masked_mean_l2
    hidden = np.array([[[3.0, 0.0], [0.0, 4.0], [100.0, 100.0]]], dtype=np.float32)
    mask = np.array([[1, 1, 0]], dtype=np.int64)
    pooled = masked_mean_l2(hidden, mask)
    assert pooled.dtype == np.float32
    np.testing.assert_allclose(pooled, [[0.6, 0.8]], atol=1e-6)


def test_e5_exact_rank_filters_then_collapses_multiple_views_per_card():
    rank_card_vectors = _candidate().rank_card_vectors
    vectors = np.array([[1.0, 0.0], [0.0, 1.0], [0.6, 0.8], [1.0, 0.0]],
                       dtype=np.float32)
    rows = [{"document_id": value, "view_id": f"v{i:03d}"}
            for i, value in enumerate(("card-a", "card-a", "card-b", "forbidden"))]
    ranked = rank_card_vectors(np.array([1.0, 0.0], dtype=np.float32), vectors,
                               rows, allowed_document_ids={"card-a", "card-b"},
                               limit=2, min_score=0.0)
    assert [(hit["document_id"], hit["score"]) for hit in ranked] == [
        ("card-a", 1.0), ("card-b", pytest.approx(0.6, abs=1e-6))]
    assert len(ranked) == 2


def test_e5_experiment_does_not_overwrite_an_existing_index(tmp_path):
    output = tmp_path / "existing"
    output.mkdir()
    with pytest.raises(ValueError, match="already exists"):
        _candidate().main([
            "--catalog", str(tmp_path / "catalog.json"),
            "--source-ledger", str(tmp_path / "sources.json"),
            "--queries", str(tmp_path / "queries.json"),
            "--model-dir", str(tmp_path / "model"), "--index-dir", str(tmp_path / "old"),
            "--spec", str(tmp_path / "spec.json"), "--minilm-report", str(tmp_path / "base.json"),
            "--output-dir", str(output), "--report", str(tmp_path / "new.json"),
        ])


def test_e5_experiment_refuses_unpinned_model_bytes(tmp_path):
    model = tmp_path / "model"
    (model / "onnx").mkdir(parents=True)
    (model / "onnx" / "model.onnx").write_bytes(b"wrong")
    with pytest.raises(ValueError, match="weight digest"):
        _candidate().verify_model_artifacts(model)
