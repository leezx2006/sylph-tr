from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sqlite3

import pytest

from sylph_tr.rag import card_vector_index, neural_vector


ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "knowledge_base/vector_store/model_cache"


@pytest.fixture
def real_inputs(tmp_path: Path):
    pytest.importorskip("fastembed")
    pytest.importorskip("onnxruntime")
    try:
        original_model = neural_vector._verify_cached_model_file(CACHE, required=True)
    except RuntimeError as error:
        pytest.skip(f"pinned local MiniLM model is unavailable: {error}")
    assert original_model is not None
    original_assets = {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in original_model.parent.iterdir() if path.is_file()}
    copied_cache = tmp_path / "model-cache"
    shutil.copytree(CACHE, copied_cache)
    model = neural_vector._verify_cached_model_file(copied_cache, required=True)
    assert model is not None
    catalog = json.loads((ROOT / "knowledge_base/rag_cards/development/candidate-53.json").read_text(encoding="utf-8"))
    catalog["documents"] = [card for card in catalog["documents"]
                            if card["document_id"] == "knowledge-dpop-jti-uniqueness"]
    assert len(catalog["documents"]) == 1
    yield catalog, copied_cache, model.parent / "tokenizer_config.json"
    assert original_assets == {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                              for path in original_model.parent.iterdir() if path.is_file()}


def kwargs(tmp_path: Path, real_inputs):
    catalog, cache, _config = real_inputs
    return {"catalog": catalog, "namespace": "development", "output_dir": tmp_path / "index",
            "model_cache": cache, "source_ledger_sha256": catalog["source_ledger_sha256"],
            "temporary_parent": tmp_path, "batch_size": 1, "threads": 1}


@pytest.mark.parametrize("with_checkpoint", [False, True])
def test_real_encoding_cache_drift_is_rejected_before_publication_or_batch_checkpoint(
        tmp_path: Path, real_inputs, monkeypatch: pytest.MonkeyPatch, with_checkpoint: bool) -> None:
    """Removing post-encode contract checks would publish or checkpoint a stale binding."""
    _catalog, _cache, config = real_inputs
    original_encoder = neural_vector._configured_text_embedding()

    class DriftingRealEncoder(original_encoder):
        def embed(self, documents, **options):
            vectors = list(super().embed(documents, **options))
            with config.open("ab") as stream:
                stream.write(b"\n")  # Hash drift with unchanged JSON meaning and actual model weights.
            return iter(vectors)

    monkeypatch.setattr(neural_vector, "_configured_text_embedding", lambda: DriftingRealEncoder)
    options = kwargs(tmp_path, real_inputs)
    if with_checkpoint:
        options["checkpoint_dir"] = tmp_path / "checkpoint"
    with pytest.raises(ValueError, match="encoder contract changed"):
        card_vector_index.build_card_vector_index(**options)
    assert not options["output_dir"].exists()
    if with_checkpoint:
        with sqlite3.connect(options["checkpoint_dir"] / "checkpoint.sqlite3") as connection:
            assert connection.execute("SELECT COUNT(*) FROM vectors").fetchone()[0] == 0


def test_real_noop_reuse_rechecks_encoder_contract_and_preserves_existing_index(
        tmp_path: Path, real_inputs, monkeypatch: pytest.MonkeyPatch) -> None:
    """Skipping final checks when no vectors need encoding would replace a valid index."""
    options = kwargs(tmp_path, real_inputs)
    first = card_vector_index.build_card_vector_index(**options)
    assert first["build_stats"]["embedded_vectors"] > 0
    index = options["output_dir"]
    names = ("manifest.json", "metadata.sqlite3", "vectors.faiss")
    before = {name: (index / name).read_bytes() for name in names}
    _catalog, _cache, config = real_inputs
    original_projection = card_vector_index.project_card_encoding_views

    def drifting_projection(*args, **options):
        views = original_projection(*args, **options)
        with config.open("ab") as stream:
            stream.write(b"\n")
        return views

    monkeypatch.setattr(card_vector_index, "project_card_encoding_views", drifting_projection)
    with pytest.raises(ValueError, match="encoder contract changed"):
        card_vector_index.build_card_vector_index(**options)
    assert {name: (index / name).read_bytes() for name in names} == before
