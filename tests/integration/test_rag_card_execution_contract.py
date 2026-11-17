"""Real MiniLM/index contracts, with explicitly synthetic host-review bindings."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib.metadata
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

import numpy as np
import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag import card_vector_index, neural_vector, reviewed_card_runtime
from sylph_tr.rag.card_encoding_view import VIEW_VERSION
from sylph_tr.rag.card_index_admission import CardSnapshot, open_card_index
from sylph_tr.rag.card_query import CardIndexQueryEngine

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "knowledge_base/vector_store/model_cache"
CARD_ID = "knowledge-dpop-jti-uniqueness"


@pytest.fixture(scope="module")
def materials(tmp_path_factory):
    pytest.importorskip("fastembed")
    pytest.importorskip("onnxruntime")
    try:
        model = neural_vector._verify_cached_model_file(CACHE, required=True)
    except RuntimeError as error:
        pytest.skip(f"pinned local model unavailable: {error}")
    names = ("model_optimized.onnx", *neural_vector.TOKENIZER_FILES)
    protected = {name: hashlib.sha256((model.parent / name).read_bytes()).hexdigest() for name in names}
    root = tmp_path_factory.mktemp("card-execution-contract")
    cache = root / "model-cache"
    cache.mkdir()
    for name in names:
        shutil.copyfile(model.parent / name, cache / name)
    catalog = json.loads((ROOT / "knowledge_base/rag_cards/development/candidate-53.json").read_text(encoding="utf-8"))
    catalog["documents"] = [row for row in catalog["documents"] if row["document_id"] == CARD_ID]
    index = root / "index"
    card_vector_index.build_card_vector_index(catalog=catalog, namespace="development", output_dir=index,
        model_cache=cache, source_ledger_sha256=catalog["source_ledger_sha256"], batch_size=8, threads=1)
    yield cache, catalog, index
    assert protected == {name: hashlib.sha256((model.parent / name).read_bytes()).hexdigest() for name in names}


@pytest.fixture
def real_case(tmp_path, materials):
    original_cache, catalog, index_path = materials
    cache = tmp_path / "mutable-model-copy"
    shutil.copytree(original_cache, cache)
    manifest = json.loads((index_path / "manifest.json").read_text(encoding="utf-8"))
    with card_vector_index.CardVectorIndex(index_path,
            expected_catalog_sha256=canonical_sha256(catalog),
            expected_encoder_fingerprint=manifest["binding"]["encoder_fingerprint"]) as index:
        yield cache, catalog, index


def change_dependency_metadata(monkeypatch):
    original = importlib.metadata.version
    monkeypatch.setattr(importlib.metadata, "version", lambda package:
        "0.0.0-control-variant" if package == "onnxruntime" else original(package))


def search(engine):
    return engine.search("DPoP jti uniqueness replay", allowed_document_ids={CARD_ID}, limit=1, min_score=-1)


def test_host_index_admission_rejects_changed_inference_dependency_metadata(real_case, monkeypatch):
    """Omitting runtime package identity would admit an old index after dependency drift."""
    cache, catalog, index = real_case
    change_dependency_metadata(monkeypatch)
    snapshot = CardSnapshot(catalog, None, catalog["source_ledger_sha256"])
    with pytest.raises(ValueError, match="encoder.*fingerprint|fingerprint.*mismatch"):
        admitted = open_card_index(snapshot=snapshot, namespace="development", index_dir=index.root, model_cache=cache)
        admitted.close()


@pytest.mark.parametrize("warm", [False, True])
def test_real_query_rechecks_dependency_contract_before_first_or_warm_encoding(real_case, monkeypatch, warm):
    """A constructed or warmed encoder must not keep using an obsolete execution identity."""
    cache, _catalog, index = real_case
    engine = CardIndexQueryEngine(index, model_cache=cache, threads=1)
    if warm:
        assert search(engine)[0]["document_id"] == CARD_ID
    change_dependency_metadata(monkeypatch)
    with pytest.raises(ValueError, match="encoder.*contract"):
        search(engine)


@pytest.mark.parametrize("warm", [False, True])
def test_real_query_rechecks_tokenizer_bytes_before_first_or_warm_encoding(real_case, warm):
    """Checking only the ONNX after the first load misses tokenizer/config changes."""
    cache, _catalog, index = real_case
    engine = CardIndexQueryEngine(index, model_cache=cache, threads=1)
    if warm:
        assert search(engine)[0]["document_id"] == CARD_ID
    with (cache / "tokenizer_config.json").open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(ValueError, match="encoder.*contract"):
        search(engine)


def test_real_query_rechecks_contract_after_encoding_before_returning_hits(real_case, monkeypatch):
    """A source/config drift during actual inference must not produce accepted hits."""
    cache, _catalog, index = real_case
    engine = CardIndexQueryEngine(index, model_cache=cache, threads=1)
    original = engine._encoder.embed
    def drift(documents, **options):
        vectors = list(original(documents, **options))
        with (cache / "tokenizer_config.json").open("ab") as stream:
            stream.write(b"\n")
        return iter(vectors)
    monkeypatch.setattr(engine._encoder, "embed", drift)
    with pytest.raises(ValueError, match="encoder.*contract"):
        search(engine)


def test_real_query_refuses_legacy_index_without_dependency_execution_identity(tmp_path, real_case):
    """Missing historical dependency evidence must not be filled in from today's environment."""
    cache, catalog, index = real_case
    legacy = {**neural_vector._encoder_fingerprint(cache), "view_version": VIEW_VERSION,
              "document_prefix": "", "query_prefix": "", "vector_dtype": "float32", "index_normalization_l2": True}
    binding = deepcopy(index.manifest["binding"])
    binding["encoder_fingerprint"] = legacy
    target = tmp_path / "legacy-contract-projection"
    vectors = np.stack([index.index.reconstruct(i) for i in range(index.index.ntotal)])
    card_vector_index.persist_card_vector_index(output_dir=target, rows=index.rows, vectors=vectors,
        binding=binding, vectors_pre_normalized=True)
    with card_vector_index.CardVectorIndex(target, expected_catalog_sha256=canonical_sha256(catalog),
            expected_encoder_fingerprint=legacy) as old:
        with pytest.raises(ValueError, match="encoder.*fingerprint|fingerprint.*differs"):
            CardIndexQueryEngine(old, model_cache=cache, threads=1)


def synthetic_host_runtime(tmp_path, real_case, monkeypatch):
    """Isolate execution revalidation; this is not a real reviewed release/activation."""
    cache, catalog, index = real_case
    snapshot = CardSnapshot(catalog, None, catalog["source_ledger_sha256"])
    monkeypatch.setattr(reviewed_card_runtime, "load_card_snapshot", lambda **unused: snapshot)
    revocations = tmp_path / "revocations.json"
    revocations.write_text(json.dumps({"schema_version": "sylph-tr.rag-revocations/1.0", "revoked_release_sha256": []}), encoding="utf-8")
    config = {"backend": "dense", "expected_release_sha256": "a" * 64,
        "expected_source_ledger_sha256": catalog["source_ledger_sha256"],
        "release_path": str(tmp_path / "synthetic-not-a-reviewed-release.json"),
        "source_ledger_path": str(ROOT / "knowledge_base/rag_sources/source_ledger_candidate-53.json"),
        "revocations_path": str(revocations), "model_cache_path": str(cache),
        "expected_index_manifest_sha256": canonical_sha256(index.manifest),
        "expected_encoder_fingerprint_sha256": canonical_sha256(index.manifest["binding"]["encoder_fingerprint"]),
        "document_analysis_revision": "1.2", "candidate_limit": 8, "delivery_token_budget": 2048,
        "min_dense_score": 0.4, "fallback": "error"}
    path = tmp_path / "synthetic-host-config.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    engine = CardIndexQueryEngine(index, model_cache=cache, threads=1)
    runtime = reviewed_card_runtime.ReviewedCardRuntime(config, ROOT, snapshot, index, engine,
        path, canonical_sha256(config))
    runtime.revalidate()
    return runtime


@pytest.mark.parametrize("phase", ["initial", "retry", "repair", "recovery"])
def test_synthetic_host_with_real_index_rejects_execution_drift_before_each_phase(
        tmp_path, real_case, monkeypatch, phase):
    """The shared workflow entry must reject drift even without invoking the query engine."""
    from sylph_tr.runtime.workflow.runtime_retrieval import _build_workflow_retrieval
    runtime = synthetic_host_runtime(tmp_path, real_case, monkeypatch)
    host = SimpleNamespace(_reviewed_card_runtime=runtime, _rag_policy=lambda job: None,
        trusted_public_rag_catalog=[], _retrieval_search_audit={}, _retrieval_packets={}, _retrieval_search_handles={})
    job = SimpleNamespace(workflow_id="synthetic-only", layer1_output=None, text_rag_enabled=True)
    ports = SimpleNamespace(prepare_retrieval_search_context=lambda **unused: {"binding": {}, "retrieval": {}},
                            canonical_sha256=canonical_sha256)
    change_dependency_metadata(monkeypatch)
    with pytest.raises(ValueError, match="encoder.*contract"):
        _build_workflow_retrieval(host, job, phase=phase, _ports=ports)


def test_synthetic_host_with_real_index_rechecks_execution_contract_for_reused_context(
        tmp_path, real_case, monkeypatch):
    """Cached packets must not bypass runtime contract revalidation at model delivery."""
    from sylph_tr.runtime.workflow.runtime_retrieval import _workflow_retrieval_context
    runtime = synthetic_host_runtime(tmp_path, real_case, monkeypatch)
    packet = {"synthetic-only": True}
    context = {"retrieval": packet, "binding": {"reviewed_card_release_sha256": "a" * 64,
        "reviewed_card_source_ledger_sha256": runtime.config["expected_source_ledger_sha256"],
        "reviewed_card_config_sha256": canonical_sha256(runtime.config)}}
    host = SimpleNamespace(_reviewed_card_runtime=runtime, _rag_policy=lambda job: None,
        _retrieval_search_handles={"synthetic-only": {id(packet): (packet, context)}})
    job = SimpleNamespace(workflow_id="synthetic-only", layer1_output=None, text_rag_enabled=True)
    ports = SimpleNamespace(validate_retrieval_search_context=lambda *args, **unused: None,
                            canonical_sha256=canonical_sha256)
    change_dependency_metadata(monkeypatch)
    with pytest.raises(ValueError, match="encoder.*contract"):
        _workflow_retrieval_context(host, job, packet, _ports=ports)
