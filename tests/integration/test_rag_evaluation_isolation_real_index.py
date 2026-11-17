"""Actual MiniLM index and host; review identities and task requests are synthetic."""
from copy import deepcopy
import json
from pathlib import Path
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.actual_end_to_end_evaluation_host import (
    open_evaluation_runtime, validate_evaluation_host_binding,
)
from integration.test_knowledge_hierarchy_dense import actual_encoder_case, CACHE, LEDGER
from unit.test_knowledge_hierarchy_routing import config as routing_config
from unit.test_rag_actual_end_to_end_preparation import _inputs, _prepare, _write
from unit.test_layer1_retrieval import bundle


@pytest.fixture(scope="module", params=["dense", "bm25_dense_rrf"])
def actual_comparison(tmp_path_factory, actual_encoder_case, request):
    snapshot, hierarchy, engine = actual_encoder_case
    folder = tmp_path_factory.mktemp("synthetic-actual-index-" + request.param)
    paths, hashes, host_root, _ = _inputs(folder)
    hierarchy_path = folder / "synthetic-hierarchy.json"
    hierarchy_revocations = folder / "hierarchy-revocations.json"
    _write(hierarchy_path, json.loads(hierarchy._snapshot_json))
    _write(hierarchy_revocations, {
        "schema_version": "sylph-tr.knowledge-hierarchy-revocations/1.0",
        "revoked_hierarchy_sha256": []})
    selected = json.loads(paths[1].read_text(encoding="utf-8"))
    selected.update(schema_version="sylph-tr.reviewed-card-runtime/1.2", backend=request.param,
        release_path=str(engine.index.root.parent / "synthetic-release.json"),
        expected_release_sha256=snapshot.release.release_sha256,
        source_ledger_path=str(LEDGER), expected_source_ledger_sha256=snapshot.source_ledger_sha256,
        index_path=str(engine.index.root), model_cache_path=str(CACHE),
        expected_index_manifest_sha256=canonical_sha256(engine.index.manifest),
        expected_encoder_fingerprint_sha256=canonical_sha256(engine.fingerprint),
        knowledge_hierarchy_path=str(hierarchy_path),
        expected_knowledge_hierarchy_sha256=hierarchy.hierarchy_sha256,
        knowledge_hierarchy_revocations_path=str(hierarchy_revocations),
        knowledge_hierarchy_routing=routing_config(), forbidden_source_ids=[],
        layer1_query_strategy="B", delivery_token_budget=16000)
    bm25 = {**deepcopy(selected), "backend": "bm25", "index_path": None,
        "model_cache_path": None, "expected_index_manifest_sha256": None,
        "expected_encoder_fingerprint_sha256": None}
    hashes[1], hashes[2] = _write(paths[1], selected), _write(paths[2], bm25)
    (host_root / "host-trust-v1/.host-evidence-key").write_bytes(b"i" * 32)
    output = folder / "prepared"
    report = _prepare(paths, hashes, host_root, output)
    assert report["runtime_preflight_verified"] is True
    values = dict(run_spec_path=output / "run-spec.json",
        expected_run_spec_sha256=report["run_spec_sha256"],
        selected_config_path=paths[1], expected_selected_config_sha256=hashes[1],
        bm25_config_path=paths[2], expected_bm25_config_sha256=hashes[2],
        host_artifacts_root=host_root, bind_host="127.0.0.1",
        console_token="synthetic-actual-index-token-not-a-live-secret")
    return values, selected


@pytest.mark.parametrize("arm", ["no_rag", "bm25", "selected"])
def test_actual_host_isolates_control_resources_and_keeps_selected_encoder_functional(
    actual_comparison, monkeypatch, arm,
):
    from sylph_tr.benchmark import server as api
    from sylph_tr.rag import neural_vector, reviewed_card_runtime
    from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
    from sylph_tr.generation.search.retrieval_search import (
        prepare_retrieval_search_context, validate_retrieval_search_context,
    )

    values, selected = actual_comparison
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    if arm != "selected":
        def forbidden(*args, **kwargs):
            pytest.fail("control host accessed a vector index or encoder")

        original_open = Path.open
        protected = [Path(selected["index_path"]), Path(selected["model_cache_path"])]

        def guarded_open(path, *args, **kwargs):
            if any(path.absolute().is_relative_to(root) for root in protected):
                pytest.fail("control host read inactive index or model-cache files")
            return original_open(path, *args, **kwargs)

        monkeypatch.setattr(Path, "open", guarded_open)
        monkeypatch.setattr(reviewed_card_runtime, "open_card_index", forbidden)
        monkeypatch.setattr(neural_vector, "_configured_text_embedding", forbidden)
    binding = validate_evaluation_host_binding(**values, arm=arm)
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    try:
        assert binding.formal_release_activated is False
        if arm == "no_rag":
            assert runtime._reviewed_card_runtime is None
            assert runtime.public_rag_manifest == {}
            assert runtime.trusted_public_rag_catalog == []
            return
        reviewed = runtime._reviewed_card_runtime
        reviewed.revalidate()
        if arm == "selected":
            assert reviewed.query_engine._real_encoder is True
            hits = reviewed.query_engine.search("signature key trust",
                allowed_document_ids={"knowledge-jws-key-trust"}, min_score=-1)
            assert [row["document_id"] for row in hits] == ["knowledge-jws-key-trust"]
        else:
            assert reviewed.index is None and reviewed.query_engine is None
            policy = resolve_benchmark_rag_policy("totp-development",
                host_manifest=reviewed.snapshot.release.manifest)
            context = prepare_retrieval_search_context(
                natural_language="public", candidate_id="synthetic-isolation", phase="initial",
                rag_enabled=True, layer1_output=bundle(), layer1_query_strategy="B",
                layer1_query_revision="1.8", query_analysis_revision="1.1",
                document_analysis_revision="1.2", ranking_mode="bm25_rrf",
                trusted_catalog=runtime.trusted_public_rag_catalog, benchmark_policy=policy,
                knowledge_hierarchy=reviewed.knowledge_hierarchy,
                hierarchy_routing=reviewed.config["knowledge_hierarchy_routing"],
                delivery_token_budget=16000)
            assert context["ranking"]["knowledge_hierarchy"]["route"]["query_modules"]
            assert context["retrieval"]["retrieved_units"]
            validate_retrieval_search_context(context, benchmark_policy=policy)
        reviewed.revalidate()
    finally:
        runtime.close()
