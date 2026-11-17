"""Real host boundaries with synthetic reviews/specs and unavailable vector files.

No fixture here certifies people, protocol experiments or a formal release.
"""
from copy import deepcopy
import json
from pathlib import Path
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.actual_end_to_end_evaluation_host import (
    open_evaluation_runtime, validate_evaluation_host_binding,
)
from unit.test_knowledge_hierarchy_runtime import inputs as hierarchy_inputs
from unit.test_rag_actual_end_to_end_preparation import _inputs, _prepare, _write


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _repin(values, selected, bm25):
    """Construct explicitly synthetic external pins, never an approval record."""
    values["expected_selected_config_sha256"] = _write(values["selected_config_path"], selected)
    values["expected_bm25_config_sha256"] = _write(values["bm25_config_path"], bm25)
    spec = _read(values["run_spec_path"])
    spec.update(host_config_sha256=canonical_sha256(selected),
                bm25_host_config_sha256=canonical_sha256(bm25),
                selected_backend=selected["backend"],
                release_sha256=selected["expected_release_sha256"])
    values["expected_run_spec_sha256"] = _write(values["run_spec_path"], spec)


def _unavailable_selected(tmp_path, hierarchy_inputs, backend, hierarchical):
    folder = tmp_path / "synthetic-experiment"
    folder.mkdir()
    paths, hashes, host_root, _ = _inputs(folder)
    if hierarchical:
        hashes[1] = _write(paths[1], hierarchy_inputs[3])
        hashes[2] = _write(paths[2], hierarchy_inputs[3])
    (host_root / "host-trust-v1/.host-evidence-key").write_bytes(b"s" * 32)
    output = folder / "prepared"
    report = _prepare(paths, hashes, host_root, output)
    values = dict(run_spec_path=output / "run-spec.json",
        expected_run_spec_sha256=report["run_spec_sha256"],
        selected_config_path=paths[1], expected_selected_config_sha256=hashes[1],
        bm25_config_path=paths[2], expected_bm25_config_sha256=hashes[2],
        host_artifacts_root=host_root, arm="selected", bind_host="127.0.0.1",
        console_token="synthetic-isolation-token-not-a-live-secret")
    selected, bm25 = _read(paths[1]), _read(paths[2])
    selected.update(backend=backend, index_path=str(folder / "unavailable-index"),
        model_cache_path=str(folder / "unavailable-model"),
        expected_index_manifest_sha256="1" * 64,
        expected_encoder_fingerprint_sha256="2" * 64)
    _repin(values, selected, bm25)
    return values, selected, bm25


@pytest.mark.parametrize("arm", ["no_rag", "bm25"])
@pytest.mark.parametrize("backend", ["dense", "bm25_dense_rrf"])
@pytest.mark.parametrize("hierarchical", [False, True], ids=["runtime-1.1", "runtime-1.2"])
def test_control_arm_starts_without_inactive_vector_files_or_encoder(
    tmp_path, hierarchy_inputs, monkeypatch, arm, backend, hierarchical,
):
    """Loading the selected backend during a control arm breaks this contract."""
    from sylph_tr.rag import reviewed_card_runtime, neural_vector
    from sylph_tr.benchmark import server as api

    values, selected, _ = _unavailable_selected(tmp_path, hierarchy_inputs, backend, hierarchical)
    values["arm"] = arm

    def forbid_vectors(*args, **kwargs):
        pytest.fail("control arm touched vector resources")

    monkeypatch.setattr(reviewed_card_runtime, "open_card_index", forbid_vectors)
    monkeypatch.setattr(neural_vector, "_configured_text_embedding", forbid_vectors)
    monkeypatch.setattr(api, "_load_env_file", lambda _: None)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_RUNTIME", raising=False)
    monkeypatch.delenv("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", raising=False)
    binding = validate_evaluation_host_binding(**values)
    binding.revalidate()
    runtime = open_evaluation_runtime(binding, tamarin=sys.executable)
    try:
        assert binding.formal_release_activated is False
        if arm == "no_rag":
            assert runtime._reviewed_card_runtime is None
            assert runtime.public_rag_manifest == {}
            assert runtime.trusted_public_rag_catalog == []
        else:
            reviewed = runtime._reviewed_card_runtime
            assert reviewed.backend == "bm25"
            assert reviewed.index is None and reviewed.query_engine is None
            assert len(runtime.trusted_public_rag_catalog) == 2
            reviewed.revalidate()
        assert not Path(selected["index_path"]).exists()
        assert not Path(selected["model_cache_path"]).exists()
    finally:
        runtime.close()


@pytest.mark.parametrize("backend", ["dense", "bm25_dense_rrf"])
@pytest.mark.parametrize("hierarchical", [False, True])
def test_selected_arm_still_rejects_unavailable_active_vector_artifacts(
    tmp_path, hierarchy_inputs, backend, hierarchical,
):
    values, _, _ = _unavailable_selected(tmp_path, hierarchy_inputs, backend, hierarchical)
    with pytest.raises((ValueError, FileNotFoundError), match="index|manifest|model|cache"):
        validate_evaluation_host_binding(**values)


@pytest.mark.parametrize("arm", ["no_rag", "bm25"])
@pytest.mark.parametrize("mutation", [
    "revoked_release", "unreviewed_claim", "source_pin", "revoked_hierarchy",
    "pending_hierarchy", "routing_mismatch", "invalid_common_budget",
])
def test_control_arm_preserves_common_review_source_hierarchy_and_policy_checks(
    tmp_path, hierarchy_inputs, arm, mutation,
):
    values, selected, bm25 = _unavailable_selected(tmp_path, hierarchy_inputs, "dense", True)
    values["arm"] = arm
    if mutation == "revoked_release":
        _write(Path(selected["revocations_path"]), {
            "schema_version": "sylph-tr.rag-revocations/1.0",
            "revoked_release_sha256": [selected["expected_release_sha256"]]})
        error = "revok"
    elif mutation == "unreviewed_claim":
        release_path = Path(selected["release_path"])
        release = _read(release_path)
        release["claim_reviews"][0]["claims"][0]["decision"] = "unassessed"
        release["release_sha256"] = canonical_sha256({
            k: v for k, v in release.items() if k != "release_sha256"})
        _write(release_path, release)
        selected["expected_release_sha256"] = bm25["expected_release_sha256"] = release["release_sha256"]
        error = "claim|review"
    elif mutation == "source_pin":
        selected["expected_source_ledger_sha256"] = bm25["expected_source_ledger_sha256"] = "0" * 64
        error = "source"
    elif mutation == "revoked_hierarchy":
        _write(Path(selected["knowledge_hierarchy_revocations_path"]), {
            "schema_version": "sylph-tr.knowledge-hierarchy-revocations/1.0",
            "revoked_hierarchy_sha256": [selected["expected_knowledge_hierarchy_sha256"]]})
        error = "hierarchy"
    elif mutation == "pending_hierarchy":
        hierarchy_path = Path(selected["knowledge_hierarchy_path"])
        hierarchy = _read(hierarchy_path)
        hierarchy["classification_status"] = "pending_independent_review"
        _write(hierarchy_path, hierarchy)
        selected["expected_knowledge_hierarchy_sha256"] = bm25["expected_knowledge_hierarchy_sha256"] = canonical_sha256(hierarchy)
        error = "hierarchy"
    elif mutation == "routing_mismatch":
        bm25["knowledge_hierarchy_routing"] = deepcopy(bm25["knowledge_hierarchy_routing"])
        bm25["knowledge_hierarchy_routing"]["per_layer_card_limit"]["K1"] = 1
        error = "comparison contract"
    else:
        selected["delivery_token_budget"] = bm25["delivery_token_budget"] = 0
        error = "configuration"
    _repin(values, selected, bm25)
    with pytest.raises(ValueError, match=error):
        validate_evaluation_host_binding(**values)
