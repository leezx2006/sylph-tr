"""Exercise hierarchy-aware experiment boundaries; all review/model evidence is synthetic."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.actual_end_to_end_acceptance import validate_actual_end_to_end
from sylph_tr.rag.actual_end_to_end_evaluation_host import validate_evaluation_host_binding
from unit.test_knowledge_hierarchy_runtime import inputs as hierarchy_inputs
from unit.test_knowledge_hierarchy_routing import config as routing_config
from unit.test_rag_actual_end_to_end_preparation import _inputs, _prepare, _write
from unit.test_rag_actual_end_to_end_acceptance import _fixture, synthetic_native_checks


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def comparison_inputs(tmp_path, hierarchy_inputs, strategy="B"):
    plan_root = tmp_path / "experiment"
    plan_root.mkdir()
    paths, hashes, host_root, requests = _inputs(plan_root)
    config = deepcopy(hierarchy_inputs[3])
    config["layer1_query_strategy"] = strategy
    hashes[1] = _write(paths[1], config)
    hashes[2] = _write(paths[2], config)
    (host_root / "host-trust-v1/.host-evidence-key").write_bytes(b"h" * 32)
    output = plan_root / "prepared"
    return paths, hashes, host_root, requests, output, config


@pytest.mark.parametrize("strategy", ["A", "B", "C"])
def test_hierarchical_runtime_can_prepare_and_preflight_all_three_experiment_arms(
    tmp_path, hierarchy_inputs, strategy,
):
    paths, hashes, host_root, requests, output, config = comparison_inputs(tmp_path, hierarchy_inputs, strategy)

    report = _prepare(paths, hashes, host_root, output)

    assert report["runtime_preflight_verified"] is True
    assert report["cell_count"] == 108
    assert report["formal_acceptance_verified"] is False
    assert report["formal_release_activated"] is False
    spec = read(output / "run-spec.json")
    assert spec["host_config_sha256"] == spec["bm25_host_config_sha256"] == canonical_sha256(config)
    assert spec["tasks"][0]["source_request_sha256"] == canonical_sha256(requests[0])
    for arm in ("no_rag", "bm25", "selected"):
        binding = validate_evaluation_host_binding(
            run_spec_path=output / "run-spec.json", expected_run_spec_sha256=report["run_spec_sha256"],
            selected_config_path=paths[1], expected_selected_config_sha256=hashes[1],
            bm25_config_path=paths[2], expected_bm25_config_sha256=hashes[2],
            host_artifacts_root=host_root, arm=arm, bind_host="127.0.0.1",
            console_token="synthetic-h13-console-token-not-a-live-secret")
        assert binding.config_path == (None if arm == "no_rag" else paths[2] if arm == "bm25" else paths[1])
        assert binding.formal_release_activated is False
        binding.revalidate()


@pytest.mark.parametrize("mutation", ["routing", "forbidden_sources", "hierarchy_pin",
    "hierarchy_pending", "hierarchy_revoked", "unknown_field", "bm25_vector_dependency"])
def test_hierarchical_preparation_keeps_matching_policy_and_existing_review_boundaries(
    tmp_path, hierarchy_inputs, mutation,
):
    from pathlib import Path
    paths, hashes, host_root, _, output, config = comparison_inputs(tmp_path, hierarchy_inputs)
    bm25 = deepcopy(config)
    expected_error = "comparison contract"
    if mutation == "routing":
        bm25["knowledge_hierarchy_routing"]["per_layer_card_limit"]["K4"] = 1
    elif mutation == "forbidden_sources":
        bm25["forbidden_source_ids"] = ["rfc7515"]
    elif mutation == "hierarchy_pin":
        bm25["expected_knowledge_hierarchy_sha256"] = "0" * 64
    elif mutation == "unknown_field":
        config["reviewed"] = bm25["reviewed"] = True
    elif mutation == "bm25_vector_dependency":
        bm25["model_cache_path"] = str(tmp_path / "not-a-lexical-dependency")
    elif mutation == "hierarchy_pending":
        path = Path(config["knowledge_hierarchy_path"])
        hierarchy = read(path)
        hierarchy["classification_status"] = "pending_independent_review"
        _write(path, hierarchy)
        config["expected_knowledge_hierarchy_sha256"] = bm25["expected_knowledge_hierarchy_sha256"] = canonical_sha256(hierarchy)
        expected_error = "hierarchy"
    else:
        _write(Path(config["knowledge_hierarchy_revocations_path"]), {
            "schema_version": "sylph-tr.knowledge-hierarchy-revocations/1.0",
            "revoked_hierarchy_sha256": [config["expected_knowledge_hierarchy_sha256"]]})
        expected_error = "hierarchy"
    hashes[1], hashes[2] = _write(paths[1], config), _write(paths[2], bm25)
    with pytest.raises(ValueError, match=expected_error):
        _prepare(paths, hashes, host_root, output)
    assert not output.exists()


def hierarchy_settings(tmp_path):
    return {"schema_version": "sylph-tr.reviewed-card-runtime/1.2",
        "knowledge_hierarchy_path": str(tmp_path / "synthetic-hierarchy.json"),
        "expected_knowledge_hierarchy_sha256": "f" * 64,
        "knowledge_hierarchy_revocations_path": str(tmp_path / "synthetic-revocations.json"),
        "knowledge_hierarchy_routing": routing_config(), "forbidden_source_ids": []}


@pytest.mark.parametrize("field", ["schema_version", "knowledge_hierarchy_path",
    "expected_knowledge_hierarchy_sha256", "knowledge_hierarchy_revocations_path",
    "knowledge_hierarchy_routing", "forbidden_source_ids"])
def test_formal_evidence_rejects_independently_pinned_but_different_hierarchy_between_arms(
    tmp_path, synthetic_native_checks, field,
):
    selected = hierarchy_settings(tmp_path)
    changed = {
        "schema_version": "sylph-tr.reviewed-card-runtime/1.1",
        "knowledge_hierarchy_path": str(tmp_path / "other-hierarchy.json"),
        "expected_knowledge_hierarchy_sha256": "e" * 64,
        "knowledge_hierarchy_revocations_path": str(tmp_path / "other-revocations.json"),
        "knowledge_hierarchy_routing": {**routing_config(), "per_layer_card_limit": {"K1": 1, "K2": 1, "K3": 1, "K4": 1}},
        "forbidden_source_ids": ["synthetic-forbidden-source"],
    }
    bundle, config = _fixture(tmp_path, config_overrides=selected,
                              bm25_overrides={field: changed[field]})
    with pytest.raises(ValueError, match="run spec differs from host pins or common budget"):
        validate_actual_end_to_end(bundle, config)


def test_matching_hierarchy_remains_accepted_by_existing_synthetic_evidence_contract(
    tmp_path, synthetic_native_checks,
):
    bundle, config = _fixture(tmp_path, config_overrides=hierarchy_settings(tmp_path))
    report = validate_actual_end_to_end(bundle, config)
    assert report["cells"] == 108
    assert report["success_by_arm"] == {"no_rag": 36, "bm25": 36, "selected": 36}
