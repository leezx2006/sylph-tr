"""The corrected DPoP input module must reach the unapproved model gates."""

import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools/evaluation" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v12_gate_matrix_binds_received_key_to_interaction():
    matrix = _load("build_rfc_model_gate_matrix").build_matrix(
        ROOT, candidate_revision="v12")
    assert matrix["schema_version"] == "sylph-tr.rfc-model-gate-matrix/8.0"
    assert matrix["candidate_revision"] == "v12"
    dpop = matrix["cases"]["rfc9449_fragment"]
    assert dpop["proof_key_origin"]["module"] == "interaction"
    assert dpop["proof_key_origin"]["acquisition"] == "network"
    assert dpop["proof_key_origin"]["trust_basis_status"] == "not_applicable"
    assert dpop["proof_key_origin"]["machine_enforced"] is False
    assert all(row["source"]["kind"] == "model_interpretation"
               for row in dpop["source_relations"])
    assert matrix["runtime_admission_granted"] is False
    assert matrix == json.loads((BASE / "rfc-model-gate-matrix-v8.json").read_text(encoding="utf8"))


def test_v12_readiness_keeps_wide_time_and_received_key_blocking():
    report = _load("build_rfc_task_readiness_v7").build_report(ROOT)
    assert report["schema_version"] == "sylph-tr.rfc-task-readiness/7.0"
    assert report["candidate_revision"] == "v12"
    previous = json.loads((BASE / "rfc-task-readiness-v6.json").read_text(encoding="utf8"))
    assert report["previous_report_sha256"] == previous["report_sha256"]
    totp = report["tasks"]["totp_validation_core_shared_secret"]
    dpop = report["tasks"]["dpop_bound_resource_access"]
    assert "wide_time_step_support" in totp["blocking_source_obligation_ids"]
    assert "proof_key_network_origin" in dpop["blocking_model_obligation_ids"]
    assert dpop["structure_relation_audit"]["cross_module_relation_count"] == sum(
        row["cross_module"] for row in dpop["source_relations"])
    assert totp["status"] == dpop["status"] == "incomplete"
    assert report["normal_generation_eligible"] is False
    assert report["runtime_admission_granted"] is False
    assert report["report_sha256"] == canonical_sha256({
        key: value for key, value in report.items() if key != "report_sha256"})
    assert report == json.loads((BASE / "rfc-task-readiness-v7.json").read_text(encoding="utf8"))
