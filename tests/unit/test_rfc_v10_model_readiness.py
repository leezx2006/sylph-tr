"""The v10 source correction must reach task gates without granting admission."""

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools/evaluation" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v10_matrix_binds_network_proof_key_and_both_totp_parameter_roles():
    matrix = _load("build_rfc_model_gate_matrix").build_matrix(ROOT, candidate_revision="v10")
    assert matrix == json.loads((BASE / "rfc-model-gate-matrix-v6.json").read_text(encoding="utf8"))
    assert matrix["schema_version"] == "sylph-tr.rfc-model-gate-matrix/6.0"
    totp = matrix["cases"]["rfc6238_fragment"]
    relation = next(row for row in totp["source_relations"]
                    if row["id"] == "rel_totp_requires_verifier_parameters")
    assert relation["to_id"] == "parameters_Verifier"
    assert relation["review_status"] == "pending_independent_semantic_review"
    assert len(totp["source_relations"]) == 5
    dpop = matrix["cases"]["rfc9449_fragment"]
    boundary = dpop["proof_key_origin"]
    assert boundary["fact_id"] == "proof_public_key"
    assert boundary["acquisition"] == "network"
    assert boundary["trust_basis_status"] == "not_applicable"
    assert boundary["source_statement_ids"] == ["jwt_signature_key", "resource_all_checks_required"]
    assert boundary["machine_enforced"] is False
    assert matrix["runtime_admission_granted"] is False
    assert matrix["semantic_fidelity_verified"] is False


def test_v10_task_readiness_blocks_on_proof_key_origin_and_new_relation():
    readiness = _load("build_rfc_task_readiness").build_report(ROOT, candidate_revision="v10")
    assert readiness == json.loads((BASE / "rfc-task-readiness-v3.json").read_text(encoding="utf8"))
    assert readiness["candidate_revision"] == "v10"
    totp = readiness["tasks"]["totp_validation_core_shared_secret"]
    dpop = readiness["tasks"]["dpop_bound_resource_access"]
    assert "rel_totp_requires_verifier_parameters" in totp["blocking_relation_ids"]
    assert totp["structure_relation_audit"]["declared_relation_count"] == 5
    proof_origin = next(row for row in dpop["source_obligations"]
                        if row["id"] == "proof_key_network_origin")
    assert proof_origin["source_review_needed"] is True
    assert proof_origin["machine_enforced"] is False
    assert "proof_key_network_origin" in dpop["blocking_model_obligation_ids"]
    assert dpop["source_candidate"]["proposal_sha256"] == (
        "f988c2517f4cfaddeb1d954bfb9a6b9fe15e00c41f0e44193eb2065195b45026")
    assert totp["status"] == dpop["status"] == "incomplete"
    assert readiness["runtime_admission_granted"] is False
    assert readiness["normal_generation_eligible"] is False
