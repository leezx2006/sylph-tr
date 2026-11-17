"""Real RFC task scopes stay reviewable without becoming admitted Layer 1 input."""

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/build_rfc_task_readiness.py"
REPORT = ROOT / "artifacts/layer1-handoff-20260923/rfc-task-readiness-v1.json"
REPORT_V2 = ROOT / "artifacts/layer1-handoff-20260923/rfc-task-readiness-v2.json"


def api():
    assert SCRIPT.exists(), "task-scoped RFC readiness builder is missing"
    spec = importlib.util.spec_from_file_location("rfc_task_readiness", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_real_case_task_scopes_are_exactly_source_bound_and_still_blocked():
    report = api().build_report(ROOT)
    assert report == json.loads(REPORT.read_text(encoding="utf8"))
    assert report["schema_version"] == "sylph-tr.rfc-task-readiness/1.0"
    assert report["candidate_revision"] == "v8"
    assert report["review_status"] == "analyst_scope_pending_independent_review"
    totp = report["tasks"]["totp_validation_core_shared_secret"]
    dpop = report["tasks"]["dpop_bound_resource_access"]
    assert {row["id"] for row in totp["source_obligations"]} >= {
        "current_unix_time", "hotp_building_block", "validation_delay_window",
        "secret_alternatives", "same_x", "per_prover_unique_secret",
        "time_formula", "successful_otp_single_use", "otp_formula",
        "otp_submission", "provisioned_parameters"}
    assert "default_time_step" in {row["id"] for row in totp["advisory_source_obligations"]}
    assert len([row for row in dpop["source_obligations"] if row["kind"] == "receiver_check"]) == 13
    assert {row["id"] for row in dpop["source_obligations"]} >= {
        "honest_client_jti_generation", "dpop_bound_token_authorization_scheme",
        "all_applicable_checks_conjoined"}
    assert totp["blocking_source_obligation_ids"]
    assert dpop["blocking_source_obligation_ids"]
    assert totp["structure_relation_audit"]["cross_module_relation_count"] == 0
    assert dpop["structure_relation_audit"]["cross_module_relation_count"] == 0
    assert totp["structure_relation_audit"]["requires_review"] is True
    assert "receiver_check_1" not in dpop["blocking_source_obligation_ids"]
    assert "receiver_check_1" in dpop["field_scope_review_obligation_ids"]
    assert "receiver_check_10" in dpop["blocking_source_obligation_ids"]
    assert {row["id"] for row in dpop["external_model_contracts"]} >= {
        "trusted_token_validation", "http_jws_jwt_parsing"}
    profile_specific = {row["id"]: row for row in dpop["profile_specific_source_obligations"]}
    assert set(profile_specific) >= {"server_jti_tracking", "client_nonce_reuse",
                                     "server_nonce_reuse", "conditional_token_replay",
                                     "server_nonce_replay_mitigation"}
    assert profile_specific["conditional_token_replay"]["profiles"] == ["D2"]
    assert profile_specific["server_nonce_replay_mitigation"]["source_status"] == "unmapped"
    assert report["runtime_admission_granted"] is False
    assert report["normal_generation_eligible"] is False
    assert report["semantic_fidelity_verified"] is False
    assert report["model_calls"] == report["prover_calls"] == 0


def test_v9_task_scopes_include_cross_module_relations_but_do_not_admit_generation():
    report = api().build_report(ROOT, candidate_revision="v9")
    assert report == json.loads(REPORT_V2.read_text(encoding="utf8"))
    assert report["schema_version"] == "sylph-tr.rfc-task-readiness/2.0"
    assert report["candidate_revision"] == "v9"
    for task in report["tasks"].values():
        assert len(task["source_relations"]) == 4
        assert task["structure_relation_audit"]["cross_module_relation_count"] > 0
        assert task["structure_relation_audit"]["requires_review"] is True
        assert set(task["blocking_relation_ids"]) == {row["id"] for row in task["source_relations"]}
        assert all(row["machine_enforced"] is False for row in task["source_relations"])
        assert task["status"] == "incomplete"
    assert report["runtime_admission_granted"] is False
    assert report["normal_generation_eligible"] is False
    assert report["semantic_fidelity_verified"] is False
