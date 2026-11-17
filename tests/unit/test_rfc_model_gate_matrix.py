"""The proposed RFC gate plan must stay bound to its exact unreviewed source."""
import importlib.util
import json
from pathlib import Path
import shutil

import pytest

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
ARTIFACT = ROOT / "artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v1.json"
V2_ARTIFACT = ROOT / "artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v2.json"
V3_ARTIFACT = ROOT / "artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v3.json"
V4_ARTIFACT = ROOT / "artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v4.json"
V5_ARTIFACT = ROOT / "artifacts/layer1-handoff-20260923/rfc-model-gate-matrix-v5.json"


def build():
    script = ROOT / "tools/evaluation/build_rfc_model_gate_matrix.py"
    spec = importlib.util.spec_from_file_location("rfc_model_gate_matrix", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.build_matrix(ROOT)


def test_matrix_rebuilds_exactly_and_has_no_review_or_runtime_authority():
    result = build()
    assert result == json.loads(ARTIFACT.read_text(encoding="utf8"))
    assert result["schema_version"] == "sylph-tr.rfc-model-gate-matrix/1.0"
    assert result["review_status"] == "analyst_proposal_pending_independent_review"
    assert result["runtime_admission_granted"] is False
    assert result["semantic_fidelity_verified"] is False
    assert result["model_calls"] == result["prover_calls"] == 0


def test_every_dpop_source_check_has_one_bound_model_gate_and_counterexample():
    result = build()
    gates = result["cases"]["rfc9449_fragment"]["gates"]
    assert [gate["number"] for gate in gates] == [str(n) for n in range(1, 12)] + ["12a", "12b"]
    assert len({gate["fact_id"] for gate in gates}) == 13
    assert {gate["number"] for gate in gates if gate["condition"] != "always"} == {"10", "12a", "12b"}
    assert all(gate["modality"] == "MUST" and gate["source_quote"] and gate["predicate"]
               and gate["proposed_evidence"] and gate["reject_when"]
               and gate["machine_enforced"] is False for gate in gates)
    assert next(g for g in gates if g["number"] == "6")["proposed_evidence"] == "ProofSignatureValid"
    assert next(g for g in gates if g["number"] == "12b")["proposed_evidence"] == "TokenBindingValid"
    assert result["cases"]["rfc9449_fragment"]["acceptance_rule"] == "all_applicable_gates_and_valid_token"


def test_totp_model_gates_preserve_alternatives_scope_and_abstract_collision_limit():
    result = build()
    totp = result["cases"]["rfc6238_fragment"]
    assert {gate["id"] for gate in totp["gates"]} == {
        "secret_alternatives", "same_x", "per_prover_unique_secret", "time_formula",
        "successful_otp_single_use"}
    assert next(g for g in totp["gates"] if g["id"] == "secret_alternatives")["logic"] == "or"
    assert next(g for g in totp["gates"] if g["id"] == "per_prover_unique_secret")["scope"] == "per_prover"
    assert totp["model_profiles"]["T1"]["collision_claim"] == "not_proven"
    assert totp["model_profiles"]["T2"]["status"] == "proposed_not_implemented"


def test_matrix_rejects_stale_parent_rfc_even_when_candidate_json_is_unchanged(tmp_path):
    source = ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v5"
    destination = tmp_path / "artifacts/layer1-handoff-20260923/real-source-review-v5"
    shutil.copytree(source, destination)
    parent = tmp_path / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent.mkdir(parents=True)
    for name in ("rfc6238.txt", "rfc9449.txt"):
        shutil.copy2(ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot" / name, parent / name)
    path = parent / "rfc9449.txt"
    content = path.read_text(encoding="utf8")
    path.write_text("X" + content[1:], encoding="utf8")
    script = ROOT / "tools/evaluation/build_rfc_model_gate_matrix.py"
    spec = importlib.util.spec_from_file_location("rfc_model_gate_matrix_stale", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(ValueError, match="parent|source"):
        module.build_matrix(tmp_path)


def test_v2_matrix_separates_client_jti_generation_from_thirteen_receiver_checks():
    script = ROOT / "tools/evaluation/build_rfc_model_gate_matrix.py"
    spec = importlib.util.spec_from_file_location("rfc_model_gate_matrix_v2", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.build_matrix(ROOT, candidate_revision="v6")
    assert result == json.loads(V2_ARTIFACT.read_text(encoding="utf8"))
    assert result["schema_version"] == "sylph-tr.rfc-model-gate-matrix/2.0"
    dpop = result["cases"]["rfc9449_fragment"]
    assert len(dpop["gates"]) == 13
    assert "client_jti_generation_uniqueness" not in {gate["fact_id"] for gate in dpop["gates"]}
    client = dpop["client_generation_obligations"]
    assert len(client) == 1
    assert client[0]["fact_id"] == "client_jti_generation_uniqueness"
    assert client[0]["statement_id"] == "client_jti_generation_requirement"
    assert client[0]["owner"] == "Client"
    assert client[0]["source_status"] == "unsupported"
    assert client[0]["source_quote"] and "negligible probability" in client[0]["source_quote"]
    assert client[0]["symbolic_assumption"] == "fresh_jti_per_honest_proof_in_context_window"
    assert client[0]["probability_proven_by_symbolic_model"] is False
    assert client[0]["machine_enforced"] is False
    assert result["runtime_admission_granted"] is False
    assert result["semantic_fidelity_verified"] is False


def test_v3_matrix_tracks_authorization_scheme_separately_from_proof_checks():
    script = ROOT / "tools/evaluation/build_rfc_model_gate_matrix.py"
    spec = importlib.util.spec_from_file_location("rfc_model_gate_matrix_v3", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.build_matrix(ROOT, candidate_revision="v7")
    assert result == json.loads(V3_ARTIFACT.read_text(encoding="utf8"))
    assert result["schema_version"] == "sylph-tr.rfc-model-gate-matrix/3.0"
    dpop = result["cases"]["rfc9449_fragment"]
    assert len(dpop["gates"]) == 13
    assert len(dpop["client_generation_obligations"]) == 1
    submission = dpop["resource_submission_obligations"]
    assert len(submission) == 1
    assert submission[0]["fact_id"] == "client_dpop_authorization_scheme"
    assert submission[0]["statement_id"] == "resource_dpop_authorization_scheme"
    assert submission[0]["source_status"] == "unsupported"
    assert "Authorization" in submission[0]["source_quote"]
    assert submission[0]["machine_enforced"] is False
    assert result["runtime_admission_granted"] is False


def test_v4_matrix_binds_new_totp_source_obligations_without_promoting_them():
    script = ROOT / "tools/evaluation/build_rfc_model_gate_matrix.py"
    spec = importlib.util.spec_from_file_location("rfc_model_gate_matrix_v4", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.build_matrix(ROOT, candidate_revision="v8")
    assert result == json.loads(V4_ARTIFACT.read_text(encoding="utf8"))
    assert result["schema_version"] == "sylph-tr.rfc-model-gate-matrix/4.0"
    totp = result["cases"]["rfc6238_fragment"]
    obligations = {row["id"]: row for row in totp["source_obligations"]}
    assert set(obligations) == {"current_unix_time", "hotp_building_block",
                                "validation_delay_window", "default_time_step"}
    assert obligations["current_unix_time"]["modality"] == "MUST"
    assert obligations["current_unix_time"]["logic"] == "know_or_derive"
    assert obligations["hotp_building_block"]["fact_id"] == "totp_computation"
    assert obligations["validation_delay_window"]["modality"] == "SHOULD"
    assert obligations["validation_delay_window"]["nested_recommendation"] == "at_most_one_step"
    assert obligations["default_time_step"]["modality"] == "RECOMMENDED"
    assert all(row["source_quote"] and row["source_status"] == "unsupported"
               and row["machine_enforced"] is False for row in obligations.values())
    assert len(result["cases"]["rfc9449_fragment"]["gates"]) == 13
    assert result["runtime_admission_granted"] is False


def test_v4_matrix_rejects_rehashed_proposal_that_no_longer_builds_saved_draft(tmp_path):
    source = ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v8"
    destination = tmp_path / "artifacts/layer1-handoff-20260923/real-source-review-v8"
    shutil.copytree(source, destination)
    parent = tmp_path / "artifacts/layer1-handoff-20260922/real-source-pilot"
    parent.mkdir(parents=True)
    for name in ("rfc6238.txt", "rfc9449.txt"):
        shutil.copy2(ROOT / "artifacts/layer1-handoff-20260922/real-source-pilot" / name,
                     parent / name)
    proposal_path = destination / "rfc9449_fragment-proposal.json"
    audit_path = destination / "rfc9449_fragment-audit.json"
    proposal = json.loads(proposal_path.read_text(encoding="utf8"))
    proposal["sections"]["participants"]["text"] += " altered after draft creation"
    proposal_path.write_text(json.dumps(proposal, ensure_ascii=False), encoding="utf8")
    audit = json.loads(audit_path.read_text(encoding="utf8"))
    audit["proposal_sha256"] = canonical_sha256(proposal)
    audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf8")
    script = ROOT / "tools/evaluation/build_rfc_model_gate_matrix.py"
    spec = importlib.util.spec_from_file_location("rfc_model_gate_matrix_v4_drift", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(ValueError, match="proposal|draft"):
        module.build_matrix(tmp_path, candidate_revision="v8")


def test_v5_matrix_binds_v9_source_relations_without_claiming_review_or_enforcement():
    script = ROOT / "tools/evaluation/build_rfc_model_gate_matrix.py"
    spec = importlib.util.spec_from_file_location("rfc_model_gate_matrix_v5", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.build_matrix(ROOT, candidate_revision="v9")
    assert result == json.loads(V5_ARTIFACT.read_text(encoding="utf8"))
    assert result["schema_version"] == "sylph-tr.rfc-model-gate-matrix/5.0"
    assert result["candidate_revision"] == "v9"
    for identity, case in result["cases"].items():
        relations = case["source_relations"]
        assert len(relations) == 4
        assert any(row["cross_module"] for row in relations)
        assert all(row["source"]["spans"] and row["source_statement_ids"]
                   and row["machine_enforced"] is False
                   and row["review_status"] == "pending_independent_semantic_review"
                   for row in relations)
    assert result["runtime_admission_granted"] is False
    assert result["semantic_fidelity_verified"] is False
