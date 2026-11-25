"""Actual compiler preparation, forbidden external effects and no authority."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess

import pytest

from sylph_tr.evaluation import public_trace_pilot as pilot
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.canonical_source_obligations import BridgeRejected

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "benchmarks/public-trace-pilot-v3"


@pytest.fixture
def forbidden_external_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("offline public pilot must not execute a process, model, proof or network request")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr("sylph_tr.verification.lean_kernel_client.LeanKernelClient.discover", forbidden)
    monkeypatch.setattr("sylph_tr.verification.checker.check_file", forbidden)
    monkeypatch.setattr("sylph_tr.verification.proofs.run_proof", forbidden)


def test_actual_compiler_and_gate_preserve_source_and_reject_persistent_target(forbidden_external_effects):
    report = pilot.prepare_public_trace_pilot(ROOT, environ={})
    assert report["all_offline_expectations_met"]
    assert report["actual_external_calls"] == 0
    assert report["ready"] is report["accepted"] is report["user_confirmed"] is False
    positive, negative = report["cases"]
    assert positive["source_target_gate"]["status"] == "passed"
    assert negative["source_target_gate"]["status"] == "rejected"
    assert negative["source_target_gate"]["code"] == "source.event_compilation"
    assert "event_compilation.state_routes" in negative["source_target_gate"]["detail"]
    assert positive["frozen_input_identity"] == negative["frozen_input_identity"]
    assert positive["actual_projection"]["typed_action_ir"] == negative["actual_projection"]["typed_action_ir"]
    assert positive["actual_projection"]["protocol_dsl"] == negative["actual_projection"]["protocol_dsl"]
    assert positive["actual_model_sha256"] != negative["actual_model_sha256"]
    assert report["requirement_environment"]["threat_model"] == {"network": "active_dolev_yao", "compromises": []}
    assert report["requirement_environment"]["states"][0]["persistent"] is False
    assert report["requirement_environment"]["security_goals"][0]["kind"] == "injective_agreement"
    for row in (positive, negative):
        compiled = row["actual_projection"]["compiled_protocol"]
        assert compiled["model_sha256"] == text_sha256(compiled["model_spthy"])
        assert row["actual_surface"]["syntax_checked"] and row["actual_surface"]["metadata_crosschecked"]
        assert not any(row[key] for key in ("user_confirmed", "ready", "accepted"))
        assert row["lean"]["status"] == row["tamarin"]["status"] == "not_executed"
        assert row["security"]["status"] == row["executability"]["status"] == "not_proved"
        assert all(row["observed_cost"][key] == 0 for key in ("model_calls", "lean_calls", "tamarin_calls", "network_calls"))
    altered = negative["actual_projection"]["compiled_protocol"]
    units, surface = actual_units(altered, "SignedChallenge")
    assert units == altered["codegen_units"]
    facts = [fact for rule in surface["rules"] for side in ("premises", "conclusions")
        for fact in rule[side] if fact["name"] == "State_PendingChallenge"]
    assert len(facts) == 2 and all(fact["persistent"] for fact in facts)
    assert positive["actual_projection"]["compiled_protocol"]["property_ast"] == altered["property_ast"]
    assert report["inputs"]["manifest"]["future_budget_proposal"]["authorized"] is False
    assert report["implementation_file_sha256"]["src/sylph_tr/evaluation/public_trace_pilot.py"] == hashlib.sha256(Path(pilot.__file__).read_bytes()).hexdigest()


def test_dry_run_reports_an_unexpected_gate_result_as_failure(monkeypatch, forbidden_external_effects):
    original = pilot.lower_candidate
    def fail_positive(*args, **kwargs):
        if "!State_PendingChallenge" not in kwargs["projection"]["compiled_protocol"]["model_spthy"]:
            raise BridgeRejected("injected.source", "controlled unexpected independent check failure")
        return original(*args, **kwargs)
    monkeypatch.setattr(pilot, "lower_candidate", fail_positive)
    report = pilot.prepare_public_trace_pilot(ROOT, environ={})
    assert not report["all_offline_expectations_met"]
    assert not report["accepted"]
    assert report["cases"][0]["source_target_gate"]["code"] == "injected.source"


def test_missing_trusted_catalog_is_atomic_only_and_wsl1_is_not_ready(tmp_path, monkeypatch, forbidden_external_effects):
    monkeypatch.setattr(pilot, "_wsl_inventory", lambda: {"status": "registry_read_only",
        "distributions": [{"distribution": "test-only", "wsl_version": 1}]})
    report = pilot.read_only_preflight(tmp_path, environ={})
    assert report["public_retrieval"]["configuration_status"] == "missing_configuration"
    assert report["public_retrieval"]["effective_pilot_scope"] == "atomic_only"
    assert not report["public_retrieval"]["legacy_catalog_loaded"]
    assert "registered_wsl1_is_not_an_approved_hard_bound_proof_runtime" in report["blockers"]
    assert report["hard_memory_enforced"] is None and not report["ready"]
    assert report["network_calls"] == report["subprocess_calls"] == 0


def test_present_catalog_and_wsl2_do_not_mint_trust_or_runtime_readiness(tmp_path, monkeypatch, forbidden_external_effects):
    catalog = tmp_path / "catalog.json"
    manifest = tmp_path / "public.json"
    # Invalid JSON proves the preflight does not ingest or interpret either.
    catalog.write_text("DO NOT LOAD CATALOG", encoding="utf-8")
    manifest.write_text("DO NOT LOAD MANIFEST", encoding="utf-8")
    (tmp_path / ".env").write_text(f"SYLPH_TR_PUBLIC_RAG_CATALOG='{catalog}'\nSECRET_KEY=must-not-appear\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text(f"SYLPH_TR_PUBLIC_RAG_MANIFEST={manifest}\n", encoding="utf-8")
    monkeypatch.setattr(pilot, "_wsl_inventory", lambda: {"status": "registry_read_only",
        "distributions": [{"distribution": "test-only", "wsl_version": 2}]})
    report = pilot.read_only_preflight(tmp_path, environ={})
    assert report["public_retrieval"]["configuration_status"] == "configured_but_unvalidated"
    assert report["public_retrieval"]["effective_pilot_scope"] == "atomic_only"
    assert all(value["path_exists"] and not value["contents_loaded"] and not value["trusted"]
        for value in report["public_retrieval"]["configuration"].values())
    assert "must-not-appear" not in json.dumps(report)
    assert not report["ready"] and not report["fresh_runtime_probe_executed"]
    assert report["hard_memory_enforced"] is None
    assert "registered_wsl1_is_not_an_approved_hard_bound_proof_runtime" not in report["blockers"]


def test_preflight_matches_host_environment_precedence_without_mutation(tmp_path, monkeypatch):
    extra = tmp_path / "external.env"
    extra.write_text("SYLPH_TR_PUBLIC_RAG_MANIFEST=external-manifest\nTAMARIN_PROVER=external-tool\n", encoding="utf-8")
    (tmp_path / ".env").write_text(f"SYLPH_TR_ENV_FILE={extra}\nTAMARIN_PROVER=first-tool\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text("TAMARIN_PROVER=second-tool\n", encoding="utf-8")
    environ = {"SYLPH_TR_PUBLIC_RAG_CATALOG": "process-catalog"}
    saved = deepcopy(environ)
    values = pilot._configuration(tmp_path, environ)
    assert values["SYLPH_TR_PUBLIC_RAG_MANIFEST"] == "external-manifest"
    assert values["TAMARIN_PROVER"] == "first-tool"
    assert values["SYLPH_TR_PUBLIC_RAG_CATALOG"] == "process-catalog"
    assert environ == saved


def test_remote_config_is_not_inspected(tmp_path, monkeypatch, forbidden_external_effects):
    original = Path.is_file
    def local_only(path):
        assert not str(path).startswith(("\\\\", "//")), "UNC lookup would contact a remote filesystem"
        return original(path)
    monkeypatch.setattr(Path, "is_file", local_only)
    report = pilot.read_only_preflight(tmp_path, environ={
        "SYLPH_TR_PUBLIC_RAG_CATALOG": r"\\forbidden-server\share\catalog.json",
        "SYLPH_TR_PUBLIC_RAG_MANIFEST": "https://forbidden.invalid/manifest.json",
        "SYLPH_TR_ENV_FILE": r"\\forbidden-server\share\secrets.env"})
    assert all(value["remote_location_not_inspected"] and not value["path_exists"]
        for value in report["public_retrieval"]["configuration"].values())
    assert not report["ready"]


@pytest.mark.parametrize("field,value", [("user_confirmed", True), ("hidden_evaluation_eligible", True),
    ("visibility", "hidden"), ("source", "../outside.txt")])
def test_input_cannot_claim_confirmation_hidden_status_or_escape(tmp_path, field, value):
    destination = tmp_path / "cases"
    shutil.copytree(CASES, destination)
    manifest = json.loads((destination / "manifest.json").read_text(encoding="utf-8"))
    manifest[field] = value
    (destination / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (tmp_path / "outside.txt").write_text("external file must not be used", encoding="utf-8")
    with pytest.raises(ValueError):
        pilot.load_public_inputs(destination)


@pytest.mark.parametrize("cases", [[], [{"case_id": "same", "variant": "canonical"}] * 2,
    [{"case_id": ["invalid"], "variant": "canonical"}, {"case_id": "other", "variant": "persistent_target_state"}]])
def test_empty_duplicate_or_malformed_cases_do_not_report_vacuous_success(tmp_path, cases):
    destination = tmp_path / "cases"
    shutil.copytree(CASES, destination)
    manifest = json.loads((destination / "manifest.json").read_text(encoding="utf-8"))
    manifest["cases"] = cases
    (destination / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError):
        pilot.load_public_inputs(destination)


def test_output_keeps_original_projection_and_never_overwrites(tmp_path, forbidden_external_effects):
    report = pilot.prepare_public_trace_pilot(ROOT, environ={})
    output = pilot.write_preparation(report, tmp_path / "new-evidence")
    projection = json.loads((output / "original-compiler-projection.json").read_text(encoding="utf-8"))
    assert canonical_sha256(projection) == canonical_sha256(report["original_compiler_projection"])
    assert "!State_PendingChallenge" not in projection["compiled_protocol"]["model_spthy"]
    index = json.loads((output / "artifact-sha256.json").read_text(encoding="utf-8"))
    for name, expected in index.items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == expected
    before = (output / "preparation.json").read_bytes()
    with pytest.raises(FileExistsError):
        pilot.write_preparation(report, output)
    assert (output / "preparation.json").read_bytes() == before


def test_fault_refuses_already_mutated_or_unrelated_target(forbidden_external_effects):
    report = pilot.prepare_public_trace_pilot(ROOT, environ={})
    with pytest.raises(ValueError, match="exactly two"):
        pilot.persistent_target_fault(report["cases"][1]["actual_projection"], "SignedChallenge")
    changed = deepcopy(report["original_compiler_projection"])
    changed["compiled_protocol"]["model_spthy"] = changed["compiled_protocol"]["model_spthy"].replace("State_PendingChallenge", "State_Other")
    with pytest.raises(ValueError, match="exactly two"):
        pilot.persistent_target_fault(changed, "SignedChallenge")
