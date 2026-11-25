"""Driver boundary tests; the compiler and pipeline are real, the prover is a fixture."""
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

from unit.test_bounded_signature_profile import bounded_fixture
from integration.test_semantic_action_pipeline import adapter

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/verify_bounded_signature_profile.py"


def runner():
    assert SCRIPT.exists(), "bounded profile verification driver is missing"
    spec = importlib.util.spec_from_file_location("bounded_signature_runner", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inputs(tmp_path):
    requirement, plan = bounded_fixture()
    paths = [tmp_path / "requirement.json", tmp_path / "plan.json"]
    for path, value in zip(paths, [requirement, plan]):
        path.write_text(json.dumps(value), encoding="utf-8")
    return paths


@pytest.fixture
def external_prover_fixture(tmp_path, monkeypatch):
    module = runner()
    fake = adapter(tmp_path)
    identity = {"verified_identity": True, "runtime": {
        "tamarin_version": "1.12.0", "maude_version": "3.2.1"}}
    # Substitute only the external executable and its identity probe. The
    # runner, compiler, Rule Seal, proof queue, and strict verdict stay real.
    monkeypatch.setattr(module, "select_tamarin", lambda: str(fake))
    monkeypatch.setattr("sylph_tr.verification.environment.collect_proof_toolchain_fingerprint", lambda _: deepcopy(identity))
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint", lambda _: deepcopy(identity))
    return module, identity


def test_real_pipeline_results_are_recorded_without_manufacturing_acceptance(tmp_path, external_prover_fixture):
    module, _ = external_prover_fixture
    requirement, plan = inputs(tmp_path)
    original = [path.read_bytes() for path in (requirement, plan)]
    output = tmp_path / "new-run"

    report = module.run_case(requirement, plan, output, expect_security="verified", timeout=10.0)

    assert report["validation_expectations_met"] is True
    assert report["accepted"] is False
    assert report["model_calls"] == 0
    assert report["proof_execution_counts"] == {
        "new_proof_calls": 3, "cache_reuses": 0, "retained_proofs": 0, "old_output_reparses": 0}
    canonical = json.loads((output / "canonical-result.json").read_text(encoding="utf-8"))
    assert canonical["accepted"] is False
    assert canonical["semantic_fidelity_passed"] is False
    assert canonical["frozen_contract_status"] == "needs_review"
    assert canonical["analysis_complete"] is True
    assert [path.read_bytes() for path in (requirement, plan)] == original
    assert json.loads((output / "inputs/requirement.json").read_text(encoding="utf-8")) == json.loads(original[0])
    assert report["source_stable"] is True
    assert "src/sylph_tr/runtime/workflow/semantic_action_pipeline.py" in report["source_sha256_before"]
    assert report["toolchain_stable"] is True
    records = json.loads((output / "tool-evidence/index.json").read_text(encoding="utf-8"))
    assert any(any(arg.startswith("--prove=PeerAgreement") for arg in row["command"]) for row in records)
    for receipt in records:
        record = json.loads((output / "tool-evidence" / receipt["path"]).read_text(encoding="utf-8"))
        for stream in ("stdout", "stderr"):
            raw = (output / "tool-evidence" / record[stream + "_path"]).read_bytes()
            assert hashlib.sha256(raw).hexdigest() == record[stream + "_sha256"]


def test_existing_output_is_refused_and_preserved(tmp_path):
    module = runner()
    requirement, plan = inputs(tmp_path)
    output = tmp_path / "existing"
    output.mkdir()
    keep = output / "keep.txt"
    keep.write_text("original", encoding="utf-8")
    with pytest.raises(FileExistsError):
        module.run_case(requirement, plan, output)
    assert keep.read_text(encoding="utf-8") == "original"
    assert list(output.iterdir()) == [keep]


@pytest.mark.parametrize("mutation", ["missing", "wrong_version"])
def test_inputs_must_explicitly_validate_into_the_profile(tmp_path, mutation):
    module = runner()
    requirement, plan = inputs(tmp_path)
    value = json.loads(requirement.read_text(encoding="utf-8"))
    if mutation == "missing":
        del value["translation_profile"]
    else:
        value["translation_profile"]["schema_version"] = "future"
    requirement.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(ValueError):
        module.run_case(requirement, plan, tmp_path / "new-run")
    assert not (tmp_path / "new-run").exists()


@pytest.mark.parametrize("budget", [0, 1, -2, float("nan"), float("inf"), True])
def test_invalid_timeout_cannot_start_a_verification(tmp_path, budget):
    module = runner()
    requirement, plan = inputs(tmp_path)
    with pytest.raises(ValueError):
        module.run_case(requirement, plan, tmp_path / "new-run", timeout=budget)


def test_unknown_toolchain_cannot_be_reported_as_expected_security(tmp_path, external_prover_fixture):
    module, identity = external_prover_fixture
    identity["verified_identity"] = False
    requirement, plan = inputs(tmp_path)
    output = tmp_path / "new-run"
    with pytest.raises(ValueError, match="toolchain"):
        module.run_case(requirement, plan, output, timeout=10)
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert report["validation_expectations_met"] is False
    assert report["accepted"] is False
    assert not (output / "canonical-result.json").exists()


@pytest.mark.parametrize("state", ["timeout", "unknown", "tool_error", "cancelled"])
def test_unresolved_security_never_matches_either_expectation(state):
    module = runner()
    result = {"analysis_complete": False, "executability_proved": True, "security_goal_proved": False,
        "attack_found": False, "proof_obligations": [{"lemma": "Security", "trace_quantifier": "all-traces"}],
        "proofs": [{"lemma": "Security", "trace_quantifier": "all-traces", "status": state, "return_code": 0}]}
    for expected in ("verified", "falsified"):
        assert module.validation_expectations_met(result, expected) is False


def test_process_audit_hook_blocks_indirect_oracle_open(tmp_path):
    runner()
    oracle = tmp_path / "blind-oracle.json"
    # Other service/clarification modules install permanent audit hooks in
    # pytest's process. Create this synthetic sentinel in an isolated fixture
    # process; the runner's own child read must still fail under its guard.
    created = subprocess.run([
        sys.executable, "-I", "-c",
        "from pathlib import Path; import sys; Path(sys.argv[1]).write_text('must not be read', encoding='utf-8')",
        str(oracle),
    ], capture_output=True, text=True, timeout=10)
    assert created.returncode == 0, created.stderr
    source = (
        "import importlib.util, pathlib, sys; "
        "spec = importlib.util.spec_from_file_location('runner', sys.argv[1]); "
        "module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); "
        "sys.addaudithook(module.forbid_oracle); "
        "pathlib.Path(sys.argv[2]).read_bytes()"
    )
    result = subprocess.run([sys.executable, "-c", source, str(SCRIPT), str(oracle)], capture_output=True, text=True)
    assert result.returncode != 0
    assert "PermissionError" in result.stderr
    assert "must not be read" not in result.stdout


def test_cold_process_records_every_loaded_source_without_false_drift(tmp_path):
    runner()
    requirement, plan = inputs(tmp_path)
    fake = adapter(tmp_path)
    output = tmp_path / "cold-run"
    source = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location('runner', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
from sylph_tr.verification import environment, resumable_proofs
identity = {'verified_identity': True, 'runtime': {'tamarin_version': '1.12.0', 'maude_version': '3.2.1'}}
environment.collect_proof_toolchain_fingerprint = lambda _: identity
resumable_proofs.collect_proof_toolchain_fingerprint = lambda _: identity
module.select_tamarin = lambda: sys.argv[2]
raise SystemExit(module.main(['--requirement', sys.argv[3], '--plan', sys.argv[4], '--output', sys.argv[5], '--timeout', '10']))
"""
    completed = subprocess.run([sys.executable, "-c", source, str(SCRIPT), str(fake), str(requirement), str(plan), str(output)],
                               capture_output=True, text=True, timeout=30)
    report = json.loads((output / "report.json").read_text(encoding="utf-8"))
    assert completed.returncode == 0, report
    assert report["source_stable"] is True
    assert report["source_sha256_before"] == report["source_sha256_after"]
    assert report["proof_execution_counts"]["old_output_reparses"] == 0
