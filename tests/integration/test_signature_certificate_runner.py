"""Fresh real-Lean result certificates cannot promote stale or partial evidence."""
from importlib import import_module, util
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan


ROOT = Path(__file__).resolve().parents[2]


def api():
    module = "sylph_tr.verification.signature_certificate_runner"
    assert util.find_spec(module) is not None, "the real Lean certificate runner is missing"
    return import_module(module)


def fixture():
    directory = ROOT / "examples/bounded-signature-v1/normal"
    requirement = json.loads((directory / "requirement.json").read_text(encoding="utf-8"))
    plan = json.loads((directory / "plan.json").read_text(encoding="utf-8"))
    compiled = compile_semantic_action_plan(plan, requirement)["compiled_protocol"]
    return requirement, plan, compiled


def test_real_kernel_checks_exact_result_without_unlocking_full_certification(tmp_path):
    runner = api()
    if shutil.which("lean") is None:
        pytest.skip("Lean is required for the real kernel integration test")
    requirement, plan, compiled = fixture()
    output = tmp_path / "fresh-certificate"
    result = runner.run_signature_certificate(requirement, plan, compiled, output)
    assert result["status"] == "checked_fragment", result
    assert result["lean_executed"] is True
    assert result["full_refinement_proved"] is False
    assert result["certification_unlocked"] is False
    assert result["coverage"]["raw_normalization_proved"] is False
    assert all(command["accepted"] for command in result["commands"])
    assert result["commands"][-1]["axioms"]
    assert (output / "model.spthy").read_bytes() == compiled["model_spthy"].encode("utf-8")
    assert json.loads((output / "summary.json").read_text(encoding="utf-8")) == result


def test_modified_compiler_model_is_rejected_before_spending_lean_work(tmp_path):
    runner = api()
    requirement, plan, compiled = fixture()
    compiled["model_spthy"] += "\n// changed after compilation\n"
    result = runner.run_signature_certificate(requirement, plan, compiled, tmp_path / "tampered")
    assert result["status"] == "preparation_rejected"
    assert result["lean_executed"] is False
    assert result["commands"] == []
    assert result["full_refinement_proved"] is False
    assert result["certification_unlocked"] is False


def test_existing_evidence_directory_is_never_overwritten(tmp_path):
    runner = api()
    requirement, plan, compiled = fixture()
    output = tmp_path / "previous"
    output.mkdir()
    old = output / "summary.json"
    old.write_bytes(b"existing evidence must remain exact\r\n")
    with pytest.raises(FileExistsError):
        runner.run_signature_certificate(requirement, plan, compiled, output)
    assert old.read_bytes() == b"existing evidence must remain exact\r\n"
    assert list(output.iterdir()) == [old]


@pytest.mark.parametrize("proof, forbidden", [
    ("axiom forged : False\ntheorem unsound : False := forged", "forged"),
    ("theorem unsound : False := by sorry", "sorryAx"),
])
def test_real_lean_exit_zero_cannot_hide_a_custom_axiom_or_sorry(tmp_path, proof, forbidden):
    runner = api()
    lean = shutil.which("lean")
    if lean is None:
        pytest.skip("Lean is required for the real axiom-audit test")
    (tmp_path / "lean-toolchain").write_bytes((ROOT / "formal/lean-toolchain").read_bytes())
    witness = tmp_path / "Adversarial.lean"
    witness.write_text("import Std\n" + proof + "\n#print axioms unsound\n", encoding="utf-8")
    result = runner._execute([lean, str(witness)], tmp_path, tmp_path, "audit",
                             require_axiom_audit=True)
    assert result["returncode"] == 0, result
    assert result["accepted"] is False
    assert forbidden in result["forbidden_axioms"]


def test_cli_resolves_this_checkout_when_started_outside_the_repository(tmp_path):
    result = subprocess.run([sys.executable,
                             str(ROOT / "tools/evaluation/verify_signature_result_certificate.py"),
                             "--help"], cwd=tmp_path, capture_output=True, text=True,
                            timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    assert "--requirement" in result.stdout


def test_recorded_input_preserves_authentication_relation_iteration_order(tmp_path):
    runner = api()
    # These deliberately invalid references stop before Lean; even a rejected
    # input's saved evidence must retain the dictionary order actually supplied.
    requirement = {"semantic_relations": {"authentications": {"z_first": {}, "a_second": {}}}}
    output = tmp_path / "ordered-evidence"
    result = runner.run_signature_certificate(requirement, {}, {"model_spthy": ""}, output)
    assert result["status"] == "preparation_rejected"
    saved = json.loads((output / "requirement.json").read_text(encoding="utf-8"))
    assert list(saved["semantic_relations"]["authentications"]) == ["z_first", "a_second"]
