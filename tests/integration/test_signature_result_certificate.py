"""A bounded certificate must reject stale output and never award full authority."""
from copy import deepcopy
from importlib import import_module, util
import json
import os
from pathlib import Path
import subprocess

import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan

ROOT = Path(__file__).resolve().parents[2]


def fixture():
    base = ROOT / "examples/bounded-signature-v1/normal"
    plan = json.loads((base / "plan.json").read_text(encoding="utf-8"))
    requirement = json.loads((base / "requirement.json").read_text(encoding="utf-8"))
    compiled = compile_semantic_action_plan(plan, requirement)["compiled_protocol"]
    return requirement, plan, compiled


def api():
    name = "sylph_tr.verification.signature_result_certificate"
    assert util.find_spec(name) is not None, "the bounded result certificate adapter is missing"
    return import_module(name)


def test_preparation_binds_real_output_without_claiming_a_completed_proof():
    requirement, plan, compiled = fixture()
    original = deepcopy((requirement, plan, compiled))
    result = api().prepare_signature_certificate(requirement, plan, compiled)
    assert result["status"] == "prepared_unchecked"
    assert result["lean_executed"] is False
    assert result["full_refinement_proved"] is False
    assert result["certification_unlocked"] is False
    assert result["payload"]["profile_id"] == "signed-authentication-v1"
    assert len(result["payload"]["blocks"]) == 2
    assert len(result["payload"]["segments"]) == 3
    assert result["coverage"]["raw_normalization_proved"] is False
    assert result["coverage"]["network_semantics_proved"] is False
    assert (requirement, plan, compiled) == original


def test_different_model_bytes_are_rejected_even_when_codegen_metadata_is_unchanged():
    requirement, plan, compiled = fixture()
    compiled["model_spthy"] += "\n// stale or different candidate\n"
    with pytest.raises(ValueError, match="compiled output differs"):
        api().prepare_signature_certificate(requirement, plan, compiled)


def test_modified_codegen_metadata_is_rejected_even_when_model_bytes_are_unchanged():
    requirement, plan, compiled = fixture()
    rule = next(row for row in compiled["codegen_units"] if row.get("kind") == "rule")
    rule["name"] = "ForgedRule"
    with pytest.raises(ValueError, match="compiled output differs"):
        api().prepare_signature_certificate(requirement, plan, compiled)


def test_an_unprofiled_protocol_is_not_silently_certified_as_signed_v1():
    requirement, plan, compiled = fixture()
    requirement.pop("translation_profile")
    with pytest.raises(ValueError, match="signed-authentication-v1"):
        api().prepare_signature_certificate(requirement, plan, compiled)


def test_invalid_key_does_not_gain_authority_from_previously_compiled_output():
    requirement, plan, compiled = fixture()
    plan["steps"][1]["operations"][2]["key_ref"] = "alice_pk"
    with pytest.raises(ValueError):
        api().prepare_signature_certificate(requirement, plan, compiled)


@pytest.mark.parametrize("mutation", ["unknown-profile", "unknown-operation", "mac-relation"])
def test_standalone_render_rejects_unsupported_certificate_syntax(mutation):
    payload = api().prepare_signature_certificate(*fixture())["payload"]
    if mutation == "unknown-profile":
        payload["profile_id"] = "unproved-future-profile"
    elif mutation == "unknown-operation":
        payload["typed_requests"][1]["operation"]["kind"] = "invented_verification"
    else:
        payload["environment"]["semantic_relations"]["authentications"]["verified_auth"]["kind"] = "mac"
    with pytest.raises(ValueError, match="unsupported"):
        api().render_signature_certificate(payload)


@pytest.fixture(scope="module")
def kernel(tmp_path_factory):
    name = "sylph_tr.verification.signature_certificate_runner"
    assert util.find_spec(name) is not None, "the isolated kernel runner is missing"
    module = import_module(name)
    result = module.build_signature_kernel(tmp_path_factory.mktemp("signature-kernel") / "isolated")
    assert result["status"] == "built_fragment_kernel", result.get("diagnostic")
    return result


def check_payload(payload, kernel, path):
    path.write_text(api().render_signature_certificate(payload), encoding="utf-8", newline="\n")
    return subprocess.run([str(kernel["lean_executable"]), str(path)], cwd=ROOT / "formal",
                          env={**os.environ, "LEAN_PATH": str(kernel["build_dir"])},
                          capture_output=True, text=True, encoding="utf-8", timeout=60)


def test_real_compiler_fragments_pass_the_lean_kernel(kernel, tmp_path):
    result = api().prepare_signature_certificate(*fixture())
    checked = check_payload(result["payload"], kernel, tmp_path / "Valid.lean")
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert "sorryAx" not in checked.stdout


@pytest.mark.parametrize("mutation", ["target-key", "target-guard", "state-persistence", "schedule-body", "schedule-order", "untrusted-key", "wrong-signature-type"])
def test_kernel_rejects_corrupted_certificate_components(mutation, kernel, tmp_path):
    payload = api().prepare_signature_certificate(*fixture())["payload"]
    if mutation == "target-key":
        payload["blocks"][0]["target_instructions"][1]["expression"]["right"]["key"][1] = 99
        assert payload["blocks"][0]["source_instructions"][1]["expression"]["key"] == [0, 0]
    elif mutation == "target-guard":
        payload["blocks"][1]["target_instructions"].pop(2)
    elif mutation == "state-persistence":
        payload["states"][0]["target_header"]["persistent"] = True
    elif mutation == "schedule-body":
        payload["schedule"]["output"][0]["body"][0] += 1
    elif mutation == "schedule-order":
        payload["schedule"]["order"].reverse()
    elif mutation == "untrusted-key":
        payload["environment"]["keys"][1]["trust_source"] = "network"
    elif mutation == "wrong-signature-type":
        payload["environment"]["values"][4]["type"]["message_type"] = {"kind": "Challenge"}
    checked = check_payload(payload, kernel, tmp_path / "Rejected.lean")
    assert checked.returncode != 0, f"kernel accepted corruption: {mutation}"
    assert "error:" in checked.stdout + checked.stderr
