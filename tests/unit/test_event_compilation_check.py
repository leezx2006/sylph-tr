"""Compiler faults must not silently weaken a source-bound agreement goal."""
from copy import deepcopy
import json
from unittest.mock import patch
import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.generation.tamarin_ast import render_tamarin_unit
from unit.test_event_argument_correspondence import field_agreement_fixture


def check(env, plan, compiled):
    from sylph_tr.verification.event_compilation import check_event_compilation
    return check_event_compilation(validate_requirement_environment(env), plan, compiled)


def rerender(compiled):
    """Mutated units are reflected in real bytes, not just stale metadata."""
    model = compiled["model_spthy"]
    prefix = model[:model.index("\nrule ")]
    compiled["model_spthy"] = prefix.rstrip() + "\n\n" + "\n\n".join(render_tamarin_unit(u) for u in compiled["codegen_units"]) + "\n\nend\n"


def fixture(injective=False):
    env, plan = field_agreement_fixture()
    if injective:
        env["security_goals"][-1]["kind"] = "injective_agreement"
    return env, plan, compile_semantic_action_plan(plan, env)["compiled_protocol"]


@pytest.mark.parametrize("injective", [False, True])
def test_independent_check_accepts_actual_compiler_output(injective):
    env, plan, compiled = fixture(injective)
    rerender(compiled)
    report = check(env, plan, compiled)
    assert report["passed"] is True
    assert report["checked_goals"] == ["DeliveredFieldsAgreement"]
    assert report["refinement_proved"] is False


@pytest.mark.parametrize("fault", ["binder_collapse", "weak_formula", "runtime_argument", "duplicate_lemma", "model_only", "wrong_kind"])
def test_semantic_or_artifact_fault_cannot_pass(fault):
    env, plan, compiled = fixture()
    goal = compiled["property_ast"]["properties"][-1]
    lemma = next(u for u in compiled["codegen_units"] if u.get("name") == "DeliveredFieldsAgreement")
    if fault == "binder_collapse":
        for event in goal["events"]:
            event["arguments"][1]["name"] = event["arguments"][0]["name"]
    elif fault == "weak_formula":
        goal["formula_ast"]["body"]["right"]["body"]["operands"][0]["fact"]["arguments"] = ["unrelated0", "unrelated1"]
        goal["formula_ast"]["body"]["right"]["variables"].extend([{"name": "unrelated0", "sort": "message"}, {"name": "unrelated1", "sort": "message"}])
        lemma["formula"] = deepcopy(goal["formula_ast"])
    elif fault == "runtime_argument":
        for rule in compiled["codegen_units"]:
            for action in rule.get("actions", []):
                if action["name"] == "Event_FieldsDelivered": action["arguments"][1] = "recovered_identity"
    elif fault == "duplicate_lemma": compiled["codegen_units"].append(deepcopy(lemma))
    elif fault == "wrong_kind": goal["kind"] = "weak_agreement"
    if fault == "model_only": compiled["model_spthy"] = compiled["model_spthy"].replace("Event_FieldsDelivered(recovered_identity, recovered_na)", "Event_FieldsDelivered(recovered_identity, recovered_identity)")
    else: rerender(compiled)
    report = check(env, plan, compiled)
    assert report["passed"] is False
    assert report["violations"]
    expected_code = {"binder_collapse": "binding", "weak_formula": "formula", "runtime_argument": "emission", "duplicate_lemma": "unit_multiplicity", "model_only": "model_render", "wrong_kind": "goal_kind"}[fault]
    assert "event_compilation." + expected_code in {v["code"] for v in report["violations"]}


def test_canonical_pipeline_rejects_compiler_fault_before_tamarin(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    env, plan, _ = fixture()
    actual_compile = compile_semantic_action_plan
    def broken(*args, **kwargs):
        result = actual_compile(*args, **kwargs)
        result["compiled_protocol"]["property_ast"]["properties"][-1]["events"][0]["arguments"][0]["name"] = "wrong_binder"
        return result
    with patch("sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan", side_effect=broken):
        result = run_semantic_action_pipeline(run_id="fault", requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin="nonexistent-not-to-be-run", artifact_dir=tmp_path))
    assert result["status"] == "compilation_evidence_rejected"
    assert result["accepted"] is False
    assert result["event_compilation_check"]["passed"] is False
    from sylph_tr.hashing import canonical_sha256
    evidence = json.loads((tmp_path / "fault" / "event-compilation-input.json").read_text(encoding="utf-8"))
    assert canonical_sha256(evidence["compiled_protocol"]) == result["event_compilation_check"]["compiled_evidence_sha256"]
    assert evidence["requirement_environment"] == dict(validate_requirement_environment(env).normalized)
    assert evidence["semantic_action_plan"] == plan


def test_compiler_supplied_model_hash_must_match_actual_bytes():
    env, plan, compiled = fixture()
    compiled["model_sha256"] = "0" * 64
    report = check(env, plan, compiled)
    assert report["passed"] is False
    assert "event_compilation.model_hash" in {v["code"] for v in report["violations"]}


@pytest.mark.parametrize("fault", ["sign_plaintext", "decrypt_key", "projection", "pair_order",
    "missing_verify_guard", "missing_decrypt_guard", "key_owner", "missing_equality_restriction"])
def test_actual_crypto_computation_cannot_differ_from_frozen_plan(fault):
    from sylph_tr.hashing import text_sha256
    env, plan, compiled = fixture()
    sender = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_PushNotification")
    receiver = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_AcceptNotification")
    binding_faults = {
        "sign_plaintext": (sender, "signature", "sign(plaintext, ltk_ltkA)"),
        "decrypt_key": (receiver, "recovered_pair", "adec(ciphertext, ltk_ltkA)"),
        "projection": (receiver, "recovered_na", "fst(recovered_pair)"),
        "pair_order": (sender, "plaintext", "<~na, 'A'>"),
    }
    if fault in binding_faults:
        rule, name, term = binding_faults[fault]
        next(b for b in rule["let_bindings"] if b["name"] == name)["term"] = term
    elif fault.startswith("missing_") and fault.endswith("guard"):
        first = "verified" if fault == "missing_verify_guard" else "ciphertext"
        receiver["actions"] = [a for a in receiver["actions"] if not (a["name"] == "Eq" and a["arguments"][0] == first)]
    elif fault == "key_owner":
        next(p for p in receiver["premises"] if p["name"] == "Ltk_ltkB")["arguments"][0] = "'A'"
    else:
        compiled["codegen_units"] = [u for u in compiled["codegen_units"] if u.get("name") != "Equality"]
    rerender(compiled)
    compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
    report = check(env, plan, compiled)
    assert not report["passed"], fault
    expected = "crypto_binding" if fault in binding_faults else "key_source" if fault == "key_owner" else "equality_restriction" if fault == "missing_equality_restriction" else "crypto_guard"
    assert "event_compilation." + expected in {v["code"] for v in report["violations"]}


def test_encryption_without_explicit_event_mapping_still_checks_compiler(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    from unit.test_semantic_asymmetric_encryption import encrypted_signature_fixture
    from sylph_tr.hashing import text_sha256
    env, plan = encrypted_signature_fixture()
    def broken(*args, **kwargs):
        result = compile_semantic_action_plan(*args, **kwargs)
        compiled = result["compiled_protocol"]
        rule = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_AliceResponse")
        next(b for b in rule["let_bindings"] if b["name"] == "encrypted")["term"] = "alice_signature"
        rerender(compiled)
        compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
        return result
    with patch("sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan", side_effect=broken):
        result = run_semantic_action_pipeline(run_id="encryption-fault", requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin="nonexistent-not-to-be-run", artifact_dir=tmp_path))
    assert result["status"] == "compilation_evidence_rejected"
    assert not result["accepted"]
    assert "event_compilation.crypto_binding" in {v["code"] for v in result["event_compilation_check"]["violations"]}


@pytest.mark.parametrize("leak", [False, True])
def test_decryption_guard_is_enforced_without_signature_or_pair_projection(leak):
    from unit.test_semantic_asymmetric_encryption import encrypted_secret_fixture
    env, plan = encrypted_secret_fixture(leak)
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    restrictions = [u for u in compiled["codegen_units"] if u.get("name") == "Equality"]
    assert len(restrictions) == 1, "Eq is just an event unless the backend enforces its restriction"
    assert restrictions[0]["formula"]["body"]["right"] == {"kind": "equality", "left": "x", "right": "y", "operator": "="}
    assert check(env, plan, compiled)["passed"] is True
