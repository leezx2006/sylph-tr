"""The generated Tamarin surface must agree with compiler codegen evidence."""
from copy import deepcopy

import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.tamarin_surface_parser import (
    TamarinSurfaceError,
    crosscheck_codegen_surface,
    parse_tamarin_surface,
)
from unit.test_verified_state_provenance import verified_state_fixture


def compiled_signature():
    environment, plan = verified_state_fixture()
    return compile_semantic_action_plan(plan, environment)["compiled_protocol"]


def test_generated_signature_surface_is_parsed_with_exact_fact_spans():
    compiled = compiled_signature()
    model = compiled["model_spthy"]
    parsed = parse_tamarin_surface(model)
    assert [rule["name"] for rule in parsed["rules"]] == [
        "SetupLtk_alice_sk",
        "Step_BobChallenge",
        "Step_AliceResponse",
        "Step_BobVerify",
        "Step_BobCommitLater",
    ]
    alice = parsed["rules"][2]
    assert alice["let_bindings"] == [
        {"name": "auth_transcript", "term": "<'alice_id','bob_id',challenge>"},
        {"name": "alice_signature", "term": "sign(auth_transcript,ltk_alice_sk)"},
    ]
    assert alice["premises"][1]["name"] == "In"
    assert alice["premises"][1]["arguments"] == ["challenge"]
    assert alice["conclusions"][0]["name"] == "Out"
    assert alice["conclusions"][0]["arguments"] == ["alice_signature"]
    span = alice["conclusions"][0]["source_span"]
    assert model[span["start_offset"]:span["end_offset"]] == "Out(alice_signature)"


def test_surface_crosscheck_rejects_model_text_codegen_divergence():
    compiled = deepcopy(compiled_signature())
    compiled["model_spthy"] = compiled["model_spthy"].replace(
        "[ Out(alice_signature) ]", "[ Out(challenge) ]", 1
    )
    with pytest.raises(
        TamarinSurfaceError, match=r"Step_AliceResponse\.conclusions\[0\]"
    ):
        crosscheck_codegen_surface(compiled)


def test_surface_scope_audit_records_premise_and_let_sources():
    report = crosscheck_codegen_surface(compiled_signature())
    assert report["variable_source_audit_passed"] is True
    alice = next(rule for rule in report["variable_source_audit"]
                 if rule["name"] == "Step_AliceResponse")
    assert alice["premise_bound_variables"] == ["challenge", "ltk_alice_sk"]
    assert alice["let_bindings"] == [
        {"name": "auth_transcript", "dependencies": ["challenge"]},
        {
            "name": "alice_signature",
            "dependencies": ["auth_transcript", "ltk_alice_sk"],
        },
    ]
    assert alice["action_uses"] == [
        "alice_signature", "auth_transcript", "challenge"
    ]
    assert alice["conclusion_uses"] == ["alice_signature"]


def test_surface_scope_audit_rejects_jointly_generated_unbound_variable():
    compiled = deepcopy(compiled_signature())
    compiled["model_spthy"] = compiled["model_spthy"].replace(
        "[ Out(alice_signature) ]", "[ Out(unbound_sid) ]", 1
    )
    rule = next(unit for unit in compiled["codegen_units"]
                if unit.get("name") == "Step_AliceResponse")
    rule["conclusions"][0]["arguments"] = ["unbound_sid"]
    with pytest.raises(
        TamarinSurfaceError,
        match=r"Step_AliceResponse\.conclusions\[0\].*unbound_sid",
    ):
        crosscheck_codegen_surface(compiled)


def test_surface_parser_rejects_unbalanced_rule_fact_list():
    compiled = compiled_signature()
    malformed = compiled["model_spthy"].replace(
        "[ Out(alice_signature) ]", "[ Out(alice_signature )", 1
    )
    with pytest.raises(TamarinSurfaceError, match="unbalanced"):
        parse_tamarin_surface(malformed)


def test_complete_rule_surface_requires_theory_terminator():
    model = compiled_signature()['model_spthy']
    with pytest.raises(TamarinSurfaceError, match='terminal end'):
        parse_tamarin_surface(model.rsplit('end', 1)[0])
    assert parse_tamarin_surface(model + ' \t\r\n')['rules']
