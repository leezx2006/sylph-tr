"""Rule-case mapping is declaration based, never a guessed source step name.

All proof labels below are synthetic diagnostics; no theorem is proved here.
"""
from copy import deepcopy

import pytest

from sylph_tr.benchmark.semantic_action_pipeline import _repair_scope
from sylph_tr.generation.attack_causality import build_attack_dependency_graph
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from unit.test_semantic_action_plan import base_environment, base_plan


def _compiled(*, literal_case_rule=False):
    plan = base_plan()
    if literal_case_rule:
        # Both Step_AliceResponse and the literal Step_AliceResponse_case_1
        # now exist, with distinct source steps. Exact declaration must win.
        plan["steps"][0]["step_id"] = "AliceResponse_case_1"
    return compile_semantic_action_plan(plan, base_environment())


def _trace(raw_name):
    return {"lemma": "InjectiveAgreement", "verdict": "falsified",
            "rule_case_sequence": [raw_name]}


def _proof(raw_name):
    return {"lemma": "InjectiveAgreement", "status": "falsified",
            "attack_trace": _trace(raw_name)}


def _attack_mapping(scope):
    return [row["step_id"] for row in scope["evidence"]
            if row["source"].startswith("tamarin.attack_trace:")]


@pytest.mark.parametrize("literal,raw_name,want_rule,want_step", [
    (False, "Step_AliceResponse", "Step_AliceResponse", "AliceResponse"),
    (False, "Step_AliceResponse_case_1", "Step_AliceResponse", "AliceResponse"),
    (True, "Step_AliceResponse_case_1", "Step_AliceResponse_case_1", "AliceResponse_case_1"),
    (True, "Step_AliceResponse_case_1_case_2", "Step_AliceResponse_case_1", "AliceResponse_case_1"),
    (False, "Step_Unknown_case_1", None, None),
    (False, "Step_AliceResponse_case_bad", None, None),
    (False, "AliceResponse", None, None),
    (False, "Step_AliceResponse_case_1_case_2", None, None),
])
def test_graph_and_repair_agree_on_declared_rule_case(literal, raw_name, want_rule, want_step):
    projection = _compiled(literal_case_rule=literal)
    compiled = projection["compiled_protocol"]
    graph = build_attack_dependency_graph(
        {"rules": compiled["rule_ast"]["units"]}, compiled["property_ast"], _trace(raw_name),
    )
    matched = [row["rule_name"] for row in graph["nodes"]
               if row["kind"] == "rule" and row["in_tamarin_rule_cases"]]
    assert matched == ([] if want_rule is None else [want_rule])
    assert graph["tamarin_raw_rule_case_sequence"] == [raw_name]
    scope = _repair_scope(status="proof_rejected", projection=projection, proofs=[_proof(raw_name)])
    assert _attack_mapping(scope) == ([] if want_step is None else [want_step])
    # The independent property-obligation sink remains available even when a
    # textual case is unknown; an unknown case never authorizes a new step.
    expected = [want_step] if want_step is not None else []
    assert scope["candidate_step_ids"] == [*expected, "BobAccept"]
    assert scope["selected_step_id"] == "BobAccept"


@pytest.mark.parametrize("source", ["static", "seal"])
@pytest.mark.parametrize("literal,raw_name,want", [
    (False, "Step_AliceResponse", ["AliceResponse"]),
    (False, "Step_AliceResponse_case_1", ["AliceResponse"]),
    (True, "Step_AliceResponse_case_1", ["AliceResponse_case_1"]),
    (True, "Step_AliceResponse_case_1_case_2", ["AliceResponse_case_1"]),
    (False, "Step_Unknown_case_1", []),
])
def test_static_and_rule_seal_use_the_same_declared_mapping(source, literal, raw_name, want):
    projection = _compiled(literal_case_rule=literal)
    details = ({"static_check": {"diagnostic": f"Rule {raw_name} has an unbound variable"}}
               if source == "static" else
               {"rule_seal_report": {"first_rejection": {"rule_name": raw_name}}})
    scope = _repair_scope(status="static_rejected" if source == "static" else "rule_seal_rejected",
                          projection=projection, **details)
    assert scope["candidate_step_ids"] == want
    assert scope["repair_allowed"] is bool(want)


def test_missing_compiler_rule_map_cannot_be_replaced_by_step_prefix_guess():
    projection = _compiled()
    projection["compiled_protocol"].pop("tamarin_plan")
    scope = _repair_scope(status="rule_seal_rejected", projection=projection,
                          rule_seal_report={"first_rejection": {"rule_name": "Step_AliceResponse"}})
    assert scope["candidate_step_ids"] == []
    assert scope["repair_allowed"] is False


@pytest.mark.parametrize("source", ["attack", "static", "seal"])
def test_mapping_uses_compiler_transition_id_not_rule_spelling(source):
    # A minimal declared compiler map with a non-Step backend name proves that
    # the source step comes from transition_id, not prefix stripping.
    projection = {"typed_action_ir": {"transitions": [{"step_id": "SourceStep", "operations": []}],
                                      "security_goals": []},
                  "compiled_protocol": {"tamarin_plan": {"rules": [
                      {"name": "CompilerOwnedRule", "transition_id": "SourceStep"}]}}}
    raw_name = "CompilerOwnedRule_case_1"
    before = deepcopy(projection)
    details = ({"proofs": [_proof(raw_name)]} if source == "attack" else
               {"static_check": {"diagnostic": f"Rule {raw_name} rejected"}} if source == "static" else
               {"rule_seal_report": {"first_rejection": {"rule_name": raw_name}}})
    scope = _repair_scope(status="proof_rejected", projection=projection, **details)
    assert scope["candidate_step_ids"] == ["SourceStep"]
    assert scope["selected_step_id"] == "SourceStep"
    assert projection == before
