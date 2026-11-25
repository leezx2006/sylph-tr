"""Contract regressions for compiled properties at the attack-graph boundary.

The incomplete case list is synthetic parser input, not a claimed Tamarin
counterexample. Real proof replay belongs to the subsequent integration gate.
"""

from copy import deepcopy

import pytest

from sylph_tr.generation.attack_causality import (
    AttackCausalityError,
    backward_slice_attack_graph,
    build_attack_dependency_graph,
)
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph


@pytest.fixture
def compiled_inputs():
    goal = {
        "schema_version": "sylph-tr.signature-goal/1.0",
        "protocol_id": "PropertyBoundary",
        "signer": "Applicant",
        "verifier": "Authority",
        "inputs": [],
        "agreement_fields": [],
        "trusted_key_source": "registered",
        "key_initialization": "repeatable",
        "injective": True,
        "freshness_allowed": True,
        "before_challenge": [],
        "confirmation_required": False,
        "max_messages": 2,
        "threat_model": {"network": "active", "signing_keys": "uncompromised"},
    }
    candidate = synthesize_signature_operator_graph(goal)
    assert candidate["supported"] is True
    compiled = compile_semantic_action_plan(
        candidate["semantic_action_plan"], candidate["augmented_requirement_environment"]
    )["compiled_protocol"]
    protocol = {"rules": compiled["rule_ast"]["units"]}
    attack = {
        "lemma": "HostInjectiveAgreement",
        "verdict": "falsified",
        "rule_case_sequence": ["Step_witnessTransition001", "Step_witnessTransition002", "case_1"],
        "counterexample_formula": "",
        "interpretation_boundary": "synthetic incomplete rule cases for schema boundary testing",
    }
    return protocol, deepcopy(compiled["property_ast"]), attack


def test_compiled_formula_keeps_commit_rule_when_text_cases_omit_it(compiled_inputs):
    # Regression: reading only legacy lemma_name/action loses the Commit seed.
    protocol, properties, attack = compiled_inputs
    graph = build_attack_dependency_graph(protocol, properties, attack)
    sliced = backward_slice_attack_graph(graph)
    assert "Step_witnessTransition003" in sliced["implicated_rule_names"]
    protected = {
        row["fact_name"] for row in graph["nodes"] if row.get("property_event_protected")
    }
    assert protected == {
        "Event_HostInjectiveAgreementRunning", "Event_HostInjectiveAgreementCommit"
    }
    assert "case_1" not in sliced["implicated_rule_names"]


def test_missing_compiled_target_cannot_fall_back_to_text_cases(compiled_inputs):
    protocol, properties, attack = compiled_inputs
    properties["properties"] = [
        row for row in properties["properties"] if row["id"] != "HostInjectiveAgreement"
    ]
    with pytest.raises(AttackCausalityError):
        build_attack_dependency_graph(protocol, properties, attack)


def test_duplicate_compiled_target_is_rejected(compiled_inputs):
    protocol, properties, attack = compiled_inputs
    target = next(row for row in properties["properties"] if row["id"] == "HostInjectiveAgreement")
    properties["properties"].append(deepcopy(target))
    with pytest.raises(AttackCausalityError):
        build_attack_dependency_graph(protocol, properties, attack)


def test_malformed_compiled_action_cannot_silently_drop_property_evidence(compiled_inputs):
    protocol, properties, attack = compiled_inputs
    target = next(row for row in properties["properties"] if row["id"] == "HostInjectiveAgreement")
    target["formula_ast"] = {"kind": "action", "fact": {}, "timepoint": "#j"}
    with pytest.raises(AttackCausalityError):
        build_attack_dependency_graph(protocol, properties, attack)


def test_compiled_target_with_conflicting_legacy_alias_is_rejected(compiled_inputs):
    protocol, properties, attack = compiled_inputs
    target = next(row for row in properties["properties"] if row["id"] == "HostInjectiveAgreement")
    target["lemma_name"] = "SomeOtherGoal"
    with pytest.raises(AttackCausalityError):
        build_attack_dependency_graph(protocol, properties, attack)


def test_id_only_properties_do_not_downgrade_to_legacy_event_metadata(compiled_inputs):
    protocol, properties, attack = compiled_inputs
    properties.pop("source")
    for row in properties["properties"]:
        row.pop("formula_ast")
    with pytest.raises(AttackCausalityError):
        build_attack_dependency_graph(protocol, properties, attack)
