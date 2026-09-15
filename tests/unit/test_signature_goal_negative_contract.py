from copy import deepcopy

import pytest

from unit.test_signature_goal_search import signature_goal
from sylph_tr.generation.signature_goal_search import signature_goal_contract, validate_signature_goal
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.benchmark.signature_operator_fidelity import review_signature_goal_fidelity
from sylph_tr.hashing import canonical_sha256


def explicit_goal():
    goal = signature_goal()
    goal.update(schema_version="sylph-tr.signature-goal/3.0", signing_key_available=True,
                commit_order="after_verification", anonymity_required=False,
                unavailable_verifier_fields=[])
    return goal


@pytest.mark.parametrize("change,code,decision", [
    ({"commit_order": "before_verification"}, "signature_goal.commit_before_verification", "unsatisfiable_in_grammar"),
    ({"freshness_allowed": False}, "signature_goal.unsatisfiable", "unsatisfiable_in_grammar"),
    ({"unavailable_verifier_fields": ["scope"]}, "signature_goal.verifier_input_unavailable", "unsatisfiable_in_grammar"),
    ({"signing_key_available": False}, "signature_goal.signing_key_unavailable", "unsatisfiable_in_grammar"),
    ({"anonymity_required": True}, "signature_goal.anonymity_unsupported", "unsupported"),
])
def test_explicit_negative_requirements_are_preserved_and_rejected(change, code, decision):
    goal = explicit_goal()
    goal.update(change)
    original = deepcopy(goal)
    assert validate_signature_goal(goal) == original
    result = synthesize_signature_operator_graph(goal)
    assert goal == original
    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == code
    assert result["decision"] == decision
    assert result["goal_search"]["goal_sha256"] == canonical_sha256(goal)
    assert result["proof_authority"] == "none"
    assert "semantic_action_plan" not in result
    assert "augmented_requirement_environment" not in result


def test_positive_explicit_goal_has_same_frozen_security_targets_as_legacy():
    goal = explicit_goal()
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is True, result.get("diagnostics")
    assert result["signature_goal"] == goal
    legacy = synthesize_signature_operator_graph(signature_goal())
    assert result["augmented_requirement_environment"]["security_goals"] == legacy["augmented_requirement_environment"]["security_goals"]
    review = review_signature_goal_fidelity(signature_goal=goal, operator_composition=result, evaluator="test")
    assert review["passed"] is True, review["violations"]


@pytest.mark.parametrize("field,value", [("commit_order", None), ("commit_order", "anything"),
    ("anonymity_required", "false"), ("unavailable_verifier_fields", ["unknown"]),
    ("unavailable_verifier_fields", ["scope", "scope"])])
def test_malformed_negative_constraints_never_default_to_permissive_values(field, value):
    goal = explicit_goal()
    if value is None:
        del goal[field]
    else:
        goal[field] = value
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "signature_goal.invalid"


def test_model_schema_requires_negative_constraints_not_protocol_instructions():
    schema = signature_goal_contract("NegativeContract")
    assert schema["properties"]["schema_version"]["const"] == "sylph-tr.signature-goal/3.0"
    assert {"commit_order", "anonymity_required", "unavailable_verifier_fields"} <= set(schema["required"])
    assert not {"messages", "transcripts", "states", "actions"} & set(schema["properties"])


@pytest.mark.parametrize("change", [{"commit_order": "before_verification"},
    {"anonymity_required": True}, {"unavailable_verifier_fields": ["scope"]}])
def test_independent_reviewer_cannot_certify_candidate_with_relabelled_negative_goal(change):
    goal = explicit_goal()
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is True
    goal.update(change)
    result["signature_goal"] = deepcopy(goal)
    result["goal_search"]["goal_sha256"] = canonical_sha256(goal)
    result["composition_sha256"] = canonical_sha256({k:v for k,v in result.items() if k != "composition_sha256"})
    review = review_signature_goal_fidelity(signature_goal=goal, operator_composition=result, evaluator="test")
    assert review["passed"] is False
