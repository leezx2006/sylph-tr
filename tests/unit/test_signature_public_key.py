from copy import deepcopy

import pytest

from unit.test_semantic_action_plan import base_environment, base_plan, error_code
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from unit.test_signature_goal_search import signature_goal
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.benchmark.signature_operator_fidelity import review_signature_goal_fidelity


def derived_key_search():
    result = synthesize_signature_operator_graph(signature_goal(), synthesis_constraints={
        "public_key_mode": "derived_pinned", "transcript_construction_order": ["staged"], "derivation_policy": "interleaved",
    })
    assert result["supported"] is True, result.get("diagnostics")
    return result


def test_search_derives_and_transfers_public_key_as_real_verification_dependency():
    result = derived_key_search()
    witness = result["goal_search"]["knowledge_plan"]
    derivation = next(row for row in witness["actions"] if row.get("operator") == "derive_public_key")
    ref = derivation["produces"][0]
    assert derivation["role"] == "Applicant"
    environment = result["augmented_requirement_environment"]
    assert all(ref not in role["initial_values"] for role in environment["roles"])
    assert next(row for row in environment["values"] if row["id"] == ref)["public"] is False
    assert any(row["receiver"] == "Authority" and ref in row["fields"] for row in witness["messages"])
    verify = next(row for row in witness["actions"] if row.get("operator") == "verify_signature")
    assert ref in verify["requires"]
    operations = [op for step in result["semantic_action_plan"]["steps"] for op in step["operations"]]
    assert next(op for op in operations if op["kind"] == "verify_registered_signature")["public_key_ref"] == ref
    baseline = synthesize_signature_operator_graph(signature_goal())
    assert result["augmented_requirement_environment"]["security_goals"] == baseline["augmented_requirement_environment"]["security_goals"]
    assert result["goal_search"]["public_key_mode"] == "derived_pinned"


def test_independent_review_requires_derived_key_pin_not_just_key_transport():
    result = derived_key_search()
    report = review_signature_goal_fidelity(signature_goal=signature_goal(), operator_composition=result, evaluator="test-reviewer")
    assert report["passed"] is True, report["violations"]
    for step in result["semantic_action_plan"]["steps"]:
        for op in step["operations"]:
            if op["kind"] == "verify_registered_signature":
                del op["public_key_ref"]
    from sylph_tr.hashing import canonical_sha256
    result["composition_sha256"] = canonical_sha256({k:v for k,v in result.items() if k != "composition_sha256"})
    report = review_signature_goal_fidelity(signature_goal=signature_goal(), operator_composition=result, evaluator="test-reviewer")
    assert report["passed"] is False


def public_key_fixture():
    environment, plan = base_environment(), base_plan()
    environment["values"].append({"id": "advertised_pk", "type": {"kind": "VerificationKey", "owner": "Alice"}, "creator": None, "public": False})
    environment["messages"][1]["fields"].append("advertised_pk")
    plan["steps"][1]["operations"].insert(1, {"kind": "derive_public_key", "key_ref": "alice_sk", "output_ref": "advertised_pk"})
    plan["steps"][2]["operations"][3]["public_key_ref"] = "advertised_pk"
    return environment, plan


def test_public_key_derivation_is_a_private_key_dependent_term_not_registry_read():
    environment, plan = public_key_fixture()
    derivation = plan["steps"][1]["operations"].pop(1)
    environment["states"].append({"id": "KeyContinuation", "owner": "Alice", "access_roles": ["Alice"],
                                  "persistent": False, "initial": False, "fields": ["advertised_pk"]})
    plan["steps"][1]["operations"].insert(0, {"kind": "consume_state", "state_id": "KeyContinuation"})
    plan["steps"].insert(0, {"step_id": "AliceDerive", "role": "Alice", "operations": [derivation, {"kind": "create_state", "state_id": "KeyContinuation"}]})
    projection = compile_semantic_action_plan(plan, environment)
    response = next(row for row in projection["protocol_dsl"]["transitions"] if row["id"] == "AliceDerive")
    assert "alice_sk" in response["requires_knowledge"]
    assert next(row for row in response["let_bindings"] if row["name"] == "advertised_pk") == {
        "name": "advertised_pk", "term": {"kind": "public_key", "key_id": "alice_sk"}, "result_type": "public_key",
    }
    assert projection["compiled_protocol"]["local_derivability"]["passed"] is True


def test_advertised_key_is_used_for_verify_and_pinned_to_trusted_registry():
    environment, plan = public_key_fixture()
    projection = compile_semantic_action_plan(plan, environment)
    accept = next(row for row in projection["protocol_dsl"]["transitions"] if row["id"] == "BobAccept")
    verification = next(row for row in accept["let_bindings"] if row["name"] == "verified_auth")
    assert verification["term"]["key"] == {"kind": "variable", "name": "advertised_pk", "type": "public_key"}
    registry = next(row for row in accept["let_bindings"] if row["term"] == {"kind": "public_key", "key_id": "alice_sk"})
    assert {"name": "Eq", "arguments": [
        {"kind": "variable", "name": "advertised_pk", "type": "public_key"},
        {"kind": "variable", "name": registry["name"], "type": "public_key"},
    ]} in accept["emitted_actions"]
    assert "alice_sk" not in accept["requires_knowledge"]


@pytest.mark.parametrize("fault,code", [
    ("wrong_owner", "capability.private_key_owner"),
    ("public_input_key", "capability.private_key_owner"),
    ("wrong_output_owner", "type.mismatch"),
    ("wrong_output_type", "type.mismatch"),
    ("network_trust", "trust.network_key"),
    ("missing_key_message", "requirement.message_field_missing"),
    ("missing_derivation", "scope.unbound_value"),
])
def test_public_key_operations_fail_closed(fault, code):
    environment, plan = public_key_fixture()
    if fault == "wrong_owner":
        plan["steps"][0]["operations"].insert(0, deepcopy(plan["steps"][1]["operations"][1]))
    elif fault == "public_input_key":
        plan["steps"][1]["operations"][1]["key_ref"] = "alice_pk"
    elif fault == "wrong_output_owner":
        environment["values"][-1]["type"]["owner"] = "Bob"
    elif fault == "wrong_output_type":
        environment["values"][-1]["type"] = {"kind": "Payload"}
    elif fault == "network_trust":
        environment["keys"][1]["trust_source"] = "network"
    elif fault == "missing_key_message":
        environment["messages"][1]["fields"].remove("advertised_pk")
    else:
        plan["steps"][1]["operations"].pop(1)
    assert error_code(environment, plan) == code
