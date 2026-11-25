"""The Goal path must carry an explicit state witness consumed by lowering."""

from copy import deepcopy

import pytest

from unit.test_signature_goal_negative_contract import explicit_goal
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.benchmark.signature_operator_fidelity import review_signature_goal_fidelity
from sylph_tr.hashing import canonical_sha256


@pytest.mark.parametrize("policy", ["eager_closure", "interleaved"])
def test_goal_lowering_has_no_state_operations_outside_the_searched_schedule(policy):
    result = synthesize_signature_operator_graph(explicit_goal(), synthesis_constraints={"derivation_policy": policy})
    assert result["supported"] is True
    schedule = result["goal_search"].get("state_plan")
    assert schedule is not None, "state operations are still implicit lowering effects"
    expected = [(block["role"], action["operator"], action["state_id"])
                for block in schedule["blocks"] for action in block["actions"] if action["kind"] == "state"]
    actual = [(step["role"], op["kind"], op["state_id"]) for step in result["semantic_action_plan"]["steps"]
              for op in step["operations"] if op["kind"] in {"create_state", "consume_state"}]
    assert expected and expected == actual
    assert schedule["frontier"]["state_frontier"]["consumed_states"]
    assert schedule["frontier"]["state_frontier"]["active_states"] == {}
    assert any(source["source"] == "loaded_from_state" for role in schedule["frontier"]["value_sources"].values()
               for source in role.values())


def test_nonfresh_goal_does_not_gain_a_fabricated_fresh_session_for_state_search():
    goal = explicit_goal()
    goal.update(inputs=[], agreement_fields=[], injective=False, freshness_allowed=False, max_messages=1)
    result = synthesize_signature_operator_graph(goal)
    assert result["supported"] is True
    assert result["goal_search"].get("state_plan") is not None
    assert all(op["kind"] != "fresh_value" for step in result["semantic_action_plan"]["steps"] for op in step["operations"])
    assert result["signature_goal"] == goal


def test_state_search_enumerates_an_alternative_carry_without_changing_message_actions():
    from sylph_tr.generation.rule_state_search import search_rule_state_schedule
    from sylph_tr.generation.signature_goal_search import _lower_knowledge_witness
    from sylph_tr.benchmark.signature_state_review import review_signature_state_schedule
    goal = explicit_goal()
    goal["inputs"].append({"value_id": "unusedPayload", "kind": "payload", "source": "initial", "source_role": goal["verifier"]})
    result = synthesize_signature_operator_graph(goal)
    first = result["goal_search"]["state_plan"]
    environment, witness = result["goal_requirement_environment"], result["goal_search"]["knowledge_plan"]
    alternate = search_rule_state_schedule(environment, witness, state_policy="linear",
                                          excluded_plan_sha256=[first["plan_sha256"]])
    assert alternate["found"] is True
    assert alternate["stored_field_count"] > first["stored_field_count"]
    lowered = _lower_knowledge_witness(environment, witness, state_plan=alternate)
    review = review_signature_state_schedule(goal, lowered["augmented_requirement_environment"],
        lowered["semantic_action_plan"], witness, alternate)
    assert review["ir_state_operations_match"] is True


def test_state_schedule_scope_includes_local_role_changes_not_only_sends():
    result = synthesize_signature_operator_graph(explicit_goal(), synthesis_constraints={"public_key_mode": "derived_pinned"})
    blocks = result["goal_search"]["state_plan"]["blocks"]
    boundary = next(b for b in blocks if b["scope_exit_values"] and not any(a["kind"] == "send" for a in b["actions"]))
    assert "HostSignaturePublicKey" in boundary["scope_exit_values"]
    stored = next(a["state_id"] for a in boundary["actions"] if a.get("operator") == "create_state")
    assert any(a.get("operator") == "consume_state" and a.get("state_id") == stored for b in blocks for a in b["actions"])
    memory = result["goal_search"]["state_plan"]["frontier"]["state_frontier"]
    assert memory["scope"] == "single_allocation_slots_with_explicit_rule_scope_loss"


@pytest.mark.parametrize("fault", ["missing_schedule", "missing_consume", "wrong_owner", "forged_final_state",
                                  "missing_scope_exit", "forged_source"])
def test_fidelity_rejects_state_schedule_forgery_even_when_ir_is_unchanged(fault):
    goal = explicit_goal()
    result = synthesize_signature_operator_graph(goal)
    assert result["goal_search"].get("state_plan") is not None
    assert review_signature_goal_fidelity(signature_goal=goal, operator_composition=result, evaluator='test')['passed']
    result = deepcopy(result)
    if fault == "missing_schedule": del result["goal_search"]["state_plan"]
    elif fault == "forged_final_state": result["goal_search"]["state_plan"]["frontier"]["state_frontier"]["consumed_states"] = []
    elif fault == "missing_scope_exit":
        block = next(b for b in result["goal_search"]["state_plan"]["blocks"] if b["scope_exit_values"])
        block["scope_exit_values"] = []
    elif fault == "forged_source":
        sources = result["goal_search"]["state_plan"]["frontier"]["value_sources"]
        source = next(s for role in sources.values() for s in role.values() if s["source"] == "loaded_from_state")
        source["source"] = "initial_knowledge"
    else:
        for block in result["goal_search"]["state_plan"]["blocks"]:
            for action in list(block["actions"]):
                if action.get("operator") == "consume_state":
                    if fault == "missing_consume": block["actions"].remove(action)
                    else: action["role"] = goal["signer"] if block["role"] == goal["verifier"] else goal["verifier"]
                    break
            else: continue
            break
    if "state_plan" in result["goal_search"]:
        schedule = result["goal_search"]["state_plan"]
        schedule["plan_sha256"] = canonical_sha256({k:v for k,v in schedule.items()
            if k not in {"found", "plan_sha256", "expanded_nodes", "generated_nodes", "budget_report"}})
    result["composition_sha256"] = canonical_sha256({k:v for k,v in result.items() if k != "composition_sha256"})
    review = review_signature_goal_fidelity(signature_goal=goal, operator_composition=result, evaluator="test")
    assert review["passed"] is False
    assert not any('hash mismatch' in violation['message'] for violation in review['violations'])
