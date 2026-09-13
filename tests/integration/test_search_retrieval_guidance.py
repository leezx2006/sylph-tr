"""Retrieval is an ordering hint, never a capability or proof authority."""

from copy import deepcopy
import subprocess

import pytest

from sylph_tr.generation.knowledge_transfer_search import KnowledgeDerivation, search_knowledge_transfers
from sylph_tr.generation.semantic_action_plan import SemanticActionError
from sylph_tr.generation.signature_goal_search import synthesize_signature_goal
from sylph_tr.generation.signature_operator_search import (
    _PlannableAction, _best_first_operator_schedule, synthesize_signature_operator_graph,
)
from unit.test_signature_goal_search import signature_goal
from unit.test_signature_operator_search import _renamed_signature_environment


@pytest.fixture(autouse=True)
def no_external_process(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("pure search regression must not launch model/prover processes")
    monkeypatch.setattr(subprocess, "Popen", forbidden)


def action(name, operator, *, role="Alice", requires=(), produces=()):
    return _PlannableAction(name, role, operator, {}, tuple(requires), tuple(produces))


def test_same_cost_operator_guidance_changes_order_without_removing_dependencies():
    actions = [action("a_construct", "construct_transcript", produces=("transcript",)),
               action("z_fresh", "fresh", produces=("nonce",)),
               action("b_sign", "sign", requires=("transcript", "nonce"))]
    default, _ = _best_first_operator_schedule(actions, initial_tokens=[])
    guided, audit = _best_first_operator_schedule(actions, initial_tokens=[], operator_priority=["fresh", "sign"])
    assert [row.action_id for row in default] == ["a_construct", "z_fresh", "b_sign"]
    assert [row.action_id for row in guided] == ["z_fresh", "a_construct", "b_sign"]
    assert audit["role_switches"] == 0
    assert audit["retrieval_guidance"]["operator_priority"] == ["fresh", "sign"]
    assert audit["retrieval_guidance"]["proof_authority"] == "none"


def test_operator_guidance_never_overrides_existing_role_switch_cost():
    actions = [action("0_start", "fresh", produces=("ready",)),
               action("a_local", "construct_transcript", requires=("ready",)),
               action("z_peer", "sign", role="Bob", requires=("ready",))]
    guided, audit = _best_first_operator_schedule(actions, initial_tokens=[], operator_priority=["sign"])
    assert [row.action_id for row in guided] == ["0_start", "a_local", "z_peer"]
    assert audit["role_switches"] == 1


def test_operator_priority_cannot_make_unavailable_inputs_enabled():
    with pytest.raises(SemanticActionError, match="no complete atomic schedule"):
        _best_first_operator_schedule([action("sign", "sign", requires=("missing",))],
                                      initial_tokens=[], operator_priority=["sign"])


def test_knowledge_guidance_only_reorders_equal_cost_histories():
    arguments = dict(initial_knowledge={"Alice": {"seed"}},
        derivations=[KnowledgeDerivation("a_construct", "Alice", ("seed",), ("transcript",), "construct_transcript"),
                     KnowledgeDerivation("z_fresh", "Alice", ("seed",), ("nonce",), "fresh")],
        required_knowledge={"Alice": {"transcript", "nonce"}}, transferable_values=set(),
        max_messages=0, max_nodes=16, derivation_policy="interleaved")
    default = search_knowledge_transfers(**arguments)
    guided = search_knowledge_transfers(**arguments, operator_priority=["fresh"])
    assert [row["derivation_id"] for row in default["actions"]] == ["a_construct", "z_fresh"]
    assert [row["derivation_id"] for row in guided["actions"]] == ["z_fresh", "a_construct"]
    assert guided["final_knowledge"] == default["final_knowledge"]
    assert guided["cost"] == default["cost"] == {"messages": 0, "fields": 0}
    assert guided["retrieval_guidance"]["max_nodes"] == 16
    assert guided["retrieval_guidance"]["max_messages"] == 0
    assert guided["retrieval_guidance"]["effect"] == "cursor_tie_break_and_enabled_local_branch_order_not_a_hard_constraint"


def test_guidance_does_not_raise_knowledge_budget_or_invent_completion():
    result = search_knowledge_transfers(initial_knowledge={"Alice": set()},
        derivations=[KnowledgeDerivation("fresh", "Alice", (), ("n",), "fresh")],
        required_knowledge={"Alice": {"n"}}, transferable_values=set(),
        max_messages=0, max_nodes=1, derivation_policy="interleaved", operator_priority=["fresh"])
    assert result["found"] is False
    assert result["status"] == "budget_exhausted"
    assert result["expanded_nodes"] == 1
    assert result["max_nodes"] == 1
    assert result["proof_authority"] == "none"


def test_knowledge_guidance_cannot_choose_more_expensive_message_fields():
    result = search_knowledge_transfers(initial_knowledge={"Alice": {"x", "y", "z"}, "Bob": set()},
        derivations=[KnowledgeDerivation("cheap", "Bob", ("x",), ("goal",), "construct_transcript"),
                     KnowledgeDerivation("expensive", "Bob", ("y", "z"), ("goal",), "sign")],
        required_knowledge={"Bob": {"goal"}}, transferable_values={"x", "y", "z"},
        max_messages=2, max_nodes=128, operator_priority=["sign"])
    assert result["found"] is True
    assert result["messages"] == [{"sender": "Alice", "receiver": "Bob", "fields": ["x"]}]
    assert result["cost"] == {"messages": 1, "fields": 1}


def test_unmatched_knowledge_guidance_is_audited_but_does_not_reorder():
    arguments = dict(initial_knowledge={"Alice": set()},
        derivations=[KnowledgeDerivation("fresh", "Alice", (), ("n",), "fresh")],
        required_knowledge={"Alice": {"n"}}, transferable_values=set(),
        max_messages=0, max_nodes=8, derivation_policy="interleaved")
    default = search_knowledge_transfers(**arguments)
    guided = search_knowledge_transfers(**arguments, operator_priority=["terminate"])
    audit = guided.pop("retrieval_guidance")
    assert audit["matched_operator_ids"] == []
    assert audit["unmatched_operator_ids"] == ["terminate"]
    assert guided == default


@pytest.mark.parametrize("priority", [["unknown"], ["sign", "sign"], "sign", None, [1]])
@pytest.mark.parametrize("entry", [synthesize_signature_operator_graph, synthesize_signature_goal])
def test_public_search_rejects_unknown_duplicate_or_malformed_guidance(entry, priority):
    result = entry(signature_goal(), operator_priority=priority)
    assert result["supported"] is False
    assert result["diagnostics"][0]["code"] == "search.invalid_operator_priority"
    assert "semantic_action_plan" not in result


def test_empty_priority_is_output_compatible_for_both_public_searches():
    for source in (signature_goal(), _renamed_signature_environment()):
        assert synthesize_signature_operator_graph(source) == synthesize_signature_operator_graph(source, operator_priority=[])


def test_goal_dispatch_reports_actual_nested_guidance_without_mutating_requirements():
    goal = signature_goal()
    frozen = deepcopy(goal)
    result = synthesize_signature_operator_graph(goal, max_candidates=32, operator_priority=["reconstruct_transcript", "terminate"])
    assert result["supported"] is True, result.get("diagnostics")
    assert goal == frozen
    assert result["signature_goal"] == frozen
    guidance = result["search"]["retrieval_guidance"]
    assert guidance["operator_priority"] == ["reconstruct_transcript", "terminate"]
    assert guidance["scope"] == "knowledge_partial_expansion_equal_goal_and_cost"
    assert result["search"]["search_policy"]["optimality_guaranteed"] is False
    assert result["goal_search"]["search_policy"]["optimality_guaranteed"] is False
    assert "terminate" in guidance["unmatched_operator_ids"]
    assert guidance["proof_authority"] == "none"
    assert result["search"]["max_candidates"] == 32
    assert result["proof_authority"] == "none"


def test_environment_search_forwards_guidance_to_real_operator_scheduler():
    environment = _renamed_signature_environment()
    frozen = deepcopy(environment)
    result = synthesize_signature_operator_graph(environment, max_candidates=4, operator_priority=["create_state", "fresh"])
    assert result["supported"] is True, result.get("diagnostics")
    assert environment == frozen
    guidance = result["search"]["operator_scheduler"]["retrieval_guidance"]
    assert guidance["operator_priority"] == ["create_state", "fresh"]
    assert guidance["scope"] == "operator_schedule_equal_cost_histories"
    assert result["search"]["max_candidates"] == 4
    assert result["proof_authority"] == "none"
