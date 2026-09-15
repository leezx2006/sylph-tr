"""A useful child must be checked before its parent's combinatorial tail."""
import pytest

from sylph_tr.generation.knowledge_transfer_search import (
    DeliveryRequirement, KnowledgeDerivation, search_knowledge_transfers,
)
from sylph_tr.generation.search_budget import SearchBudget, SearchLimits


def wide_task(goal="x00"):
    fields = {f"x{i:02d}" for i in range(12)}
    return dict(initial_knowledge={"A": fields, "B": set()}, derivations=[],
                required_knowledge={"B": {goal}}, transferable_values=fields,
                allowed_edges={("A", "B")}, max_messages=1, max_nodes=2)


@pytest.mark.parametrize("goal", ["x00", "x11"])
def test_wide_domain_does_not_starve_a_direct_one_field_solution(goal):
    # x11 also catches lexical order masquerading as goal relevance.
    result = search_knowledge_transfers(**wide_task(goal))
    assert result["found"] is True
    assert result["messages"] == [{"sender": "A", "receiver": "B", "fields": [goal]}]
    assert result["expanded_nodes"] == 2
    assert result["generated_nodes"] == 2
    assert result["proof_authority"] == "none"


def test_goal_bundle_does_not_require_materializing_its_power_set():
    task = wide_task()
    task["required_knowledge"] = {"B": {"x02", "x07", "x11"}}
    result = search_knowledge_transfers(**task)
    assert result["found"] is True
    assert result["messages"] == [{"sender": "A", "receiver": "B", "fields": ["x02", "x07", "x11"]}]
    assert result["generated_nodes"] == 2


def test_missing_verifier_inputs_are_preferred_to_unrelated_fields():
    task = wide_task()
    task["derivations"] = [KnowledgeDerivation("check", "B", ("x10", "x11"), ("accepted",))]
    task["required_knowledge"] = {"B": {"accepted"}}
    result = search_knowledge_transfers(**task)
    assert result["found"] is True
    assert result["messages"][0]["fields"] == ["x10", "x11"]
    assert result["actions"][-1]["derivation_id"] == "check"
    assert result["generated_nodes"] == 2


def test_delivery_obligation_is_not_starved_by_generic_transfer_subsets():
    task = wide_task()
    task["required_knowledge"] = {}
    task["required_deliveries"] = [DeliveryRequirement("notify", "A", "B", ("x11",))]
    result = search_knowledge_transfers(**task)
    assert result["found"] is True
    assert result["actions"][-1]["satisfies_delivery"] == "notify"
    assert result["generated_nodes"] == 2


def test_goal_relevance_reaches_a_relay_without_pruning_the_relay():
    task = wide_task("x11")
    task.update(initial_knowledge={**task["initial_knowledge"], "C": set()},
                required_knowledge={"C": {"x11"}},
                allowed_edges={("A", "B"), ("B", "C")}, max_messages=2, max_nodes=3)
    result = search_knowledge_transfers(**task)
    assert result["found"] is True
    assert result["messages"] == [
        {"sender": "A", "receiver": "B", "fields": ["x11"]},
        {"sender": "B", "receiver": "C", "fields": ["x11"]},
    ]


def test_exact_generation_budget_can_accept_an_already_generated_solution():
    budget = SearchBudget(SearchLimits(max_expanded_nodes=2, max_generated_nodes=2,
                          max_queue_nodes=2, max_branch_attempts=1))
    result = search_knowledge_transfers(**wide_task(), search_budget=budget)
    assert result["found"] is True
    assert result["budget_report"]["usage"]["branch_attempts"] == 1
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


def test_partial_expansion_reports_heuristic_not_optimal_or_formal_proof():
    result = search_knowledge_transfers(**wide_task())
    assert result["search_policy"]["optimality_guaranteed"] is False
    assert result["search_policy"]["successor_batch_size"] == 1
    assert result["frontier_resume_supported"] is False
    assert result["proof_authority"] == "none"


def test_required_state_is_not_starved_by_other_slots_storing_the_same_value():
    result = search_knowledge_transfers(
        initial_knowledge={"A": {"payload"}}, derivations=[], required_knowledge={},
        transferable_values=set(), max_messages=0, max_nodes=3,
        value_types={"payload": "Payload"}, value_owners={"payload": "A"},
        state_slots=[{"state_id": f"slot_{i:02d}", "owner": "A", "session_ref": None,
                      "fields": ["payload"], "persistent": False} for i in range(12)],
        required_consumed_states={"slot_11"},
    )
    assert result["found"] is True
    assert [(action["operator"], action["state_id"]) for action in result["actions"]] == [
        ("create_state", "slot_11"), ("consume_state", "slot_11")]
    assert result["generated_nodes"] == 3
