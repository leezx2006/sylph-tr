"""Public search costs include both stages and discarded policy attempts."""

import pytest

import sylph_tr.generation.signature_goal_search as search
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from unit.test_signature_goal_negative_contract import explicit_goal


@pytest.mark.parametrize("mode", ["first", "skip_persistent", "blocked_budget", "state_budget"])
def test_reported_node_cost_includes_every_real_knowledge_and_state_search(monkeypatch, mode):
    goal = explicit_goal()
    constraints = {"explore_state_reuse_first": True}
    if mode in ("skip_persistent", "blocked_budget"):
        first = synthesize_signature_operator_graph(goal, synthesis_constraints=constraints)
        constraints["blocked_candidate_ids"] = [first["search"]["accepted_candidate_id"]]
        if mode == "blocked_budget":
            second = synthesize_signature_operator_graph(goal, synthesis_constraints=constraints)
            constraints["blocked_candidate_ids"].append(second["search"]["accepted_candidate_id"])
    calls = {"knowledge": [], "state": []}
    generated = {"knowledge": [], "state": [], "candidates": []}
    real_knowledge, real_state = search.search_knowledge_transfers, search.search_rule_state_schedule

    def observed_knowledge(*args, **kwargs):
        result = real_knowledge(*args, **kwargs)
        calls["knowledge"].append(result["expanded_nodes"])
        generated["knowledge"].append(result["generated_nodes"])
        return result

    def observed_state(*args, **kwargs):
        result = real_state(*args, **kwargs)
        calls["state"].append(result["expanded_nodes"])
        generated["state"].append(result["generated_nodes"])
        generated["candidates"].append(int(result["found"]))
        return result

    monkeypatch.setattr(search, "search_knowledge_transfers", observed_knowledge)
    monkeypatch.setattr(search, "search_rule_state_schedule", observed_state)
    budget = 1 if mode == "state_budget" else 4 if mode == "blocked_budget" else 128
    result = synthesize_signature_operator_graph(goal, max_candidates=budget, synthesis_constraints=constraints)
    assert result["supported"] is (mode in ("first", "skip_persistent"))
    assert result["search"]["expanded_nodes"] == sum(calls["knowledge"]) + sum(calls["state"])
    assert result["goal_search"]["total_expanded_knowledge_nodes"] == sum(calls["knowledge"])
    assert result["goal_search"]["total_expanded_state_nodes"] == sum(calls["state"])
    assert result["search"]["generated_knowledge_nodes"] == sum(generated["knowledge"])
    assert result["search"]["generated_state_nodes"] == sum(generated["state"])
    assert result["search"]["generated_candidates"] == sum(generated["candidates"])
    assert calls["state"]
