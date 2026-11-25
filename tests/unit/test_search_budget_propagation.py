"""Search-only budget regressions with closed, in-memory requirements."""
from itertools import combinations

import pytest

from sylph_tr.generation import signature_goal_search as goals
from sylph_tr.generation.retrieval_search import search_with_retrieval_context
from sylph_tr.generation.search_budget import SearchBudget, SearchLimits, SearchStopped
from sylph_tr.generation.rule_state_search import search_rule_state_schedule
from sylph_tr.generation.signature_operator_search import _PlannableAction, _best_first_operator_schedule


def small_goal():
    return {
        "schema_version": "sylph-tr.signature-goal/1.0",
        "protocol_id": "BudgetExample", "signer": "Alice", "verifier": "Bob",
        "inputs": [], "agreement_fields": [], "trusted_key_source": "registered",
        "key_initialization": "repeatable",
        "injective": False, "freshness_allowed": False, "before_challenge": [],
        "confirmation_required": False, "max_messages": 1,
        "threat_model": {"network": "active", "signing_keys": "uncompromised"},
    }


@pytest.mark.parametrize("order, expected", [
    ("minimal_first", []), ("maximal_first", ["alpha", "beta", "gamma"]),
])
def test_goal_does_not_enumerate_unused_field_subsets(monkeypatch, order, expected):
    # Eagerly consuming all subsets breaks the search's early-return boundary.
    goal = small_goal()
    goal["inputs"] = [{"value_id": ref, "kind": "payload", "source": "public",
                       "source_role": None} for ref in ("alpha", "beta", "gamma")]
    enumerated = []

    def observed_combinations(values, size):
        for fields in combinations(values, size):
            enumerated.append(fields)
            yield fields

    monkeypatch.setattr(goals, "combinations", observed_combinations)
    result = search_with_retrieval_context(goal, synthesis_constraints={"signature_field_order": order})
    assert result["composition"]["supported"] is True
    assert result["composition"]["goal_search"]["accepted_design"]["additional_signed_fields"] == expected
    assert len(enumerated) <= 1, "unused combinations were materialized before the first design"


@pytest.mark.parametrize("status", ["cancelled", "timeout", "budget_exhausted"])
def test_goal_preserves_knowledge_stop_status(monkeypatch, status):
    # The lower-level stop receipt is an interface boundary, not an absence proof.
    def stopped_knowledge(**kwargs):
        return {"found": False, "status": status, "expanded_nodes": 0,
                "generated_nodes": 1, "proof_authority": "none",
                "search_policy": {"algorithm": "bounded_goal_guided_partial_expansion",
                                  "optimality_guaranteed": False}}

    monkeypatch.setattr(goals, "search_knowledge_transfers", stopped_knowledge)
    result = search_with_retrieval_context(small_goal())["composition"]
    assert result["supported"] is False
    assert result["decision"] == status
    assert result["diagnostics"][0]["code"] == "signature_goal." + status


@pytest.mark.parametrize("status", ["cancelled", "timeout", "exhausted_finite_space"])
def test_goal_preserves_state_stop_or_finite_exhaustion(monkeypatch, status):
    def stopped_state(*args, **kwargs):
        return {"found": False, "status": status, "expanded_nodes": 0,
                "generated_nodes": 1, "proof_authority": "none"}

    monkeypatch.setattr(goals, "search_rule_state_schedule", stopped_state)
    result = search_with_retrieval_context(small_goal())["composition"]
    assert result["supported"] is False
    expected = "unsupported" if status == "exhausted_finite_space" else status
    assert result["decision"] == expected


def test_unknown_knowledge_failure_cannot_claim_grammar_unsatisfiability(monkeypatch):
    def unsupported_knowledge(**kwargs):
        return {"found": False, "status": "unsupported", "expanded_nodes": 0,
                "generated_nodes": 0, "proof_authority": "none",
                "search_policy": {"algorithm": "bounded_goal_guided_partial_expansion",
                                  "optimality_guaranteed": False}}

    monkeypatch.setattr(goals, "search_knowledge_transfers", unsupported_knowledge)
    result = search_with_retrieval_context(small_goal())["composition"]
    assert result["decision"] == "unsupported"


def test_failed_state_history_does_not_exclude_other_knowledge_histories(monkeypatch):
    goal = small_goal()
    goal["max_messages"] = 2
    original = goals.search_rule_state_schedule
    failed_first = False

    def exclude_first_state_history(*args, **kwargs):
        nonlocal failed_first
        selected = original(*args, **kwargs)
        if not failed_first:
            failed_first = True
            return original(*args, **kwargs, excluded_plan_sha256=[selected["plan_sha256"]])
        return selected

    monkeypatch.setattr(goals, "search_rule_state_schedule", exclude_first_state_history)
    result = search_with_retrieval_context(goal)["composition"]
    assert result["supported"] is True
    assert len(result["augmented_requirement_environment"]["messages"]) == 2


def test_retrieval_exposes_one_budget_for_the_complete_search():
    result = search_with_retrieval_context(small_goal(), max_candidates=128)
    composition = result["composition"]
    assert composition["supported"] is True
    report = composition.get("budget_report")
    assert report is not None, "nested searches have no shared resource ledger"
    assert report["usage"]["expanded_nodes"] == composition["search"]["expanded_nodes"]
    assert report["usage"]["queued_nodes"] == 0
    assert result["search_receipt"]["budget_report"] == report


def test_shared_budget_is_not_renewed_by_a_second_retrieval_call():
    # Four knowledge nodes plus five state-schedule nodes use the entire allowance.
    budget = SearchBudget(SearchLimits(max_expanded_nodes=9))
    first = search_with_retrieval_context(small_goal(), search_budget=budget)
    assert first["composition"]["supported"] is True
    second = search_with_retrieval_context(small_goal(), search_budget=budget)
    assert second["composition"]["supported"] is False
    assert second["composition"]["decision"] == "budget_exhausted"
    assert second["search_receipt"]["budget_report"]["usage"]["expanded_nodes"] == 9
    assert budget.report()["usage"]["queued_nodes"] == 0


def test_accumulated_usage_does_not_change_witness_state_or_candidate_identity():
    budget = SearchBudget()
    first = search_with_retrieval_context(small_goal(), search_budget=budget)["composition"]
    second = search_with_retrieval_context(small_goal(), search_budget=budget)["composition"]
    assert first["supported"] is second["supported"] is True
    assert first["budget_report"]["usage"] != second["budget_report"]["usage"]
    assert first["goal_search"]["knowledge_plan"]["witness_sha256"] == second["goal_search"]["knowledge_plan"]["witness_sha256"]
    assert first["goal_search"]["state_plan"]["plan_sha256"] == second["goal_search"]["state_plan"]["plan_sha256"]
    assert first["search"]["accepted_candidate_id"] == second["search"]["accepted_candidate_id"]
    assert first["semantic_action_plan"] == second["semantic_action_plan"]


def test_pre_cancelled_search_never_creates_a_candidate():
    budget = SearchBudget(cancelled=lambda: True)
    result = search_with_retrieval_context(small_goal(), search_budget=budget)
    assert result["composition"]["decision"] == "cancelled"
    assert result["composition"]["supported"] is False
    assert budget.report()["usage"]["generated_nodes"] == 0


def test_cancellation_during_lowering_cannot_return_a_supported_candidate(monkeypatch):
    cancelled = False
    budget = SearchBudget(cancelled=lambda: cancelled)
    compile_plan = goals.compile_semantic_action_plan

    def compile_then_cancel(*args, **kwargs):
        nonlocal cancelled
        result = compile_plan(*args, **kwargs)
        cancelled = True
        return result

    monkeypatch.setattr(goals, "compile_semantic_action_plan", compile_then_cancel)
    result = search_with_retrieval_context(small_goal(), search_budget=budget)
    assert result["composition"]["supported"] is False
    assert result["composition"]["decision"] == "cancelled"
    assert budget.report()["usage"]["queued_nodes"] == 0


def test_state_search_counts_its_root_and_releases_stopped_branches():
    selected = search_with_retrieval_context(small_goal())["composition"]
    budget = SearchBudget(SearchLimits(max_generated_nodes=2))
    result = search_rule_state_schedule(selected["goal_requirement_environment"],
        selected["goal_search"]["knowledge_plan"], state_policy="linear", search_budget=budget)
    assert result["found"] is False
    assert result["status"] == "budget_exhausted"
    assert result["budget_report"]["usage"]["generated_nodes"] == 2
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


def test_atomic_scheduler_stops_before_allocating_excess_successors():
    budget = SearchBudget(SearchLimits(max_generated_nodes=2))
    actions = [_PlannableAction(ref, "Alice", "fresh", {}, (), (ref,)) for ref in ("a", "b", "c")]
    with pytest.raises(SearchStopped) as stopped:
        _best_first_operator_schedule(actions, initial_tokens=[], search_budget=budget)
    assert stopped.value.reason == "max_generated_nodes"
    assert budget.report()["usage"]["generated_nodes"] == 2
    assert budget.report()["usage"]["queued_nodes"] == 0


def test_environment_candidate_and_atomic_schedule_share_the_generation_limit():
    from unit.test_signature_operator_search import _renamed_signature_environment

    budget = SearchBudget(SearchLimits(max_generated_nodes=1))
    result = search_with_retrieval_context(_renamed_signature_environment(), search_budget=budget)
    assert result["composition"]["supported"] is False
    assert result["composition"]["decision"] == "budget_exhausted"
    assert result["search_receipt"]["budget_report"]["stop_reason"] == "max_generated_nodes"
    assert budget.report()["usage"]["generated_nodes"] == 1
    assert budget.report()["usage"]["queued_nodes"] == 0


def test_optional_field_order_retains_reverse_lexical_order_within_each_size():
    assert list(goals._signature_field_sets(["a", "b", "c", "d"], "maximal_first")) == [
        ("a", "b", "c", "d"), ("b", "c", "d"), ("a", "c", "d"),
        ("a", "b", "d"), ("a", "b", "c"), ("c", "d"), ("b", "d"),
        ("b", "c"), ("a", "d"), ("a", "c"), ("a", "b"), ("d",),
        ("c",), ("b",), ("a",), (),
    ]
