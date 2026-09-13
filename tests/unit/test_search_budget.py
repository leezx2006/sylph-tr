"""Accounting is a resource policy, not proof of protocol correctness."""
from copy import deepcopy
from importlib import import_module, util
import threading

import pytest


def api():
    assert util.find_spec("sylph_tr.generation.search_budget") is not None, "shared resource budget is missing"
    return import_module("sylph_tr.generation.search_budget")


def test_reservation_is_before_creation_and_queue_slots_are_released_not_refunded():
    module = api()
    budget = module.SearchBudget(module.SearchLimits(max_generated_nodes=2, max_queue_nodes=1))
    with budget.run():
        budget.reserve_node()
        budget.release_nodes()
        budget.reserve_node()
        budget.release_nodes()
        with pytest.raises(module.SearchStopped) as stopped:
            budget.reserve_node()
        assert stopped.value.reason == "max_generated_nodes"
    assert budget.report()["usage"]["generated_nodes"] == 2
    assert budget.report()["usage"]["queued_nodes"] == 0
    assert budget.report()["usage"]["peak_queue_nodes"] == 1


def test_full_queue_does_not_charge_or_allocate_an_extra_candidate():
    module = api()
    budget = module.SearchBudget(module.SearchLimits(max_generated_nodes=10, max_queue_nodes=1))
    with budget.run():
        budget.reserve_node()
        with pytest.raises(module.SearchStopped) as stopped:
            budget.reserve_node()
        assert stopped.value.reason == "max_queue_nodes"
        assert budget.report()["usage"]["generated_nodes"] == 1
        budget.release_nodes()


def test_nested_active_time_accumulates_across_searches_but_excludes_external_waiting():
    module = api()
    now = [0.0]
    budget = module.SearchBudget(module.SearchLimits(timeout_seconds=3), clock=lambda: now[0])
    with budget.run():
        now[0] = 1
        with budget.run():
            now[0] = 2
            budget.check()
    now[0] = 100
    with budget.run():
        now[0] = 100.9
        budget.check()
        now[0] = 101
        with pytest.raises(module.SearchStopped) as stopped:
            budget.check()
        assert stopped.value.status == "timeout"
    assert budget.snapshot()["elapsed_seconds"] == pytest.approx(3)


def test_cancel_is_checked_before_first_reservation():
    module = api()
    budget = module.SearchBudget(cancelled=lambda: True)
    with pytest.raises(module.SearchStopped) as stopped:
        with budget.run():
            budget.reserve_node()
    assert stopped.value.status == "cancelled"
    assert budget.report()["usage"]["generated_nodes"] == 0


def test_same_budget_cannot_be_used_concurrently_by_a_second_search_thread():
    module = api()
    budget = module.SearchBudget()
    errors = []
    def other():
        try:
            with budget.run():
                budget.reserve_node()
        except ValueError as error:
            errors.append(str(error))
    with budget.run():
        worker = threading.Thread(target=other)
        worker.start()
        worker.join(timeout=2)
        assert not worker.is_alive()
    assert len(errors) == 1 and "concurrent" in errors[0]
    assert budget.report()["usage"]["generated_nodes"] == 0


def test_restored_completed_search_ledger_preserves_usage_and_active_time():
    module = api()
    now = [0.0]
    budget = module.SearchBudget(module.SearchLimits(max_generated_nodes=2, timeout_seconds=5), clock=lambda: now[0])
    with budget.run():
        budget.reserve_node()
        budget.release_nodes()
        now[0] = 4
    resumed = module.SearchBudget.restore(budget.snapshot(), clock=lambda: now[0])
    with resumed.run():
        resumed.reserve_node()
        resumed.release_nodes()
        with pytest.raises(module.SearchStopped) as stopped:
            resumed.reserve_node()
    assert stopped.value.reason == "max_generated_nodes"
    assert resumed.snapshot()["elapsed_seconds"] == 4


def test_inflight_or_corrupted_ledger_is_not_implicitly_a_new_budget():
    module = api()
    budget = module.SearchBudget()
    with budget.run():
        incomplete = budget.snapshot()
    with pytest.raises(ValueError, match="in.flight"):
        module.SearchBudget.restore(incomplete)
    broken = deepcopy(budget.snapshot())
    broken["usage"]["generated_nodes"] = -1
    with pytest.raises(ValueError):
        module.SearchBudget.restore(broken)


def test_invalid_or_unlimited_resource_limits_are_rejected():
    module = api()
    for values in ({"max_generated_nodes": True}, {"max_queue_nodes": 0},
                   {"max_branch_attempts": -1}, {"timeout_seconds": float("inf")},
                   {"timeout_seconds": float("nan")}, {"timeout_seconds": 0}):
        with pytest.raises(ValueError):
            module.SearchLimits(**values)


def test_exhaustion_cannot_be_reset_by_reusing_or_restoring_the_ledger():
    module = api()
    budget = module.SearchBudget(module.SearchLimits(max_branch_attempts=1))
    with budget.run():
        budget.attempt()
        with pytest.raises(module.SearchStopped):
            budget.attempt()
    restored = module.SearchBudget.restore(budget.snapshot())
    with pytest.raises(module.SearchStopped) as stopped:
        with restored.run():
            restored.attempt()
    assert stopped.value.reason == "max_branch_attempts"
    assert restored.report()["usage"]["branch_attempts"] == 1
