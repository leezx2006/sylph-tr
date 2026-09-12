"""Resource limits must stop real search work inside a single expansion."""

import pytest

import sylph_tr.generation.knowledge_transfer_search as search_module
from sylph_tr.generation.knowledge_frontier import KnowledgeFrontier
from sylph_tr.generation.knowledge_transfer_search import (
    DeliveryRequirement,
    KnowledgeDerivation,
    search_knowledge_transfers,
)


def budget_with(*, cancelled=None, clock=None, **limits):
    from sylph_tr.generation.search_budget import SearchBudget, SearchLimits

    values = dict(
        max_expanded_nodes=100,
        max_generated_nodes=1000,
        max_branch_attempts=1000,
        max_queue_nodes=1000,
        timeout_seconds=30.0,
    )
    values.update(limits)
    return SearchBudget(SearchLimits(**values), cancelled=cancelled, clock=clock)


def observe_transfers(monkeypatch):
    transfers = []
    real_transfer = KnowledgeFrontier.transfer

    def record(frontier, sender, receiver, fields, action_index):
        result = real_transfer(frontier, sender, receiver, fields, action_index)
        transfers.append((sender, receiver, tuple(fields)))
        return result

    monkeypatch.setattr(KnowledgeFrontier, "transfer", record)
    return transfers


def observe_derivations(monkeypatch):
    derivations = []
    real_derive = KnowledgeFrontier.derive

    def record(frontier, rule, action_index):
        result = real_derive(frontier, rule, action_index)
        derivations.append(rule.derivation_id)
        return result

    monkeypatch.setattr(KnowledgeFrontier, "derive", record)
    return derivations


def wide_transfer_task():
    fields = {f"field_{index:02d}" for index in range(12)}
    return dict(
        initial_knowledge={"A": fields, "B": set()},
        derivations=[],
        required_knowledge={"B": fields},
        transferable_values=fields,
        max_messages=1,
    )


def test_default_small_node_budget_bounds_first_expansion_fanout(monkeypatch):
    """Checking only popped nodes would construct all 4095 field subsets."""
    transfers = []
    queue_sizes = []
    real_transfer = KnowledgeFrontier.transfer
    real_push = search_module.heappush

    def record_transfer(frontier, sender, receiver, fields, action_index):
        transfers.append(tuple(fields))
        return real_transfer(frontier, sender, receiver, fields, action_index)

    def record_push(queue, item):
        real_push(queue, item)
        queue_sizes.append(len(queue))

    monkeypatch.setattr(KnowledgeFrontier, "transfer", record_transfer)
    monkeypatch.setattr(search_module, "heappush", record_push)

    result = search_knowledge_transfers(**wide_transfer_task(), max_nodes=1)

    assert result["generated_nodes"] <= 32
    assert len(transfers) <= 31  # The initial root consumes one generation slot.
    assert max(queue_sizes, default=0) <= 32
    assert result["expanded_nodes"] <= 1
    assert result["found"] is False
    assert result["status"] == "budget_exhausted"
    assert result["proof_authority"] == "none"


def test_root_consumes_generation_slot_before_any_transfer_is_constructed(monkeypatch):
    transfers = observe_transfers(monkeypatch)
    budget = budget_with(max_generated_nodes=1)

    result = search_knowledge_transfers(**wide_transfer_task(), search_budget=budget)

    assert transfers == []
    assert result["generated_nodes"] == 1
    assert result["expanded_nodes"] == 1
    assert result["found"] is False
    assert result["status"] == "budget_exhausted"
    assert result["stop_reason"] == "max_generated_nodes"
    assert result["budget_report"]["usage"]["generated_nodes"] == 1


def test_a_witness_at_the_root_is_allowed_at_the_exact_generation_limit():
    budget = budget_with(max_generated_nodes=1, max_expanded_nodes=1)

    result = search_knowledge_transfers(
        initial_knowledge={"A": {"x"}}, derivations=[],
        required_knowledge={"A": {"x"}}, transferable_values=set(),
        max_messages=0, search_budget=budget,
    )

    assert result["found"] is True
    assert result["status"] == "witness_found"
    assert result["messages"] == []
    assert result["generated_nodes"] == result["expanded_nodes"] == 1
    assert result["budget_report"]["usage"]["branch_attempts"] == 0
    assert result["budget_report"]["stop_reason"] is None


@pytest.mark.parametrize("successor_kind", ["transfer", "derivation", "state", "delivery"])
def test_generation_limit_covers_every_successor_family(successor_kind):
    if successor_kind == "transfer":
        task = wide_transfer_task()
    elif successor_kind == "derivation":
        task = dict(
            initial_knowledge={"A": set()},
            derivations=[KnowledgeDerivation(f"rule_{i:02d}", "A", (), (f"value_{i}",)) for i in range(12)],
            required_knowledge={"A": {"value_11"}}, transferable_values=set(),
            max_messages=0, derivation_policy="interleaved",
        )
    elif successor_kind == "state":
        task = dict(
            initial_knowledge={"A": {"payload"}}, derivations=[], required_knowledge={},
            transferable_values=set(), max_messages=0,
            value_types={"payload": "Payload"}, value_owners={"payload": "A"},
            state_slots=[{"state_id": f"slot_{i:02d}", "owner": "A", "session_ref": None,
                          "fields": ["payload"], "persistent": False} for i in range(12)],
            required_consumed_states={"slot_11"},
        )
    else:
        task = dict(
            initial_knowledge={"A": {"x"}, "B": {"x"}}, derivations=[],
            required_knowledge={}, transferable_values={"x"}, max_messages=12,
            required_deliveries=[DeliveryRequirement(f"delivery_{i:02d}", "A", "B", ("x",)) for i in range(12)],
        )

    # Keep this a budget-stop test, not an assertion that a helpful first
    # successor must be starved. An unreachable extra goal prevents early exit.
    task["required_knowledge"].setdefault("A", set()).add("unreachable")
    if "value_types" in task:
        task["value_types"]["unreachable"] = "Payload"
        task["value_owners"]["unreachable"] = "A"
    result = search_knowledge_transfers(**task, search_budget=budget_with(max_generated_nodes=3))

    assert result["found"] is False
    assert result["status"] == "budget_exhausted"
    assert result["stop_reason"] == "max_generated_nodes"
    assert result["generated_nodes"] == 3
    assert result["expanded_nodes"] == 3


def test_queue_limit_stops_before_constructing_a_candidate_that_cannot_fit(monkeypatch):
    transfers = observe_transfers(monkeypatch)
    queue_sizes = []
    real_push = search_module.heappush

    def record_push(queue, item):
        real_push(queue, item)
        queue_sizes.append(len(queue))

    monkeypatch.setattr(search_module, "heappush", record_push)
    budget = budget_with(max_queue_nodes=2)
    task = bouncing_transfer_task()
    # With monotone knowledge the child improves the heuristic, so its parent
    # cursor remains live while the relay child asks for one more queue slot.
    task.pop("volatile_values")
    result = search_knowledge_transfers(**task, search_budget=budget)

    assert result["status"] == "budget_exhausted"
    assert result["stop_reason"] == "max_queue_nodes"
    assert result["found"] is False
    # Root cursor plus A->B cursor fill both slots; B->C must not be allocated.
    assert transfers == [("A", "B", ("x",))]
    assert max(queue_sizes) == 2
    assert result["budget_report"]["usage"]["peak_queue_nodes"] == 2
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


def bouncing_transfer_task():
    # A->B->A returns to the root semantic state and is discarded as visited.
    # B->C remains a legal candidate after that discarded transition.
    return dict(
        initial_knowledge={"A": {"x"}, "B": set(), "C": set()},
        derivations=[], required_knowledge={"C": {"x"}}, transferable_values={"x"},
        allowed_edges={("A", "B"), ("B", "A"), ("B", "C")}, max_messages=3,
        value_types={"x": "Payload"}, value_owners={"x": "A"},
        volatile_values={"A": {"x"}, "B": {"x"}},
    )


@pytest.mark.parametrize(
    "limit,limit_value", [("max_branch_attempts", 2), ("max_generated_nodes", 3)]
)
def test_visited_candidates_still_consume_work_budget(monkeypatch, limit, limit_value):
    transfers = observe_transfers(monkeypatch)
    budget = budget_with(**{limit: limit_value})

    task = bouncing_transfer_task()
    # An unrelated unreachable endpoint forces the duplicate-first fallback;
    # goal guidance is otherwise entitled to send directly B->C before B->A.
    task["initial_knowledge"]["D"] = set()
    task["required_knowledge"] = {"D": {"x"}}
    result = search_knowledge_transfers(**task, search_budget=budget)

    assert transfers == [("A", "B", ("x",)), ("B", "A", ("x",))]
    assert result["status"] == "budget_exhausted"
    assert result["stop_reason"] == limit
    assert result["found"] is False
    usage = result["budget_report"]["usage"]
    assert usage["generated_nodes"] == 3
    if limit == "max_branch_attempts":
        assert usage["branch_attempts"] == 2


def test_one_queue_slot_cannot_hide_retained_parent_cursor_memory():
    result = search_knowledge_transfers(
        **bouncing_transfer_task(), search_budget=budget_with(max_queue_nodes=1),
    )

    assert result["status"] == "budget_exhausted"
    assert result["stop_reason"] == "max_queue_nodes"
    assert result["found"] is False
    assert result["budget_report"]["usage"]["generated_nodes"] == 1
    assert result["budget_report"]["usage"]["peak_queue_nodes"] == 1
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


def test_exact_work_limits_allow_finite_exhaustion_after_the_last_duplicate():
    task = bouncing_transfer_task()
    task["allowed_edges"] = {("A", "B"), ("B", "A")}

    result = search_knowledge_transfers(
        **task, search_budget=budget_with(max_generated_nodes=3, max_branch_attempts=2),
    )

    assert result["found"] is False
    assert result["status"] == "exhausted_finite_space"
    assert result["budget_report"]["usage"]["generated_nodes"] == 3
    assert result["budget_report"]["usage"]["branch_attempts"] == 2
    assert result["budget_report"]["stop_reason"] is None


def test_cancellation_interrupts_the_first_expansion_after_one_real_transfer(monkeypatch):
    transfers = observe_transfers(monkeypatch)
    budget = budget_with(cancelled=lambda: bool(transfers))

    result = search_knowledge_transfers(**wide_transfer_task(), search_budget=budget)

    assert transfers == [("A", "B", tuple(f"field_{i:02d}" for i in range(12)))]
    assert result["found"] is False
    assert result["status"] == "cancelled"
    assert result["stop_reason"] == "cancelled"
    assert result["expanded_nodes"] == 1
    assert result["generated_nodes"] == 2
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


@pytest.mark.parametrize("after_transfer", [False, True])
def test_cancellation_interrupts_inside_eager_derivation_closure(monkeypatch, after_transfer):
    completed_derivations = observe_derivations(monkeypatch)
    transfers = observe_transfers(monkeypatch)
    role = "B" if after_transfer else "A"
    task = dict(
        initial_knowledge={"A": {"seed"}, "B": set()},
        derivations=[KnowledgeDerivation(f"rule_{i:02d}", role, ("seed",), (f"derived_{i}",)) for i in range(24)],
        required_knowledge={role: {"derived_23"}}, transferable_values={"seed"},
        max_messages=1,
    )
    budget = budget_with(cancelled=lambda: len(completed_derivations) >= 3)

    result = search_knowledge_transfers(**task, search_budget=budget)

    assert completed_derivations == ["rule_00", "rule_01", "rule_02"]
    assert len(transfers) == (1 if after_transfer else 0)
    assert result["found"] is False
    assert result["status"] == "cancelled"
    assert result["stop_reason"] == "cancelled"
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


def test_monotonic_timeout_interrupts_work_inside_the_first_expansion(monkeypatch):
    transfers = observe_transfers(monkeypatch)
    budget = budget_with(timeout_seconds=1.0, clock=lambda: 5.0 if transfers else 0.0)

    result = search_knowledge_transfers(**wide_transfer_task(), search_budget=budget)

    assert transfers == [("A", "B", tuple(f"field_{i:02d}" for i in range(12)))]
    assert result["found"] is False
    assert result["status"] == "timeout"
    assert result["stop_reason"] == "timeout_seconds"
    assert result["generated_nodes"] == 2
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


def test_monotonic_timeout_interrupts_the_initial_derivation_closure(monkeypatch):
    completed_derivations = observe_derivations(monkeypatch)
    budget = budget_with(
        timeout_seconds=1.0,
        clock=lambda: 5.0 if len(completed_derivations) >= 3 else 0.0,
    )

    result = search_knowledge_transfers(
        initial_knowledge={"A": set()},
        derivations=[KnowledgeDerivation(f"rule_{i:02d}", "A", (), (f"derived_{i}",)) for i in range(24)],
        required_knowledge={"A": {"derived_23"}}, transferable_values=set(),
        max_messages=0, search_budget=budget,
    )

    assert completed_derivations == ["rule_00", "rule_01", "rule_02"]
    assert result["found"] is False
    assert result["status"] == "timeout"
    assert result["stop_reason"] == "timeout_seconds"
    assert result["budget_report"]["usage"]["queued_nodes"] == 0


def test_shared_budget_keeps_total_work_and_releases_a_successful_search_queue():
    budget = budget_with(max_generated_nodes=5, max_queue_nodes=3, clock=lambda: 0.0)
    task = dict(
        initial_knowledge={"A": {"x", "y"}, "B": set()}, derivations=[],
        required_knowledge={"B": {"x"}}, transferable_values={"x", "y"}, max_messages=1,
    )

    first = search_knowledge_transfers(**task, search_budget=budget)

    assert first["found"] is True
    assert first["messages"] == [{"sender": "A", "receiver": "B", "fields": ["x"]}]
    assert first["budget_report"]["usage"]["generated_nodes"] == 2
    assert budget.report()["usage"]["queued_nodes"] == 0

    second = search_knowledge_transfers(**task, search_budget=budget)

    assert second["found"] is True
    assert second["budget_report"]["usage"]["generated_nodes"] == 4
    third = search_knowledge_transfers(**task, search_budget=budget)
    assert third["found"] is False
    assert third["status"] == "budget_exhausted"
    assert third["stop_reason"] == "max_generated_nodes"
    assert budget.report()["usage"]["generated_nodes"] == 5
    assert budget.report()["usage"]["queued_nodes"] == 0
    assert first["budget_report"]["usage"]["generated_nodes"] == 2


def test_sufficient_budget_preserves_legacy_witness_hashes_and_exclusion_order():
    # These three literal witnesses were independently captured before adding budgets.
    expected = [
        ([{"sender": "A", "receiver": "B", "fields": ["x", "y"]}],
         "198f11bae394f2c5596b1a32448865d1c4369b8c02c40ebb3b68f1b7f77b59c3"),
        ([{"sender": "A", "receiver": "B", "fields": ["x"]},
          {"sender": "A", "receiver": "B", "fields": ["y"]}],
         "b25ee9c24aba5055a39ef1cce3d62aac52158844d81dfcd054eba7940b18cd85"),
        ([{"sender": "A", "receiver": "B", "fields": ["y"]},
          {"sender": "A", "receiver": "B", "fields": ["x"]}],
         "00e5b9b9f2fccc6495e2ff9a67f2645463bb4ac3383ab6253d4cd9bb0b791b22"),
    ]
    task = dict(
        initial_knowledge={"A": {"x", "y"}, "B": set()}, derivations=[],
        required_knowledge={"B": {"x", "y"}}, transferable_values={"x", "y"}, max_messages=2,
    )
    excluded = []
    for messages, witness_hash in expected:
        result = search_knowledge_transfers(
            **task, excluded_witness_sha256=excluded, search_budget=budget_with(),
        )
        assert result["status"] == "witness_found"
        assert result["messages"] == messages
        assert result["witness_sha256"] == witness_hash
        assert result["proof_authority"] == "none"
        excluded.append(witness_hash)

    exhausted = search_knowledge_transfers(
        **task, excluded_witness_sha256=excluded, search_budget=budget_with(),
    )
    assert exhausted["found"] is False
    assert exhausted["status"] == "exhausted_finite_space"
    assert exhausted["budget_report"]["stop_reason"] is None


def test_sufficient_budget_preserves_guided_equal_cost_derivation_order():
    result = search_knowledge_transfers(
        initial_knowledge={"A": set()},
        derivations=[KnowledgeDerivation("x", "A", (), ("x",), "fresh"),
                     KnowledgeDerivation("y", "A", (), ("y",), "construct_transcript")],
        required_knowledge={"A": {"x", "y"}}, transferable_values=set(),
        max_messages=0, derivation_policy="interleaved",
        operator_priority=["construct_transcript", "fresh"], search_budget=budget_with(),
    )

    assert result["found"] is True
    assert [action["derivation_id"] for action in result["actions"]] == ["y", "x"]
    assert result["cost"] == {"messages": 0, "fields": 0}


def test_only_a_complete_search_can_report_finite_space_exhaustion():
    task = dict(
        initial_knowledge={"A": {"opaque"}, "B": set()}, derivations=[],
        required_knowledge={"B": {"plaintext"}}, transferable_values={"opaque", "plaintext"},
        max_messages=1,
    )
    limited = search_knowledge_transfers(**task, search_budget=budget_with(max_expanded_nodes=1))
    complete = search_knowledge_transfers(**task, search_budget=budget_with())

    assert limited["found"] is complete["found"] is False
    assert limited["status"] == "budget_exhausted"
    assert limited["stop_reason"] == "max_expanded_nodes"
    assert complete["status"] == "exhausted_finite_space"
    assert complete["budget_report"]["stop_reason"] is None
    assert limited["proof_authority"] == complete["proof_authority"] == "none"
