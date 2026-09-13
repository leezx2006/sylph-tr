"""Independent finite transfer semantics; no catalog, model, or prover calls.

These checks catch successors lost by heuristic ordering or continuation
bookkeeping.  The reference queue never calls a production frontier, closure,
state key, or successor helper.  It compares reachability, not optimality.
"""

from collections import deque
from copy import deepcopy
from itertools import combinations

import pytest

from sylph_tr.generation.knowledge_transfer_search import KnowledgeDerivation, search_knowledge_transfers
from sylph_tr.generation.search_budget import SearchBudget, SearchLimits


def _reference_reachable(task):
    roles = tuple(sorted(task["initial_knowledge"]))
    initial = tuple(frozenset(task["initial_knowledge"][role]) for role in roles)
    role_index = {role: index for index, role in enumerate(roles)}
    edges = tuple(sorted(task["allowed_edges"]))
    volatile = task.get("volatile_values", {})
    queue = deque([(initial, 0)])
    seen = {initial}
    while queue:
        state, messages = queue.popleft()
        if all(set(values) <= state[role_index[role]]
               for role, values in task["required_knowledge"].items()):
            return True
        if messages == task["max_messages"]:
            continue
        for sender, receiver in edges:
            source, target = role_index[sender], role_index[receiver]
            available = sorted((state[source] - state[target]) & task["transferable_values"])
            for size in range(1, len(available) + 1):
                for fields in combinations(available, size):
                    successor = list(state)
                    successor[target] = successor[target] | frozenset(fields)
                    successor[source] = successor[source] - frozenset(volatile.get(sender, ()))
                    successor = tuple(successor)
                    if successor not in seen:
                        seen.add(successor)
                        queue.append((successor, messages + 1))
    return False


def _assert_witness_replays(task, result):
    """Check the actual returned wire history against the literal task."""
    live = {role: set(values) for role, values in task["initial_knowledge"].items()}
    assert len(result["messages"]) <= task["max_messages"]
    assert result["actions"] == [{"kind": "transfer", **message} for message in result["messages"]]
    for message in result["messages"]:
        sender, receiver = message["sender"], message["receiver"]
        fields = set(message["fields"])
        assert (sender, receiver) in task["allowed_edges"]
        assert fields and fields <= task["transferable_values"] and fields <= live[sender]
        live[receiver].update(fields)
        live[sender].difference_update(task.get("volatile_values", {}).get(sender, ()))
    assert all(set(values) <= live[role] for role, values in task["required_knowledge"].items())
    assert result["final_knowledge"] == {role: sorted(values) for role, values in live.items()}
    assert result["cost"] == {
        "messages": len(result["messages"]),
        "fields": sum(len(message["fields"]) for message in result["messages"]),
    }


def _finite_tasks():
    for width in (1, 2, 3):
        values = {f"x{index}" for index in range(width)}
        for goal_mask in range(1, 1 << width):
            goal = {f"x{index}" for index in range(width) if goal_mask & (1 << index)}
            for topology in ("direct", "relay", "blocked"):
                if topology == "direct":
                    initial, target, edges = {"A": values, "B": set()}, "B", {("A", "B")}
                else:
                    initial, target = {"A": values, "B": set(), "C": set()}, "C"
                    edges = {("A", "B"), ("B", "C")} if topology == "relay" else {("A", "B")}
                for max_messages in (0, 1, 2):
                    task = dict(initial_knowledge=initial, derivations=[], required_knowledge={target: goal},
                                transferable_values=values, allowed_edges=edges, max_messages=max_messages)
                    yield pytest.param(task, id=f"{topology}-v{width}-goal{goal_mask}-m{max_messages}")
    for width in (1, 2, 3):
        values = {f"x{index}" for index in range(width)}
        for keep_origin in (False, True):
            for max_messages in (1, 2, 3):
                task = dict(initial_knowledge={"A": values, "B": set(), "C": set()}, derivations=[],
                            required_knowledge={"C": {"x0"}, **({"A": {"x0"}} if keep_origin else {})},
                            transferable_values=values, allowed_edges={("A", "B"), ("B", "A"), ("B", "C")},
                            max_messages=max_messages, value_types={value: "Payload" for value in values},
                            value_owners={value: "A" for value in values},
                            volatile_values={"A": values, "B": values})
                yield pytest.param(task, id=f"volatile-v{width}-keep{keep_origin}-m{max_messages}")


@pytest.mark.parametrize("task", list(_finite_tasks()))
def test_partial_search_preserves_small_finite_domain_reachability(task):
    expected = _reference_reachable(task)
    original = deepcopy(task)
    budget = SearchBudget(SearchLimits(max_expanded_nodes=8192, max_generated_nodes=100_000,
                                       max_branch_attempts=100_000, max_queue_nodes=8192,
                                       timeout_seconds=30))
    result = search_knowledge_transfers(**task, max_nodes=8192, search_budget=budget)
    assert task == original
    assert result["status"] in {"witness_found", "exhausted_finite_space"}, result
    assert result["found"] is expected
    assert result["proof_authority"] == "none"
    assert result["budget_report"]["usage"]["queued_nodes"] == 0
    if expected:
        _assert_witness_replays(task, result)


def test_one_useful_field_is_evaluated_before_distractor_fanout_exhausts_budget():
    # A lexical-last goal guards against merely stopping after the first subset.
    fields = {f"x{index:02d}" for index in range(12)}
    task = dict(initial_knowledge={"A": fields, "B": set()}, derivations=[],
                required_knowledge={"B": {"x11"}}, transferable_values=fields,
                allowed_edges={("A", "B")}, max_messages=1)
    result = search_knowledge_transfers(**task, max_nodes=2)
    assert result["found"] is True, result
    assert result["expanded_nodes"] <= 2
    assert result["generated_nodes"] <= 3
    assert result["messages"] == [{"sender": "A", "receiver": "B", "fields": ["x11"]}]
    _assert_witness_replays(task, result)


def test_a_cheaper_arrival_reopens_same_knowledge_with_message_capacity_remaining():
    # Satisfying B's direct goal first produces A->B[y], then A->B[x].
    # B now knows {x,y}, but that path has spent both allowed messages.
    # The later A->B[x,y] must reopen the SAME knowledge with one send left.
    # Replacing cost-aware dominance with a plain visited set loses the solution.
    task = dict(initial_knowledge={"A": {"x", "y"}, "B": set(), "C": set()},
                derivations=[], required_knowledge={"B": {"y"}, "C": {"x"}},
                transferable_values={"x", "y"}, allowed_edges={("A", "B"), ("B", "C")},
                max_messages=2)
    result = search_knowledge_transfers(**task, max_nodes=128)
    assert result["found"] is True, result
    assert result["search_progress"]["reopened_nodes"] >= 1
    assert result["messages"] == [
        {"sender": "A", "receiver": "B", "fields": ["x", "y"]},
        {"sender": "B", "receiver": "C", "fields": ["x"]},
    ]
    _assert_witness_replays(task, result)


def test_equal_priority_parent_cursors_stop_cleanly_at_the_expansion_limit():
    # Unrelated zero-message derivations leave all goal/cost scores equal.
    # Reinserting a retained cursor must not reuse another heap entry's serial
    # and fall through to comparing the non-orderable frontier objects.
    result = search_knowledge_transfers(
        initial_knowledge={"A": set()},
        derivations=[KnowledgeDerivation("a", "A", (), ("a",)),
                     KnowledgeDerivation("b", "A", (), ("b",))],
        required_knowledge={"A": {"never"}}, transferable_values=set(),
        max_messages=0, max_nodes=2, derivation_policy="interleaved",
    )
    assert result["found"] is False
    assert result["status"] == "budget_exhausted"
    assert result["expanded_nodes"] == 2
    assert result["budget_report"]["usage"]["queued_nodes"] == 0
