"""State storage must change search reachability, not merely its log."""

from copy import deepcopy

import pytest

from sylph_tr.generation.knowledge_transfer_search import search_knowledge_transfers
from sylph_tr.generation.knowledge_frontier import KnowledgeFrontier
from sylph_tr.generation.knowledge_state_memory import ProtocolStateMemory


def state_task():
    return dict(initial_knowledge={"A": {"sid", "request"}, "B": set()},
                derivations=[], required_knowledge={"A": {"request"}, "B": {"request"}},
                transferable_values={"request"}, max_messages=1,
                value_types={"sid": "SessionId", "request": "Request"},
                value_owners={"sid": "A", "request": "A"},
                state_slots=[{"state_id": "pending", "owner": "A", "session_ref": "sid",
                              "fields": ["sid", "request"], "persistent": False}],
                volatile_values={"A": {"request"}}, required_consumed_states={"pending"})


@pytest.mark.parametrize("policy", ["eager_closure", "interleaved"])
def test_search_must_save_then_transfer_then_consume_to_restore_local_data(policy):
    task = state_task()
    original = deepcopy(task)
    result = search_knowledge_transfers(**task, derivation_policy=policy)
    assert result["found"] is True
    state_actions = [a for a in result["actions"] if a["kind"] == "state"]
    assert [a["operator"] for a in state_actions] == ["create_state", "consume_state"]
    assert [a["kind"] for a in result["actions"]] == ["state", "transfer", "state"]
    final = result["typed_frontier"]
    assert final["state_frontier"]["active_states"] == {}
    assert final["state_frontier"]["consumed_states"] == ["pending"]
    assert final["role_knowledge"] == {"A": ["request", "sid"], "B": ["request"]}
    source = final["value_sources"]["A"]["request"]
    assert source["source"] == "loaded_from_state"
    assert source["state_id"] == "pending" and source["action_index"] == 2
    assert source["stored_source"] == {"source": "initial_knowledge", "action_index": None}
    assert task == original


def test_removing_storage_makes_the_same_transfer_task_unreachable():
    task = state_task()
    task.update(state_slots=[], required_consumed_states=set())
    result = search_knowledge_transfers(**task)
    assert result["found"] is False
    assert result["status"] == "exhausted_finite_space"


def test_persistent_storage_cannot_satisfy_a_linear_consumption_obligation():
    task = state_task()
    task["state_slots"][0]["persistent"] = True
    result = search_knowledge_transfers(**task)
    assert result["found"] is False
    assert result["status"] == "exhausted_finite_space"


def test_persistent_load_restores_data_without_consuming_the_fact():
    task = state_task()
    task["state_slots"][0]["persistent"] = True
    task["required_consumed_states"] = set()
    result = search_knowledge_transfers(**task)
    assert result["found"] is True
    assert [a.get("operator", a["kind"]) for a in result["actions"]] == ["create_state", "transfer", "load_state"]
    state = result["typed_frontier"]["state_frontier"]
    assert set(state["active_states"]) == {"pending"}
    assert state["consumed_states"] == []


@pytest.mark.parametrize("fault", ["foreign_session", "undeclared_field", "event_field",
                                  "missing_session_field", "duplicate_id", "unknown_obligation",
                                  "undeclared_volatile", "no_types", "extra_state_field"])
def test_invalid_state_domains_fail_before_search(fault):
    task = state_task()
    if fault == "foreign_session": task["value_owners"]["sid"] = "B"
    elif fault == "undeclared_field": task["state_slots"][0]["fields"].append("unknown")
    elif fault == "event_field": task["value_types"]["request"] = "CommitEvent"
    elif fault == "missing_session_field": task["state_slots"][0]["fields"] = ["request"]
    elif fault == "duplicate_id": task["state_slots"].append(deepcopy(task["state_slots"][0]))
    elif fault == "unknown_obligation": task["required_consumed_states"] = {"other"}
    elif fault == "undeclared_volatile": task["volatile_values"]["B"] = {"missing"}
    elif fault == "no_types": del task["value_types"]
    else: task["state_slots"][0]["safe"] = True
    with pytest.raises(ValueError, match="planning"):
        search_knowledge_transfers(**task, max_nodes=1)


def test_stateful_search_is_deterministic_and_branch_local():
    task = state_task()
    first = search_knowledge_transfers(**task)
    saved = deepcopy(first)
    again = search_knowledge_transfers(**task)
    assert first == again
    alternative = search_knowledge_transfers(**task, excluded_witness_sha256=[first["witness_sha256"]])
    assert first == saved
    if alternative["found"]:
        assert alternative["witness_sha256"] != first["witness_sha256"]


def stored_frontier():
    task = state_task()
    frontier = KnowledgeFrontier.initial(task["initial_knowledge"], task["value_types"], task["value_owners"])
    frontier.state_memory = ProtocolStateMemory.initial(task["state_slots"], task["volatile_values"],
        task["required_consumed_states"], ["A", "B"], task["value_types"], task["value_owners"])
    create = {"kind": "state", "operator": "create_state", "state_id": "pending", "role": "A", "session_ref": "sid"}
    return frontier, create


@pytest.mark.parametrize("fault", ["wrong_role", "wrong_session", "load_before_create",
                                  "consume_before_create", "duplicate_create", "duplicate_consume",
                                  "create_after_consume", "persistent_consume", "missing_source"])
def test_state_operators_fail_closed_at_the_transition_boundary(fault):
    frontier, create = stored_frontier()
    action = dict(create)
    if fault == "wrong_role": action["role"] = "B"
    elif fault == "wrong_session": action["session_ref"] = "other"
    elif fault == "load_before_create": action["operator"] = "load_state"
    elif fault == "consume_before_create": action["operator"] = "consume_state"
    elif fault == "missing_source": del frontier.sources["A"]["request"]
    else:
        if fault == "persistent_consume": frontier.state_memory.slots["pending"]["persistent"] = True
        frontier = frontier.state_memory.apply(frontier, create, 0)
        if fault != "duplicate_create": action["operator"] = "consume_state"
        if fault in {"duplicate_consume", "create_after_consume"}:
            frontier = frontier.state_memory.apply(frontier, action, 1)
            if fault == "create_after_consume": action = create
    with pytest.raises(ValueError, match="planning"):
        frontier.state_memory.apply(frontier, action, 3)


def test_storage_transition_is_immutable_and_preserves_owner_and_session():
    frontier, create = stored_frontier()
    before = deepcopy(frontier.snapshot())
    saved = frontier.state_memory.apply(frontier, create, 0)
    assert frontier.snapshot() == before
    crossed = saved.transfer("A", "B", ["request"], 1)
    assert "request" not in crossed.available("A")
    assert "request" in saved.available("A")
    consume = {**create, "operator": "consume_state"}
    restored = crossed.state_memory.apply(crossed, consume, 2)
    assert "pending" in crossed.state_memory.active
    assert "pending" not in restored.state_memory.active
    assert saved.state_memory.active["pending"]["owner"] == "A"
    assert saved.state_memory.active["pending"]["session_ref"] == "sid"


def test_stateful_witness_declares_its_schema_and_state_action_cost():
    result = search_knowledge_transfers(**state_task())
    assert result["typed_frontier"]["schema_version"] == "sylph-tr.typed-knowledge-frontier/2"
    assert result["state_operations"] == 2
    assert result["typed_frontier"]["state_frontier"]["slot_declarations"]["pending"] == state_task()["state_slots"][0]
