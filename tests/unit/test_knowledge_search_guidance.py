"""Public, hand-derived planning deficits; never a proof or pruning oracle."""

from copy import deepcopy
from dataclasses import dataclass
import importlib.util
import json

import pytest

from sylph_tr.generation.knowledge_frontier import KnowledgeFrontier
from sylph_tr.generation.knowledge_state_memory import ProtocolStateMemory


@dataclass(frozen=True)
class KnowledgeDerivation:
    derivation_id: str
    role: str
    requires: tuple
    produces: tuple
    operator: str = "derive_opaque"


@dataclass(frozen=True)
class DeliveryRequirement:
    delivery_id: str
    sender: str
    receiver: str
    fields: tuple
    after_derivations: tuple = ()


def guidance_type():
    name = "sylph_tr.generation.knowledge_search_guidance"
    assert importlib.util.find_spec(name) is not None, "goal-aware search guidance is not implemented"
    return __import__(name, fromlist=["KnowledgeSearchGuidance"]).KnowledgeSearchGuidance


def guidance(initial, required, *, rules=(), edges=(), transferable=(), deliveries=(), memory=None, check=None):
    return guidance_type()(initial, rules, required, set(transferable), edges, deliveries, memory, check)


def test_only_goal_related_fields_enter_static_needed_values():
    initial = {"A": {"x00", "noise"}, "B": set()}
    hint = guidance(initial, {"B": {"x00"}}, edges=[("A", "B")], transferable=initial["A"])
    assert hint.needed == {"A": {"x00"}, "B": {"x00"}}
    frontier = KnowledgeFrontier.initial(initial)
    useful = frontier.transfer("A", "B", ["x00"], 0)
    noise = frontier.transfer("A", "B", ["noise"], 0)
    assert hint.priority(useful, set(), set()) < hint.priority(noise, set(), set())
    assert hint.features(useful, set(), set())["missing_required_knowledge"] == {}


def test_backward_closure_follows_local_derivation_and_permitted_multi_hop_transfer():
    initial = {"A": {"payload", "noise"}, "Relay": set(), "B": {"pk"}, "C": set()}
    rules = [KnowledgeDerivation("verify", "B", ("payload", "pk"), ("ok",), "verify_signature")]
    hint = guidance(initial, {"B": {"ok"}}, rules=rules,
                    edges=[("A", "Relay"), ("Relay", "B")], transferable={"payload"})
    assert hint.needed == {"A": {"payload"}, "Relay": {"payload"}, "B": {"ok", "payload", "pk"}, "C": set()}
    assert hint.relevant_derivation_ids == {"verify"}
    before = KnowledgeFrontier.initial(initial)
    after = before.transfer("A", "Relay", ["payload"], 0)
    assert hint.priority(after, set(), set()) < hint.priority(before, set(), set())
    assert hint.features(before, set(), set())["blocked_verifications"] == [
        {"derivation_id": "verify", "role": "B", "missing_inputs": ["payload"]}]


def test_nontransferable_control_evidence_does_not_become_a_sender_requirement():
    initial = {"A": set(), "B": set()}
    hint = guidance(initial, {"B": {"verified"}}, edges=[("A", "B")], transferable={"message"})
    assert hint.needed == {"A": set(), "B": {"verified"}}


def test_alternative_producers_and_cycles_remain_conservatively_related():
    rules = [KnowledgeDerivation("one", "A", ("left",), ("goal",)),
             KnowledgeDerivation("two", "A", ("right",), ("goal",)),
             KnowledgeDerivation("cycle", "A", ("goal",), ("left",))]
    hint = guidance({"A": set()}, {"A": {"goal"}}, rules=rules)
    assert hint.needed == {"A": {"goal", "left", "right"}}
    assert hint.relevant_derivation_ids == {"one", "two", "cycle"}


def test_delivery_after_derivation_adds_inputs_even_with_no_final_knowledge_goal():
    initial = {"A": {"wire"}, "B": set()}
    rules = [KnowledgeDerivation("gate", "A", ("checked",), ("event",), "emit_running"),
             KnowledgeDerivation("check", "A", ("pk", "signature"), ("checked",), "verify_signature")]
    obligation = DeliveryRequirement("mandatory", "A", "B", ("wire",), ("gate",))
    hint = guidance(initial, {}, rules=rules, edges=[("A", "B")],
                    transferable={"wire"}, deliveries=[obligation])
    assert hint.needed["A"] == {"wire", "checked", "pk", "signature"}
    assert hint.relevant_derivation_ids == {"gate", "check"}
    before = KnowledgeFrontier.initial(initial)
    features = hint.features(before, set(), set())
    assert features["missing_deliveries"] == ["mandatory"]
    assert features["missing_delivery_prerequisites"] == [
        {"delivery_id": "mandatory", "sender": "A", "missing_fields": [], "unfired_derivations": ["gate"]}]
    assert hint.priority(before, {"gate"}, set()) < hint.priority(before, set(), set())
    assert hint.features(before, {"gate"}, {"mandatory"})["missing_deliveries"] == []


def state_frontier(persistent=False):
    initial = {"A": {"sid", "request"}, "B": set()}
    types = {"sid": "SessionId", "request": "Request"}
    owners = {"sid": "A", "request": "A"}
    frontier = KnowledgeFrontier.initial(initial, types, owners)
    frontier.state_memory = ProtocolStateMemory.initial([
        {"state_id": "pending", "owner": "A", "session_ref": "sid",
         "fields": ["sid", "request"], "persistent": persistent}],
        {"A": {"request"}}, {"pending"}, initial, types, owners)
    return initial, frontier


def test_required_state_progress_is_visible_before_final_consumption():
    initial, frontier = state_frontier()
    hint = guidance(initial, {"B": {"request"}}, edges=[("A", "B")],
                    transferable={"request"}, memory=frontier.state_memory)
    assert hint.needed["A"] == {"sid", "request"}
    assert hint.relevant_state_ids == {"pending"}
    create = {"kind": "state", "operator": "create_state", "state_id": "pending", "role": "A", "session_ref": "sid"}
    saved = frontier.state_memory.apply(frontier, create, 0)
    assert hint.priority(saved, set(), set()) < hint.priority(frontier, set(), set())
    crossed = saved.transfer("A", "B", ["request"], 1)
    restored = crossed.state_memory.apply(crossed, {**create, "operator": "consume_state"}, 2)
    assert hint.priority(restored, set(), set()) < hint.priority(crossed, set(), set())
    assert hint.features(restored, set(), set())["unconsumed_required_states"] == []


def test_restore_source_slot_adds_all_its_fields_without_claiming_mandatory_consumption():
    initial, frontier = state_frontier()
    frontier.state_memory.required_consumed.clear()
    hint = guidance(initial, {"A": {"request"}}, memory=frontier.state_memory)
    assert hint.needed["A"] == {"request", "sid"}
    assert hint.relevant_state_ids == {"pending"}
    assert hint.features(frontier, set(), set())["counts"]["required_state_stage_gap"] == 0


def test_persistent_required_consumption_is_not_misreported_as_completed():
    initial, frontier = state_frontier(persistent=True)
    hint = guidance(initial, {}, memory=frontier.state_memory)
    assert hint.features(frontier, set(), set())["unconsumed_required_states"] == ["pending"]
    assert hint.features(frontier, set(), set())["unconsumable_persistent_states"] == ["pending"]


def test_features_are_json_serializable_deterministic_and_do_not_modify_frontier():
    initial = {"B": set(), "A": {"x"}}
    hint = guidance(initial, {"B": {"x"}}, edges=[("A", "B")], transferable={"x"})
    frontier = KnowledgeFrontier.initial(initial)
    snapshot = deepcopy(frontier.snapshot())
    before = hint.features(frontier, set(), set())
    assert json.loads(json.dumps(before)) == before
    assert hint.features(frontier, set(), set()) == before
    assert frontier.snapshot() == snapshot


def test_initial_analysis_checks_cancellation_inside_dependency_closure():
    class Cancelled(Exception):
        pass
    calls = []
    def check():
        calls.append(None)
        if len(calls) == 5:
            raise Cancelled
    with pytest.raises(Cancelled):
        guidance({"A": set()}, {"A": {"v0"}}, rules=[
            KnowledgeDerivation(str(i), "A", (f"v{i+1}",), (f"v{i}",)) for i in range(30)], check=check)


def test_feature_evaluation_checks_cancellation_without_mutation():
    class Cancelled(Exception):
        pass
    enabled = False
    def check():
        if enabled:
            raise Cancelled
    hint = guidance({"A": {"x"}}, {"A": {"x"}}, check=check)
    frontier = KnowledgeFrontier.initial({"A": {"x"}})
    enabled = True
    with pytest.raises(Cancelled):
        hint.priority(frontier, set(), set())
