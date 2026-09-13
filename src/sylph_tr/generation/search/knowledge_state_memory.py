"""Bounded owner/session storage transitions for the knowledge planner.

One allocation and at most one non-consuming read per declared slot make this
fragment finite. This is not a model of arbitrary concurrent Tamarin sessions.
"""

from copy import deepcopy
from dataclasses import dataclass, field
from typing import Mapping


STORABLE_TYPES = {"Agent", "Challenge", "Nonce", "SessionId", "Request", "Payload",
                  "Transcript", "Signature", "VerificationKey", "Verified"}


@dataclass
class ProtocolStateMemory:
    slots: dict
    volatile: dict
    required_consumed: set
    active: dict = field(default_factory=dict)
    created: set = field(default_factory=set)
    consumed: set = field(default_factory=set)
    read: set = field(default_factory=set)
    scope_policy: str = "send"

    @classmethod
    def initial(cls, slots, volatile, required, roles, types, owners):
        def check(condition, message):
            if not condition:
                raise ValueError("planning: " + message)
        check(isinstance(types, Mapping), "state search requires a typed domain")
        check(not isinstance(slots, (str, bytes, Mapping)), "state slots must be a sequence")
        normalized = {}
        for slot in slots:
            check(isinstance(slot, Mapping) and set(slot) == {
                "state_id", "owner", "session_ref", "fields", "persistent"}, "invalid state slot declaration")
            identifier, role, session = slot["state_id"], slot["owner"], slot["session_ref"]
            check(isinstance(identifier, str) and bool(identifier) and identifier not in normalized,
                  "state slot identifiers must be unique nonempty strings")
            check(isinstance(role, str) and role in roles and (session is None or isinstance(session, str)), "unknown state owner or session")
            check(session is None or (types.get(session) in {"SessionId", "Nonce", "Challenge"} and owners.get(session) == role),
                  "session type or owner mismatch")
            fields = slot["fields"]
            check(isinstance(fields, (list, tuple)) and bool(fields)
                  and all(isinstance(ref, str) for ref in fields), "state fields must be named values")
            check(len(set(fields)) == len(fields) and (session is None or session in fields)
                  and all(types.get(ref) in STORABLE_TYPES for ref in fields), "invalid stored fields or missing session")
            check(type(slot["persistent"]) is bool, "persistence must be boolean")
            normalized[identifier] = deepcopy(dict(slot))
        check(isinstance(volatile, Mapping) and set(volatile) <= set(roles), "unknown volatile owner")
        for role, refs in volatile.items():
            check(isinstance(refs, (list, tuple, set, frozenset))
                  and all(isinstance(ref, str) and types.get(ref) in STORABLE_TYPES for ref in refs),
                  "invalid volatile values")
        check(isinstance(required, (list, tuple, set, frozenset))
              and all(isinstance(ref, str) and ref in normalized for ref in required), "unknown state consumption obligation")
        return cls(normalized, {r: set(v) for r, v in volatile.items()}, set(required))

    def successors(self, frontier):
        for identifier, slot in sorted(self.slots.items()):
            role = slot["owner"]
            if (identifier not in self.created and set(slot["fields"]) <= frontier.available(role)
                    and set(slot["fields"]) <= set(frontier.sources[role])):
                yield {"kind": "state", "operator": "create_state", "state_id": identifier,
                       "role": role, "session_ref": slot["session_ref"]}
            if identifier not in self.active:
                continue
            if not slot["persistent"]:
                yield {"kind": "state", "operator": "consume_state", "state_id": identifier,
                       "role": role, "session_ref": slot["session_ref"]}
            if identifier not in self.read and not set(slot["fields"]) <= frontier.available(role):
                yield {"kind": "state", "operator": "load_state", "state_id": identifier,
                       "role": role, "session_ref": slot["session_ref"]}

    def apply(self, frontier, action, action_index):
        # Validate the whole action, including caller-supplied role and session.
        if action not in list(self.successors(frontier)):
            raise ValueError("planning: illegal state lifecycle action")
        state = frontier.copy()
        memory = state.state_memory
        identifier, operator, role = action["state_id"], action["operator"], action["role"]
        slot = memory.slots[identifier]
        if operator == "create_state":
            memory.created.add(identifier)
            memory.active[identifier] = {"owner": role, "session_ref": slot["session_ref"],
                "fields": list(slot["fields"]), "persistent": slot["persistent"],
                "created_at": action_index,
                "stored_sources": {ref: deepcopy(state.sources[role][ref]) for ref in slot["fields"]}}
            return state
        stored = memory.active[identifier]
        for ref in stored["fields"]:
            # Loading is an actual local source, even if the role knew an older
            # instance. It cannot turn an event marker into network data.
            target = state.verified if state.value_types[ref] == "Verified" else state.data
            target[role].add(ref)
            state.sources[role][ref] = {"source": "loaded_from_state", "state_id": identifier,
                "action_index": action_index, "session_ref": slot["session_ref"],
                "stored_source": deepcopy(stored["stored_sources"][ref])}
        if operator == "consume_state":
            memory.consumed.add(identifier)
            del memory.active[identifier]
        else:
            memory.read.add(identifier)
        return state

    def leave_send_scope(self, frontier, sender):
        for ref in self.volatile.get(sender, ()):
            frontier.data[sender].discard(ref)
            frontier.verified[sender].discard(ref)
            frontier.sources[sender].pop(ref, None)

    def snapshot(self):
        return {"slot_declarations": deepcopy(self.slots),
                "active_states": deepcopy(self.active), "created_states": sorted(self.created),
                "consumed_states": sorted(self.consumed), "read_states": sorted(self.read),
                "required_consumed_states": sorted(self.required_consumed),
                "volatile_values": {r: sorted(v) for r, v in self.volatile.items()},
                "scope": ("single_allocation_slots_with_explicit_rule_scope_loss" if self.scope_policy == "rule"
                          else "single_allocation_slots_with_explicit_send_scope_loss")}
