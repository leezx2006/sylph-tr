"""Live role-local facts, optionally with bounded state slots, not Tamarin traces."""

from copy import deepcopy
from dataclasses import dataclass
from typing import Mapping

from sylph_tr.generation.search.knowledge_state_memory import ProtocolStateMemory


CONTROL_TYPES = {"Verified", "RunningEvent", "CommitEvent"}
WIRE_TYPES = {"Agent", "Challenge", "Nonce", "SessionId", "Request", "Payload",
              "Transcript", "Signature", "VerificationKey"}


def validate_planning_domain(initial, rules, required, transferable, types, owners):
    """Check the closed signature primitive ports before exploring a frontier.

    These are nominal planning types. Tuple equations and dependent signature
    message types still require the ordinary IR compiler and verifier.
    """
    def require(condition, message):
        if not condition:
            raise ValueError("planning: " + message)

    require(isinstance(types, Mapping) and isinstance(owners, Mapping), "type and owner maps required")
    require(all(isinstance(k, str) and isinstance(v, str) for k,v in types.items()), "invalid type declaration")
    require(all(k in types and v in initial for k,v in owners.items()), "undeclared owner or value")
    refs = set(transferable)
    for values in [*initial.values(), *required.values()]:
        refs.update(values)
    for rule in rules:
        refs.update(rule.requires)
        refs.update(rule.produces)
    require(refs <= set(types), "undeclared value")
    require(all(types[ref] in WIRE_TYPES for ref in transferable), "non-wire value in transfer domain")
    for role, values in initial.items():
        for ref in values:
            require(types[ref] not in CONTROL_TYPES, "verification/events cannot be initial knowledge")
            require(types[ref] != "SigningKey" or owners.get(ref) == role, "private-key owner mismatch")
    for rule in rules:
        require(len(rule.produces) == 1, "primitive must have one output")
        output = rule.produces[0]
        args, out = [types[x] for x in rule.requires], types[output]
        require(output not in initial[rule.role], "derived output is already an initial value")
        op = rule.operator
        if op == "fresh":
            require(out in {"Challenge", "Nonce", "SessionId"} and owners.get(output) == rule.role,
                    "fresh output type or owner mismatch")
            require(all(t in WIRE_TYPES for t in args), "fresh preconditions must be data")
        elif op in {"construct_transcript", "reconstruct_transcript"}:
            require(out == "Transcript" and len(args) >= 2 and all(t in WIRE_TYPES for t in args),
                    "tuple constructor ports invalid")
        elif op in {"bind_identity", "bind_context"}:
            allowed = {"Agent"} if op == "bind_identity" else {"Request", "Payload", "SessionId"}
            require(len(args) == 2 and args[0] == "Transcript" and args[1] in allowed and out == "Transcript",
                    "binding ports invalid")
        elif op == "sign":
            require(args == ["Transcript", "SigningKey"] and out == "Signature", "sign ports invalid")
            require(owners.get(rule.requires[1]) == rule.role == owners.get(output), "signing-key owner mismatch")
        elif op == "derive_public_key":
            require(args == ["SigningKey"] and out == "VerificationKey", "public-key derivation ports invalid")
            require(owners.get(rule.requires[0]) == rule.role == owners.get(output), "public-key owner mismatch")
        elif op == "verify_signature":
            require(args in (["Transcript", "Transcript", "Signature", "VerificationKey"],
                             ["Transcript", "Transcript", "Signature", "VerificationKey", "VerificationKey"])
                    and out == "Verified", "verification ports invalid")
            require(owners.get(output) == rule.role, "verification evidence owner mismatch")
            signer = owners.get(rule.requires[2])
            require(signer is not None and all(owners.get(ref) == signer for ref in rule.requires[3:]),
                    "signature and verification-key owners differ")
        elif op in {"emit_running", "emit_commit"}:
            evidence_type, event_type = ("Signature", "RunningEvent") if op == "emit_running" else ("Verified", "CommitEvent")
            require(bool(args) and args[0] == evidence_type and all(t in WIRE_TYPES for t in args[1:])
                    and out == event_type, "event ports invalid")
            require(owners.get(rule.requires[0]) == rule.role == owners.get(output), "event/evidence owner mismatch")
        else:
            require(False, "unsupported typed primitive " + op)


@dataclass
class KnowledgeFrontier:
    """Each queued branch owns separate data, evidence, events and sources."""

    data: dict
    verified: dict
    events: dict
    sources: dict
    value_types: dict | None
    value_owners: dict
    state_memory: ProtocolStateMemory | None = None

    @classmethod
    def initial(cls, initial, types=None, owners=None):
        state = cls({role: set(values) for role, values in initial.items()},
                    {role: set() for role in initial}, {role: set() for role in initial},
                    {role: {ref: {"source": "initial_knowledge", "action_index": None} for ref in values}
                     for role, values in initial.items()},
                    None if types is None else dict(types), dict(owners or {}))
        return state

    def copy(self):
        return KnowledgeFrontier({r: set(v) for r,v in self.data.items()},
            {r: set(v) for r,v in self.verified.items()}, {r: set(v) for r,v in self.events.items()},
            deepcopy(self.sources), self.value_types, self.value_owners, deepcopy(self.state_memory))

    def available(self, role):
        return self.data[role] | self.verified[role] | self.events[role]

    def derive(self, rule, action_index):
        if not set(rule.requires) <= self.available(rule.role):
            raise ValueError("planning: unavailable local primitive input")
        state = self.copy()
        for ref in rule.produces:
            kind = (self.value_types or {}).get(ref)
            if kind in {"RunningEvent", "CommitEvent"}:
                state.events[rule.role].add(ref)
                continue
            target = state.verified if kind == "Verified" else state.data
            target[rule.role].add(ref)
            source = ("freshly_generated" if rule.operator == "fresh" else
                      "cryptographically_derived" if rule.operator in {"sign", "verify_signature", "derive_public_key"}
                      else "deterministically_derived")
            state.sources[rule.role].setdefault(ref, {"source": source, "action_index": action_index,
                "operator": rule.operator, "inputs": list(rule.requires)})
        return state

    def transfer(self, sender, receiver, fields, action_index):
        if not set(fields) <= self.data[sender]:
            raise ValueError("planning: transfer requires sender data, not control evidence")
        state = self.copy()
        state.data[receiver].update(fields)
        for ref in fields:
            state.sources[receiver].setdefault(ref, {"source": "received_from_network",
                "action_index": action_index, "sender": sender, "sender_source": deepcopy(self.sources[sender][ref])})
        if state.state_memory is not None:
            state.state_memory.leave_send_scope(state, sender)
        return state

    def snapshot(self):
        return {"schema_version": ("sylph-tr.typed-knowledge-frontier/1" if self.state_memory is None
                                   else "sylph-tr.typed-knowledge-frontier/2"),
                "role_knowledge": {r: sorted(v) for r,v in self.data.items()},
                "verified_evidence": {r: sorted(v) for r,v in self.verified.items()},
                "emitted_events": {r: sorted(v) for r,v in self.events.items()},
                "value_types": dict(self.value_types or {}), "value_owners": dict(self.value_owners),
                "value_sources": deepcopy(self.sources), "proof_authority": "none",
                "lifecycle_scope": ("monotone_planning_facts_not_linear_session_state" if self.state_memory is None
                                    else "bounded_state_slots_not_full_concurrent_session_semantics"),
                **({"state_frontier": self.state_memory.snapshot()} if self.state_memory is not None else {})}
