"""Independent rule-local replay of a selected state schedule and its IR mapping.

Does not import the storage planner, frontier, memory implementation or lowering.
This is a finite construction check, not a Tamarin trace refinement theorem.
"""

from copy import deepcopy
from collections.abc import Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError


def review_signature_state_schedule(goal, environment, plan, witness, schedule):
    def check(condition, message):
        if not condition:
            raise SemanticActionError("fidelity.state_schedule_invalid", "state_plan", message)
    check(isinstance(schedule, Mapping), "state schedule is required")
    schedule_fields = {"schema_version", "blocks", "frontier", "state_policy", "knowledge_witness_sha256",
                       "stored_field_count", "proof_authority", "found", "plan_sha256", "expanded_nodes", "generated_nodes"}
    check(set(schedule) in (schedule_fields, schedule_fields | {"budget_report"}),
          "unknown or missing schedule fields")
    check(schedule["schema_version"] == "sylph-tr.rule-state-schedule/1" and schedule["found"] is True
          and schedule["proof_authority"] == "none", "invalid schedule authority")
    check(schedule["state_policy"] in {"linear", "persistent"}, "unknown state policy")
    # Search-budget accounting is attached after the schedule digest is made;
    # it is diagnostic data, not part of the independently replayed plan.
    body = {k:v for k,v in schedule.items() if k not in {"found", "plan_sha256", "expanded_nodes", "generated_nodes", "budget_report"}}
    check(canonical_sha256(body) == schedule["plan_sha256"], "schedule hash mismatch")
    check(schedule["knowledge_witness_sha256"] == witness["witness_sha256"], "schedule binds another knowledge witness")

    # Independently partition the observable witness into role-local rules.
    expected_blocks, end_rule, message_index = [], True, 0
    for index, action in enumerate(witness["actions"]):
        if action["kind"] == "derive":
            expanded = [{**action, "witness_index": index}]
        else:
            expanded = [{"kind": kind, "role": role, "sender": action["sender"], "receiver": action["receiver"],
                         "fields": action["fields"], "message_index": message_index, "witness_index": index}
                        for kind, role in (("send", action["sender"]), ("receive", action["receiver"]))]
            message_index += 1
        for atom in expanded:
            if end_rule or not expected_blocks or expected_blocks[-1]["role"] != atom["role"]:
                expected_blocks.append({"role": atom["role"], "actions": []})
            expected_blocks[-1]["actions"].append(atom)
            end_rule = atom["kind"] == "send"
    blocks = schedule["blocks"]
    check(isinstance(blocks, list) and len(blocks) == len(expected_blocks) == len(plan["steps"]), "rule count mismatch")
    types = witness["typed_frontier"]["value_types"]
    owners = witness["typed_frontier"]["value_owners"]
    public = {v["id"] for v in environment["values"] if v["public"]}
    keys = {k["id"] for k in environment["keys"]}
    data = {r["id"]: set(r["initial_values"]) | public for r in environment["roles"]}
    for key in environment["keys"]:
        data[key["owner"] if key["kind"] == "signing_private" else goal["verifier"]].add(key["id"])
    verified = {role: set() for role in data}
    events = {role: set() for role in data}
    sources = {r: {ref: {"source": "initial_knowledge", "action_index": None} for ref in refs} for r,refs in data.items()}
    volatile = {r: {ref for ref,kind in types.items() if ref not in public | keys
                   and kind not in {"RunningEvent", "CommitEvent"}} for r in data}
    states = {s["id"]: s for s in environment["states"]}
    declarations = {identifier: {"state_id": identifier, "owner": s["owner"], "session_ref": None,
                    "fields": s["fields"], "persistent": s["persistent"]} for identifier,s in states.items()}
    active, network = {}, {}
    created, consumed, read = set(), set(), set()
    action_index, total_fields = 0, 0
    for block_index, (block, expected, step) in enumerate(zip(blocks, expected_blocks, plan["steps"])):
        check(isinstance(block, Mapping) and set(block) == {"role", "actions", "scope_exit_values"}, "invalid rule block")
        role = block["role"]
        check(role == expected["role"] == step["role"], "rule owner changed")
        check(isinstance(block["actions"], list), "expected block actions")
        nonstates = [a for a in block["actions"] if a.get("kind") != "state"]
        check(canonical_sha256(nonstates) == canonical_sha256(expected["actions"]), "observable actions changed")
        position = 0
        for action in block["actions"]:
            check(action.get("role") == role, "state/action owner mismatch")
            if action["kind"] == "state":
                check(set(action) == {"kind", "operator", "state_id", "role", "session_ref"}, "invalid state action fields")
                identifier, operator = action["state_id"], action["operator"]
                check(identifier in states and action["session_ref"] is None, "unknown state or fabricated session reference")
                state = states[identifier]
                check(state["owner"] == role and state["access_roles"] == [role] and state["initial"] is False,
                      "state owner/access/initial declaration changed")
                check(state["persistent"] is (schedule["state_policy"] == "persistent"), "state policy mismatch")
                available = data[role] | verified[role]
                if operator == "create_state":
                    check(identifier not in created and set(state["fields"]) <= available,
                          "state created twice or stores unavailable values")
                    check(set(state["fields"]) <= set(sources[role]), "stored value has no source")
                    active[identifier] = {"owner": role, "session_ref": None, "fields": list(state["fields"]),
                        "persistent": state["persistent"], "created_at": action_index,
                        "stored_sources": {ref: deepcopy(sources[role][ref]) for ref in state["fields"]}}
                    created.add(identifier)
                    total_fields += len(state["fields"])
                else:
                    check(identifier in active and operator in {"consume_state", "load_state"}, "state missing or already consumed")
                    check((operator == "consume_state" and state["persistent"] is False)
                          or (operator == "load_state" and state["persistent"] is True and identifier not in read),
                          "illegal state read/consume mode")
                    for ref in state["fields"]:
                        (verified if types[ref] == "Verified" else data)[role].add(ref)
                        sources[role][ref] = {"source": "loaded_from_state", "state_id": identifier,
                            "action_index": action_index, "session_ref": None,
                            "stored_source": deepcopy(active[identifier]["stored_sources"][ref])}
                    if operator == "consume_state":
                        consumed.add(identifier)
                        del active[identifier]
                    else:
                        read.add(identifier)
                ir_kind = "read_persistent_state" if operator == "load_state" else operator
                check(position < len(step["operations"]) and step["operations"][position] == {"kind": ir_kind, "state_id": identifier}, "state action/IR position mismatch")
                width = 1
            else:
                width = 2 if action.get("operator") == "verify_signature" else 1
                ir_span = step["operations"][position:position + width]
                check(len(ir_span) == width and all(op["kind"] not in {"create_state", "consume_state", "read_state", "read_persistent_state"}
                      for op in ir_span), "unsearched state operation in IR")
                if action["kind"] == "derive":
                    check(set(action["requires"]) <= data[role] | verified[role] | events[role], "rule uses expired or unavailable values")
                    operator = action["operator"]
                    for ref in action["produces"]:
                        if types[ref] in {"RunningEvent", "CommitEvent"}:
                            events[role].add(ref)
                        else:
                            (verified if types[ref] == "Verified" else data)[role].add(ref)
                            source = ("freshly_generated" if operator == "fresh" else "cryptographically_derived"
                                      if operator in {"sign", "verify_signature", "derive_public_key"} else "deterministically_derived")
                            sources[role].setdefault(ref, {"source": source, "action_index": action_index,
                                "operator": operator, "inputs": list(action["requires"])})
                elif action["kind"] == "send":
                    check(set(action["fields"]) <= data[role], "send uses expired or unavailable fields")
                    network[action["message_index"]] = {ref: deepcopy(sources[role][ref]) for ref in action["fields"]}
                else:
                    check(action["message_index"] in network, "receive before send")
                    for ref in action["fields"]:
                        data[role].add(ref)
                        sources[role].setdefault(ref, {"source": "received_from_network", "action_index": action_index,
                            "sender": action["sender"], "sender_source": deepcopy(network[action["message_index"]][ref])})
            position += width
            action_index += 1
        check(step["operations"][position:] == ([{"kind": "terminate"}] if block_index == len(blocks) - 1 else []),
              "unexpected remaining IR operations")
        lost = sorted((data[role] | verified[role]) & volatile[role]) if block_index < len(blocks) - 1 else []
        check(block["scope_exit_values"] == lost, "rule scope exit differs from replay")
        data[role].difference_update(lost)
        verified[role].difference_update(lost)
        for ref in lost:
            sources[role].pop(ref, None)
    check(created == set(states) and canonical_sha256(total_fields) == canonical_sha256(schedule["stored_field_count"]),
          "unused state declarations or invalid state cost")
    check(schedule["state_policy"] != "linear" or consumed == created, "unconsumed linear state")
    expected_frontier = {"schema_version": "sylph-tr.typed-knowledge-frontier/2",
        "role_knowledge": {r: sorted(v) for r,v in data.items()}, "verified_evidence": {r: sorted(v) for r,v in verified.items()},
        "emitted_events": {r: sorted(v) for r,v in events.items()}, "value_types": types, "value_owners": owners,
        "value_sources": sources, "proof_authority": "none",
        "lifecycle_scope": "bounded_state_slots_not_full_concurrent_session_semantics",
        "state_frontier": {"slot_declarations": declarations, "active_states": active, "created_states": sorted(created),
            "consumed_states": sorted(consumed), "read_states": sorted(read),
            "required_consumed_states": sorted(created) if schedule["state_policy"] == "linear" else [],
            "volatile_values": {r:sorted(v) for r,v in volatile.items()},
            "scope": "single_allocation_slots_with_explicit_rule_scope_loss"}}
    check(canonical_sha256(expected_frontier) == canonical_sha256(schedule["frontier"]), "state frontier differs from independent replay")
    return {"replayed": True, "ir_state_operations_match": True, "rules": len(blocks),
            "created_states": len(created), "consumed_states": len(consumed),
            "scope": "finite_rule_local_state_and_provenance_replay_not_trace_refinement"}
