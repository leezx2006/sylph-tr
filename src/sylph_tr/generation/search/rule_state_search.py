"""Second-level finite storage search for an already selected action graph.

No protocol names or signature phases are used. Rule boundaries come from role
changes and sends. Each continuation chooses the minimal live carry or all live
local values; these are the declared finite storage alternatives, not arbitrary
state topology synthesis. A null session_ref means the stored field tuple is the
binding, not an invented fresh session identifier.
"""

from copy import deepcopy
from heapq import heappop, heappush

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.knowledge_frontier import KnowledgeFrontier
from sylph_tr.generation.search.knowledge_state_memory import ProtocolStateMemory
from sylph_tr.generation.search.knowledge_transfer_search import KnowledgeDerivation
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.generation.search.search_budget import SearchBudget
from sylph_tr.generation.search.search_budget import SearchStopped
from sylph_tr.generation.search.state_schedule_contract import state_schedule_semantics


def _rule_blocks(actions, search_budget):
    blocks = []
    closed = True
    message_index = 0
    for index, action in enumerate(actions):
        search_budget.check()
        if action["kind"] == "derive":
            atoms = [{**action, "witness_index": index}]
        elif action["kind"] == "transfer":
            atoms = [{"kind": kind, "role": action[endpoint], "sender": action["sender"],
                      "receiver": action["receiver"], "fields": list(action["fields"]),
                      "message_index": message_index, "witness_index": index}
                     for kind, endpoint in (("send", "sender"), ("receive", "receiver"))]
            message_index += 1
        else:
            raise ValueError("unsupported knowledge action")
        for atom in atoms:
            if closed or not blocks or blocks[-1]["role"] != atom["role"]:
                blocks.append({"role": atom["role"], "actions": []})
            blocks[-1]["actions"].append(atom)
            closed = atom["kind"] == "send"
    return blocks


def search_rule_state_schedule(environment, witness, *, state_policy, max_nodes=128,
                               excluded_plan_sha256=(), search_budget=None):
    if state_policy not in {"linear", "persistent"} or type(max_nodes) is not int or max_nodes < 1:
        raise SemanticActionError("search.invalid_state_budget", "state_plan", "invalid state policy or budget")
    budget = search_budget if search_budget is not None else SearchBudget.for_nodes(max_nodes)
    queue = []
    reserved = [0]
    counters = {"expanded_nodes": 0, "generated_nodes": 0}
    try:
        with budget.run():
            budget.check()
            result = _search_rule_state_schedule(environment, witness, state_policy=state_policy,
                max_nodes=max_nodes, excluded_plan_sha256=excluded_plan_sha256,
                search_budget=budget, queue=queue, counters=counters, reserved=reserved)
            budget.check()
    except SearchStopped as stopped:
        result = {"found": False, "status": stopped.status, "stop_reason": stopped.reason,
                  **counters, "proof_authority": "none"}
    finally:
        budget.release_nodes(reserved[0])
    return {**result, "budget_report": budget.report()}


def _search_rule_state_schedule(environment, witness, *, state_policy, max_nodes,
                                excluded_plan_sha256, search_budget, queue, counters, reserved):
    blocks = _rule_blocks(witness["actions"], search_budget)
    typed = witness["typed_frontier"]
    types, owners = typed["value_types"], typed["value_owners"]
    public = {row["id"] for row in environment["values"] if row["public"]}
    keys = {row["id"] for row in environment["keys"]}
    initial = {row["id"]: set(row["initial_values"]) | public for row in environment["roles"]}
    for row in environment["keys"]:
        if row["kind"] == "signing_private":
            initial[row["owner"]].add(row["id"])
        else:
            for role in initial:
                if role != row["owner"]:
                    initial[role].add(row["id"])
    search_budget.reserve_node()
    reserved[0] += 1
    frontier = KnowledgeFrontier.initial(initial, types, owners)
    volatile = {r: {ref for ref, kind in types.items() if ref not in public | keys
                    and kind not in {"RunningEvent", "CommitEvent"}} for r in initial}
    frontier.state_memory = ProtocolStateMemory.initial([], volatile, [], initial, types, owners)
    frontier.state_memory.scope_policy = "rule"
    queue.append((0, 0, 0, frontier, {}, {}, []))
    serial, expanded, generated = 0, 0, 1
    counters["generated_nodes"] = generated
    while queue and expanded < max_nodes:
        search_budget.check()
        stored_count, _, index, frontier, pending, network, selected = heappop(queue)
        search_budget.release_nodes()
        reserved[0] -= 1
        search_budget.expand()
        expanded += 1
        counters["expanded_nodes"] = expanded
        if index == len(blocks):
            body = {"schema_version": "sylph-tr.rule-state-schedule/1", "blocks": selected,
                    "frontier": frontier.snapshot(), "state_policy": state_policy,
                    "knowledge_witness_sha256": witness["witness_sha256"],
                    "stored_field_count": stored_count, "proof_authority": "none"}
            digest = canonical_sha256(state_schedule_semantics(body))
            if digest in excluded_plan_sha256:
                continue
            return {**body, "found": True, "plan_sha256": digest,
                    "expanded_nodes": expanded, "generated_nodes": generated}
        block = blocks[index]
        role, atoms = block["role"], block["actions"]
        current = frontier.copy()
        pending, network = dict(pending), deepcopy(network)
        output = []
        offset = sum(len(b["actions"]) for b in selected)
        try:
            if role in pending:
                state_id = pending.pop(role)
                operator = "consume_state" if state_policy == "linear" else "load_state"
                action = {"kind": "state", "operator": operator, "state_id": state_id,
                          "role": role, "session_ref": None}
                current = current.state_memory.apply(current, action, offset)
                output.append(action)
            # The send must stay last in its IR rule, after any state creation.
            tail = atoms[-1:] if atoms and atoms[-1]["kind"] == "send" else []
            prefix = atoms[:-1] if tail else atoms
            for action in prefix:
                search_budget.check()
                if action["kind"] == "derive":
                    rule = KnowledgeDerivation(action["derivation_id"], role, tuple(action["requires"]),
                                               tuple(action["produces"]), action["operator"])
                    current = current.derive(rule, offset + len(output))
                elif action["kind"] == "receive":
                    packet = network[action["message_index"]]
                    if packet["sender"] != action["sender"] or packet["fields"] != action["fields"]:
                        raise ValueError("unmatched receive")
                    for ref in action["fields"]:
                        search_budget.check()
                        current.data[role].add(ref)
                        current.sources[role].setdefault(ref, {"source": "received_from_network",
                            "action_index": offset + len(output), "sender": action["sender"],
                            "sender_source": deepcopy(packet["sources"][ref])})
                else:
                    raise ValueError("unsupported rule action")
                output.append(action)
            future = set()
            for later in blocks[index + 1:]:
                search_budget.check()
                if later["role"] == role:
                    for action in later["actions"]:
                        future.update(action.get("requires", []) if action["kind"] == "derive"
                                      else action["fields"] if action["kind"] == "send" else [])
            live = (current.data[role] | current.verified[role]) - public - keys
            needed = live & future
            choices = [needed] if not needed or needed == live else [needed, live]
            for carry in choices:
                search_budget.attempt()
                search_budget.reserve_node()
                reserved[0] += 1
                branch, next_pending, next_network = current.copy(), dict(pending), deepcopy(network)
                branch_actions = deepcopy(output)
                if carry:
                    state_id = f"HostWitnessContinuation{len(branch.state_memory.created) + 1:03d}"
                    slot = {"state_id": state_id, "owner": role, "session_ref": None,
                            "fields": sorted(carry), "persistent": state_policy == "persistent"}
                    checked = ProtocolStateMemory.initial([slot], {}, [], initial, types, owners)
                    branch.state_memory.slots.update(checked.slots)
                    if state_policy == "linear":
                        branch.state_memory.required_consumed.add(state_id)
                    action = {"kind": "state", "operator": "create_state", "state_id": state_id,
                              "role": role, "session_ref": None}
                    branch = branch.state_memory.apply(branch, action, offset + len(branch_actions))
                    branch_actions.append(action)
                    next_pending[role] = state_id
                for action in tail:
                    search_budget.check()
                    if not set(action["fields"]) <= branch.data[role]:
                        raise ValueError("send has unavailable fields")
                    next_network[action["message_index"]] = {
                        "sender": role, "fields": list(action["fields"]),
                        "sources": {ref: deepcopy(branch.sources[role][ref]) for ref in action["fields"]}}
                    branch_actions.append(action)
                lost = []
                if index + 1 < len(blocks):
                    lost = sorted((branch.data[role] | branch.verified[role]) & volatile[role])
                    branch.state_memory.leave_send_scope(branch, role)
                serial += 1
                heappush(queue, (stored_count + len(carry), serial, index + 1, branch,
                    next_pending, next_network, [*selected, {"role": role, "actions": branch_actions,
                                                           "scope_exit_values": lost}]))
                generated += 1
                counters["generated_nodes"] = generated
        except (ValueError, KeyError) as exc:
            raise SemanticActionError("search.state_scope_invalid", "state_plan", str(exc)) from exc
    return {"found": False, "status": "budget_exhausted" if queue else "exhausted_finite_space",
            "expanded_nodes": expanded, "generated_nodes": generated, "proof_authority": "none"}
