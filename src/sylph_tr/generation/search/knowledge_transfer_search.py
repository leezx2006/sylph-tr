"""Finite planning over role-local knowledge, without named protocol phases."""

from dataclasses import dataclass
from heapq import heappop, heappush
from itertools import combinations
from typing import Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.knowledge_frontier import KnowledgeFrontier
from sylph_tr.generation.search.knowledge_frontier import validate_planning_domain
from sylph_tr.generation.search.knowledge_state_memory import ProtocolStateMemory
from sylph_tr.generation.search.knowledge_search_guidance import KnowledgeSearchGuidance
from sylph_tr.generation.search.search_budget import SearchBudget
from sylph_tr.generation.search.search_budget import SearchStopped


@dataclass(frozen=True)
class KnowledgeDerivation:
    derivation_id: str
    role: str
    requires: tuple[str, ...]
    produces: tuple[str, ...]
    operator: str = "derive_opaque"


@dataclass(frozen=True)
class DeliveryRequirement:
    delivery_id: str
    sender: str
    receiver: str
    fields: tuple[str, ...]
    after_derivations: tuple[str, ...] = ()


@dataclass
class _Node:
    knowledge: KnowledgeFrontier
    fired: set
    actions: list
    messages: list
    delivered: frozenset
    message_count: int = 0
    field_count: int = 0


def _search_policy():
    return {"algorithm": "bounded_goal_guided_partial_expansion",
            "successor_batch_size": 1, "optimality_guaranteed": False,
            "heuristic_is_cost_lower_bound": False,
            "queue_accounting": "candidates_and_retained_parent_cursors",
            "goal_test": "unchanged_full_obligations_and_witness_exclusion"}


def search_knowledge_transfers(
    *,
    initial_knowledge: Mapping[str, set[str]],
    derivations: Sequence[KnowledgeDerivation],
    required_knowledge: Mapping[str, set[str]],
    transferable_values: set[str],
    max_messages: int,
    max_nodes: int = 4096,
    allowed_edges: set[tuple[str, str]] | None = None,
    required_deliveries: Sequence[DeliveryRequirement] = (),
    excluded_witness_sha256: Sequence[str] = (),
    derivation_policy: str = "eager_closure",
    value_types: Mapping[str, str] | None = None,
    value_owners: Mapping[str, str] | None = None,
    state_slots: Sequence[Mapping] = (),
    volatile_values: Mapping[str, set[str]] | None = None,
    required_consumed_states: Sequence[str] | set[str] = (),
    operator_priority: Sequence[str] = (),
    search_budget: SearchBudget | None = None,
) -> dict:
    """Search with cooperative task-wide accounting and bounded default fanout.

    ``max_nodes`` remains the per-call expansion cap. The separate budget also
    counts materialized logical candidates (including subsequently discarded
    duplicates), queue reservations and branch attempts. Retained parent
    cursors keep their original queue reservation, so a one-slot queue cannot
    fit both a parent and its child. This is cooperative accounting, not a
    process-memory limit. Cursors are in-memory only, not durable checkpoints.
    """
    if type(max_nodes) is not int or max_nodes < 1:
        raise ValueError("search node budget must be a positive integer")
    budget = search_budget if search_budget is not None else SearchBudget.for_nodes(max_nodes)
    if not isinstance(budget, SearchBudget):
        raise ValueError("search_budget must be a host SearchBudget")
    stats = {"expanded_nodes": 0, "generated_nodes": 0, "reserved_nodes": 0}
    try:
        with budget.run():
            result = _search_knowledge_transfers(
                initial_knowledge=initial_knowledge, derivations=derivations,
                required_knowledge=required_knowledge, transferable_values=transferable_values,
                max_messages=max_messages, max_nodes=max_nodes, allowed_edges=allowed_edges,
                required_deliveries=required_deliveries, excluded_witness_sha256=excluded_witness_sha256,
                derivation_policy=derivation_policy, value_types=value_types, value_owners=value_owners,
                state_slots=state_slots, volatile_values=volatile_values,
                required_consumed_states=required_consumed_states, operator_priority=operator_priority,
                _budget=budget, _stats=stats,
            )
            budget.check()
    except SearchStopped as stop:
        result = {"found": False, "status": stop.status, "stop_reason": stop.reason,
                  "expanded_nodes": stats["expanded_nodes"], "generated_nodes": stats["generated_nodes"],
                  "pending_reservations_at_stop": stats["reserved_nodes"],
                  "max_nodes": max_nodes, "max_messages": max_messages,
                  "derivation_policy": derivation_policy, "proof_authority": "none"}
    finally:
        # There is no durable heap/cursor checkpoint in this version. Release
        # memory reservations on EVERY exit, never refund the consumed work.
        budget.release_nodes(stats["reserved_nodes"])
    return {**result, "search_policy": _search_policy(),
            "search_progress": {key: value for key, value in stats.items()
                                if key not in {"reserved_nodes", "expanded_nodes", "generated_nodes"}},
            "budget_report": budget.report(), "frontier_resume_supported": False}


def _search_knowledge_transfers(
    *,
    initial_knowledge: Mapping[str, set[str]],
    derivations: Sequence[KnowledgeDerivation],
    required_knowledge: Mapping[str, set[str]],
    transferable_values: set[str],
    max_messages: int,
    max_nodes: int = 4096,
    allowed_edges: set[tuple[str, str]] | None = None,
    required_deliveries: Sequence[DeliveryRequirement] = (),
    excluded_witness_sha256: Sequence[str] = (),
    derivation_policy: str = "eager_closure",
    value_types: Mapping[str, str] | None = None,
    value_owners: Mapping[str, str] | None = None,
    state_slots: Sequence[Mapping] = (),
    volatile_values: Mapping[str, set[str]] | None = None,
    required_consumed_states: Sequence[str] | set[str] = (),
    operator_priority: Sequence[str] = (),
    _budget: SearchBudget,
    _stats: dict,
) -> dict:
    """Find a goal-guided positive witness, without a minimum-cost guarantee.

    Derivations are local rules, not cryptographic proof axioms. A transfer
    delivers explicit fields only; it never inverts an opaque value. Optional
    state slots restore explicitly volatile fields lost at outgoing sends;
    their create/load/consume operations are queued search successors. This
    finite fragment does not model arbitrary rule boundaries or concurrent
    sessions. Adversarial traces and authentication still require Tamarin.
    """
    # Late import keeps the general search module independent at import time.
    from sylph_tr.generation.search.signature_operator_search import _validate_operator_priority
    from sylph_tr.generation.search.signature_operator_search import _operator_guidance_audit
    priority = _validate_operator_priority(operator_priority)
    ranks = {operator: index for index, operator in enumerate(priority)}
    if type(max_nodes) is not int or max_nodes < 1 or type(max_messages) is not int or max_messages < 0:
        raise ValueError("search budgets must be bounded nonnegative integers")
    if derivation_policy not in ("eager_closure", "interleaved"):
        raise ValueError("derivation_policy must be eager_closure or interleaved")
    if (isinstance(excluded_witness_sha256, (str, bytes))
            or any(not isinstance(value, str) or len(value) != 64
                   or any(c not in "0123456789abcdef" for c in value) for value in excluded_witness_sha256)):
        raise ValueError("excluded witnesses must be lowercase SHA256 digests")
    excluded = set(excluded_witness_sha256)
    roles = sorted(initial_knowledge)
    if not roles or not set(required_knowledge) <= set(roles):
        raise ValueError("required knowledge must name declared roles")
    ordered_derivations = sorted(derivations, key=lambda row: row.derivation_id)
    if len({row.derivation_id for row in derivations}) != len(derivations) or any(row.role not in roles for row in derivations):
        raise ValueError("derivations need unique IDs and declared roles")
    edges = sorted(allowed_edges if allowed_edges is not None else {
        (sender, receiver) for sender in roles for receiver in roles if sender != receiver
    })
    ranked_operators = [row.operator for row in ordered_derivations]
    if edges:
        ranked_operators.extend(["send", "receive"])
    if state_slots or volatile_values is not None or required_consumed_states:
        ranked_operators.extend(["create_state", "load_state", "consume_state"])
    guidance_matches = bool(set(priority) & set(ranked_operators))

    def priority_key(actions):
        if not guidance_matches:
            return ()
        # Transfer is one search edge containing both wire endpoints. Stable
        # action/derivation IDs, eager closure and enabled successors stay intact.
        return tuple(ranks.get(operator, len(priority)) for action in actions
                     for operator in (["send", "receive"] if action["kind"] == "transfer"
                                      else [action.get("operator", "")]))

    guidance = ({"retrieval_guidance": {
        **_operator_guidance_audit(priority, ranked_operators,
            scope="knowledge_partial_expansion_equal_goal_and_cost",
            cost_fields=["host_goal_gaps", "message_count", "field_count"]),
        "effect": "cursor_tie_break_and_enabled_local_branch_order_not_a_hard_constraint",
        "local_successor_order": "goal_related_first_then_operator_priority_then_derivation_id",
        "max_nodes": max_nodes, "max_messages": max_messages,
        "eager_closure_order": "unchanged_derivation_id_order",
        "state_schedule_priority": "not_applied",
    }} if priority else {})
    if any(sender not in roles or receiver not in roles or sender == receiver for sender, receiver in edges):
        raise ValueError("transport edges must connect distinct declared roles")
    delivery_ids = {row.delivery_id for row in required_deliveries}
    if len(delivery_ids) != len(required_deliveries) or any(
        (row.sender, row.receiver) not in edges or not row.fields
        or not set(row.fields) <= transferable_values
        or not set(row.after_derivations) <= {rule.derivation_id for rule in derivations}
        for row in required_deliveries
    ):
        raise ValueError("delivery obligations must name permitted fields, edges and derivations")

    if value_types is not None:
        validate_planning_domain(initial_knowledge, derivations, required_knowledge,
                                 transferable_values, value_types, value_owners or {})
    elif value_owners is not None:
        raise ValueError("planning: owners require a typed domain")

    state_memory = (ProtocolStateMemory.initial(state_slots, volatile_values or {}, required_consumed_states,
                                               roles, value_types, value_owners or {})
                    if state_slots or volatile_values is not None or required_consumed_states else None)
    goal_guidance = KnowledgeSearchGuidance(roles, ordered_derivations, required_knowledge,
        transferable_values, edges, required_deliveries, state_memory, _budget.check)

    def close(knowledge, fired, actions):
        _budget.check()
        knowledge = knowledge.copy()
        fired, actions = set(fired), list(actions)
        if derivation_policy == "interleaved":
            return knowledge, fired, actions
        changed = True
        while changed:
            _budget.check()
            changed = False
            for rule in ordered_derivations:
                _budget.check()
                if rule.derivation_id not in fired and set(rule.requires) <= knowledge.available(rule.role):
                    knowledge = knowledge.derive(rule, len(actions))
                    fired.add(rule.derivation_id)
                    actions.append({"kind": "derive", "derivation_id": rule.derivation_id,
                                    "operator": rule.operator, "role": rule.role,
                                    "requires": list(rule.requires), "produces": list(rule.produces)})
                    changed = True
        _budget.check()
        return knowledge, fired, actions

    def state_key(knowledge, fired, delivered, actions):
        semantic_state = (tuple((role, tuple(sorted(knowledge.available(role)))) for role in roles), tuple(sorted(fired)), tuple(sorted(delivered)))
        if knowledge.state_memory is not None:
            memory = knowledge.state_memory
            semantic_state += (tuple(sorted(memory.active)), tuple(sorted(memory.created)),
                               tuple(sorted(memory.consumed)), tuple(sorted(memory.read)))
        # Excluding a path invalidates dominance by final knowledge alone:
        # another history with the same knowledge may still be a valid candidate.
        return (semantic_state, canonical_sha256(actions)) if excluded else semantic_state

    def reserve():
        _budget.reserve_node()
        _stats["generated_nodes"] += 1
        _stats["reserved_nodes"] += 1

    def release():
        _budget.release_nodes()
        _stats["reserved_nodes"] -= 1

    def successors(node):
        """Yield descriptors, not frontier copies. Keep only a linear shortlist.

        Relevant bundles are tried first; ALL other subsets remain in the lazy
        tail. Relevance is never a legality test or a pruning justification.
        """
        knowledge, fired = node.knowledge, node.fired
        deferred_states = []
        if knowledge.state_memory is not None:
            memory = knowledge.state_memory
            state_actions = []
            for action in memory.successors(knowledge):
                _budget.check()
                state_actions.append(action)
            for action in sorted(state_actions, key=lambda row: (
                    row["state_id"] not in memory.required_consumed, row["state_id"], row["operator"])):
                _budget.check()
                slot = memory.slots[action["state_id"]]
                useful = action["state_id"] in goal_guidance.relevant_state_ids
                restores = bool(set(slot["fields"]) - knowledge.available(slot["owner"]))
                protects_volatile = bool(set(slot["fields"]) & memory.volatile.get(slot["owner"], set()))
                completes_state_goal = (action["operator"] == "consume_state"
                    and action["state_id"] in memory.required_consumed and not protects_volatile)
                if useful and (action["operator"] == "create_state" or restores or completes_state_goal):
                    yield ("state", action)
                else:
                    deferred_states.append(action)
        deferred_rules = []
        if derivation_policy == "interleaved":
            enabled = []
            for rule in ordered_derivations:
                _budget.check()
                if rule.derivation_id not in fired and set(rule.requires) <= knowledge.available(rule.role):
                    enabled.append(rule)
            for rule in sorted(enabled, key=lambda row: (ranks.get(row.operator, len(priority)), row.derivation_id)):
                _budget.check()
                if rule.derivation_id in goal_guidance.relevant_derivation_ids:
                    yield ("derive", rule)
                else:
                    deferred_rules.append(rule)

        preferred = set()
        if node.message_count < max_messages:
            for obligation in sorted(required_deliveries, key=lambda row: row.delivery_id):
                _budget.check()
                if (obligation.delivery_id not in node.delivered
                        and set(obligation.after_derivations) <= fired
                        and set(obligation.fields) <= knowledge.data[obligation.sender]):
                    yield ("delivery", obligation)

            bundles = []
            for sender, receiver in edges:
                _budget.check()
                available = (knowledge.data[sender] - knowledge.data[receiver]) & transferable_values
                suggestions = [(0, set(required_knowledge.get(receiver, ())) & available)]
                for rule in ordered_derivations:
                    _budget.check()
                    if (rule.role == receiver and rule.derivation_id not in fired
                            and rule.derivation_id in goal_guidance.relevant_derivation_ids):
                        missing = set(rule.requires) - knowledge.available(receiver)
                        suggestions.append((1, missing & available))
                suggestions.append((2, goal_guidance.needed[receiver] & available))
                for tier, fields in suggestions:
                    _budget.check()
                    signature = (sender, receiver, tuple(sorted(fields)))
                    if fields and signature not in preferred:
                        preferred.add(signature)
                        bundles.append((tier, len(fields), *signature))
            for _, _, sender, receiver, fields in sorted(bundles):
                _budget.check()
                yield ("transfer", (sender, receiver, fields))

        # Consuming an intact slot early may be a dead end, not an illegal
        # action. Retain it, along with unrelated local operations.
        for action in deferred_states:
            _budget.check()
            yield ("state", action)
        for rule in deferred_rules:
            _budget.check()
            yield ("derive", rule)
        if node.message_count == max_messages:
            return
        for sender, receiver in edges:
            _budget.check()
            available = sorted((knowledge.data[sender] - knowledge.data[receiver]) & transferable_values)
            for size in range(1, len(available) + 1):
                for fields in combinations(available, size):
                    _budget.check()
                    if (sender, receiver, fields) not in preferred:
                        yield ("transfer", (sender, receiver, fields))

    def materialize(node, descriptor):
        # Caller reserves the logical child before any frontier/action copies.
        kind, value = descriptor
        actions, fired, delivered = node.actions, node.fired, node.delivered
        if kind == "derive":
            rule = value
            knowledge = node.knowledge.derive(rule, len(actions))
            action = {"kind": "derive", "derivation_id": rule.derivation_id,
                      "operator": rule.operator, "role": rule.role,
                      "requires": list(rule.requires), "produces": list(rule.produces)}
            return _Node(knowledge, fired | {rule.derivation_id}, [*actions, action],
                         node.messages, delivered, node.message_count, node.field_count)
        if kind == "state":
            knowledge = node.knowledge.state_memory.apply(node.knowledge, value, len(actions))
            knowledge, fired, actions = close(knowledge, fired, [*actions, value])
            return _Node(knowledge, fired, actions, node.messages, delivered,
                         node.message_count, node.field_count)
        if kind == "delivery":
            sender, receiver, fields = value.sender, value.receiver, value.fields
            delivered = delivered | {value.delivery_id}
        else:
            sender, receiver, fields = value
        message = {"sender": sender, "receiver": receiver, "fields": list(fields)}
        action = {"kind": "transfer", **message}
        if kind == "delivery":
            action["satisfies_delivery"] = value.delivery_id
        knowledge = node.knowledge.transfer(sender, receiver, fields, len(actions))
        knowledge, fired, actions = close(knowledge, fired, [*actions, action])
        return _Node(knowledge, fired, actions, [*node.messages, message], delivered,
                     node.message_count + 1, node.field_count + len(fields))

    reserve()
    initial_frontier = KnowledgeFrontier.initial(initial_knowledge, value_types, value_owners)
    initial_frontier.state_memory = state_memory
    knowledge, fired, actions = close(initial_frontier, set(), [])
    pending = _Node(knowledge, fired, actions, [], frozenset())
    _stats.update(initial_goal_gaps=goal_guidance.features(knowledge, fired, frozenset()),
                  successor_batches=0, reopened_nodes=0)
    queue = []
    # Heuristic order is not uniform-cost. A cheaper arrival must reopen a
    # semantic state, especially when max_messages limits its continuation.
    visited = {}
    expanded, serial = 0, 0
    while pending is not None or queue:
        _budget.check()
        if pending is not None:
            node, pending = pending, None
            knowledge, fired, actions = node.knowledge, node.fired, node.actions
            key = state_key(knowledge, fired, node.delivered, actions)
            cost = (node.message_count, node.field_count)
            if key in visited and visited[key] <= cost:
                release()
                continue
            if expanded >= max_nodes:
                pending = node
                break
            _budget.expand()
            if key in visited:
                _stats["reopened_nodes"] += 1
            visited[key] = cost
            expanded += 1
            _stats["expanded_nodes"] = expanded
            # Actual goal test, NEVER the heuristic or retrieval score.
            if (delivery_ids <= node.delivered
                    and all(set(values) <= knowledge.available(role) for role, values in required_knowledge.items())
                    and (knowledge.state_memory is None or knowledge.state_memory.required_consumed <= knowledge.state_memory.consumed)
                    and canonical_sha256(actions) not in excluded):
                _stats["final_goal_gaps"] = goal_guidance.features(knowledge, fired, node.delivered)
                return {
                    "found": True, "status": "witness_found", "messages": node.messages, "actions": actions,
                    "final_knowledge": {role: sorted(knowledge.available(role)) for role in roles},
                    **({"typed_frontier": knowledge.snapshot()} if value_types is not None else {}),
                    **({"state_operations": sum(action["kind"] == "state" for action in actions)}
                       if knowledge.state_memory is not None else {}),
                    "cost": {"messages": node.message_count, "fields": node.field_count},
                    "expanded_nodes": expanded, "generated_nodes": _stats["generated_nodes"],
                    "derivation_policy": derivation_policy,
                    "witness_sha256": canonical_sha256(actions), "proof_authority": "none", **guidance,
                }
            cursor_priority = (goal_guidance.priority(knowledge, fired, node.delivered),
                               *cost, priority_key(actions))
            serial += 1
            # The parent's existing reservation now pays for its lazy cursor.
            # No extra node is generated when the cursor is resumed.
            heappush(queue, (cursor_priority, serial, node, successors(node)))
            continue

        cursor_priority, _, node, cursor = heappop(queue)
        key = state_key(node.knowledge, node.fired, node.delivered, node.actions)
        if visited[key] < (node.message_count, node.field_count):
            release()
            continue
        try:
            descriptor = next(cursor)
        except StopIteration:
            release()
            continue
        if expanded >= max_nodes:
            # The unmaterialized successor proves this is not finite exhaustion.
            serial += 1
            heappush(queue, (cursor_priority, serial, node, cursor))
            break
        _budget.attempt()
        reserve()
        pending = materialize(node, descriptor)
        _stats["successor_batches"] += 1
        serial += 1
        heappush(queue, (cursor_priority, serial, node, cursor))
        # Check this child before generating any more siblings. A generated
        # witness can be accepted exactly at the generation/attempt limit.
    return {
        "found": False, "status": "budget_exhausted" if queue or pending else "exhausted_finite_space",
        **({"stop_reason": "max_nodes"} if queue or pending else {}),
        "expanded_nodes": expanded, "generated_nodes": _stats["generated_nodes"],
        "max_nodes": max_nodes, "max_messages": max_messages, "proof_authority": "none",
        "derivation_policy": derivation_policy,
        **guidance,
    }
