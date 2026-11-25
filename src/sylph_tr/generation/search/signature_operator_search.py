"""Deterministic typed-operator search for the signature protocol pilot.

This module deliberately does not import the legacy signed-challenge vertical
slice.  It searches message-edge and state-carrier choices from the frozen
Requirement Environment, elaborates every candidate through the ordinary
Semantic Action kernel, and returns no proof claim.  Rule Seal and complete
Tamarin verification remain downstream obligations.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from heapq import heappop, heappush
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.search_budget import SearchBudget
from sylph_tr.generation.search.search_budget import SearchStopped
from sylph_tr.generation.search.search_budget import STOP_STATUSES
from sylph_tr.generation.planning.signature_atomic_contract import SIGNATURE_TYPED_CONTRACT_VERSION
from sylph_tr.generation.planning.signature_atomic_contract import typed_atomic_contract
from sylph_tr.generation.planning.signature_atomic_contract import validate_signature_atomic_application

from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_VERSION
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.generation.planning.compiled_candidate import CompiledCandidate
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


SIGNATURE_OPERATOR_SEARCH_VERSION = "sylph-tr.signature-operator-search/1.0"
SIGNATURE_ATOMIC_OPERATOR_VERSION = "sylph-tr.signature-atomic-operator/1.0"
SIGNATURE_EXECUTABLE_BINDING_VERSION = "sylph-tr.signature-atomic-operator/2.0"
SIGNATURE_EXECUTABLE_KEY_VERSION = "sylph-tr.signature-atomic-operator/3.0"


_ATOMIC_OPERATOR_DESCRIPTIONS: dict[str, dict[str, Any]] = {
    "fresh": {"inputs": [], "outputs": ["fresh_value"], "effect": "knowledge"},
    "send": {"inputs": ["message_fields"], "outputs": ["network_message"], "effect": "network"},
    "receive": {"inputs": ["network_message"], "outputs": ["message_fields"], "effect": "knowledge"},
    "construct_transcript": {"inputs": ["components"], "outputs": ["transcript"], "effect": "knowledge"},
    "sign": {"inputs": ["signing_key", "transcript"], "outputs": ["signature"], "effect": "knowledge"},
    "reconstruct_transcript": {"inputs": ["components"], "outputs": ["local_transcript"], "effect": "knowledge"},
    "verify_signature": {"inputs": ["verification_key", "local_transcript", "signature"], "outputs": ["verified"], "effect": "knowledge"},
    "create_state": {"inputs": ["state_fields"], "outputs": ["linear_state"], "effect": "state_create"},
    "load_state": {"inputs": ["state"], "outputs": ["state_fields"], "effect": "state_read"},
    "consume_state": {"inputs": ["linear_state"], "outputs": ["state_fields"], "effect": "state_consume"},
    "emit_running": {"inputs": ["event_arguments"], "outputs": ["running_event"], "effect": "event"},
    "emit_commit": {"inputs": ["verified", "event_arguments"], "outputs": ["commit_event"], "effect": "event"},
    "emit_secret": {"inputs": ["secret"], "outputs": ["secret_event"], "effect": "event"},
    "check_equality": {"inputs": ["left", "right"], "outputs": ["equality_guard"], "effect": "guard"},
    "derive_public_key": {"inputs": ["signing_key"], "outputs": ["verification_key"], "effect": "knowledge"},
    "bind_identity": {"inputs": ["identity", "transcript"], "outputs": ["bound_transcript"], "effect": "knowledge"},
    "bind_context": {"inputs": ["context", "transcript"], "outputs": ["bound_transcript"], "effect": "knowledge"},
    "terminate": {"inputs": [], "outputs": ["terminal_transition"], "effect": "control"},
}

_ALLOWED_VALUE_SOURCES = (
    "initial_knowledge",
    "freshly_generated",
    "received_from_network",
    "loaded_from_state",
    "deterministically_derived",
    "cryptographically_derived",
)

_IR_OPERATION_BY_ATOMIC_OPERATOR = {
    "fresh": "fresh_value",
    "send": "send_message",
    "receive": "receive_message",
    "construct_transcript": "build_transcript",
    "sign": "sign_registered",
    "reconstruct_transcript": "build_transcript",
    "verify_signature": "verify_registered_signature",
    "create_state": "create_state",
    "load_state": "read_persistent_state",
    "consume_state": "consume_state",
    "emit_running": "emit_running",
    "emit_commit": "emit_commit",
    "emit_secret": "emit_secret",
    "check_equality": "compare_bound_field",
    "derive_public_key": "host_key_derivation",
    "bind_identity": "build_transcript",
    "bind_context": "build_transcript",
    "terminate": "terminate",
}


def _validate_operator_priority(value: Sequence[str]) -> tuple[str, ...]:
    """Validate advisory IDs against the host-owned vocabulary, not RAG text."""
    if (isinstance(value, (str, bytes)) or not isinstance(value, Sequence)
            or any(not isinstance(item, str) for item in value)
            or len(set(value)) != len(value)
            or any(item not in _ATOMIC_OPERATOR_DESCRIPTIONS for item in value)):
        raise SemanticActionError(
            "search.invalid_operator_priority", "operator_priority",
            "operator_priority must contain unique host-owned atomic operator IDs",
        )
    return tuple(value)


def _operator_guidance_audit(priority: Sequence[str], operators: Sequence[str], *,
                             scope: str, cost_fields: Sequence[str]) -> dict[str, Any]:
    present = set(operators)
    return {
        "operator_priority": list(priority), "scope": scope,
        "matched_operator_ids": [item for item in priority if item in present],
        "unmatched_operator_ids": [item for item in priority if item not in present],
        "ranking_after": list(cost_fields),
        "effect": "equal_cost_queue_tie_break_only_not_a_hard_constraint",
        "selection_change_claim": "not_measured",
        "proof_authority": "none",
    }


def _closed_atomic_contract(operator_id: str, *, version: str = SIGNATURE_ATOMIC_OPERATOR_VERSION) -> dict[str, Any]:
    if version == SIGNATURE_TYPED_CONTRACT_VERSION:
        return typed_atomic_contract(operator_id)
    if version not in (SIGNATURE_ATOMIC_OPERATOR_VERSION, SIGNATURE_EXECUTABLE_BINDING_VERSION, SIGNATURE_EXECUTABLE_KEY_VERSION):
        raise ValueError("unsupported signature atomic contract version")
    descriptor = _ATOMIC_OPERATOR_DESCRIPTIONS[operator_id]
    effect = str(descriptor["effect"])
    contract = {
        "inputs": list(descriptor["inputs"]),
        "outputs": list(descriptor["outputs"]),
        "type_constraints": "checked_against_requirement_semantic_types",
        "owner_constraints": "checked_against_role_and_key_ownership",
        "allowed_sources": list(_ALLOWED_VALUE_SOURCES),
        "preconditions": ["all inputs are locally derivable before execution"],
        "state_effect": effect if effect.startswith("state_") else "none",
        "knowledge_effect": effect if effect == "knowledge" else "none",
        "failure_conditions": [
            "unbound input",
            "type mismatch",
            "owner mismatch",
        ],
        "ir_operation": _IR_OPERATION_BY_ATOMIC_OPERATOR[operator_id],
        "network_or_event_effect": (
            effect if effect in {"network", "event"} else "none"
        ),
    }
    if version in (SIGNATURE_EXECUTABLE_BINDING_VERSION, SIGNATURE_EXECUTABLE_KEY_VERSION) and operator_id in {"bind_identity", "bind_context"}:
        field = "identity_ref" if operator_id == "bind_identity" else "context_ref"
        contract.update({
            "inputs": ["transcript_ref", field], "outputs": ["output_ref"],
            "type_constraints": {"transcript_ref": ["Transcript"], "output_ref": ["Transcript"],
                                 field: ["Agent"] if operator_id == "bind_identity" else ["Request", "Payload", "SessionId"]},
            "preconditions": ["all inputs are locally derivable before execution", "output is unbound",
                              "host transcript relation equals the ordered input pair"],
            "ir_operation": operator_id,
            "failure_conditions": ["unbound input", "type mismatch", "duplicate output",
                                   "missing or mismatched host transcript relation"],
        })
    if version == SIGNATURE_EXECUTABLE_KEY_VERSION and operator_id == "derive_public_key":
        contract.update({
            "inputs": ["key_ref"], "outputs": ["output_ref"],
            "type_constraints": {"key_ref": "owned signing_private key declaration", "output_ref": "VerificationKey<current role>"},
            "preconditions": ["current role owns the signing private key", "output is unbound"],
            "ir_operation": "derive_public_key",
        })
    if version == SIGNATURE_EXECUTABLE_KEY_VERSION and operator_id == "verify_signature":
        contract.update({
            "inputs": ["verification_key", "local_transcript", "signature", "public_key_ref"],
            "preconditions": ["all inputs are locally derivable", "trusted identity key declaration",
                              "advertised key equals trusted registered key", "signature verification succeeds"],
        })
    return contract


def signature_atomic_operator_catalog(*, version: str = SIGNATURE_ATOMIC_OPERATOR_VERSION) -> dict[str, Any]:
    """Return the closed atomic vocabulary used by the pilot search."""

    operators = []
    for operator_id in sorted(_ATOMIC_OPERATOR_DESCRIPTIONS):
        contract = _closed_atomic_contract(operator_id, version=version)
        body = {
            "schema_version": version,
            "operator_id": operator_id,
            "contract": contract,
            "deterministic": True,
            "proof_authority": "none",
        }
        operators.append({**body, "source_hash": canonical_sha256(body)})
    catalog_body = {
        "schema_version": version,
        "operators": operators,
        "proof_authority": "none",
    }
    return {**catalog_body, "catalog_sha256": canonical_sha256(catalog_body)}


@dataclass(frozen=True, slots=True)
class _Candidate:
    candidate_id: str
    challenge_message: str
    response_message: str
    prerequisite_messages: tuple[str, ...]
    confirmation_messages: tuple[str, ...]
    state_id: str
    state_is_synthetic: bool
    state_persistent: bool
    cost: int


def _failure(code: str, message: str, *, search: Mapping[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema_version": SIGNATURE_OPERATOR_SEARCH_VERSION,
        "supported": False,
        "diagnostics": [{"code": code, "message": message}],
        "proof_authority": "none",
    }
    if search is not None:
        body["search"] = dict(search)
    return body


def _unique_signature_contract(env: RequirementEnvironment) -> tuple[str, dict[str, str]] | None:
    relations = env.semantic_relations or {}
    rows = [
        (str(verified), {str(key): str(value) for key, value in relation.items()})
        for verified, relation in relations.get("authentications", {}).items()
        if isinstance(relation, Mapping) and relation.get("kind") == "signature"
    ]
    return rows[0] if len(rows) == 1 else None


def _candidate_space(
    env: RequirementEnvironment,
    *,
    signer: str,
    verifier: str,
    challenge_ref: str,
    evidence_ref: str,
    constraints: Mapping[str, Any],
    search_budget: SearchBudget,
    reserved: list[int],
) -> list[_Candidate]:
    ordered = list(env.messages)
    responses = []
    for message_id, row in env.messages.items():
        search_budget.attempt()
        if row["sender"] == signer and row["receiver"] == verifier:
            responses.append(message_id)
    candidates: list[_Candidate] = []
    for response_message in responses:
        search_budget.attempt()
        response_index = ordered.index(response_message)
        challenge_edges = []
        for message_id, row in env.messages.items():
            search_budget.attempt()
            if (row["sender"] == verifier and row["receiver"] == signer
                    and ordered.index(message_id) < response_index):
                challenge_edges.append(message_id)
        for challenge_message in challenge_edges:
            search_budget.attempt()
            challenge_index = ordered.index(challenge_message)
            declared_prerequisite_edges = []
            for message_id, row in env.messages.items():
                search_budget.attempt()
                if (row["sender"] == signer and row["receiver"] == verifier
                        and ordered.index(message_id) < challenge_index):
                    declared_prerequisite_edges.append(message_id)
            # A declared earlier message is a frozen flow obligation, not an
            # optional optimization.  Omitting it can leave Tamarin with a
            # provable but semantically incomplete sub-protocol.
            confirmation_edges = []
            for message_id, row in env.messages.items():
                search_budget.attempt()
                if (row["sender"] == verifier and row["receiver"] == signer
                        and ordered.index(message_id) > response_index):
                    confirmation_edges.append(message_id)
            state_options: list[tuple[str, bool, bool, int]] = []
            for state_id, row in env.states.items():
                search_budget.attempt()
                if row["owner"] == verifier:
                    state_options.append((state_id, False, bool(row["persistent"]), 0))
            if constraints.get("explore_state_reuse_first") is True:
                state_options.append(
                    (
                        f"{challenge_ref}ReplayableCache",
                        True,
                        True,
                        -20,
                    )
                )
            state_options.append(
                (f"{challenge_ref}Pending", True, False, 0)
            )
            for state_id, synthetic, persistent, cost_adjustment in state_options:
                search_budget.attempt()
                search_budget.reserve_node()
                reserved[0] += 1
                # Prefer candidates that reuse declared edges while keeping a
                # single linear carrier.  Tie-breaking is entirely lexical.
                cost = (
                    10
                    + (2 if synthetic else 0)
                    + len(declared_prerequisite_edges)
                    + len(confirmation_edges)
                    + cost_adjustment
                )
                candidate_body = {
                    "challenge_message": challenge_message,
                    "response_message": response_message,
                    "prerequisite_messages": declared_prerequisite_edges,
                    "confirmation_messages": confirmation_edges,
                    "state_id": state_id,
                    "state_is_synthetic": synthetic,
                    "state_persistent": persistent,
                    "challenge_ref": challenge_ref,
                    "evidence_ref": evidence_ref,
                }
                candidates.append(
                    _Candidate(
                        candidate_id=canonical_sha256(candidate_body)[:16],
                        challenge_message=challenge_message,
                        response_message=response_message,
                        prerequisite_messages=tuple(
                            declared_prerequisite_edges
                        ),
                        confirmation_messages=tuple(confirmation_edges),
                        state_id=state_id,
                        state_is_synthetic=synthetic,
                        state_persistent=persistent,
                        cost=cost,
                    )
                )
    return sorted(
        candidates,
        key=lambda row: (
            row.cost,
            row.challenge_message,
            row.response_message,
            row.prerequisite_messages,
            row.confirmation_messages,
            row.state_id,
            row.state_persistent,
            row.candidate_id,
        ),
    )


def _synthesize_message_topology(
    env: RequirementEnvironment,
    *,
    signer: str,
    verifier: str,
    transcript_ref: str,
    evidence_ref: str,
    components: Sequence[str],
    constraints: Mapping[str, Any],
) -> RequirementEnvironment:
    """Derive a minimal flow from frozen value-origin and auth obligations."""

    augmented = deepcopy(dict(env.normalized))
    signer_components = [
        ref
        for ref in components
        if ref not in env.public_values and env.value_creators.get(ref) == signer
    ]
    verifier_components = [
        ref
        for ref in components
        if ref not in env.public_values and env.value_creators.get(ref) == verifier
    ]
    messages: list[dict[str, Any]] = []
    if signer_components:
        messages.append(
            {
                "id": f"{env.protocol_id}SynthesizedPrerequisite",
                "sender": signer,
                "receiver": verifier,
                "fields": signer_components,
            }
        )
    messages.extend(
        [
            {
                "id": f"{env.protocol_id}SynthesizedChallenge",
                "sender": verifier,
                "receiver": signer,
                "fields": verifier_components,
            },
            {
                "id": f"{env.protocol_id}SynthesizedSignedResponse",
                "sender": signer,
                "receiver": verifier,
                "fields": [transcript_ref, evidence_ref],
            },
        ]
    )
    if constraints.get("require_post_verification_confirmation") is True:
        raw_confirmation_fields = constraints.get("confirmation_fields", [])
        if not isinstance(raw_confirmation_fields, list) or not raw_confirmation_fields:
            raise SemanticActionError(
                "search.confirmation_contract_missing",
                "synthesis_constraints.confirmation_fields",
                "post-verification confirmation requires at least one frozen field",
            )
        if any(
            not isinstance(ref, str) or ref not in env.values
            for ref in raw_confirmation_fields
        ):
            raise SemanticActionError(
                "search.confirmation_contract_invalid",
                "synthesis_constraints.confirmation_fields",
                "confirmation fields must reference declared semantic values",
            )
        messages.append(
            {
                "id": f"{env.protocol_id}SynthesizedConfirmation",
                "sender": verifier,
                "receiver": signer,
                "fields": list(dict.fromkeys(raw_confirmation_fields)),
            }
        )
    augmented["messages"] = messages
    return validate_requirement_environment(augmented)


def _add_unique(rows: list[str], values: Sequence[str]) -> None:
    for value in values:
        if value not in rows:
            rows.append(value)


def _atomic_origin(operator: str, instance_id: str, *, version: str = SIGNATURE_ATOMIC_OPERATOR_VERSION) -> dict[str, Any]:
    contract = _closed_atomic_contract(operator, version=version)
    source = {
        "schema_version": version,
        "operator_id": operator,
        "contract": contract,
        "deterministic": True,
        "proof_authority": "none",
    }
    return {
        "schema_version": version,
        "operator_id": operator,
        "operator_version": version,
        "operator_instance_id": instance_id,
        "source_hash": canonical_sha256(source),
        "generated_by": "deterministic_best_first_signature_operator_search",
        "proof_authority": "none",
    }


@dataclass(frozen=True, slots=True)
class _PlannableAction:
    action_id: str
    role: str
    operator: str
    operation: Mapping[str, Any]
    requires: tuple[str, ...]
    produces: tuple[str, ...]
    ends_transition: bool = False


def _best_first_operator_schedule(
    actions: Sequence[_PlannableAction],
    *,
    initial_tokens: Sequence[str],
    operator_priority: Sequence[str] = (),
    search_budget: SearchBudget | None = None,
) -> tuple[list[_PlannableAction], dict[str, Any]]:
    budget = search_budget if search_budget is not None else SearchBudget.for_nodes(4096)
    reserved = [0]
    try:
        with budget.run():
            budget.check()
            return _bounded_operator_schedule(actions, initial_tokens=initial_tokens,
                operator_priority=operator_priority, search_budget=budget, reserved=reserved)
    finally:
        budget.release_nodes(reserved[0])


def _bounded_operator_schedule(actions, *, initial_tokens, operator_priority, search_budget, reserved):
    """Find a complete dependency-respecting schedule over atomic actions."""

    priority = _validate_operator_priority(operator_priority)
    ranks = {operator: index for index, operator in enumerate(priority)}
    guidance_matches = any(action.operator in ranks for action in actions)
    by_id = {action.action_id: action for action in actions}
    if len(by_id) != len(actions):
        raise SemanticActionError(
            "search.duplicate_atomic_action",
            "operator_graph.actions",
            "atomic action identifiers must be unique",
        )
    initial = frozenset(initial_tokens)
    queue: list[
        tuple[
            int,
            int,
            tuple[int, ...],
            tuple[str, ...],
            int,
            frozenset[str],
            frozenset[str],
        ]
    ] = []
    insertion_order = 0
    search_budget.reserve_node()
    reserved[0] += 1
    heappush(
        queue,
        (len(actions), 0, (), (), insertion_order, frozenset(), initial),
    )
    visited: set[frozenset[str]] = set()
    expanded = 0
    generated = 1
    while queue:
        search_budget.check()
        _, role_switches, _, schedule_ids, _, done, tokens = heappop(queue)
        search_budget.release_nodes()
        reserved[0] -= 1
        if done in visited:
            continue
        visited.add(done)
        search_budget.expand()
        expanded += 1
        if len(done) == len(actions):
            schedule = [by_id[action_id] for action_id in schedule_ids]
            return schedule, {
                "algorithm": "deterministic_best_first_operator_scheduler",
                "expanded_states": expanded,
                "generated_states": generated,
                "scheduled_action_ids": list(schedule_ids),
                "goal_satisfied": True,
                "role_switches": role_switches,
                "tie_breaker": (
                    "remaining_actions_then_role_switches_then_operator_priority_then_lexical_action_id"
                    if priority else "remaining_actions_then_role_switches_then_lexical_action_id"
                ),
                **({"retrieval_guidance": _operator_guidance_audit(
                    priority, [action.operator for action in actions],
                    scope="operator_schedule_equal_cost_histories",
                    cost_fields=["remaining_actions", "role_switches"],
                )} if priority else {}),
            }
        enabled = []
        for action in actions:
            search_budget.attempt()
            if action.action_id not in done and set(action.requires) <= tokens:
                enabled.append(action)
        for action in sorted(enabled, key=lambda row: row.action_id):
            search_budget.reserve_node()
            reserved[0] += 1
            next_done = done | {action.action_id}
            next_tokens = tokens | set(action.produces)
            next_schedule = (*schedule_ids, action.action_id)
            next_role_switches = role_switches
            if schedule_ids and by_id[schedule_ids[-1]].role != action.role:
                next_role_switches += 1
            insertion_order += 1
            heappush(
                queue,
                (
                    len(actions) - len(next_done),
                    next_role_switches,
                    (tuple(ranks.get(by_id[action_id].operator, len(priority))
                           for action_id in next_schedule) if guidance_matches else ()),
                    next_schedule,
                    insertion_order,
                    next_done,
                    frozenset(next_tokens),
                ),
            )
            generated += 1
    unmet = {
        action.action_id: sorted(set(action.requires) - initial)
        for action in actions
        if set(action.requires) - initial
    }
    raise SemanticActionError(
        "search.operator_schedule_unsatisfiable",
        "operator_graph.actions",
        f"no complete atomic schedule exists; unmet={unmet}",
    )


def _schedule_to_plan_graph_and_origins(
    schedule: Sequence[_PlannableAction],
    *,
    protocol_id: str,
    candidate_id: str,
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Group a searched atomic schedule into role transitions and a DAG."""

    steps: list[dict[str, Any]] = []
    action_locations: dict[str, tuple[str, int]] = {}
    current: dict[str, Any] | None = None
    previous_was_boundary = False
    for action in schedule:
        if (
            current is None
            or current["role"] != action.role
            or previous_was_boundary
        ):
            current = {
                "step_id": f"searchTransition{len(steps) + 1:03d}",
                "role": action.role,
                "operations": [],
            }
            steps.append(current)
        operation_index = len(current["operations"])
        current["operations"].append(dict(action.operation))
        action_locations[action.action_id] = (
            str(current["step_id"]),
            operation_index,
        )
        # A send ends the current network rule.  Continuation-state creation
        # may also request an explicit boundary, while the main pending state
        # deliberately remains in the same rule as the challenge send.
        previous_was_boundary = action.ends_transition or action.operation.get(
            "kind"
        ) in {"terminate", "send_message"}

    graph_nodes = [
        {
            "node_id": action.action_id,
            "operator": action.operator,
            "role": action.role,
            "operation_kind": action.operation["kind"],
            "requires": list(action.requires),
            "produces": list(action.produces),
        }
        for action in schedule
    ]
    token_producer: dict[str, str] = {}
    graph_edges: list[dict[str, str]] = []
    previous_action_id: str | None = None
    for action in schedule:
        for token in action.requires:
            producer = token_producer.get(token)
            if producer is not None:
                graph_edges.append(
                    {
                        "source": producer,
                        "target": action.action_id,
                        "kind": "data_or_control_dependency",
                    }
                )
        if previous_action_id is not None:
            graph_edges.append(
                {
                    "source": previous_action_id,
                    "target": action.action_id,
                    "kind": "selected_schedule_order",
                }
            )
        for token in action.produces:
            token_producer[token] = action.action_id
        previous_action_id = action.action_id
    unique_edges = []
    seen_edges: set[tuple[str, str, str]] = set()
    for edge in graph_edges:
        key = (edge["source"], edge["target"], edge["kind"])
        if key not in seen_edges:
            unique_edges.append(edge)
            seen_edges.add(key)
    origins = []
    for action in schedule:
        step_id, operation_index = action_locations[action.action_id]
        origins.append(
            {
                "step_id": step_id,
                "operation_index": operation_index,
                "operation_kind": action.operation["kind"],
                "origin": _atomic_origin(
                    action.operator,
                    f"{protocol_id}:{candidate_id}:{action.action_id}",
                ),
            }
        )
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": protocol_id,
        "steps": steps,
    }
    return plan, {"nodes": graph_nodes, "edges": unique_edges}, origins


def _materialize_candidate(
    env: RequirementEnvironment,
    candidate: _Candidate,
    *,
    signer: str,
    verifier: str,
    transcript_ref: str,
    evidence_ref: str,
    verified_ref: str,
    challenge_ref: str,
    components: Sequence[str],
    signing_key: str,
    verification_key: str,
    running_event: str,
    commit_event: str,
    operator_priority: Sequence[str] = (),
    search_budget: SearchBudget,
) -> dict[str, Any]:
    augmented = deepcopy(dict(env.normalized))
    if env.normalized.get('source_semantics',{}).get('schema_version')=='sylph-tr.source-semantics/3.0':
        from sylph_tr.generation.planning.source_atomic_plan import propose_source_atomic_plan
        plan=propose_source_atomic_plan(env)
        projection = compile_semantic_action_plan(plan,env)
        origins=[]; nodes=[]
        for step in plan['steps']:
            for index,op in enumerate(step['operations']):
                identity=step['step_id']+':'+str(index)
                operator=next(name for name,kind in _IR_OPERATION_BY_ATOMIC_OPERATOR.items() if kind==op['kind'])
                origins.append({'step_id':step['step_id'],'operation_index':index,'operator':operator,'operation_kind':op['kind'],
                    'origin':_atomic_origin(operator,identity),'source_atomic_group':step['step_id']})
                nodes.append({'node_id':identity,'operator':operator,'role':step['role'],'operation_kind':op['kind']})
        return CompiledCandidate({'augmented_requirement_environment':augmented,'semantic_action_plan':plan,'action_origins':origins,
            'operator_graph':{'nodes':nodes,'edges':[]},'operator_scheduler':{'algorithm':'source_atomic_groups',
                'scope':'bounded proposal; full semantic validation required','scheduled_actions':len(origins)}}, projection)
    messages = {str(row["id"]): row for row in augmented["messages"]}
    challenge_fields = messages[candidate.challenge_message]["fields"]
    response_fields = messages[candidate.response_message]["fields"]
    prerequisite_fields: set[str] = set()
    for message_id in candidate.prerequisite_messages:
        prerequisite_fields.update(messages[message_id]["fields"])

    verifier_components = [
        ref
        for ref in components
        if ref not in env.public_values and env.value_creators.get(ref) == verifier
    ]
    signer_components = [
        ref
        for ref in components
        if ref not in env.public_values and env.value_creators.get(ref) == signer
    ]
    unknown_components = [
        ref
        for ref in components
        if ref not in env.public_values
        and env.value_creators.get(ref) not in {signer, verifier}
    ]
    if unknown_components:
        raise SemanticActionError(
            "search.unknown_component_source",
            "semantic_relations.transcripts",
            ",".join(sorted(unknown_components)),
        )
    _add_unique(challenge_fields, verifier_components)
    response_only_components = [
        ref for ref in signer_components if ref not in prerequisite_fields
    ]
    _add_unique(
        response_fields,
        [*response_only_components, transcript_ref, evidence_ref],
    )

    state_fields = list(verifier_components)
    _add_unique(
        state_fields,
        [ref for ref in signer_components if ref in prerequisite_fields],
    )
    if not state_fields:
        state_fields = [challenge_ref]
    states = {str(row["id"]): row for row in augmented["states"]}
    if candidate.state_is_synthetic:
        if candidate.state_id in states:
            raise SemanticActionError(
                "search.synthetic_state_collision", "states", candidate.state_id
            )
        augmented["states"].append(
            {
                "id": candidate.state_id,
                "owner": verifier,
                "access_roles": [verifier],
                "persistent": candidate.state_persistent,
                "initial": False,
                "fields": state_fields,
            }
        )
    else:
        state = states[candidate.state_id]
        state["initial"] = False
        state["fields"] = state_fields
        state["persistent"] = candidate.state_persistent

    prerequisite_carry_states: list[str] = []
    accumulated_prerequisite_fields: list[str] = []
    for index, message_id in enumerate(candidate.prerequisite_messages[:-1]):
        _add_unique(
            accumulated_prerequisite_fields,
            messages[message_id]["fields"],
        )
        carry_state_id = (
            f"{candidate.state_id}PrerequisiteContinuation{index + 1}"
        )
        if carry_state_id in states or carry_state_id == candidate.state_id:
            raise SemanticActionError(
                "search.synthetic_state_collision",
                "states",
                carry_state_id,
            )
        augmented["states"].append(
            {
                "id": carry_state_id,
                "owner": verifier,
                "access_roles": [verifier],
                "persistent": False,
                "initial": False,
                "fields": list(accumulated_prerequisite_fields),
            }
        )
        states[carry_state_id] = augmented["states"][-1]
        prerequisite_carry_states.append(carry_state_id)

    local_transcript = f"{transcript_ref}LocalAt{verifier}"
    if local_transcript in env.values:
        raise SemanticActionError(
            "search.local_transcript_collision", "values", local_transcript
        )
    augmented["values"].append(
        {
            "id": local_transcript,
            "type": {"kind": "Transcript"},
            "creator": None,
            "public": False,
        }
    )
    augmented["semantic_relations"]["transcripts"][local_transcript] = list(
        components
    )
    augmented_env = validate_requirement_environment(augmented)

    def know(role: str, value_ref: str) -> str:
        return f"know:{role}:{value_ref}"

    initial_tokens: set[str] = set()
    for role in augmented_env.roles:
        initial_tokens.update(
            know(role, value_ref) for value_ref in augmented_env.public_values
        )
        initial_tokens.update(
            know(role, value_ref)
            for value_ref in augmented_env.initial_values[role]
        )
    for key_id, key in augmented_env.keys.items():
        if key["owner"] is not None:
            initial_tokens.add(know(str(key["owner"]), key_id))
        for owner in key["owners"]:
            initial_tokens.add(know(str(owner), key_id))
    # A registered/certificate/initial verification key is trusted verifier
    # configuration, not a network value that has to be produced by another
    # protocol action.  Make that trust assumption explicit in the scheduler
    # token set; the typed compiler independently checks the trust source.
    if augmented_env.keys[verification_key]["trust_source"] in {
        "registered",
        "certificate",
        "initial",
    }:
        initial_tokens.add(know(verifier, verification_key))

    actions: list[_PlannableAction] = []

    def add_action(
        action_id: str,
        role: str,
        operator: str,
        operation: Mapping[str, Any],
        *,
        requires: Sequence[str] = (),
        produces: Sequence[str] = (),
        ends_transition: bool = False,
    ) -> None:
        actions.append(
            _PlannableAction(
                action_id=action_id,
                role=role,
                operator=operator,
                operation=dict(operation),
                requires=tuple(dict.fromkeys(requires)),
                produces=tuple(dict.fromkeys(produces)),
                ends_transition=ends_transition,
            )
        )

    prerequisite_receipts: list[str] = []
    previous_carry_state: str | None = None
    cumulative_fields: list[str] = []
    for index, message_id in enumerate(candidate.prerequisite_messages):
        fields = list(augmented_env.messages[message_id]["fields"])
        _add_unique(cumulative_fields, fields)
        sent = f"message_sent:{message_id}"
        received = f"message_received:{message_id}"
        add_action(
            f"send:{message_id}",
            signer,
            "send",
            {"kind": "send_message", "message_id": message_id},
            requires=[know(signer, ref) for ref in fields],
            produces=[sent],
        )
        receive_requirements = [sent]
        if previous_carry_state is not None:
            carry_consumed = f"state_consumed:{previous_carry_state}"
            add_action(
                f"consume_state:{previous_carry_state}",
                verifier,
                "consume_state",
                {
                    "kind": "consume_state",
                    "state_id": previous_carry_state,
                },
                requires=[
                    sent,
                    f"state_active:{previous_carry_state}",
                ],
                produces=[
                    carry_consumed,
                    *[
                        know(verifier, ref)
                        for ref in augmented_env.states[
                            previous_carry_state
                        ]["fields"]
                    ],
                ],
            )
            receive_requirements.append(carry_consumed)
        add_action(
            f"receive:{message_id}",
            verifier,
            "receive",
            {"kind": "receive_message", "message_id": message_id},
            requires=receive_requirements,
            produces=[received, *[know(verifier, ref) for ref in fields]],
        )
        prerequisite_receipts.append(received)
        if index < len(prerequisite_carry_states):
            carry_state_id = prerequisite_carry_states[index]
            carry_active = f"state_active:{carry_state_id}"
            add_action(
                f"create_state:{carry_state_id}",
                verifier,
                "create_state",
                {"kind": "create_state", "state_id": carry_state_id},
                requires=[
                    received,
                    *[know(verifier, ref) for ref in cumulative_fields],
                ],
                produces=[carry_active],
                ends_transition=True,
            )
            previous_carry_state = carry_state_id

    fresh_token = f"fresh:{challenge_ref}"
    add_action(
        f"fresh:{challenge_ref}",
        verifier,
        "fresh",
        {"kind": "fresh_value", "value_ref": challenge_ref},
        requires=prerequisite_receipts,
        produces=[fresh_token, know(verifier, challenge_ref)],
    )
    active_state = f"state_active:{candidate.state_id}"
    add_action(
        f"create_state:{candidate.state_id}",
        verifier,
        "create_state",
        {"kind": "create_state", "state_id": candidate.state_id},
        requires=[
            fresh_token,
            *[know(verifier, ref) for ref in state_fields],
        ],
        produces=[active_state],
    )
    challenge_sent = f"message_sent:{candidate.challenge_message}"
    challenge_received = f"message_received:{candidate.challenge_message}"
    add_action(
        f"send:{candidate.challenge_message}",
        verifier,
        "send",
        {"kind": "send_message", "message_id": candidate.challenge_message},
        requires=[
            active_state,
            *[
                know(verifier, ref)
                for ref in augmented_env.messages[candidate.challenge_message][
                    "fields"
                ]
            ],
        ],
        produces=[challenge_sent],
    )
    add_action(
        f"receive:{candidate.challenge_message}",
        signer,
        "receive",
        {"kind": "receive_message", "message_id": candidate.challenge_message},
        requires=[challenge_sent],
        produces=[
            challenge_received,
            *[
                know(signer, ref)
                for ref in augmented_env.messages[candidate.challenge_message][
                    "fields"
                ]
            ],
        ],
    )
    transcript_built = f"transcript_built:{signer}:{transcript_ref}"
    add_action(
        f"construct_transcript:{transcript_ref}",
        signer,
        "construct_transcript",
        {
            "kind": "build_transcript",
            "output_ref": transcript_ref,
            "components": list(components),
        },
        requires=[know(signer, ref) for ref in components],
        produces=[transcript_built, know(signer, transcript_ref)],
    )
    signature_built = f"signature_built:{evidence_ref}"
    add_action(
        f"sign:{evidence_ref}",
        signer,
        "sign",
        {
            "kind": "sign_registered",
            "key_ref": signing_key,
            "message_ref": transcript_ref,
            "output_ref": evidence_ref,
        },
        requires=[transcript_built, know(signer, signing_key)],
        produces=[signature_built, know(signer, evidence_ref)],
    )
    running_emitted = f"event_emitted:{running_event}"
    add_action(
        f"emit_running:{running_event}",
        signer,
        "emit_running",
        {"kind": "emit_running", "event_id": running_event},
        requires=[transcript_built, signature_built],
        produces=[running_emitted],
    )
    response_sent = f"message_sent:{candidate.response_message}"
    response_received = f"message_received:{candidate.response_message}"
    add_action(
        f"send:{candidate.response_message}",
        signer,
        "send",
        {"kind": "send_message", "message_id": candidate.response_message},
        requires=[
            running_emitted,
            *[
                know(signer, ref)
                for ref in augmented_env.messages[candidate.response_message][
                    "fields"
                ]
            ],
        ],
        produces=[response_sent],
    )
    add_action(
        f"receive:{candidate.response_message}",
        verifier,
        "receive",
        {"kind": "receive_message", "message_id": candidate.response_message},
        requires=[response_sent],
        produces=[
            response_received,
            *[
                know(verifier, ref)
                for ref in augmented_env.messages[candidate.response_message][
                    "fields"
                ]
            ],
        ],
    )
    state_accessed = (
        f"state_loaded:{candidate.state_id}"
        if candidate.state_persistent
        else f"state_consumed:{candidate.state_id}"
    )
    add_action(
        (
            f"load_state:{candidate.state_id}"
            if candidate.state_persistent
            else f"consume_state:{candidate.state_id}"
        ),
        verifier,
        "load_state" if candidate.state_persistent else "consume_state",
        {
            "kind": (
                "read_persistent_state"
                if candidate.state_persistent
                else "consume_state"
            ),
            "state_id": candidate.state_id,
        },
        requires=[active_state, response_received],
        produces=[
            state_accessed,
            *[know(verifier, ref) for ref in state_fields],
        ],
    )
    local_built = f"transcript_built:{verifier}:{local_transcript}"
    add_action(
        f"reconstruct_transcript:{local_transcript}",
        verifier,
        "reconstruct_transcript",
        {
            "kind": "build_transcript",
            "output_ref": local_transcript,
            "components": list(components),
        },
        requires=[
            state_accessed,
            *[know(verifier, ref) for ref in components],
        ],
        produces=[local_built, know(verifier, local_transcript)],
    )
    equality_checked = f"equality_checked:{local_transcript}:{transcript_ref}"
    add_action(
        f"check_equality:{local_transcript}:{transcript_ref}",
        verifier,
        "check_equality",
        {
            "kind": "compare_bound_field",
            "left_ref": local_transcript,
            "right_ref": transcript_ref,
        },
        requires=[
            local_built,
            know(verifier, transcript_ref),
        ],
        produces=[equality_checked],
    )
    verified_token = f"verified:{verified_ref}"
    add_action(
        f"verify_signature:{verified_ref}",
        verifier,
        "verify_signature",
        {
            "kind": "verify_registered_signature",
            "key_ref": verification_key,
            "message_ref": local_transcript,
            "signature_ref": evidence_ref,
            "output_ref": verified_ref,
        },
        requires=[
            equality_checked,
            know(verifier, verification_key),
            know(verifier, evidence_ref),
        ],
        produces=[verified_token, know(verifier, verified_ref)],
    )
    commit_emitted = f"event_emitted:{commit_event}"
    add_action(
        f"emit_commit:{commit_event}",
        verifier,
        "emit_commit",
        {"kind": "emit_commit", "event_id": commit_event},
        requires=[verified_token],
        produces=[commit_emitted],
    )
    confirmation_sends: list[str] = []
    confirmation_receipts: list[str] = []
    for message_id in candidate.confirmation_messages:
        fields = list(augmented_env.messages[message_id]["fields"])
        sent = f"message_sent:{message_id}"
        received = f"message_received:{message_id}"
        add_action(
            f"send:{message_id}",
            verifier,
            "send",
            {"kind": "send_message", "message_id": message_id},
            requires=[commit_emitted, *[know(verifier, ref) for ref in fields]],
            produces=[sent],
        )
        add_action(
            f"receive:{message_id}",
            signer,
            "receive",
            {"kind": "receive_message", "message_id": message_id},
            requires=[sent],
            produces=[received, *[know(signer, ref) for ref in fields]],
        )
        confirmation_sends.append(sent)
        confirmation_receipts.append(received)
    add_action(
        f"terminate:{verifier}",
        verifier,
        "terminate",
        {"kind": "terminate"},
        requires=[commit_emitted, *confirmation_sends],
        produces=[f"terminated:{verifier}"],
    )
    if candidate.confirmation_messages:
        add_action(
            f"terminate:{signer}",
            signer,
            "terminate",
            {"kind": "terminate"},
            requires=confirmation_receipts,
            produces=[f"terminated:{signer}"],
        )

    schedule, scheduler = _best_first_operator_schedule(
        actions,
        initial_tokens=sorted(initial_tokens),
        operator_priority=operator_priority,
        search_budget=search_budget,
    )
    plan, operator_graph, origins = _schedule_to_plan_graph_and_origins(
        schedule,
        protocol_id=augmented_env.protocol_id,
        candidate_id=candidate.candidate_id,
    )
    graph_nodes = operator_graph["nodes"]
    graph_edges = operator_graph["edges"]
    transcript_component_types = {
        ref: augmented_env.values[ref].kind for ref in components
    }
    virtual_bindings = []
    if any(kind == "Agent" for kind in transcript_component_types.values()):
        virtual_bindings.append("bind_identity")
    if any(
        kind in {"SessionId", "Request", "Payload"}
        for kind in transcript_component_types.values()
    ):
        virtual_bindings.append("bind_context")
    construct_nodes = [
        row["node_id"]
        for row in graph_nodes
        if row["operator"] in {"construct_transcript", "reconstruct_transcript"}
    ]
    for operator in virtual_bindings:
        node_id = f"constraint_{operator}"
        graph_nodes.append(
            {
                "node_id": node_id,
                "operator": operator,
                "role": signer,
                "operation_kind": "constraint_binding",
                "virtual_constraint": True,
            }
        )
        graph_edges.extend(
            {
                "source": node_id,
                "target": target,
                "kind": "binding_precondition",
            }
            for target in construct_nodes
        )
    # This is the local conservative type/scope/knowledge/state gate.  It is
    # intentionally not treated as a Tamarin proof.
    projection = compile_semantic_action_plan(plan, augmented_env)
    return CompiledCandidate({
        "augmented_requirement_environment": augmented_env.normalized,
        "semantic_action_plan": plan,
        "action_origins": origins,
        "operator_graph": {"nodes": graph_nodes, "edges": graph_edges},
        "operator_scheduler": scheduler,
    }, projection)


def _accepted_search_state(
    env: RequirementEnvironment,
    materialized: Mapping[str, Any],
    *,
    candidate: _Candidate,
    challenge_ref: str,
    transcript_ref: str,
    evidence_ref: str,
    verified_ref: str,
) -> dict[str, Any]:
    """Project the accepted graph into the auditable search-state domains."""

    augmented = validate_requirement_environment(
        materialized["augmented_requirement_environment"]
    )
    role_knowledge: dict[str, set[str]] = {
        role: set(augmented.public_values) | set(augmented.initial_values[role])
        for role in augmented.roles
    }
    for key_id, row in augmented.keys.items():
        if row["kind"] in {"signing_private", "verification_public"}:
            role_knowledge[str(row["owner"])].add(key_id)
        else:
            for owner in row["owners"]:
                role_knowledge[str(owner)].add(key_id)

    active_states: set[str] = set()
    consumed_states: set[str] = set()
    constructed_transcripts: set[str] = set()
    verified_evidence: set[str] = set()
    emitted_events: list[str] = []
    history: list[str] = []
    network_sent: dict[str, list[str]] = {}
    for step in materialized["semantic_action_plan"]["steps"]:
        role = str(step["role"])
        for operation in step["operations"]:
            kind = str(operation["kind"])
            history.append(f"{step['step_id']}:{kind}")
            if kind == "fresh_value":
                role_knowledge[role].add(str(operation["value_ref"]))
            elif kind == "send_message":
                message_id = str(operation["message_id"])
                network_sent[message_id] = list(augmented.messages[message_id]["fields"])
            elif kind == "receive_message":
                message_id = str(operation["message_id"])
                role_knowledge[role].update(augmented.messages[message_id]["fields"])
            elif kind == "create_state":
                active_states.add(str(operation["state_id"]))
            elif kind == "consume_state":
                state_id = str(operation["state_id"])
                active_states.discard(state_id)
                consumed_states.add(state_id)
                role_knowledge[role].update(augmented.states[state_id]["fields"])
            elif kind == "read_persistent_state":
                state_id = str(operation["state_id"])
                role_knowledge[role].update(augmented.states[state_id]["fields"])
            elif kind == "build_transcript":
                output = str(operation["output_ref"])
                role_knowledge[role].add(output)
                constructed_transcripts.add(output)
            elif kind == "sign_registered":
                role_knowledge[role].add(str(operation["output_ref"]))
            elif kind == "verify_registered_signature":
                output = str(operation["output_ref"])
                role_knowledge[role].add(output)
                verified_evidence.add(output)
            elif kind in {"emit_running", "emit_commit", "emit_secret"}:
                emitted_events.append(str(operation["event_id"]))

    value_sources: dict[str, str] = {}
    transcript_outputs = set(
        (augmented.semantic_relations or {}).get("transcripts", {})
    )
    authentication_rows = (
        (augmented.semantic_relations or {}).get("authentications", {})
    )
    crypto_outputs = set(authentication_rows)
    crypto_outputs.update(
        str(row["evidence_ref"])
        for row in authentication_rows.values()
        if isinstance(row, Mapping)
    )
    for value_ref in augmented.values:
        if value_ref in crypto_outputs:
            source = "cryptographically_derived"
        elif value_ref in transcript_outputs:
            source = "deterministically_derived"
        elif value_ref == challenge_ref:
            source = "freshly_generated"
        elif value_ref in augmented.public_values or any(
            value_ref in values for values in augmented.initial_values.values()
        ):
            source = "initial_knowledge"
        elif augmented.value_creators.get(value_ref) is not None:
            source = "freshly_generated"
        else:
            source = "deterministically_derived"
        value_sources[value_ref] = source

    key_ownership = {
        key_id: (
            [str(row["owner"])]
            if row["owner"] is not None
            else list(row["owners"])
        )
        for key_id, row in sorted(augmented.keys.items())
    }
    message_edges = [
        {
            "message_id": message_id,
            "sender": row["sender"],
            "receiver": row["receiver"],
        }
        for message_id, row in augmented.messages.items()
        if message_id in network_sent
    ]
    return {
        "role_knowledge": {
            role: sorted(values) for role, values in sorted(role_knowledge.items())
        },
        "network_sent_fields": network_sent,
        "network_receivable_fields": deepcopy(network_sent),
        "fresh_values": [challenge_ref],
        "long_term_key_ownership": key_ownership,
        "message_edges": message_edges,
        "active_states": sorted(active_states),
        "consumed_states": sorted(consumed_states),
        "constructed_transcripts": sorted(constructed_transcripts),
        "verified_evidence": sorted(verified_evidence),
        "emitted_events": emitted_events,
        "unsatisfied_requirements": [],
        "unsatisfied_property_evidence": [],
        "cost": candidate.cost,
        "history": history,
        "value_sources": value_sources,
    }


def synthesize_signature_operator_graph(
    requirement_environment: Mapping[str, Any],
    *,
    max_candidates: int = 128,
    synthesis_constraints: Mapping[str, Any] | None = None,
    operator_priority: Sequence[str] = (),
    search_budget: SearchBudget | None = None,
    candidate_kernel_checker=None,
) -> dict[str, Any]:
    """Search typed graphs while sharing resource consumption with nested searches."""
    if type(max_candidates) is not int or max_candidates < 1:
        raise ValueError("max_candidates must be a positive integer")
    budget = search_budget if search_budget is not None else SearchBudget.for_candidates(max_candidates)
    reserved = [0]
    try:
        with budget.run():
            budget.check()
            result = _synthesize_signature_operator_graph(requirement_environment,
                max_candidates=max_candidates, synthesis_constraints=synthesis_constraints,
                operator_priority=operator_priority, search_budget=budget, reserved=reserved,
                candidate_kernel_checker=candidate_kernel_checker)
            if result.get("decision") not in STOP_STATUSES:
                budget.check()
    except SearchStopped as stopped:
        result = _failure("search." + stopped.status, stopped.reason)
        result["decision"] = stopped.status
    finally:
        budget.release_nodes(reserved[0])
    result["budget_report"] = budget.report()
    if "composition_sha256" in result:
        result["composition_sha256"] = canonical_sha256({key: value for key, value in result.items() if key != "composition_sha256"})
    return result


def _synthesize_signature_operator_graph(
    requirement_environment: Mapping[str, Any], *, max_candidates: int,
    synthesis_constraints: Mapping[str, Any] | None,
    operator_priority: Sequence[str], search_budget: SearchBudget, reserved: list[int],
    candidate_kernel_checker=None,
) -> dict[str, Any]:
    """Search a signed-authentication operator graph without a protocol template."""

    if max_candidates < 1:
        raise ValueError("max_candidates must be positive")
    try:
        operator_priority = _validate_operator_priority(operator_priority)
    except SemanticActionError as exc:
        return _failure(exc.code, exc.message)
    if requirement_environment.get("schema_version") in ("sylph-tr.signature-goal/1.0", "sylph-tr.signature-goal/2.0", "sylph-tr.signature-goal/3.0"):
        from sylph_tr.generation.search.signature_goal_search import synthesize_signature_goal

        return synthesize_signature_goal(
            requirement_environment,
            max_candidates=max_candidates,
            synthesis_constraints=synthesis_constraints,
            operator_priority=operator_priority,
            search_budget=search_budget,
            candidate_kernel_checker=candidate_kernel_checker,
        )
    try:
        env = validate_requirement_environment(requirement_environment)
    except SemanticActionError as exc:
        return _failure("search.invalid_requirement_environment", str(exc))
    constraints = dict(synthesis_constraints or {})
    raw_blocked_candidate_ids = constraints.get("blocked_candidate_ids", [])
    if not isinstance(raw_blocked_candidate_ids, list) or any(
        not isinstance(row, str) or not row for row in raw_blocked_candidate_ids
    ):
        return _failure(
            "search.invalid_blocking_constraints",
            "blocked_candidate_ids must be a list of non-empty candidate hashes",
        )
    blocked_candidate_ids = sorted(set(raw_blocked_candidate_ids))
    raw_counterexample_constraints = constraints.get(
        "counterexample_constraints", []
    )
    if not isinstance(raw_counterexample_constraints, list) or any(
        not isinstance(row, Mapping) for row in raw_counterexample_constraints
    ):
        return _failure(
            "search.invalid_blocking_constraints",
            "counterexample_constraints must be a list of closed evidence records",
        )
    if constraints.get("commit_must_precede_verification") is True:
        return _failure(
            "search.unsatisfiable_event_order",
            "a guarded Commit cannot both precede and depend on signature verification",
        )
    if (
        constraints.get("anonymous_signer") is True
        and constraints.get("require_explicit_identity_binding") is True
        and not constraints.get("anonymous_identity_mechanism")
    ):
        return _failure(
            "search.unsupported_identity_semantics",
            "anonymous signing and explicit identity binding require a declared pseudonym or credential mechanism",
        )
    signature_contract = _unique_signature_contract(env)
    if signature_contract is None:
        return _failure(
            "search.signature_contract_not_unique",
            "the pilot requires exactly one signature authentication relation",
        )
    verified_ref, authentication = signature_contract
    signer = authentication["producer_role"]
    verifier = authentication["verifier_role"]
    transcript_ref = authentication["message_ref"]
    evidence_ref = authentication["evidence_ref"]
    components = list(
        (env.semantic_relations or {}).get("transcripts", {}).get(transcript_ref, [])
    )
    if len(components) < 2:
        return _failure(
            "search.transcript_contract_missing",
            "the signature transcript needs at least two frozen components",
        )
    declared_message_count = len(env.messages)
    topology_mode = "declared_message_edges"
    if declared_message_count == 0:
        try:
            env = _synthesize_message_topology(
                env,
                signer=signer,
                verifier=verifier,
                transcript_ref=transcript_ref,
                evidence_ref=evidence_ref,
                components=components,
                constraints=constraints,
            )
        except SemanticActionError as exc:
            return _failure(exc.code, exc.message)
        topology_mode = "synthesized_from_semantic_obligations"
    challenge_refs = [
        ref
        for ref in components
        if env.value_creators.get(ref) == verifier
        and env.values[ref].kind in {"Challenge", "Nonce"}
    ]
    if len(challenge_refs) != 1:
        return _failure(
            "search.injective_freshness_unsatisfied",
            "exactly one verifier-created fresh challenge or nonce is required",
        )
    challenge_ref = challenge_refs[0]
    if challenge_ref in env.initial_values[verifier] or constraints.get(
        "forbid_freshness"
    ) is True:
        return _failure(
            "search.injective_freshness_unsatisfied",
            "the injective-agreement challenge must be generated freshly, not supplied as initial knowledge",
        )
    from sylph_tr.generation.planning.signature_key_selection import signature_relation_keys
    try:
        signing_key, verification_key = signature_relation_keys(env, authentication)
    except SemanticActionError as exc:
        return _failure(
            "search.signature_key_contract_unsatisfied",
            exc.code + ': ' + exc.message,
        )
    goals = [
        row
        for row in env.security_goals
        if row["kind"] == "injective_agreement"
        and row["commit_event"] is not None
        and verified_ref in env.events[str(row["commit_event"])]["guard_verified"]
    ]
    if len(goals) != 1:
        return _failure(
            "search.injective_goal_not_unique",
            "the pilot requires one frozen injective-agreement event pair",
        )
    candidates = _candidate_space(
        env,
        signer=signer,
        verifier=verifier,
        challenge_ref=challenge_ref,
        evidence_ref=evidence_ref,
        constraints=constraints,
        search_budget=search_budget, reserved=reserved,
    )
    # A complete source atomic plan has exactly one materialized graph. The
    # legacy topology enumeration must not relabel that same graph after a
    # counterexample exclusion and claim a new repair candidate.
    if env.normalized.get('source_semantics', {}).get('schema_version') == 'sylph-tr.source-semantics/3.0' and candidates:
        from dataclasses import replace
        candidates = [replace(candidates[0], candidate_id=canonical_sha256({'source_atomic_environment': env.normalized})[:16])]
    pruned: list[dict[str, Any]] = []
    expanded = 1  # The validated root constraint state.
    search_budget.expand()
    for candidate in candidates[:max_candidates]:
        search_budget.check()
        search_budget.release_nodes()
        reserved[0] -= 1
        search_budget.expand()
        expanded += 1
        if candidate.candidate_id in blocked_candidate_ids:
            pruned.append(
                {
                    "candidate_id": candidate.candidate_id,
                    "reason": "search.blocked_by_counterexample",
                    "path": "synthesis_constraints.blocked_candidate_ids",
                    "message": "the exact graph was excluded by prior verifier evidence",
                    "decision_class": "exact_candidate_exclusion_not_static_error_certificate", "semantic_prune": False,
                }
            )
            continue
        try:
            materialized = _materialize_candidate(
                env,
                candidate,
                signer=signer,
                verifier=verifier,
                transcript_ref=transcript_ref,
                evidence_ref=evidence_ref,
                verified_ref=verified_ref,
                challenge_ref=challenge_ref,
                components=components,
                signing_key=signing_key,
                verification_key=verification_key,
                running_event=str(goals[0]["running_event"]),
                commit_event=str(goals[0]["commit_event"]),
                operator_priority=operator_priority,
                search_budget=search_budget,
            )
        except SemanticActionError as exc:
            pruned.append(
                {
                    "candidate_id": candidate.candidate_id,
                    "reason": exc.code,
                    "path": exc.path,
                    "message": exc.message,
                    "decision_class": "candidate_rejected_not_stable_error", "semantic_prune": False,
                }
            )
            continue
        kernel_report = None
        if candidate_kernel_checker is not None:
            kernel_report = candidate_kernel_checker(materialized, candidate.candidate_id)
            search_budget.check()
            if kernel_report["disposition"] == "stop":
                return _failure("search.kernel_check_stopped", kernel_report.get("diagnostic", kernel_report.get("stop_reason", "kernel check stopped")),
                    search={"certificate_search_check": kernel_report, "pruned_candidates": pruned,
                            "accepted_candidate_id": None, "semantic_prune": False})
            if kernel_report["disposition"] == "semantic_prune" and kernel_report["branch_prunable"] is True:
                pruned.append({"candidate_id": candidate.candidate_id, "reason": "search.checked_stable_error",
                               "decision_class": "checked_stable_error", "semantic_prune": True,
                               "certificate_search_check": kernel_report})
                continue
        search = {
            "algorithm": "deterministic_best_first",
            "topology_mode": topology_mode,
            "declared_message_count": declared_message_count,
            "expanded_nodes": expanded,
            "generated_candidates": len(candidates),
            "pruned_candidates": pruned,
            "max_candidates": max_candidates,
            "completeness": "not_claimed_for_candidate_limit_ranking_or_exact_graph_exclusions",
            "accepted_candidate_id": candidate.candidate_id,
            "certificate_search_check": kernel_report,
            "accepted_cost": candidate.cost,
            "tie_breaker": "cost_then_lexical_fields_then_candidate_hash",
            "blocked_candidate_ids": blocked_candidate_ids,
            "counterexample_constraints": deepcopy(
                raw_counterexample_constraints
            ),
            "operator_scheduler": deepcopy(
                materialized["operator_scheduler"]
            ),
            "accepted_state": _accepted_search_state(
                env,
                materialized,
                candidate=candidate,
                challenge_ref=challenge_ref,
                transcript_ref=transcript_ref,
                evidence_ref=evidence_ref,
                verified_ref=verified_ref,
            ),
        }
        body = {
            "schema_version": SIGNATURE_OPERATOR_SEARCH_VERSION,
            "supported": True,
            "operator_ids": sorted(
                {node["operator"] for node in materialized["operator_graph"]["nodes"]}
            ),
            **materialized,
            "search": search,
            "diagnostics": [],
            "authority": "host_generated_candidate_requires_rule_seal_and_tamarin",
            "proof_authority": "none",
        }
        return {**body, "composition_sha256": canonical_sha256(body)}
    return _failure(
        "search.no_valid_candidate",
        "no candidate passed the local typed semantic-action gate",
        search={
            "algorithm": "deterministic_best_first",
            "topology_mode": topology_mode,
            "declared_message_count": declared_message_count,
            "expanded_nodes": expanded,
            "generated_candidates": len(candidates),
            "pruned_candidates": pruned,
            "max_candidates": max_candidates,
            "accepted_candidate_id": None,
            "blocked_candidate_ids": blocked_candidate_ids,
            "counterexample_constraints": deepcopy(
                raw_counterexample_constraints
            ),
        },
    )


__all__ = [
    "SIGNATURE_ATOMIC_OPERATOR_VERSION",
    "SIGNATURE_OPERATOR_SEARCH_VERSION",
    "signature_atomic_operator_catalog",
    "synthesize_signature_operator_graph",
]
