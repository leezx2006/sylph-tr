"""Existing bounded local repairs with complete-plan validation boundaries.

Implementation extracted from semantic_action_plan; the legacy module reexports
these definitions. No additional protocol semantics or proof authority.
"""
from __future__ import annotations

from collections import defaultdict
import json
import re
from typing import Any, Mapping

from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_PATCH_VERSION
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.domain.semantic_types import TRANSCRIPT_CONSTRUCTION_KINDS
from sylph_tr.domain.semantic_types import _exact_keys
from sylph_tr.domain.semantic_types import _identifier
from sylph_tr.domain.semantic_types import _list
from sylph_tr.domain.semantic_types import _object
from sylph_tr.domain.semantic_types import _transcript_input_refs

from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment

from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan


def restore_declared_continuation_repair(raw_plan, environment, *, state_id, producer_step_id, consumer_step_id):
    """Restore an existing linear declaration; never invent a new protocol state.

    This constructs a proposal only. Host contract checks and complete
    elaboration in semantic_repair_contract must run before executing it.
    """
    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    state = env.states.get(state_id)
    if (not state or state.get('persistent') or state.get('initial') or not state.get('fields')
            or state.get('access_roles') != [state.get('owner')]):
        raise SemanticActionError('repair.continuation_precondition', 'state_id', 'a declared private linear continuation is required')
    candidate = json.loads(json.dumps(raw_plan, allow_nan=False))
    by_id = {step['step_id']: step for step in candidate['steps']}
    if (producer_step_id == consumer_step_id or producer_step_id not in by_id or consumer_step_id not in by_id
            or any(by_id[key]['role'] != state['owner'] for key in (producer_step_id, consumer_step_id))):
        raise SemanticActionError('repair.continuation_precondition', 'steps', 'distinct owner-local producer and consumer required')
    if any(op.get('state_id') == state_id for step in candidate['steps'] for op in step['operations']):
        raise SemanticActionError('repair.continuation_precondition', 'state_id', 'template restores an omitted complete flow only')
    producer = by_id[producer_step_id]['operations']
    position = next((i for i, op in enumerate(producer) if op.get('kind') == 'terminate'), len(producer))
    producer.insert(position, {'kind': 'create_state', 'state_id': state_id})
    by_id[consumer_step_id]['operations'].insert(0, {'kind': 'consume_state', 'state_id': state_id})
    return candidate


def apply_semantic_action_plan_patch(
    raw_plan: Mapping[str, Any],
    raw_patch: Mapping[str, Any],
    environment: RequirementEnvironment | Mapping[str, Any],
    *,
    validate_complete: bool = True,
) -> dict[str, Any]:
    """Apply one step patch, optionally deferring whole-plan validation.

    ``validate_complete=False`` is reserved for the workflow fixed-point
    driver: it lets the host establish that one diagnosed failure was removed
    even when the patched candidate exposes a different failure in an
    immutable step.  The candidate is never accepted without a subsequent
    full elaboration and verifier pass.
    """

    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    plan = _object(raw_plan, path="semantic_action_plan")
    patch = _object(raw_patch, path="semantic_action_patch")
    _exact_keys(
        patch,
        {"schema_version", "protocol_id", "step_id", "operations"},
        set(),
        path="semantic_action_patch",
    )
    if patch.get("schema_version") != SEMANTIC_ACTION_PLAN_PATCH_VERSION:
        raise SemanticActionError("patch.version", "semantic_action_patch.schema_version", "unsupported patch version")
    if patch.get("protocol_id") != env.protocol_id or plan.get("protocol_id") != env.protocol_id:
        raise SemanticActionError("patch.identity", "semantic_action_patch.protocol_id", "protocol id mismatch")
    step_id = _identifier(patch.get("step_id"), path="semantic_action_patch.step_id")
    operations = _list(patch.get("operations"), path="semantic_action_patch.operations")
    if not operations:
        raise SemanticActionError("patch.empty", "semantic_action_patch.operations", "at least one operation is required")
    candidate = json.loads(json.dumps(plan, ensure_ascii=True, sort_keys=True))
    matching = [index for index, row in enumerate(candidate.get("steps", [])) if isinstance(row, Mapping) and row.get("step_id") == step_id]
    if len(matching) != 1:
        raise SemanticActionError("patch.step", "semantic_action_patch.step_id", "patch must identify exactly one existing step")
    candidate["steps"][matching[0]]["operations"] = json.loads(
        json.dumps(operations, ensure_ascii=True, sort_keys=True)
    )
    # Full validation proves that the local replacement still composes with
    # every immutable step. No missing identifier is synthesized here.
    if validate_complete:
        elaborate_semantic_action_plan(candidate, env)
    return candidate


def enforce_requirement_transcript_components_repair(
    raw_plan: Mapping[str, Any],
    diagnostic: Mapping[str, Any],
    environment: RequirementEnvironment | Mapping[str, Any],
) -> dict[str, Any]:
    """Replace model-selected transcript fields with the Requirement relation.

    The Requirement semantic plan is the authority for the ordered component
    list.  This operator therefore performs deterministic elaboration, not a
    security-design guess and not a successful-plan verdict.
    """

    if diagnostic.get("code") != "requirement.transcript_component_mismatch":
        raise SemanticActionError(
            "repair.unsupported_diagnostic",
            "diagnostic.code",
            str(diagnostic.get("code", "")),
        )
    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    from sylph_tr.generation.repair.failure_evidence import replay_failure
    diagnostic = replay_failure(raw_plan, env, diagnostic)
    match = re.fullmatch(
        r"steps\[(\d+)\]\.operations\[(\d+)\]",
        str(diagnostic.get("path", "")),
    )
    if match is None:
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            str(diagnostic.get("path", "")),
        )
    evidence = (diagnostic.get('evidence') or {}).get('details')
    if not isinstance(evidence, Mapping):
        raise SemanticActionError(
            "repair.invalid_diagnostic_evidence",
            "diagnostic.evidence.details",
            "transcript relation evidence must be an object",
        )
    output_ref = _identifier(
        evidence.get("output_ref"), path="diagnostic.evidence.details.output_ref"
    )
    required_components = [
        _identifier(row, path="diagnostic.evidence.details.required_components")
        for row in _list(
            evidence.get("required_components"),
            path="diagnostic.evidence.details.required_components",
        )
    ]
    authoritative = env.semantic_relations.get("transcripts", {}).get(output_ref)
    if authoritative is None or list(authoritative) != required_components:
        raise SemanticActionError(
            "repair.requirement_relation_drift",
            "diagnostic.evidence.details.required_components",
            output_ref,
        )
    candidate = json.loads(
        json.dumps(raw_plan, ensure_ascii=True, sort_keys=True)
    )
    step_index, operation_index = map(int, match.groups())
    steps = candidate.get("steps")
    if not isinstance(steps, list) or not 0 <= step_index < len(steps):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path", "diagnostic.path", "step is absent"
        )
    step = steps[step_index]
    operations = step.get("operations") if isinstance(step, Mapping) else None
    if not isinstance(operations, list) or not 0 <= operation_index < len(operations):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            "operation is absent",
        )
    target = operations[operation_index]
    if (
        not isinstance(target, Mapping)
        or target.get("kind") != "build_transcript"
        or target.get("output_ref") != output_ref
    ):
        raise SemanticActionError(
            "repair.target_mismatch",
            "diagnostic.path",
            "diagnostic does not identify the required transcript builder",
        )
    target["components"] = required_components
    return candidate


def reorder_local_value_producers_repair(
    raw_plan: Mapping[str, Any],
    diagnostic: Mapping[str, Any],
    environment: RequirementEnvironment | Mapping[str, Any],
) -> dict[str, Any]:
    """Topologically move later pure value producers before one consumer.

    This repair is intentionally intra-transition and conservative.  It never
    moves network, state, event, or termination operations, and it only moves
    the dependency closure of the exact missing stable value named by the
    host scope diagnostic.  Full elaboration remains mandatory afterwards.
    """

    if diagnostic.get("code") != "scope.unbound_value":
        raise SemanticActionError(
            "repair.unsupported_diagnostic",
            "diagnostic.code",
            str(diagnostic.get("code", "")),
        )
    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    from sylph_tr.generation.repair.failure_evidence import replay_failure
    diagnostic = replay_failure(raw_plan, env, diagnostic)
    match = re.fullmatch(
        r"steps\[(\d+)\]\.operations\[(\d+)\]",
        str(diagnostic.get("path", "")),
    )
    if match is None:
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            str(diagnostic.get("path", "")),
        )
    missing = (diagnostic.get('evidence') or {}).get('details', {}).get('missing_value_refs', [])
    if len(missing) != 1:
        raise SemanticActionError(
            "repair.invalid_diagnostic_evidence",
            "diagnostic.evidence.details",
            "one actual unbound value required",
        )
    missing_ref = _identifier(
        missing[0], path="diagnostic.evidence.details.missing_value_refs"
    )
    if missing_ref not in env.values:
        raise SemanticActionError(
            "repair.invalid_diagnostic_evidence",
            "diagnostic.evidence.details.missing_value_refs",
            missing_ref,
        )
    candidate = json.loads(
        json.dumps(raw_plan, ensure_ascii=True, sort_keys=True)
    )
    step_index, consumer_index = map(int, match.groups())
    steps = candidate.get("steps")
    if not isinstance(steps, list) or not 0 <= step_index < len(steps):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path", "diagnostic.path", "step is absent"
        )
    step = steps[step_index]
    operations = step.get("operations") if isinstance(step, Mapping) else None
    if not isinstance(operations, list) or not 0 <= consumer_index < len(operations):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            "operation is absent",
        )

    def produced_ref(operation: Mapping[str, Any]) -> str | None:
        kind = operation.get("kind")
        if kind == "fresh_value":
            value = operation.get("value_ref")
        elif kind in {
            "build_transcript",
            "build_pair",
            "project_pair",
            "bind_identity",
            "bind_context",
            "hash_value",
            "contribute_dh_share",
            "derive_session_key",
            "sign_registered",
            "encrypt_registered",
            "decrypt_owned",
            "derive_public_key",
            "compute_mac",
            "verify_registered_signature",
            "verify_mac",
        }:
            value = operation.get("output_ref")
        else:
            return None
        return str(value) if isinstance(value, str) else None

    def input_refs(operation: Mapping[str, Any]) -> list[str]:
        kind = operation.get("kind")
        if kind in {"fresh_value", "derive_public_key"}:
            return []
        if kind in TRANSCRIPT_CONSTRUCTION_KINDS:
            return [str(row) for row in _transcript_input_refs(operation)]
        if kind == "build_pair":
            return [str(operation.get("left_ref", "")), str(operation.get("right_ref", ""))]
        if kind == "project_pair":
            return [str(operation.get("pair_ref", ""))]
        if kind == "hash_value":
            return [str(operation.get("input_ref", ""))]
        if kind == "contribute_dh_share":
            return [str(operation.get("exponent_ref", ""))]
        if kind == "derive_session_key":
            return [
                str(operation.get("exponent_ref", "")),
                str(operation.get("peer_share_ref", "")),
            ]
        if kind in {"sign_registered", "compute_mac", "encrypt_registered"}:
            return [str(operation.get("message_ref", ""))]
        if kind == "decrypt_owned":
            return [str(operation.get("ciphertext_ref", ""))]
        if kind == "verify_registered_signature":
            return [
                str(operation.get("message_ref", "")),
                str(operation.get("signature_ref", "")),
            ] + ([str(operation["public_key_ref"])] if "public_key_ref" in operation else [])
        if kind == "verify_mac":
            return [
                str(operation.get("message_ref", "")),
                str(operation.get("mac_ref", "")),
            ]
        return []

    producers: dict[str, int] = {}
    for index, operation in enumerate(operations):
        if not isinstance(operation, Mapping):
            continue
        output = produced_ref(operation)
        if output is None:
            continue
        if output in producers:
            raise SemanticActionError(
                "repair.ambiguous_local_producer",
                "diagnostic.evidence.details.missing_value_refs",
                output,
            )
        producers[output] = index
    consumer = operations[consumer_index]
    if (
        not isinstance(consumer, Mapping)
        or missing_ref not in input_refs(consumer)
    ):
        raise SemanticActionError(
            "repair.target_mismatch",
            "diagnostic.path",
            missing_ref,
        )

    ordered_indices: list[int] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(ref: str) -> None:
        if ref in visited:
            return
        if ref in visiting:
            raise SemanticActionError(
                "repair.local_dependency_cycle",
                "diagnostic.evidence.details.missing_value_refs",
                ref,
            )
        producer_index = producers.get(ref)
        if producer_index is None or producer_index <= consumer_index:
            raise SemanticActionError(
                "repair.no_later_pure_producer",
                "diagnostic.evidence.details.missing_value_refs",
                ref,
            )
        producer = operations[producer_index]
        if not isinstance(producer, Mapping):
            raise SemanticActionError(
                "repair.no_later_pure_producer",
                "diagnostic.evidence.details.missing_value_refs",
                ref,
            )
        visiting.add(ref)
        for dependency in input_refs(producer):
            dependency_index = producers.get(dependency)
            if dependency_index is not None and dependency_index > consumer_index:
                visit(dependency)
        visiting.remove(ref)
        visited.add(ref)
        if producer_index not in ordered_indices:
            ordered_indices.append(producer_index)

    visit(missing_ref)
    moved = [operations[index] for index in ordered_indices]
    remaining = [
        operation
        for index, operation in enumerate(operations)
        if index not in set(ordered_indices)
    ]
    remaining[consumer_index:consumer_index] = moved
    step["operations"] = remaining
    return candidate


def apply_terminal_state_output_repair(
    raw_plan: Mapping[str, Any],
    diagnostic: Mapping[str, Any],
) -> dict[str, Any]:
    """Remove one contradictory ``terminate`` after explicit state output.

    This is a closed deterministic repair operator, not a successful-plan
    verdict.  It changes exactly the diagnosed terminate operation and leaves
    the resulting whole plan to the normal elaborator and verifier gates.  A
    caller may therefore apply it repeatedly when the next host diagnostic
    identifies another independent state-producing step.
    """

    if diagnostic.get("code") != "lifecycle.terminal_state_output":
        raise SemanticActionError(
            "repair.unsupported_diagnostic",
            "diagnostic.code",
            str(diagnostic.get("code", "")),
        )
    match = re.fullmatch(
        r"steps\[(\d+)\]\.operations\[(\d+)\]",
        str(diagnostic.get("path", "")),
    )
    if match is None:
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            str(diagnostic.get("path", "")),
        )
    step_index, operation_index = map(int, match.groups())
    candidate = json.loads(json.dumps(raw_plan, ensure_ascii=True, sort_keys=True))
    steps = candidate.get("steps")
    if not isinstance(steps, list) or not 0 <= step_index < len(steps):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path", "diagnostic.path", "step is absent"
        )
    step = steps[step_index]
    operations = step.get("operations") if isinstance(step, Mapping) else None
    if not isinstance(operations, list) or not 0 <= operation_index < len(operations):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            "operation is absent",
        )
    target = operations[operation_index]
    if not isinstance(target, Mapping) or target.get("kind") != "terminate":
        raise SemanticActionError(
            "repair.target_mismatch",
            "diagnostic.path",
            "diagnosed operation is not terminate",
        )
    if not any(
        isinstance(operation, Mapping) and operation.get("kind") == "create_state"
        for operation in operations
    ):
        raise SemanticActionError(
            "repair.precondition",
            f"steps[{step_index}]",
            "terminal-state repair requires an explicit create_state operation",
        )
    del operations[operation_index]
    if not operations:
        raise SemanticActionError(
            "repair.empty_step", f"steps[{step_index}].operations", "repair emptied step"
        )
    return candidate


def split_same_transition_linear_state_repair(
    raw_plan: Mapping[str, Any],
    diagnostic: Mapping[str, Any],
) -> dict[str, Any]:
    """Split one host-proved create/consume pair across two transitions.

    The repair is deliberately mechanical.  It accepts only the exact
    ``lifecycle.same_transition_linear_state`` diagnostic, keeps every
    unrelated step byte-equivalent, moves the diagnosed state's creation to
    the end of a new producer transition, and starts the original transition
    with the diagnosed consume.  It does *not* synthesize state fields or claim
    that the repaired plan is valid: whole-plan elaboration must next prove
    which live values need to cross the new state boundary.
    """

    if diagnostic.get("code") != "lifecycle.same_transition_linear_state":
        raise SemanticActionError(
            "repair.unsupported_diagnostic",
            "diagnostic.code",
            str(diagnostic.get("code", "")),
        )
    match = re.fullmatch(
        r"steps\[(\d+)\]\.operations\[(\d+)\]",
        str(diagnostic.get("path", "")),
    )
    if match is None:
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            str(diagnostic.get("path", "")),
        )
    step_index, consume_index = map(int, match.groups())
    candidate = json.loads(json.dumps(raw_plan, ensure_ascii=True, sort_keys=True))
    steps = candidate.get("steps")
    if not isinstance(steps, list) or not 0 <= step_index < len(steps):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path", "diagnostic.path", "step is absent"
        )
    step = steps[step_index]
    operations = step.get("operations") if isinstance(step, Mapping) else None
    if not isinstance(operations, list) or not 0 <= consume_index < len(operations):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            "operation is absent",
        )
    target = operations[consume_index]
    if not isinstance(target, Mapping) or target.get("kind") != "consume_state":
        raise SemanticActionError(
            "repair.target_mismatch",
            "diagnostic.path",
            "diagnosed operation is not consume_state",
        )
    state_id = _identifier(target.get("state_id"), path="diagnostic.state_id")
    create_indices = [
        index
        for index, operation in enumerate(operations[:consume_index])
        if isinstance(operation, Mapping)
        and operation.get("kind") == "create_state"
        and operation.get("state_id") == state_id
    ]
    if len(create_indices) != 1:
        raise SemanticActionError(
            "repair.precondition",
            f"steps[{step_index}]",
            "diagnosed state must have exactly one earlier create_state",
        )
    create_index = create_indices[0]
    producer_operations = [
        operation
        for index, operation in enumerate(operations[:consume_index])
        if index != create_index
    ]
    producer_operations.append(operations[create_index])
    consumer_operations = operations[consume_index:]
    if not producer_operations or not consumer_operations:
        raise SemanticActionError(
            "repair.empty_step",
            f"steps[{step_index}].operations",
            "state split produced an empty transition",
        )
    if any(
        isinstance(operation, Mapping) and operation.get("kind") == "terminate"
        for operation in producer_operations
    ):
        raise SemanticActionError(
            "repair.precondition",
            f"steps[{step_index}].operations",
            "producer transition cannot terminate before state handoff",
        )
    original_step_id = _identifier(step.get("step_id"), path=f"steps[{step_index}].step_id")
    existing_step_ids = {
        str(row.get("step_id")) for row in steps if isinstance(row, Mapping)
    }
    base_producer_id = f"{original_step_id}_produce_{state_id}"
    producer_step_id = base_producer_id
    suffix = 2
    while producer_step_id in existing_step_ids:
        producer_step_id = f"{base_producer_id}_{suffix}"
        suffix += 1
    _identifier(producer_step_id, path="repair.producer_step_id")
    role = step.get("role")
    producer_step = {
        "step_id": producer_step_id,
        "role": role,
        "operations": producer_operations,
    }
    consumer_step = {
        "step_id": original_step_id,
        "role": role,
        "operations": consumer_operations,
    }
    steps[step_index : step_index + 1] = [producer_step, consumer_step]
    return candidate


def relocate_secret_events_after_confirmation_repair(
    raw_plan: Mapping[str, Any],
    diagnostic: Mapping[str, Any],
    environment: RequirementEnvironment | Mapping[str, Any],
) -> dict[str, Any]:
    """Move one session-key Secret event to each emitter's confirmation step.

    The transformation is closed and deliberately narrow. It is available
    only after the host identifies an ``emit_secret`` that precedes explicit
    confirmation of the same SessionKey. Every original emitter role must
    have exactly one step containing ``confirm_session_key`` for that key;
    all emissions of the diagnosed event are then moved immediately after
    those confirmations. No event, goal, role, or non-event operation is
    synthesized or removed.
    """

    if diagnostic.get("code") != "event.secret_before_key_confirmation":
        raise SemanticActionError(
            "repair.unsupported_diagnostic",
            "diagnostic.code",
            str(diagnostic.get("code", "")),
        )
    match = re.fullmatch(
        r"steps\[(\d+)\]\.operations\[(\d+)\]",
        str(diagnostic.get("path", "")),
    )
    if match is None:
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            str(diagnostic.get("path", "")),
        )
    env = (
        environment
        if isinstance(environment, RequirementEnvironment)
        else validate_requirement_environment(environment)
    )
    step_index, operation_index = map(int, match.groups())
    candidate = json.loads(json.dumps(raw_plan, ensure_ascii=True, sort_keys=True))
    steps = candidate.get("steps")
    if not isinstance(steps, list) or not 0 <= step_index < len(steps):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path", "diagnostic.path", "step is absent"
        )
    operations = steps[step_index].get("operations")
    if not isinstance(operations, list) or not 0 <= operation_index < len(operations):
        raise SemanticActionError(
            "repair.invalid_diagnostic_path",
            "diagnostic.path",
            "operation is absent",
        )
    target = operations[operation_index]
    if not isinstance(target, Mapping) or target.get("kind") != "emit_secret":
        raise SemanticActionError(
            "repair.target_mismatch",
            "diagnostic.path",
            "diagnosed operation is not emit_secret",
        )
    event_id = _identifier(target.get("event_id"), path="diagnostic.event_id")
    event = env.events.get(event_id)
    if event is None or event["kind"] != "secret":
        raise SemanticActionError(
            "repair.precondition", "diagnostic.event_id", "event is not a secret event"
        )
    session_keys = [
        ref for ref in event["arguments"] if env.values[ref].kind == "SessionKey"
    ]
    if len(session_keys) != 1:
        raise SemanticActionError(
            "repair.precondition",
            "diagnostic.event_id",
            "secret event must carry exactly one SessionKey",
        )
    key_ref = session_keys[0]
    emissions_by_role: dict[str, list[int]] = defaultdict(list)
    confirmations_by_role: dict[str, list[int]] = defaultdict(list)
    for index, step in enumerate(steps):
        if not isinstance(step, Mapping):
            continue
        role = str(step.get("role", ""))
        step_ops = step.get("operations")
        if not isinstance(step_ops, list):
            continue
        if any(
            isinstance(op, Mapping)
            and op.get("kind") == "emit_secret"
            and op.get("event_id") == event_id
            for op in step_ops
        ):
            emissions_by_role[role].append(index)
        if any(
            isinstance(op, Mapping)
            and op.get("kind") == "confirm_session_key"
            and op.get("key_ref") == key_ref
            for op in step_ops
        ):
            confirmations_by_role[role].append(index)
    if not emissions_by_role:
        raise SemanticActionError(
            "repair.precondition", "diagnostic.event_id", "event has no emissions"
        )
    targets: dict[str, int] = {}
    for role, emission_steps in sorted(emissions_by_role.items()):
        if len(emission_steps) != 1:
            raise SemanticActionError(
                "repair.precondition",
                "semantic_action_plan.steps",
                f"{role} must have exactly one {event_id} emission",
            )
        role_targets = confirmations_by_role.get(role, [])
        if len(role_targets) != 1:
            raise SemanticActionError(
                "repair.precondition",
                "semantic_action_plan.steps",
                f"{role} must have exactly one confirmation step for {key_ref}",
            )
        targets[role] = role_targets[0]

    for step in steps:
        if not isinstance(step, Mapping) or not isinstance(step.get("operations"), list):
            continue
        step["operations"] = [
            op
            for op in step["operations"]
            if not (
                isinstance(op, Mapping)
                and op.get("kind") == "emit_secret"
                and op.get("event_id") == event_id
            )
        ]
    for role, target_index in sorted(targets.items()):
        target_ops = steps[target_index]["operations"]
        confirm_indices = [
            index
            for index, op in enumerate(target_ops)
            if isinstance(op, Mapping)
            and op.get("kind") == "confirm_session_key"
            and op.get("key_ref") == key_ref
        ]
        if len(confirm_indices) != 1:
            raise SemanticActionError(
                "repair.precondition",
                f"steps[{target_index}]",
                f"{role} confirmation became ambiguous",
            )
        target_ops.insert(
            confirm_indices[0] + 1,
            {"kind": "emit_secret", "event_id": event_id},
        )
    return candidate
