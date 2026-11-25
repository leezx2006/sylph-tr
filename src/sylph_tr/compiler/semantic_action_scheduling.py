"""Host scheduling and continuation preflight for semantic actions.

Implementation extracted from semantic_action_plan; the legacy module reexports
these definitions. No additional protocol semantics or proof authority.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.domain.semantic_types import TRANSCRIPT_CONSTRUCTION_KINDS
from sylph_tr.domain.semantic_types import _identifier
from sylph_tr.domain.semantic_types import _list
from sylph_tr.domain.semantic_types import _object
from sylph_tr.domain.semantic_types import _transcript_input_refs

from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment


def _split_leading_sends_before_receive(
    steps: list[Any],
) -> tuple[list[Any], dict[str, Any]]:
    """Materialize an unambiguous pre-receive send phase.

    Tamarin rules are atomic, so a step containing ``send; receive`` cannot be
    compiled as if the send happened before the receive.  When the prefix is
    made exclusively of sends, the host can preserve the listed operational
    order by splitting that prefix into a deterministic transition.  Anything
    more complex remains a model-level design decision and is rejected by the
    dependency scheduler if it forms a cycle.
    """

    existing_ids = {
        str(row.get("step_id"))
        for row in steps
        if isinstance(row, Mapping) and isinstance(row.get("step_id"), str)
    }
    expanded: list[Any] = []
    split_rows: list[dict[str, Any]] = []
    for raw_step in steps:
        if not isinstance(raw_step, Mapping):
            expanded.append(raw_step)
            continue
        operations = raw_step.get("operations")
        if not isinstance(operations, list):
            expanded.append(raw_step)
            continue
        first_receive = next(
            (
                index
                for index, operation in enumerate(operations)
                if isinstance(operation, Mapping)
                and operation.get("kind") == "receive_message"
            ),
            None,
        )
        if (
            first_receive is None
            or first_receive == 0
            or not all(
                isinstance(operation, Mapping)
                and operation.get("kind") == "send_message"
                for operation in operations[:first_receive]
            )
        ):
            expanded.append(raw_step)
            continue
        step_id = str(raw_step.get("step_id", ""))
        generated_id = f"{step_id}__host_presend"
        suffix = 2
        while generated_id in existing_ids:
            generated_id = f"{step_id}__host_presend_{suffix}"
            suffix += 1
        existing_ids.add(generated_id)
        prefix_step = {
            "step_id": generated_id,
            "role": raw_step.get("role"),
            "operations": json.loads(
                json.dumps(
                    operations[:first_receive], ensure_ascii=True, sort_keys=True
                )
            ),
        }
        suffix_step = json.loads(
            json.dumps(dict(raw_step), ensure_ascii=True, sort_keys=True)
        )
        suffix_step["operations"] = suffix_step["operations"][first_receive:]
        expanded.extend([prefix_step, suffix_step])
        split_rows.append(
            {
                "model_step_id": step_id,
                "generated_step_id": generated_id,
                "leading_send_count": first_receive,
                "authority": "deterministic_atomicity_preserving_phase_split",
            }
        )
    return expanded, {
        "applied": bool(split_rows),
        "split_steps": split_rows,
    }


def _canonicalize_state_input_order(
    steps: list[Any],
) -> tuple[list[Any], dict[str, Any]]:
    """Move atomic state premises before their first in-rule use.

    ``consume_state`` and ``read_persistent_state`` compile to Tamarin rule
    premises.  Their textual order relative to other premises and local term
    construction inside the same atomic rule is not protocol time.  The host
    therefore owns a canonical order: initial receives stay first, followed by
    all state inputs, followed by the model's remaining operations.  Message
    send/receive phase boundaries are not changed by this pass.
    """

    normalized: list[Any] = []
    reordered_rows: list[dict[str, Any]] = []
    for raw_step in steps:
        if not isinstance(raw_step, Mapping):
            normalized.append(raw_step)
            continue
        operations = raw_step.get("operations")
        if not isinstance(operations, list):
            normalized.append(raw_step)
            continue
        created_state_ids = {
            str(operation.get("state_id"))
            for operation in operations
            if isinstance(operation, Mapping)
            and operation.get("kind") == "create_state"
        }
        consumed_state_ids = {
            str(operation.get("state_id"))
            for operation in operations
            if isinstance(operation, Mapping)
            and operation.get("kind") == "consume_state"
        }
        if created_state_ids & consumed_state_ids:
            # Preserve the original order so the semantic kernel reports the
            # stronger same-transition lifecycle error instead of masking it
            # as a generic unavailable-input failure.
            normalized.append(raw_step)
            continue
        state_inputs = [
            operation
            for operation in operations
            if isinstance(operation, Mapping)
            and operation.get("kind")
            in {"consume_state", "read_persistent_state"}
        ]
        if not state_inputs:
            normalized.append(raw_step)
            continue
        remaining = [
            operation
            for operation in operations
            if not (
                isinstance(operation, Mapping)
                and operation.get("kind")
                in {"consume_state", "read_persistent_state"}
            )
        ]
        receive_prefix_length = 0
        for operation in remaining:
            if (
                isinstance(operation, Mapping)
                and operation.get("kind") == "receive_message"
            ):
                receive_prefix_length += 1
                continue
            break
        canonical_operations = (
            remaining[:receive_prefix_length]
            + state_inputs
            + remaining[receive_prefix_length:]
        )
        if canonical_operations == operations:
            normalized.append(raw_step)
            continue
        rewritten = json.loads(
            json.dumps(dict(raw_step), ensure_ascii=True, sort_keys=True)
        )
        rewritten["operations"] = json.loads(
            json.dumps(canonical_operations, ensure_ascii=True, sort_keys=True)
        )
        normalized.append(rewritten)
        reordered_rows.append(
            {
                "step_id": str(raw_step.get("step_id", "")),
                "state_input_count": len(state_inputs),
                "receive_prefix_length": receive_prefix_length,
                "authority": "deterministic_atomic_rule_premise_order",
            }
        )
    return normalized, {
        "applied": bool(reordered_rows),
        "reordered_steps": reordered_rows,
    }


def _continuation_requirement_preflight(
    steps: list[Mapping[str, Any]], env: RequirementEnvironment
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, Any]],
]:
    """Conservatively find every same-role cross-transition value use.

    This pass is diagnostic-only. It never adds state or makes a value
    available to the semantic kernel; the full validator below retains
    authority for scope, typing, capabilities, and lifecycle correctness.
    """

    prior: dict[str, dict[str, str]] = {role: {} for role in env.roles}
    requirements: list[dict[str, Any]] = []
    message_requirements: list[dict[str, Any]] = []
    transcript_alias_collisions: list[dict[str, Any]] = []
    for step in steps:
        role = str(step.get("role", ""))
        step_id = str(step.get("step_id", ""))
        operations = step.get("operations")
        if role not in prior or not isinstance(operations, list):
            continue
        available = set(env.public_values) | set(env.initial_values[role])
        missing: set[str] = set()
        message_missing: dict[str, set[str]] = {}
        receive_messages = [
            env.messages[str(operation.get("message_id"))]
            for operation in operations
            if isinstance(operation, Mapping)
            and operation.get("kind") == "receive_message"
            and str(operation.get("message_id")) in env.messages
        ]

        def need(ref: Any) -> None:
            if not (
                isinstance(ref, str)
                and ref in env.values
                and ref not in available
            ):
                return
            if ref in prior[role]:
                missing.add(ref)
                return

            # Verification witnesses and secret/capability-bearing values are
            # local semantic evidence, not ordinary wire data.  Suggesting
            # that a Requirement repair add them to a message would either be
            # rejected by the Requirement elaborator (Verified) or silently
            # turn a secret/capability into network data.  Leave these cases
            # to the authoritative scope/capability validator so the repair
            # controller can route them to the correct semantic layer.
            if env.values[ref].kind in {
                "Verified",
                "SigningPrivateKey",
                "SharedKey",
                "SessionKey",
                "DhExponent",
            }:
                return

            def would_reveal_protected_input(message: Mapping[str, Any]) -> bool:
                missing_type = env.values[ref]
                for field in message["fields"]:
                    field_type = env.values[field]
                    if (
                        field_type.kind in {"Hash", "Signature", "Mac"}
                        and field_type.message_type == missing_type
                    ):
                        return True
                return False

            candidates = [
                message
                for message in receive_messages
                if ref in prior.get(str(message["sender"]), {})
                and not would_reveal_protected_input(message)
            ]
            if len(candidates) == 1:
                message_missing.setdefault(str(candidates[0]["id"]), set()).add(
                    ref
                )

        def produce(ref: Any) -> None:
            if isinstance(ref, str) and ref in env.values:
                available.add(ref)

        for raw_op in operations:
            if not isinstance(raw_op, Mapping):
                continue
            kind = str(raw_op.get("kind"))
            if kind == "fresh_value":
                produce(raw_op.get("value_ref"))
            elif kind == "receive_message":
                message = env.messages.get(str(raw_op.get("message_id")))
                if message is not None:
                    available.update(message.get('receive_fields', message['fields']))
            elif kind == "send_message":
                message = env.messages.get(str(raw_op.get("message_id")))
                if message is not None:
                    for field in message["fields"]:
                        need(field)
            elif kind == "create_state":
                state = env.states.get(str(raw_op.get("state_id")))
                if state is not None:
                    for field in state["fields"]:
                        need(field)
            elif kind in {"consume_state", "read_persistent_state"}:
                state = env.states.get(str(raw_op.get("state_id")))
                if state is not None:
                    available.update(state["fields"])
            elif kind in TRANSCRIPT_CONSTRUCTION_KINDS:
                for ref in _transcript_input_refs(raw_op):
                    need(ref)
                output_ref = raw_op.get("output_ref")
                if (
                    isinstance(output_ref, str)
                    and output_ref in available
                    and output_ref in env.values
                    and env.values[output_ref].kind == "Transcript"
                ):
                    transcript_alias_collisions.append(
                        {
                            "role": role,
                            "consumer_step_id": step_id,
                            "received_or_state_ref": output_ref,
                            "required_distinct_local_transcript": True,
                            "claim": (
                                "conservative_received_vs_local_reconstruction_"
                                "alias_not_root_cause"
                            ),
                        }
                    )
                else:
                    produce(output_ref)
            elif kind == "derive_public_key":
                produce(raw_op.get("output_ref"))
            elif kind == "build_pair":
                need(raw_op.get("left_ref"))
                need(raw_op.get("right_ref"))
                produce(raw_op.get("output_ref"))
            elif kind == "project_pair":
                need(raw_op.get("pair_ref"))
                produce(raw_op.get("output_ref"))
            elif kind in {"sign_registered", "compute_mac", "encrypt_registered", "encrypt_shared"}:
                need(raw_op.get("message_ref"))
                key=env.keys.get(str(raw_op.get('key_ref')), {})
                if key.get('derivation_ref'):need(key['derivation_ref'])
                produce(raw_op.get("output_ref"))
            elif kind in {"decrypt_owned", "decrypt_shared"}:
                need(raw_op.get("ciphertext_ref"))
                produce(raw_op.get("output_ref"))
            elif kind in {"verify_registered_signature", "verify_mac", "verify_shared_ciphertext"}:
                key=env.keys.get(str(raw_op.get('key_ref')), {})
                if key.get('derivation_ref'):need(key['derivation_ref'])
                if kind == "verify_registered_signature":
                    need(raw_op.get("public_key_ref"))
                need(raw_op.get("message_ref"))
                need(
                    raw_op.get(
                        "signature_ref"
                        if kind == "verify_registered_signature"
                        else "ciphertext_ref" if kind == 'verify_shared_ciphertext' else "mac_ref"
                    )
                )
                produce(raw_op.get("output_ref"))
            elif kind == "contribute_dh_share":
                need(raw_op.get("exponent_ref"))
                produce(raw_op.get("output_ref"))
            elif kind == "derive_session_key":
                need(raw_op.get("exponent_ref"))
                need(raw_op.get("peer_share_ref"))
                produce(raw_op.get("output_ref"))
            elif kind == "hash_value":
                need(raw_op.get("input_ref"))
                produce(raw_op.get("output_ref"))
            elif kind == "confirm_session_key":
                need(raw_op.get("key_ref"))
            elif kind == "compare_bound_field":
                need(raw_op.get("left_ref"))
                need(raw_op.get("right_ref"))
            elif kind in {"emit_running", "emit_commit", "emit_secret"}:
                event = env.events.get(str(raw_op.get("event_id")))
                if event is not None:
                    for ref in event["arguments"]:
                        need(ref)
                    for ref in event["guard_verified"]:
                        need(ref)
        if missing:
            missing_refs = sorted(missing)
            requirements.append(
                {
                    "role": role,
                    "consumer_step_id": step_id,
                    "missing_value_refs": missing_refs,
                    "producer_steps": {
                        ref: prior[role][ref] for ref in missing_refs
                    },
                }
            )
        for message_id, missing_fields in sorted(message_missing.items()):
            message = env.messages[message_id]
            message_requirements.append(
                {
                    "role": role,
                    "consumer_step_id": step_id,
                    "message_id": message_id,
                    "sender": message["sender"],
                    "receiver": message["receiver"],
                    "missing_field_refs": sorted(missing_fields),
                    "claim": "conservative_candidate_message_edge_not_root_cause",
                }
            )
        for ref in available - set(env.public_values) - set(
            env.initial_values[role]
        ):
            prior[role][ref] = step_id
    return requirements, message_requirements, transcript_alias_collisions


def _schedule_semantic_steps(
    steps: list[Any], env: RequirementEnvironment
) -> tuple[list[Mapping[str, Any]], dict[str, Any]]:
    """Stable-topologically schedule model steps from host-known dependencies.

    The model still chooses the step bodies. The host proposes a finite witness
    ordering using message availability, states and the role-local list order.
    Goal-order screening belongs to synthesis, not existing-protocol semantics.
    Failure to construct this schedule proves neither deadlock nor insecurity.
    """

    parsed: list[Mapping[str, Any]] = []
    step_ids: list[str] = []
    roles: list[str] = []
    sends: dict[str, list[int]] = {}
    receives: dict[str, list[int]] = {}
    creates: dict[str, list[int]] = {}
    consumes: dict[str, list[int]] = {}
    emits: dict[str, list[int]] = {}
    for index, raw_step in enumerate(steps):
        path = f"steps[{index}]"
        step = _object(raw_step, path=path)
        step_id = _identifier(step.get("step_id"), path=f"{path}.step_id")
        role = _identifier(step.get("role"), path=f"{path}.role")
        operations = _list(step.get("operations"), path=f"{path}.operations")
        parsed.append(step)
        step_ids.append(step_id)
        roles.append(role)
        for op_index, raw_op in enumerate(operations):
            op = _object(raw_op, path=f"{path}.operations[{op_index}]")
            kind = str(op.get("kind"))
            if kind == "send_message" and isinstance(op.get("message_id"), str):
                sends.setdefault(str(op["message_id"]), []).append(index)
            elif kind == "receive_message" and isinstance(op.get("message_id"), str):
                receives.setdefault(str(op["message_id"]), []).append(index)
            elif kind == "create_state" and isinstance(op.get("state_id"), str):
                creates.setdefault(str(op["state_id"]), []).append(index)
            elif kind == "consume_state" and isinstance(op.get("state_id"), str):
                consumes.setdefault(str(op["state_id"]), []).append(index)
            elif kind in {"emit_running", "emit_commit"} and isinstance(
                op.get("event_id"), str
            ):
                emits.setdefault(str(op["event_id"]), []).append(index)

    adjacency: list[set[int]] = [set() for _ in parsed]
    indegree = [0 for _ in parsed]
    edge_rows: list[dict[str, Any]] = []

    def add_edge(source: int, target: int, *, kind: str, reference: str) -> None:
        if source == target or target in adjacency[source]:
            return
        adjacency[source].add(target)
        indegree[target] += 1
        edge_rows.append(
            {
                "from": step_ids[source],
                "to": step_ids[target],
                "kind": kind,
                "reference": reference,
            }
        )

    role_positions: dict[str, list[int]] = {}
    for index, role in enumerate(roles):
        role_positions.setdefault(role, []).append(index)
    for role, positions in role_positions.items():
        for source, target in zip(positions, positions[1:]):
            add_edge(source, target, kind="same_role_order", reference=role)

    from sylph_tr.compiler.semantic_action_policy import public_network_input
    for message_id in env.messages:
        send_rows = sends.get(message_id, [])
        receive_rows = receives.get(message_id, [])
        # This pass owns scheduling, not replay/cardinality policy.  When a
        # unique producer exists, order every consumer after it; the semantic
        # kernel below retains authority for duplicate receives and related
        # scope/lifecycle diagnostics.
        if len(send_rows) == 1 and not public_network_input(env, message_id):
            for target in receive_rows:
                add_edge(
                    send_rows[0],
                    target,
                    kind="message_send_before_receive",
                    reference=message_id,
                )

    for state_id, state in env.states.items():
        create_rows = creates.get(state_id, [])
        consume_rows = consumes.get(state_id, [])
        if len(create_rows) == 1:
            for target in consume_rows:
                add_edge(
                    create_rows[0],
                    target,
                    kind="state_create_before_consume",
                    reference=state_id,
                )

    # Analysis preserves a source protocol even if its trace property is false.
    # Legacy/synthesis plans retain this candidate-screening convention; it is
    # never a source causal edge or a security proof.
    analyzing_existing = env.normalized.get('source_semantics', {}).get('task_mode') == 'model_existing'
    for goal in (() if analyzing_existing else env.security_goals):
        running = goal.get("running_event")
        commit = goal.get("commit_event")
        running_rows = emits.get(str(running), []) if running is not None else []
        commit_rows = emits.get(str(commit), []) if commit is not None else []
        if len(running_rows) == 1 and len(commit_rows) == 1:
            add_edge(
                running_rows[0],
                commit_rows[0],
                kind="running_before_commit",
                reference=str(goal["id"]),
            )

    ready = [index for index, degree in enumerate(indegree) if degree == 0]
    scheduled: list[int] = []
    while ready:
        ready.sort()
        source = ready.pop(0)
        scheduled.append(source)
        for target in sorted(adjacency[source]):
            indegree[target] -= 1
            if indegree[target] == 0:
                ready.append(target)
    if len(scheduled) != len(parsed):
        blocked = [step_ids[index] for index, degree in enumerate(indegree) if degree > 0]
        evidence = {
            "claim": "finite_witness_schedule_not_constructed_not_protocol_impossibility",
            "blocked_step_ids": blocked,
            "edges": sorted(
                edge_rows,
                key=lambda row: (row["from"], row["to"], row["kind"], row["reference"]),
            ),
        }
        raise SemanticActionError(
            "plan.cyclic_step_dependencies",
            "steps",
            json.dumps(evidence, ensure_ascii=False, sort_keys=True),
        )
    scheduled_ids = [step_ids[index] for index in scheduled]
    report = {
        "algorithm": "stable_kahn_topological_sort",
        "ordering_authority": "finite_candidate_witness_not_runtime_causality",
        "goal_order_policy": "preserve_source_behavior" if analyzing_existing else "synthesis_candidate_screen",
        "network_inputs": [
            {"message_id": message_id, "source": "public_attacker_input" if public_network_input(env, message_id)
             else "declared_send_witness_required", "deduction_complete": False}
            for message_id in receives if message_id in env.messages
        ],
        "source_step_ids": step_ids,
        "scheduled_step_ids": scheduled_ids,
        "reordered": scheduled != list(range(len(parsed))),
        "edges": sorted(
            edge_rows,
            key=lambda row: (row["from"], row["to"], row["kind"], row["reference"]),
        ),
    }
    return [parsed[index] for index in scheduled], report
