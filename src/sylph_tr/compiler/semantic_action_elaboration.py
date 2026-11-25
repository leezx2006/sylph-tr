"""Deterministic semantic action elaboration and full typed IR validation.

Implementation extracted from semantic_action_plan; the legacy module reexports
these definitions. No additional protocol semantics or proof authority.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Mapping

from sylph_tr.hashing import canonical_sha256

from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_VERSION
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.domain.semantic_types import SemanticType
from sylph_tr.domain.semantic_types import TRANSCRIPT_CONSTRUCTION_KINDS
from sylph_tr.domain.semantic_types import TYPED_ACTION_IR_VERSION
from sylph_tr.domain.semantic_types import _exact_keys
from sylph_tr.domain.semantic_types import _identifier
from sylph_tr.domain.semantic_types import _list
from sylph_tr.domain.semantic_types import _object
from sylph_tr.domain.semantic_types import _require_scope
from sylph_tr.domain.semantic_types import _require_signature_key
from sylph_tr.domain.semantic_types import _require_type
from sylph_tr.domain.semantic_types import _transcript_input_refs
from sylph_tr.domain.semantic_types import _verification_private_pair

from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment

from sylph_tr.compiler.semantic_action_scheduling import _split_leading_sends_before_receive
from sylph_tr.compiler.semantic_action_scheduling import _canonicalize_state_input_order
from sylph_tr.compiler.semantic_action_scheduling import _continuation_requirement_preflight
from sylph_tr.compiler.semantic_action_scheduling import _schedule_semantic_steps
from sylph_tr.compiler.semantic_evidence import EvidenceScope
from sylph_tr.compiler.semantic_analysis import operation_locations
from sylph_tr.compiler.semantic_action_policy import ACTION_PLANNING_POLICY_VERSION, public_network_input


def elaborate_semantic_action_plan(
    raw_plan: Any,
    environment: RequirementEnvironment | Mapping[str, Any],
    *,
    _observations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Attach host-derived failure facts without changing exception identity."""
    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    try:
        return _elaborate_semantic_action_plan(raw_plan, env, _observations=_observations)
    except SemanticActionError as error:
        from sylph_tr.compiler.semantic_failure import bind_failure_evidence
        error.evidence = bind_failure_evidence(raw_plan, env, error)
        raise


def _elaborate_semantic_action_plan(
    raw_plan: Any,
    environment: RequirementEnvironment | Mapping[str, Any],
    *,
    _observations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate and deterministically elaborate a high-level semantic plan."""

    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    from sylph_tr.domain.signature_profile import check_bounded_signature_plan
    check_bounded_signature_plan(raw_plan, env)
    semantic_relations = env.semantic_relations or {}
    transcript_relations = semantic_relations.get("transcripts", {})
    pair_relations = semantic_relations.get("pairs", {})
    pair_projections = semantic_relations.get("pair_projections", {})
    constructed_pairs: set[str] = set()
    projected_pairs: set[str] = set()
    hash_relations = semantic_relations.get("hash_bindings", {})
    authentication_relations = semantic_relations.get("authentications", {})
    authentication_by_evidence = {
        str(relation["evidence_ref"]): {
            **dict(relation),
            "verified_ref": str(verified_ref),
        }
        for verified_ref, relation in authentication_relations.items()
    }
    dh_relations = semantic_relations.get("dh_exchanges", {})
    encryption_relations = semantic_relations.get("encryptions", {})
    encryption_coverage: dict[str, set[str]] = {ref: set() for ref in encryption_relations}
    aead_coverage = {ref: set() for ref, relation in authentication_by_evidence.items() if relation['kind'] == 'aead'}
    plan = _object(raw_plan, path="semantic_action_plan")
    _exact_keys(plan, {"schema_version", "protocol_id", "steps"}, set(), path="semantic_action_plan")
    if plan["schema_version"] != SEMANTIC_ACTION_PLAN_VERSION or plan["protocol_id"] != env.protocol_id:
        raise SemanticActionError("plan.identity", "semantic_action_plan", "version or protocol id mismatch")
    source_steps = _list(plan["steps"], path="steps")
    expanded_steps, phase_expansion = _split_leading_sends_before_receive(
        source_steps
    )
    ordered_steps, state_input_reordering = _canonicalize_state_input_order(
        expanded_steps
    )
    steps, schedule = _schedule_semantic_steps(ordered_steps, env)
    schedule["phase_expansion"] = phase_expansion
    schedule["state_input_reordering"] = state_input_reordering
    observation_locations = operation_locations(source_steps, steps, phase_expansion)
    (
        continuation_requirements,
        message_field_requirements,
        transcript_alias_collisions,
    ) = _continuation_requirement_preflight(steps, env)
    schedule["continuation_preflight"] = {
        "passed": not continuation_requirements,
        "requirements": continuation_requirements,
        "claim": "conservative_required_continuation_range_not_root_cause",
    }
    if continuation_requirements:
        raise SemanticActionError(
            "lifecycle.missing_continuation_state",
            "steps",
            json.dumps(
                schedule["continuation_preflight"],
                ensure_ascii=False,
                sort_keys=True,
            ),
            evidence={'requirements': continuation_requirements},
        )
    schedule["message_field_preflight"] = {
        "passed": not message_field_requirements,
        "requirements": message_field_requirements,
        "claim": "conservative_candidate_message_edges_not_root_causes",
    }
    if message_field_requirements:
        raise SemanticActionError(
            "requirement.message_field_missing",
            "steps",
            json.dumps(
                schedule["message_field_preflight"],
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
    schedule["transcript_alias_preflight"] = {
        "passed": not transcript_alias_collisions,
        "requirements": transcript_alias_collisions,
        "claim": (
            "conservative_received_vs_local_reconstruction_aliases_"
            "not_root_causes"
        ),
    }
    if transcript_alias_collisions:
        raise SemanticActionError(
            "requirement.transcript_alias_collision",
            "steps",
            json.dumps(
                schedule["transcript_alias_preflight"],
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
    seen_steps: set[str] = set()
    sent_messages: set[str] = set()
    state_available: dict[str, bool] = {state_id: bool(row["initial"]) for state_id, row in env.states.items()}
    state_create_count = {state_id: 0 for state_id in env.states}
    state_consume_count = {state_id: 0 for state_id in env.states}
    emitted_events: list[str] = []
    emitted_event_roles: list[tuple[str, str]] = []
    normalized_steps: list[dict[str, Any]] = []
    prior_role_bindings: dict[str, dict[str, str]] = {
        role: {} for role in env.roles
    }
    # These maps are host-derived semantic provenance.  They never come from
    # the model and are deliberately kept outside the emitted IR surface.
    # A value dependency is the transitive set of stable value ids used to
    # construct it.  Verification dependencies bind a Verified<T> witness to
    # the message relation actually checked by a registered signature/MAC.
    value_dependencies: dict[str, frozenset[str]] = {}
    verification_dependencies: dict[str, frozenset[str]] = {}
    state_evidence_frames: dict[str, dict[str, Any]] = {}
    session_key_peer_shares_by_role: dict[str, dict[str, str]] = {
        role: {} for role in env.roles
    }
    # A declaration of a DH output creates an obligation, not authentication
    # evidence. Losing its local provenance cannot turn it into a pre-shared key.
    declared_dh_keys = {
        op["output_ref"] for step in steps for op in step["operations"]
        if op.get("kind") == "derive_session_key" and isinstance(op.get("output_ref"), str)
    }

    def dependencies(ref: str) -> frozenset[str]:
        return frozenset({ref}) | value_dependencies.get(ref, frozenset())

    def equality_representative(ref: str):
        return local_evidence.representative(ref)

    def record_equality(left: str, right: str) -> None:
        local_evidence.equal(left, right)

    def normalized_dependencies(refs: Iterable[str]) -> frozenset[str]:
        return frozenset(equality_representative(ref) for ref in refs)

    def record_dependencies(ref: str, refs: Iterable[str], *, path: str) -> None:
        closure = frozenset(
            dependency
            for source in refs
            for dependency in dependencies(source)
        )
        previous = value_dependencies.get(ref)
        if (
            previous is not None
            and normalized_dependencies(previous)
            != normalized_dependencies(closure)
        ):
            raise SemanticActionError(
                "type.derived_dependency_drift",
                path,
                f"{ref} was reconstructed from inconsistent semantic components",
            )
        value_dependencies[ref] = (
            closure if previous is None else frozenset(previous | closure)
        )
        local_evidence.construct(ref, refs)

    public_scope = set(env.public_values)
    for step_index, step_raw in enumerate(steps):
        path = f"steps[{step_index}]"
        step = _object(step_raw, path=path)
        _exact_keys(step, {"step_id", "role", "operations"}, set(), path=path)
        step_id = _identifier(step["step_id"], path=f"{path}.step_id")
        role = _identifier(step["role"], path=f"{path}.role")
        if step_id in seen_steps:
            raise SemanticActionError("plan.duplicate_step", f"{path}.step_id", step_id)
        if role not in env.roles:
            raise SemanticActionError("plan.unknown_role", f"{path}.role", role)
        seen_steps.add(step_id)
        # No rule-local observation is available to a different rule merely
        # because it uses the same stable protocol object ID.
        local_evidence = EvidenceScope(step_id, role, env.public_values, env.initial_values[role])
        value_dependencies = {}
        verification_dependencies = {}
        scope = public_scope | set(env.initial_values[role])
        verified: set[str] = set()
        confirmed_session_keys: set[str] = set()
        peer_confirmed_session_keys: set[str] = set()
        bound_here: set[str] = set()
        received_or_state_bound: set[str] = set()
        received_here: set[str] = set()
        locally_derived_here: set[str] = set()
        step_created_states: set[str] = set()
        terminal = False
        normalized_ops: list[dict[str, Any]] = []

        step_operations = _list(step["operations"], path=f"{path}.operations")
        if env.normalized.get('shared_associations'):
            from sylph_tr.requirements.association_instances import check_association_step
            check_association_step(step_operations, role, env.normalized, path=path)
        for op_index, op_raw in enumerate(step_operations):
            location=observation_locations.get((step_index,op_index))
            # Repairs operate on the source candidate, never a stale scheduled
            # array offset which could designate a different operation.
            op_path=(f"steps[{location['source_step_index']}].operations[{location['source_operation_index']}]"
                     if location else f"scheduled_steps[{step_index}].operations[{op_index}]")
            op = _object(op_raw, path=op_path)
            kind = str(op.get("kind"))
            # Optional host-only observation. Never enters the IR/hash, accepts
            # model claims, changes scheduling, or bypasses a check. Failed ops
            # retain before-state with checked=False; no after-state is claimed.
            observation = None
            if _observations is not None:
                observation = {"step_id": step_id, "role": role, "operation_index": op_index,
                               "location": observation_locations.get((step_index, op_index)),
                               "operation_sha256": canonical_sha256(op),
                               "before_scope": sorted(scope), "before_verified": sorted(verified),
                               "before_states": dict(state_available), "checked": False,
                               "before_evidence": local_evidence.observation()}
                _observations.append(observation)
            if terminal:
                raise SemanticActionError("lifecycle.after_terminate", op_path, "terminate must be the final operation")

            def known_value(field: str) -> str:
                ref = _identifier(op.get(field), path=f"{op_path}.{field}")
                if ref not in env.values:
                    raise SemanticActionError("plan.unknown_value", f"{op_path}.{field}", ref)
                return ref

            def bind_output(ref: str) -> None:
                if ref in scope or ref in bound_here:
                    if (
                        ref in received_or_state_bound
                        and kind in TRANSCRIPT_CONSTRUCTION_KINDS | {"hash_value"}
                    ):
                        raise SemanticActionError(
                            "requirement.reconstruction_alias_collision",
                            op_path,
                            json.dumps(
                                {
                                    "role": role,
                                    "consumer_step_id": step_id,
                                    "received_or_state_ref": ref,
                                    "reconstruction_kind": kind,
                                    "required_distinct_local_ref": True,
                                    "claim": (
                                        "conservative_received_vs_local_reconstruction_alias_not_root_cause"
                                    ),
                                },
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                        )
                    raise SemanticActionError("scope.duplicate_binding", op_path, ref)
                scope.add(ref)
                bound_here.add(ref)
                local_evidence.bind(ref)

            def missing_continuation_refs() -> list[str]:
                """Conservatively aggregate later uses of prior role bindings."""

                available = set(scope)
                missing: set[str] = set()

                def need(ref: Any) -> None:
                    if (
                        isinstance(ref, str)
                        and ref in env.values
                        and ref not in available
                        and ref in prior_role_bindings[role]
                    ):
                        missing.add(ref)

                def produce(ref: Any) -> None:
                    if isinstance(ref, str) and ref in env.values:
                        available.add(ref)

                for future_raw in step_operations[op_index:]:
                    if not isinstance(future_raw, Mapping):
                        continue
                    future_kind = str(future_raw.get("kind"))
                    if future_kind == "fresh_value":
                        produce(future_raw.get("value_ref"))
                    elif future_kind == "receive_message":
                        message = env.messages.get(str(future_raw.get("message_id")))
                        if message is not None:
                            available.update(message.get('receive_fields', message['fields']))
                    elif future_kind == "send_message":
                        message = env.messages.get(str(future_raw.get("message_id")))
                        if message is not None:
                            for field in message["fields"]:
                                need(field)
                    elif future_kind == "create_state":
                        state = env.states.get(str(future_raw.get("state_id")))
                        if state is not None:
                            for field in state["fields"]:
                                need(field)
                    elif future_kind in {"consume_state", "read_persistent_state"}:
                        state = env.states.get(str(future_raw.get("state_id")))
                        if state is not None:
                            available.update(state["fields"])
                    elif future_kind in TRANSCRIPT_CONSTRUCTION_KINDS:
                        for ref in _transcript_input_refs(future_raw):
                            need(ref)
                        produce(future_raw.get("output_ref"))
                    elif future_kind == "derive_public_key":
                        produce(future_raw.get("output_ref"))
                    elif future_kind == "build_pair":
                        need(future_raw.get("left_ref"))
                        need(future_raw.get("right_ref"))
                        produce(future_raw.get("output_ref"))
                    elif future_kind == "project_pair":
                        need(future_raw.get("pair_ref"))
                        produce(future_raw.get("output_ref"))
                    elif future_kind in {"sign_registered", "compute_mac", "encrypt_registered", "encrypt_shared"}:
                        need(future_raw.get("message_ref"))
                        produce(future_raw.get("output_ref"))
                    elif future_kind in {"decrypt_owned", "decrypt_shared"}:
                        need(future_raw.get("ciphertext_ref"))
                        produce(future_raw.get("output_ref"))
                    elif future_kind in {
                        "verify_registered_signature",
                        "verify_mac",
                        "verify_shared_ciphertext",
                    }:
                        if future_kind == "verify_registered_signature":
                            need(future_raw.get("public_key_ref"))
                        need(future_raw.get("message_ref"))
                        need(
                            future_raw.get(
                                "signature_ref"
                                if future_kind == "verify_registered_signature"
                                else "ciphertext_ref" if future_kind == 'verify_shared_ciphertext' else "mac_ref"
                            )
                        )
                        produce(future_raw.get("output_ref"))
                    elif future_kind == "contribute_dh_share":
                        need(future_raw.get("exponent_ref"))
                        produce(future_raw.get("output_ref"))
                    elif future_kind == "derive_session_key":
                        need(future_raw.get("exponent_ref"))
                        need(future_raw.get("peer_share_ref"))
                        produce(future_raw.get("output_ref"))
                    elif future_kind == "hash_value":
                        need(future_raw.get("input_ref"))
                        produce(future_raw.get("output_ref"))
                    elif future_kind == "confirm_session_key":
                        need(future_raw.get("key_ref"))
                    elif future_kind == "compare_bound_field":
                        need(future_raw.get("left_ref"))
                        need(future_raw.get("right_ref"))
                    elif future_kind in {
                        "emit_running",
                        "emit_commit",
                        "emit_secret",
                    }:
                        event = env.events.get(str(future_raw.get("event_id")))
                        if event is not None:
                            for ref in event["arguments"]:
                                need(ref)
                            for ref in event["guard_verified"]:
                                need(ref)
                return sorted(missing)

            def require_scope(ref: str) -> None:
                if ref in scope:
                    return
                producer_step = prior_role_bindings[role].get(ref)
                if producer_step is not None:
                    missing_refs = missing_continuation_refs()
                    if ref not in missing_refs:
                        missing_refs.append(ref)
                        missing_refs.sort()
                    raise SemanticActionError(
                        "lifecycle.missing_continuation_state",
                        op_path,
                        json.dumps(
                            {
                                "role": role,
                                "consumer_step_id": step_id,
                                "missing_value_refs": missing_refs,
                                "producer_steps": {
                                    item: prior_role_bindings[role][item]
                                    for item in missing_refs
                                },
                                "claim": (
                                    "conservative_required_continuation_range_not_root_cause"
                                ),
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        evidence={'requirements': [{'role': role, 'consumer_step_id': step_id,
                            'missing_value_refs': missing_refs,
                            'producer_steps': {item: prior_role_bindings[role][item] for item in missing_refs}}],
                            'location': observation_locations.get((step_index, op_index))},
                    )
                try:
                    _require_scope(ref, scope, path=op_path)
                except SemanticActionError as error:
                    error.evidence = {**(error.evidence or {}),
                        'location': observation_locations.get((step_index, op_index))}
                    raise

            if kind == "fresh_value":
                _exact_keys(op, {"kind", "value_ref"}, set(), path=op_path)
                ref = known_value("value_ref")
                declared_source = next(v.get('source') for v in env.normalized['values'] if v['id'] == ref)
                if declared_source is not None and declared_source != 'fresh':
                    raise SemanticActionError('capability.fresh_source', op_path, 'received/initial values cannot be silently replaced with fresh generation')
                if env.value_creators[ref] != role:
                    raise SemanticActionError("capability.fresh_owner", op_path, f"{role} cannot create {ref}")
                if env.values[ref].kind not in {"SessionId", "Nonce", "Challenge", "DhExponent"}:
                    raise SemanticActionError("type.not_fresh", op_path, ref)
                bind_output(ref)
            elif kind in {"receive_message", "send_message"}:
                _exact_keys(op, {"kind", "message_id"}, set(), path=op_path)
                message_id = _identifier(op.get("message_id"), path=f"{op_path}.message_id")
                if message_id not in env.messages:
                    raise SemanticActionError("plan.unknown_message", op_path, message_id)
                message = env.messages[message_id]
                if kind == "receive_message":
                    message = {**message, 'fields': message.get('receive_fields', message['fields'])}
                    if message["receiver"] != role:
                        raise SemanticActionError("capability.message_receiver", op_path, role)
                    if message_id not in sent_messages and not public_network_input(env, message_id):
                        raise SemanticActionError("knowledge.message_not_sent", op_path, message_id)
                    conflict = bound_here & set(message["fields"])
                    if conflict:
                        raise SemanticActionError("scope.receive_fresh_conflict", op_path, str(sorted(conflict)))
                    scope.update(message["fields"])
                    bound_here.update(message["fields"])
                    received_or_state_bound.update(message["fields"])
                    received_here.update(message["fields"])
                    for ref in message["fields"]:
                        local_evidence.bind(ref)
                else:
                    if message["sender"] != role:
                        raise SemanticActionError("capability.message_sender", op_path, role)
                    for ref in message["fields"]:
                        _require_scope(ref, scope, path=op_path)
                    sent_messages.add(message_id)
            elif kind in {"create_state", "consume_state", "read_persistent_state"}:
                _exact_keys(op, {"kind", "state_id"}, set(), path=op_path)
                state_id = _identifier(op.get("state_id"), path=f"{op_path}.state_id")
                if state_id not in env.states:
                    raise SemanticActionError("plan.unknown_state", op_path, state_id)
                state = env.states[state_id]
                if role not in state["access_roles"]:
                    raise SemanticActionError("capability.state_access", op_path, f"{role} cannot access {state_id}")
                if kind == "create_state":
                    if state["initial"] or state_available[state_id]:
                        raise SemanticActionError("lifecycle.state_already_exists", op_path, state_id)
                    for ref in state["fields"]:
                        require_scope(ref)
                        if env.values[ref].kind == "Verified" and ref not in verified:
                            raise SemanticActionError(
                                "capability.unverified_state_write", op_path,
                                f"{ref} is in scope but lacks verified provenance; storing a value cannot authenticate it",
                            )
                    state_available[state_id] = True
                    state_create_count[state_id] += 1
                    step_created_states.add(state_id)
                    state_evidence_frames[state_id] = local_evidence.save(state['fields'])
                else:
                    if kind == "consume_state" and state_id in step_created_states:
                        raise SemanticActionError(
                            "lifecycle.same_transition_linear_state",
                            op_path,
                            f"{state_id} cannot be created and consumed in the same transition",
                        )
                    if not state_available[state_id]:
                        raise SemanticActionError("lifecycle.state_unavailable", op_path, state_id)
                    if kind == "read_persistent_state" and not state["persistent"]:
                        raise SemanticActionError("lifecycle.linear_read", op_path, state_id)
                    if kind == "consume_state" and state["persistent"]:
                        raise SemanticActionError("lifecycle.persistent_consume", op_path, state_id)
                    overlap = (bound_here & set(state['fields'])) - set(env.public_values)
                    if overlap:
                        raise SemanticActionError('capability.ambiguous_state_evidence_binding', op_path,
                            'overlapping dynamic state/network bindings need an explicit supported correspondence')
                    frame = state_evidence_frames.get(state_id)
                    if frame is not None:
                        local_evidence.restore(frame)
                    else:
                        for ref in state['fields']:
                            local_evidence.bind(ref)
                    scope.update(state["fields"])
                    bound_here.update(state["fields"])
                    received_or_state_bound.update(state["fields"])
                    # A host-owned state fact is an authenticated internal
                    # continuation boundary.  Verified<T> capabilities stored
                    # in it therefore remain verified after a later
                    # consume/read.  Network receive deliberately does not do
                    # this: an attacker-supplied term of Verified<T> shape is
                    # not evidence that the verification operator ran.
                    verified.update(
                        ref
                        for ref in state["fields"]
                        if env.values[ref].kind == "Verified"
                    )
                    if kind == "consume_state":
                        state_available[state_id] = False
                        state_consume_count[state_id] += 1
            elif kind in TRANSCRIPT_CONSTRUCTION_KINDS:
                if kind == "build_transcript":
                    _exact_keys(op, {"kind", "output_ref", "components"}, set(), path=op_path)
                    components = [_identifier(item, path=f"{op_path}.components") for item in _list(op["components"], path=f"{op_path}.components")]
                else:
                    field = "identity_ref" if kind == "bind_identity" else "context_ref"
                    _exact_keys(op, {"kind", "output_ref", "transcript_ref", field}, set(), path=op_path)
                    prefix, bound = known_value("transcript_ref"), known_value(field)
                    _require_type(env.values[prefix], SemanticType("Transcript"), path=op_path)
                    if kind == "bind_identity":
                        _require_type(env.values[bound], SemanticType("Agent"), path=op_path)
                    elif env.values[bound].kind not in {"Request", "Payload", "SessionId"}:
                        raise SemanticActionError("type.mismatch", op_path, "context must be Request, Payload or SessionId")
                    # Binding extends the actual term with a binary pair. It
                    # neither flattens the prefix nor asserts authentication.
                    components = [prefix, bound]
                output = known_value("output_ref")
                for ref in components:
                    if ref not in env.values:
                        raise SemanticActionError("plan.unknown_value", op_path, ref)
                    require_scope(ref)
                expected_components = transcript_relations.get(output)
                if kind != "build_transcript" and expected_components is None:
                    raise SemanticActionError("requirement.binding_relation_missing", op_path, output)
                if (
                    expected_components is not None
                    and list(expected_components) != components
                ):
                    raise SemanticActionError(
                        "requirement.transcript_component_mismatch",
                        op_path,
                        json.dumps(
                            {
                                "output_ref": output,
                                "required_components": list(expected_components),
                                "observed_components": components,
                                "authority": "host_requirement_semantic_relation",
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                        evidence={'output_ref': output, 'required_components': list(expected_components),
                            'observed_components': components,
                            'location': observation_locations.get((step_index, op_index))},
                    )
                _require_type(env.values[output], SemanticType("Transcript"), path=op_path)
                bind_output(output)
                record_dependencies(output, components, path=op_path)
                locally_derived_here.add(output)
            elif kind == "build_pair":
                _exact_keys(op, {"kind", "left_ref", "right_ref", "output_ref"}, set(), path=op_path)
                left, right, output = known_value("left_ref"), known_value("right_ref"), known_value("output_ref")
                require_scope(left)
                require_scope(right)
                _require_type(env.values[output], SemanticType("Pair", items=(env.values[left], env.values[right])), path=op_path)
                if output in pair_relations and pair_relations[output] != [left, right]:
                    raise SemanticActionError("requirement.pair_relation_mismatch", op_path, "ordered fields differ from the frozen pair relation")
                constructed_pairs.add(output)
                bind_output(output)
                record_dependencies(output, [left, right], path=op_path)
                locally_derived_here.add(output)
            elif kind == "project_pair":
                _exact_keys(op, {"kind", "pair_ref", "index", "output_ref"}, set(), path=op_path)
                source, output = known_value("pair_ref"), known_value("output_ref")
                require_scope(source)
                pair_type = env.values[source]
                if pair_type.kind != "Pair":
                    raise SemanticActionError("type.pair_operand", op_path, "only a locally available typed Pair can be projected")
                index = op["index"]
                if type(index) is not int or index not in (0, 1):
                    raise SemanticActionError("type.pair_index", op_path, "binary pair index must be integer 0 or 1")
                _require_type(env.values[output], pair_type.items[index], path=op_path)
                if output in pair_projections and pair_projections[output] != {"pair_ref": source, "index": index}:
                    raise SemanticActionError("requirement.pair_projection_mismatch", op_path, "field source or index differs from the frozen projection relation")
                projected_pairs.add(output)
                bind_output(output)
                # Do not equate a received/decrypted field with the sender's
                # same-typed field. This is a new local observation, not auth.
                locally_derived_here.add(output)
            elif kind == "derive_public_key":
                _exact_keys(op, {"kind", "key_ref", "output_ref"}, set(), path=op_path)
                key_id = _identifier(op.get("key_ref"), path=f"{op_path}.key_ref")
                if key_id not in env.keys:
                    raise SemanticActionError("plan.unknown_key", op_path, key_id)
                key = env.keys[key_id]
                if key["kind"] != "signing_private" or key["owner"] != role:
                    raise SemanticActionError("capability.private_key_owner", op_path, f"{role} cannot derive from {key_id}")
                output = known_value("output_ref")
                _require_signature_key(env.values[output], key_id, path=op_path)
                _require_type(env.values[output], SemanticType("VerificationKey", owner=role, key_ref=env.values[output].key_ref), path=op_path)
                bind_output(output)
                record_dependencies(output, [key_id], path=op_path)
                locally_derived_here.add(output)
            elif kind in {"encrypt_registered", "decrypt_owned"}:
                input_field = "message_ref" if kind == "encrypt_registered" else "ciphertext_ref"
                _exact_keys(op, {"kind", "key_ref", input_field, "output_ref"}, set(), path=op_path)
                key_id = _identifier(op.get("key_ref"), path=f"{op_path}.key_ref")
                if key_id not in env.keys:
                    raise SemanticActionError("plan.unknown_key", op_path, key_id)
                key = env.keys[key_id]
                source, output = known_value(input_field), known_value("output_ref")
                require_scope(source)
                if kind == "encrypt_registered":
                    if key["kind"] != "encryption_public":
                        raise SemanticActionError("type.encryption_key", op_path, key_id)
                    if key["trust_source"] not in {"registered", "certificate", "initial"}:
                        raise SemanticActionError("trust.network_key", op_path, "network key is not a registered encryption identity")
                    expected = SemanticType("Ciphertext", owner=key["owner"], key_ref=key_id, message_type=env.values[source])
                else:
                    ciphertext_type = env.values[source]
                    if ciphertext_type.kind != "Ciphertext":
                        raise SemanticActionError("type.ciphertext", op_path, source)
                    if key["kind"] != "decryption_private" or key["owner"] != role:
                        raise SemanticActionError("capability.private_key_owner", op_path, f"{role} cannot decrypt with {key_id}")
                    public_key = env.keys[str(ciphertext_type.key_ref)]
                    if public_key["paired_with"] != key_id:
                        raise SemanticActionError("type.decryption_key_pair", op_path, "same owner is insufficient; ciphertext requires the exact private pair")
                    expected = ciphertext_type.message_type
                _require_type(env.values[output], expected, path=op_path)
                cipher_ref = output if kind == "encrypt_registered" else source
                relation = encryption_relations.get(cipher_ref)
                if relation is not None:
                    required_role = relation["producer_role"] if kind == "encrypt_registered" else relation["recipient_role"]
                    required_ref = relation["message_ref"] if kind == "encrypt_registered" else relation["decrypted_ref"]
                    actual_ref = source if kind == "encrypt_registered" else output
                    if role != required_role or actual_ref != required_ref or (kind == "encrypt_registered" and key_id != relation["public_key_ref"]):
                        raise SemanticActionError("requirement.encryption_relation_mismatch", op_path, cipher_ref)
                    encryption_coverage[cipher_ref].add(kind)
                bind_output(output)
                # A constructor records content dependencies. A destructor
                # recovers an opaque local value; it must not overwrite a
                # previously declared construction recipe or infer identity
                # with an honest sender's plaintext from the type alone.
                if kind == "encrypt_registered":
                    record_dependencies(output, [source], path=op_path)
                locally_derived_here.add(output)
            elif kind in {'encrypt_shared', 'decrypt_shared', 'verify_shared_ciphertext'}:
                fields = {'kind', 'key_ref', 'output_ref'} | (
                    {'message_ref'} if kind == 'encrypt_shared' else
                    {'ciphertext_ref'} if kind == 'decrypt_shared' else {'message_ref', 'ciphertext_ref'})
                _exact_keys(op, fields, set(), path=op_path)
                key_id = _identifier(op.get('key_ref'), path=f'{op_path}.key_ref')
                key = env.keys.get(key_id, {})
                if key.get('kind') != 'shared' or role not in key.get('owners', []):
                    raise SemanticActionError('capability.shared_key_owner', op_path, key_id)
                if key.get('derivation_ref'):
                    require_scope(key['derivation_ref'])
                output = known_value('output_ref')
                cipher = output if kind == 'encrypt_shared' else known_value('ciphertext_ref')
                relation = authentication_by_evidence.get(cipher)
                if relation is None or relation['kind'] != 'aead':
                    raise SemanticActionError('requirement.aead_relation', op_path, 'explicit AEAD relation required')
                expected_role = relation['producer_role'] if kind == 'encrypt_shared' else relation['verifier_role']
                if role != expected_role or key_id != relation['key_ref'] or key_id != relation['verification_key_ref']:
                    raise SemanticActionError('requirement.aead_key_identity', op_path, 'exact source role and shared key required')
                message_type = env.values[relation['message_ref']]
                _require_type(env.values[cipher], SemanticType('AeadCiphertext', owners=tuple(key['owners']),
                    message_type=message_type, key_ref=key_id), path=op_path)
                if kind == 'encrypt_shared':
                    message = known_value('message_ref'); require_scope(message)
                    if message != relation['message_ref']:
                        raise SemanticActionError('requirement.aead_relation', op_path, 'source plaintext reference changed')
                    bind_output(output)
                    record_dependencies(output, [message]+([key['derivation_ref']] if key.get('derivation_ref') else []), path=op_path)
                elif kind == 'decrypt_shared':
                    require_scope(cipher)
                    if output != relation['decrypted_ref']:
                        raise SemanticActionError('requirement.aead_relation', op_path, 'receiver-local recovered reference changed')
                    _require_type(env.values[output], message_type, path=op_path)
                    # No sender-side construction recipe is attached to this
                    # newly observed plaintext. Equality needs actual checks.
                    bind_output(output)
                else:
                    message = known_value('message_ref'); require_scope(message); require_scope(cipher)
                    if message != relation['decrypted_ref'] or output != relation['verified_ref']:
                        raise SemanticActionError('requirement.aead_relation', op_path, 'verification must use the declared local plaintext and witness')
                    _require_type(env.values[message], message_type, path=op_path)
                    _require_type(env.values[output], SemanticType('Verified', message_type=message_type), path=op_path)
                    bind_output(output)
                    verified.add(output)
                    message_dependencies = dependencies(message)
                    if output in verification_dependencies and verification_dependencies[output] != message_dependencies:
                        raise SemanticActionError('type.verification_dependency_drift', op_path, output)
                    verification_dependencies[output] = message_dependencies
                    local_evidence.verify(output, message, key_id, key, kind, op_index)
                aead_coverage[cipher].add(kind)
                locally_derived_here.add(output)
            elif kind in {"sign_registered", "compute_mac"}:
                _exact_keys(op, {"kind", "key_ref", "message_ref", "output_ref"}, set(), path=op_path)
                key_id = _identifier(op.get("key_ref"), path=f"{op_path}.key_ref")
                if key_id not in env.keys:
                    raise SemanticActionError("plan.unknown_key", op_path, key_id)
                message = known_value("message_ref")
                output = known_value("output_ref")
                require_scope(message)
                key = env.keys[key_id]
                relation = authentication_by_evidence.get(output)
                if relation is not None and (
                    relation["kind"]
                    != ("signature" if kind == "sign_registered" else "mac")
                    or relation["producer_role"] != role
                    or equality_representative(relation["message_ref"])
                    != equality_representative(message)
                ):
                    raise SemanticActionError(
                        "requirement.authentication_relation_mismatch",
                        op_path,
                        json.dumps(
                            {
                                "evidence_ref": output,
                                "required_relation": relation,
                                "observed_role": role,
                                "observed_message_ref": message,
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                    )
                if kind == "sign_registered":
                    if key["kind"] != "signing_private" or key["owner"] != role:
                        raise SemanticActionError("capability.private_key_owner", op_path, f"{role} cannot sign with {key_id}")
                    _require_signature_key(env.values[output], key_id, path=op_path)
                    _require_type(env.values[output], SemanticType("Signature", signer=role, message_type=env.values[message], key_ref=env.values[output].key_ref), path=op_path)
                else:
                    if key["kind"] != "shared" or role not in key["owners"]:
                        raise SemanticActionError("capability.shared_key_owner", op_path, f"{role} cannot MAC with {key_id}")
                    if key.get('derivation_ref'):require_scope(key['derivation_ref'])
                    if (env.values[output].key_ref is not None and env.values[output].key_ref != key_id
                            or relation is not None and relation.get('key_ref', key_id) != key_id):
                        raise SemanticActionError('type.mac_key_identity', op_path, 'MAC generation must use the exact source key identity')
                    _require_type(env.values[output], SemanticType("Mac", owners=tuple(key["owners"]), message_type=env.values[message], key_ref=env.values[output].key_ref), path=op_path)
                bind_output(output)
                record_dependencies(output, [message]+([key['derivation_ref']] if key.get('derivation_ref') else []), path=op_path)
                locally_derived_here.add(output)
            elif kind in {"verify_registered_signature", "verify_mac"}:
                expected_fields = {"kind", "key_ref", "message_ref", "output_ref", "signature_ref" if kind == "verify_registered_signature" else "mac_ref"}
                _exact_keys(op, expected_fields, {"public_key_ref"} if kind == "verify_registered_signature" else set(), path=op_path)
                key_id = _identifier(op.get("key_ref"), path=f"{op_path}.key_ref")
                if key_id not in env.keys:
                    raise SemanticActionError("plan.unknown_key", op_path, key_id)
                message = known_value("message_ref")
                evidence_field = "signature_ref" if kind == "verify_registered_signature" else "mac_ref"
                evidence = known_value(evidence_field)
                output = known_value("output_ref")
                require_scope(message)
                require_scope(evidence)
                key = env.keys[key_id]
                relation = authentication_relations.get(output)
                if relation is not None and (
                    relation["kind"]
                    != (
                        "signature"
                        if kind == "verify_registered_signature"
                        else "mac"
                    )
                    or relation["verifier_role"] != role
                    or equality_representative(relation["message_ref"])
                    != equality_representative(message)
                    or relation["evidence_ref"] != evidence
                ):
                    raise SemanticActionError(
                        "requirement.authentication_relation_mismatch",
                        op_path,
                        json.dumps(
                            {
                                "verified_ref": output,
                                "required_relation": relation,
                                "observed_role": role,
                                "observed_message_ref": message,
                                "observed_evidence_ref": evidence,
                            },
                            ensure_ascii=False,
                            sort_keys=True,
                        ),
                    )
                if kind == "verify_registered_signature":
                    if key["kind"] != "verification_public":
                        raise SemanticActionError("type.verification_key", op_path, key_id)
                    if key["trust_source"] not in {"registered", "certificate", "initial"}:
                        raise SemanticActionError("trust.network_key", op_path, "network-supplied verification key is not an identity binding")
                    private_id = _verification_private_pair(env.keys, key_id)
                    _require_signature_key(env.values[evidence], private_id, path=op_path)
                    if "public_key_ref" in op:
                        advertised_key = known_value("public_key_ref")
                        require_scope(advertised_key)
                        _require_signature_key(env.values[advertised_key], private_id, path=op_path)
                        _require_type(env.values[advertised_key], SemanticType("VerificationKey", owner=str(key["owner"]), key_ref=env.values[advertised_key].key_ref), path=op_path)
                    expected_evidence = SemanticType("Signature", signer=str(key["owner"]), message_type=env.values[message], key_ref=env.values[evidence].key_ref)
                else:
                    if key["kind"] != "shared" or role not in key["owners"]:
                        raise SemanticActionError("capability.shared_key_owner", op_path, key_id)
                    if key.get('derivation_ref'):require_scope(key['derivation_ref'])
                    source_key = env.values[evidence].key_ref
                    required_key = relation.get('verification_key_ref') if relation is not None else source_key
                    if required_key is not None and required_key != key_id:
                        raise SemanticActionError('type.mac_key_identity', op_path, 'verification cannot substitute another same-owner key')
                    expected_evidence = SemanticType("Mac", owners=tuple(key["owners"]), message_type=env.values[message], key_ref=source_key)
                _require_type(env.values[evidence], expected_evidence, path=op_path)
                _require_type(env.values[output], SemanticType("Verified", message_type=env.values[message]), path=op_path)
                bind_output(output)
                verified.add(output)
                message_dependencies = dependencies(message)
                previous_dependencies = verification_dependencies.get(output)
                if (
                    previous_dependencies is not None
                    and previous_dependencies != message_dependencies
                ):
                    raise SemanticActionError(
                        "type.verification_dependency_drift",
                        op_path,
                        f"{output} verifies inconsistent message relations",
                    )
                verification_dependencies[output] = message_dependencies
                local_evidence.verify(output, message, key_id, key, kind, op_index)
                locally_derived_here.add(output)
            elif kind == "contribute_dh_share":
                _exact_keys(op, {"kind", "exponent_ref", "output_ref"}, set(), path=op_path)
                exponent = known_value("exponent_ref")
                output = known_value("output_ref")
                require_scope(exponent)
                _require_type(env.values[exponent], SemanticType("DhExponent", owner=role), path=op_path)
                _require_type(env.values[output], SemanticType("DhShare", owner=role), path=op_path)
                matching_dh_relations = [
                    relation
                    for relation in dh_relations.values()
                    if relation.get("share_a_ref") == output
                    or relation.get("share_b_ref") == output
                ]
                if matching_dh_relations:
                    relation = matching_dh_relations[0]
                    expected_exponent = (
                        relation["exponent_a_ref"]
                        if relation["share_a_ref"] == output
                        else relation["exponent_b_ref"]
                    )
                    if exponent != expected_exponent:
                        raise SemanticActionError(
                            "requirement.dh_relation_mismatch",
                            op_path,
                            f"{output} must be derived from {expected_exponent}, not {exponent}",
                        )
                bind_output(output)
                record_dependencies(output, [exponent], path=op_path)
                locally_derived_here.add(output)
            elif kind == "derive_session_key":
                _exact_keys(op, {"kind", "exponent_ref", "peer_share_ref", "output_ref"}, set(), path=op_path)
                exponent = known_value("exponent_ref")
                peer_share = known_value("peer_share_ref")
                output = known_value("output_ref")
                require_scope(exponent)
                require_scope(peer_share)
                _require_type(env.values[exponent], SemanticType("DhExponent", owner=role), path=op_path)
                peer_type = env.values[peer_share]
                if peer_type.kind != "DhShare" or peer_type.owner in {None, role}:
                    raise SemanticActionError("type.peer_dh_share", op_path, peer_share)
                _require_type(env.values[output], SemanticType("SessionKey", owners=tuple(sorted((role, str(peer_type.owner))))), path=op_path)
                relation = dh_relations.get(output)
                if relation is not None:
                    if role == relation["role_a"]:
                        expected_exponent = relation["exponent_a_ref"]
                        expected_peer_share = relation["share_b_ref"]
                    elif role == relation["role_b"]:
                        expected_exponent = relation["exponent_b_ref"]
                        expected_peer_share = relation["share_a_ref"]
                    else:
                        expected_exponent = ""
                        expected_peer_share = ""
                    if (
                        exponent != expected_exponent
                        or peer_share != expected_peer_share
                    ):
                        raise SemanticActionError(
                            "requirement.dh_relation_mismatch",
                            op_path,
                            json.dumps(
                                {
                                    "session_key_ref": output,
                                    "role": role,
                                    "required_exponent_ref": expected_exponent,
                                    "required_peer_share_ref": expected_peer_share,
                                    "observed_exponent_ref": exponent,
                                    "observed_peer_share_ref": peer_share,
                                },
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                        )
                bind_output(output)
                locally_derived_here.add(output)
                prior_peer_share = session_key_peer_shares_by_role[role].get(output)
                if prior_peer_share is not None and prior_peer_share != peer_share:
                    raise SemanticActionError(
                        "type.session_key_peer_share_drift",
                        op_path,
                        f"{output} was derived from inconsistent peer shares",
                    )
                session_key_peer_shares_by_role[role][output] = peer_share
                local_evidence.dh_keys[local_evidence.token(output)] = (
                    peer_share, str(peer_type.owner), local_evidence.token(peer_share))
            elif kind == "hash_value":
                _exact_keys(op, {"kind", "input_ref", "output_ref"}, set(), path=op_path)
                input_ref = known_value("input_ref")
                output = known_value("output_ref")
                require_scope(input_ref)
                from sylph_tr.requirements.derived_shared_keys import key_type_for_output
                key_type=key_type_for_output(env.keys.values(),output)
                if key_type and role not in key_type.owners:
                    raise SemanticActionError('capability.shared_key_owner',op_path,output)
                _require_type(env.values[output], key_type or SemanticType("Hash", message_type=env.values[input_ref]), path=op_path)
                expected_input = hash_relations.get(output)
                if expected_input is not None and input_ref != expected_input:
                    raise SemanticActionError(
                        "requirement.hash_relation_mismatch",
                        op_path,
                        f"{output} must hash {expected_input}, not {input_ref}",
                    )
                bind_output(output)
                record_dependencies(output, [input_ref], path=op_path)
                locally_derived_here.add(output)
            elif kind == "confirm_session_key":
                _exact_keys(op, {"kind", "key_ref"}, set(), path=op_path)
                key_ref = known_value("key_ref")
                require_scope(key_ref)
                if env.values[key_ref].kind != "SessionKey" or role not in env.values[key_ref].owners:
                    raise SemanticActionError("capability.session_key", op_path, key_ref)
                confirmed_session_keys.add(key_ref)
            elif kind == "compare_bound_field":
                _exact_keys(op, {"kind", "left_ref", "right_ref"}, set(), path=op_path)
                left = known_value("left_ref")
                right = known_value("right_ref")
                require_scope(left)
                require_scope(right)
                _require_type(env.values[left], env.values[right], path=op_path)
                record_equality(left, right)
                received_ref: str | None = None
                local_ref: str | None = None
                if left in received_here and right in locally_derived_here:
                    received_ref, local_ref = left, right
                elif right in received_here and left in locally_derived_here:
                    received_ref, local_ref = right, left
                if (
                    received_ref is not None
                    and local_ref is not None
                    and env.values[local_ref].kind in {"Hash", "Mac"}
                ):
                    local_dependencies = dependencies(local_ref)
                    peer_confirmed_session_keys.update(
                        ref
                        for ref, semantic_type in env.values.items()
                        if semantic_type.kind == "SessionKey"
                        and ref in local_dependencies
                    )
            elif kind in {"emit_running", "emit_commit", "emit_secret"}:
                _exact_keys(op, {"kind", "event_id"}, set(), path=op_path)
                event_id = _identifier(op.get("event_id"), path=f"{op_path}.event_id")
                if event_id not in env.events:
                    raise SemanticActionError("plan.unknown_event", op_path, event_id)
                event = env.events[event_id]
                expected_kind = {"emit_running": "running", "emit_commit": "commit", "emit_secret": "secret"}[kind]
                if event["kind"] != expected_kind:
                    raise SemanticActionError("type.event_kind", op_path, event_id)
                if role not in event["emitter_roles"]:
                    raise SemanticActionError(
                        "event.wrong_emitter_role",
                        op_path,
                        f"{event_id} must be emitted by one of {event['emitter_roles']}, not {role}",
                    )
                for ref in event["arguments"]:
                    require_scope(ref)
                if kind == "emit_secret" and env.normalized.get('source_semantics', {}).get('task_mode') != 'model_existing':
                    unconfirmed_session_keys = sorted(
                        ref
                        for ref in event["arguments"]
                        if env.values[ref].kind == "SessionKey"
                        and ref not in confirmed_session_keys
                    )
                    if unconfirmed_session_keys:
                        raise SemanticActionError(
                            "event.secret_before_key_confirmation",
                            op_path,
                            json.dumps(
                                {
                                    "event_id": event_id,
                                    "role": role,
                                    "unconfirmed_session_keys": unconfirmed_session_keys,
                                    "required_operator": "confirm_session_key",
                                },
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                        )
                    unauthenticated_peer_shares: list[dict[str, str]] = []
                    for key_ref in sorted(
                        ref
                        for ref in event["arguments"]
                        if env.values[ref].kind == "SessionKey"
                    ):
                        dh_source = local_evidence.dh_keys.get(local_evidence.token(key_ref))
                        if dh_source is None:
                            if key_ref in declared_dh_keys:
                                unauthenticated_peer_shares.append({
                                    "key_ref": key_ref, "peer_share_ref": "unknown",
                                    "reason": "DH provenance was not carried into this local binding",
                                })
                            # Truly pre-established keys have no declared DH
                            # obligation. They still need final secrecy proofs.
                            continue
                        peer_share, expected_peer, peer_token = dh_source
                        authenticated_by_verified_relation = any(
                            local_evidence.authenticates(verified_ref, peer_token, expected_peer)
                            for verified_ref in verified
                        )
                        if not authenticated_by_verified_relation:
                            unauthenticated_peer_shares.append(
                                {
                                    "key_ref": key_ref,
                                    "peer_share_ref": peer_share,
                                    "local_evidence_failures": [
                                        {"evidence_ref": ref, "reason": local_evidence.authentication_failure(
                                            ref, peer_token, expected_peer)}
                                        for ref in sorted(verified)
                                    ],
                                }
                            )
                    if unauthenticated_peer_shares:
                        raise SemanticActionError(
                            "event.secret_without_authenticated_peer_share",
                            op_path,
                            json.dumps(
                                {
                                    "event_id": event_id,
                                    "role": role,
                                    "missing_peer_evidence": (
                                        unauthenticated_peer_shares
                                    ),
                                    "accepted_evidence": [
                                        "verified_relation_binding_peer_share",
                                    ],
                                    "key_confirmation_observed": (
                                        key_ref in peer_confirmed_session_keys
                                    ),
                                    "key_confirmation_boundary": (
                                        "possession evidence alone does not authenticate "
                                        "the claimed DH peer"
                                    ),
                                    "claim": (
                                        "conservative_pre_tamarin_rejection_not_"
                                        "a_security_proof"
                                    ),
                                },
                                ensure_ascii=False,
                                sort_keys=True,
                            ),
                        )
                missing_guards = set(event["guard_verified"]) - verified
                if missing_guards:
                    raise SemanticActionError("event.commit_before_verification", op_path, str(sorted(missing_guards)))
                for guard in event['guard_verified']:
                    failure = local_evidence.verification_binding_failure(guard)
                    if failure is not None:
                        raise SemanticActionError('event.verification_binding_lost', op_path,
                            json.dumps({'evidence_ref': guard, 'reason': failure,
                                'required': 'verification evidence and its local message must survive the same state boundary',
                                'claim': 'local_admission_failure_not_protocol_runtime_fact'}, sort_keys=True))
                emitted_events.append(event_id)
                emitted_event_roles.append((event_id, role))
            elif kind == "terminate":
                _exact_keys(op, {"kind"}, set(), path=op_path)
                dangling_linear_states = sorted(
                    state_id
                    for state_id in step_created_states
                    if not env.states[state_id]["persistent"]
                )
                if dangling_linear_states:
                    raise SemanticActionError(
                        "lifecycle.terminal_state_output",
                        op_path,
                        str(dangling_linear_states),
                    )
                terminal = True
            else:
                raise SemanticActionError("plan.unsupported_operation", f"{op_path}.kind", kind)
            normalized_ops.append(json.loads(json.dumps(op, ensure_ascii=True, sort_keys=True)))
            if observation is not None:
                observation.update({"checked": True, "after_scope": sorted(scope),
                    "after_evidence": local_evidence.observation(),
                    "after_verified": sorted(verified), "after_states": dict(state_available),
                    "content_dependencies": {ref: sorted(value_dependencies[ref]) for ref in sorted(scope) if ref in value_dependencies},
                    "verification_dependencies": {ref: sorted(verification_dependencies[ref]) for ref in sorted(verified) if ref in verification_dependencies}})

        normalized_steps.append(
            {
                "step_id": step_id,
                "role": role,
                "operations": normalized_ops,
                "scope_out": sorted(scope),
                "verified_evidence": sorted(verified),
                "evidence_audit": local_evidence.audit(),
                "terminal": terminal,
            }
        )
        for ref in scope - public_scope - set(env.initial_values[role]):
            prior_role_bindings[role][ref] = step_id

    if set(pair_relations) - constructed_pairs or set(pair_projections) - projected_pairs:
        raise SemanticActionError("requirement.pair_coverage", "steps", "declared pair construction/projection is missing")
    for cipher_ref, observed in encryption_coverage.items():
        if observed != {"encrypt_registered", "decrypt_owned"}:
            raise SemanticActionError("requirement.encryption_coverage", f"semantic_relations.encryptions.{cipher_ref}", "both declared encryption and decryption must occur")
    for cipher_ref, observed in aead_coverage.items():
        if observed != {'encrypt_shared', 'decrypt_shared', 'verify_shared_ciphertext'}:
            raise SemanticActionError('requirement.aead_coverage', f'semantic_relations.authentications.{cipher_ref}',
                'declared AEAD encryption, local decryption and verification must all occur')
    for state_id, state in env.states.items():
        if not state["persistent"] and state_available[state_id]:
            raise SemanticActionError("lifecycle.unconsumed_linear_state", f"states.{state_id}", state_id)
        if not state["persistent"] and state_consume_count[state_id] > 1:
            raise SemanticActionError("lifecycle.linear_state_reused", f"states.{state_id}", state_id)
    for goal in env.security_goals:
        if goal["kind"] in {"injective_agreement", "noninjective_agreement"}:
            running_count = emitted_events.count(str(goal["running_event"]))
            commit_count = emitted_events.count(str(goal["commit_event"]))
            if running_count != 1 or commit_count != 1:
                raise SemanticActionError("property.injective_event_multiplicity", f"security_goals.{goal['id']}", f"running={running_count}, commit={commit_count}")
        elif goal["kind"] == "authentication_evidence":
            from sylph_tr.compiler.authentication_evidence import evidence_events
            missing = {event["action"] for event in evidence_events(goal["evidence"])} - set(emitted_events)
            if missing:
                raise SemanticActionError("property.missing_evidence_event", f"security_goals.{goal['id']}", str(sorted(missing)))
        elif goal["kind"] == "secrecy":
            secret_ref = str(goal["secret_ref"])
            matching_event_ids = {
                event_id
                for event_id, event in env.events.items()
                if event["kind"] == "secret"
                and secret_ref in event["arguments"]
            }
            actual_roles = {
                role
                for event_id, role in emitted_event_roles
                if event_id in matching_event_ids
            }
            derived_owner_roles = {
                role
                for role, derivations in session_key_peer_shares_by_role.items()
                if secret_ref in derivations
            }
            if not actual_roles:
                raise SemanticActionError(
                    "property.missing_secrecy_event",
                    f"security_goals.{goal['id']}",
                    f"no emitted Secret event carries {secret_ref}",
                )
            missing_owner_roles = sorted(derived_owner_roles - actual_roles)
            if missing_owner_roles and not env.normalized.get('source_semantics', {}).get('secrecy_contexts'):
                raise SemanticActionError(
                    "property.secrecy_owner_event_coverage",
                    f"security_goals.{goal['id']}",
                    json.dumps(
                        {
                            "secret_ref": secret_ref,
                            "derived_owner_roles": sorted(derived_owner_roles),
                            "emitting_roles": sorted(actual_roles),
                            "missing_owner_roles": missing_owner_roles,
                        },
                        ensure_ascii=False,
                        sort_keys=True,
                    ),
                )
    if not any(step["terminal"] for step in normalized_steps):
        raise SemanticActionError("lifecycle.no_terminal_transition", "steps", "at least one terminal transition is required")

    plan_body = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": env.protocol_id,
        "steps": [{"step_id": row["step_id"], "role": row["role"], "operations": row["operations"]} for row in normalized_steps],
    }
    from sylph_tr.requirements.source_semantics import check_source_behavior
    behavior_report = check_source_behavior(normalized_steps, env)
    requirement_sha256 = canonical_sha256(env.normalized)
    plan_sha256 = canonical_sha256(plan_body)
    ir_body = {
        "schema_version": TYPED_ACTION_IR_VERSION,
        "planning_policy_version": ACTION_PLANNING_POLICY_VERSION,
        "protocol_id": env.protocol_id,
        "requirement_sha256": requirement_sha256,
        "semantic_action_plan_sha256": plan_sha256,
        "model_semantic_action_plan_sha256": canonical_sha256(plan),
        "deterministic_schedule": schedule,
        "transitions": normalized_steps,
        "state_lifecycle": {
            state_id: {
                "persistent": row["persistent"],
                "initial": row["initial"],
                "create_count": state_create_count[state_id],
                "consume_count": state_consume_count[state_id],
                "available_at_end": state_available[state_id],
                **({'initialization': row['initialization'], 'runtime_replenishable': row['initialization'] == 'repeatable'} if 'initialization' in row else {}),
                **({key: row[key] for key in ('initialization_scope', 'session_ref') if key in row}),
            }
            for state_id, row in sorted(env.states.items())
        },
        "emitted_events": emitted_events,
        "requirement_events": {
            event_id: dict(event)
            for event_id, event in sorted(env.events.items())
        },
        "security_goals": list(env.security_goals),
        'source_behavior': behavior_report,
        "deterministic": True,
        "llm_supplied_low_level_representation": False,
    }
    return {**ir_body, "typed_action_ir_sha256": canonical_sha256(ir_body)}
