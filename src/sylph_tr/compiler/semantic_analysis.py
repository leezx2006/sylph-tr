"""Read-only projection of the elaborator's checks; not another verifier.

Local binding tokens, declared transport edges and linear resources deliberately
remain different relations. No edge proves runtime delivery, sender identity,
attack causality, source fidelity or Python/Tamarin refinement.
"""
from collections import Counter, defaultdict
from copy import deepcopy
from typing import Mapping

from sylph_tr.hashing import canonical_sha256

RELATION_RULE_VERSION = "sylph-tr.strand-inspired-relations/1.1"


def dependency_neighborhood(node_ids, edges, focus):
    """Finite directed reachability, not runtime causality or edit authority.

    Trace inputs backwards and effects forwards separately. In particular do
    not traverse backwards to a shared public value then forwards into every
    unrelated consumer. Cycles are allowed and terminate through visited sets.
    """
    ids = set(node_ids)
    seeds = set(focus) & ids
    forward, backward = {n: set() for n in ids}, {n: set() for n in ids}
    for edge in edges:
        source, target = edge.get("source"), edge.get("target")
        if source in ids and target in ids:
            forward[source].add(target)
            backward[target].add(source)

    def closure(adjacency):
        visited, pending = set(seeds), list(sorted(seeds))
        while pending:
            for node in sorted(adjacency[pending.pop()] - visited):
                visited.add(node)
                pending.append(node)
        return sorted(visited - seeds)

    return {"focus": sorted(seeds), "backward_inputs": closure(backward),
            "forward_impact": closure(forward),
            "claim": "conservative_related_range_not_root_cause", "proof_authority": "none"}


OPERATION_INPUT_FIELDS = {
    "fresh_value": (), "receive_message": (), "send_message": (), "create_state": (),
    "consume_state": (), "read_persistent_state": (), "build_transcript": ("components",),
    "bind_identity": ("transcript_ref", "identity_ref"), "bind_context": ("transcript_ref", "context_ref"),
    "sign_registered": ("message_ref",), "derive_public_key": (),
    "verify_registered_signature": ("message_ref", "signature_ref", "public_key_ref"),
    "compute_mac": ("message_ref",), "verify_mac": ("message_ref", "mac_ref"),
    "encrypt_registered": ("message_ref",), "decrypt_owned": ("ciphertext_ref",),
    "build_pair": ("left_ref", "right_ref"), "project_pair": ("pair_ref",),
    "contribute_dh_share": ("exponent_ref",), "derive_session_key": ("exponent_ref", "peer_share_ref"),
    "hash_value": ("input_ref",), "confirm_session_key": ("key_ref",),
    "compare_bound_field": ("left_ref", "right_ref"), "emit_running": (), "emit_commit": (),
    "emit_secret": (), "terminate": (),
}


def operation_locations(source_steps, scheduled_steps, phase_expansion):
    """Map exact operation occurrences across the existing deterministic passes.

    Phase splitting and state-premise reordering copy operations without changing
    content. Match within the recorded source phase, consuming duplicate slots
    once; never infer identity merely from an old array index or a global hash.
    """
    counts = Counter(s.get("step_id") for s in source_steps if isinstance(s, Mapping))
    sources = {s["step_id"]: (si, s) for si, s in enumerate(source_steps)
               if isinstance(s, Mapping) and counts[s.get("step_id")] == 1}
    split = {r["generated_step_id"]: r for r in phase_expansion.get("split_steps", [])}
    suffix = {r["model_step_id"]: r for r in phase_expansion.get("split_steps", [])}
    used, result = set(), {}
    for si, step in enumerate(scheduled_steps):
        step_id = step.get("step_id")
        phase = split.get(step_id)
        source_id = phase["model_step_id"] if phase else step_id
        if source_id not in sources:
            continue
        source_index, source = sources[source_id]
        indices = range(len(source["operations"]))
        if phase:
            indices = range(phase["leading_send_count"])
        elif step_id in suffix:
            indices = range(suffix[step_id]["leading_send_count"], len(source["operations"]))
        for oi, operation in enumerate(step["operations"]):
            digest = canonical_sha256(operation)
            candidates = [i for i in indices if (source_index, i) not in used
                          and canonical_sha256(source["operations"][i]) == digest]
            if not candidates:
                continue
            original_index = candidates[0]
            used.add((source_index, original_index))
            result[(si, oi)] = {
                "source_step_id": source_id, "source_step_index": source_index,
                "source_operation_index": original_index,
                "scheduled_step_id": step_id, "scheduled_step_index": si,
                "scheduled_operation_index": oi,
            }
    return result


def _references(operation, env):
    kind = operation.get("kind")
    kind = kind if isinstance(kind, str) else None
    inputs, outputs = [], []
    for field in OPERATION_INPUT_FIELDS.get(kind, ()):
        refs = operation.get(field, []) if field == "components" else [operation.get(field)]
        if isinstance(refs, list):
            inputs.extend(r for r in refs if isinstance(r, str) and r in env.values)
    ref = operation.get("value_ref") if kind == "fresh_value" else operation.get("output_ref")
    if isinstance(ref, str) and ref in env.values:
        outputs.append(ref)
    for registry, field, output_kinds in (
        (env.messages, "message_id", {"receive_message"}),
        (env.states, "state_id", {"consume_state", "read_persistent_state"}),
    ):
        value = operation.get(field)
        declaration = registry.get(value) if isinstance(value, str) else None
        if declaration:
            fields = (declaration.get('receive_fields', declaration['fields'])
                      if kind == 'receive_message' else declaration['fields'])
            (outputs if kind in output_kinds else inputs).extend(fields)
    event_id = operation.get("event_id")
    event = env.events.get(event_id) if isinstance(event_id, str) else None
    if event:
        inputs.extend(event["arguments"])
        inputs.extend(event["guard_verified"])
    return list(dict.fromkeys(inputs)), list(dict.fromkeys(outputs))


def build_semantic_analysis(env, source_plan, observations, error, *, candidate_id,
                            public_requirement_sha256, public_contract_sha256=None):
    """Consume only observations created by the current elaborator invocation.

    This internal projection must never be called with model-supplied observation
    rows. The public dependency_context entry point always runs the elaborator.
    Presence of a digest establishes identity, not a trusted contract or proof.
    """
    binding = {"candidate_id": candidate_id,
        "candidate_sha256": canonical_sha256(source_plan) if source_plan is not None else None,
        "public_requirement_sha256": public_requirement_sha256,
        "public_contract_sha256": public_contract_sha256}
    binding["input_sha256"] = canonical_sha256(binding)
    rows = source_plan.get("steps", []) if isinstance(source_plan, Mapping) else []
    rows = rows if isinstance(rows, list) else []
    observed = {(r["location"]["source_step_index"], r["location"]["source_operation_index"]): r
                for r in observations if r.get("location")}
    records, edges = [], []
    for si, step in enumerate(rows):
        if not isinstance(step, Mapping) or not isinstance(step.get("operations"), list):
            continue
        for oi, operation in enumerate(step["operations"]):
            if not isinstance(operation, Mapping):
                continue
            row = observed.get((si, oi), {})
            location = row.get("location", {"source_step_id": step.get("step_id"),
                "source_step_index": si, "source_operation_index": oi,
                "scheduled_step_id": None, "scheduled_step_index": None,
                "scheduled_operation_index": None})
            kind = operation.get("kind")
            kind = kind if isinstance(kind, str) else None
            failed = bool(row and not row["checked"] and error and
                str(error.get("path", "")).startswith(
                    f"steps[{location['source_step_index']}].operations[{location['source_operation_index']}]") )
            result = ("unsupported" if kind not in OPERATION_INPUT_FIELDS else
                      "satisfied" if row.get("checked") else "unsatisfied" if failed else "unknown")
            code = error["code"] if failed else "semantic.operation_checked" if row.get("checked") else "semantic.operation_unsupported" if result == "unsupported" else "semantic.operation_not_checked"
            before, after = row.get("before_evidence", {}), row.get("after_evidence", {})
            def values(refs, frame):
                return [{"ref": ref, "local_token": frame.get("bindings", {}).get(ref)} for ref in refs]
            inputs, outputs = _references(operation, env)
            key_id, state_id, event_id = (operation.get(k) if isinstance(operation.get(k), str) else None
                                        for k in ("key_ref", "state_id", "event_id"))
            key = env.keys.get(key_id) if isinstance(key_id, str) else None
            state = env.states.get(state_id) if isinstance(state_id, str) else None
            event = env.events.get(event_id) if isinstance(event_id, str) else None
            verification_applicable = (kind in {"verify_registered_signature", "verify_mac"}
                or bool(event and event["guard_verified"])
                or bool(state and any(env.values[r].kind == "Verified" for r in state["fields"])))
            def fact_result(prefixes):
                # Completion certifies operation admission, not every independent
                # security claim. A failure in one family leaves others unknown.
                if row.get("checked"):
                    return "satisfied"
                return "unsatisfied" if failed and code.startswith(prefixes) else "unknown"
            occurrence_id = "operation:" + canonical_sha256({"step_index": si, "step_id": step.get("step_id"), "operation_index": oi, "operation": operation})
            records.append({"occurrence_id": occurrence_id, "location": deepcopy(location),
                "identity_kind": "static_operation_occurrence", "execution_instance_id": None,
                "operation_sha256": canonical_sha256(operation), "role": step.get("role"),
                "kind": kind, "result": result, "constraint_id": code,
                "reason": code, "authority": "host_elaborator_observation" if row else "unverified_candidate_structure",
                "inputs": values(inputs, before), "outputs": values(outputs, after),
                "message_id": operation.get("message_id") if isinstance(operation.get("message_id"), str) else None,
                "event_obligation": {"event_id": event_id, "required_evidence": list(event["guard_verified"]),
                    "status": "declared_precondition_not_security_proof"} if event else None,
                "state_id": state_id if isinstance(state_id, str) else None,
                "facts": {
                    "data": {"result": fact_result(("scope.",)), "available_values": values(row.get("before_scope", []), before),
                        "content_dependencies": deepcopy(row.get("content_dependencies", {})),
                        "content_dependencies_are_not_available_values": True},
                    "capability": {"result": fact_result(("type.verification_key", "type.signing_key", "type.key", "type.signature_key_identity", "type.mac_key_identity", "type.decryption_key_pair", "trust.", "ownership.", "capability.private_key_owner", "capability.shared_key_owner")) if key else "unknown", "declared_key": deepcopy(key),
                        "declaration_authority": "requirement_environment_not_proof"},
                    "verification": {"applicable": verification_applicable,
                        "result": fact_result(("event.", "requirement.authentication_relation_mismatch")) if verification_applicable else "unknown",
                        "required_evidence": list(event["guard_verified"]) if event else [],
                        "before": deepcopy(before.get("verifications", {})),
                        "after": deepcopy(after.get("verifications", {}))},
                    "state": {"result": fact_result(("lifecycle.",)) if state else "unknown", "declared_state": deepcopy(state),
                        "before_available": row.get("before_states", {}).get(state_id),
                        "after_available": row.get("after_states", {}).get(state_id),
                        "session_fields": [r for r in state["fields"] if env.values[r].kind == "SessionId"] if state else [],
                        "resource_not_field_knowledge": True}},
                "next_actions": ["continue"] if result == "satisfied" else ["stop_unsupported"] if result == "unsupported" else ["authorized_local_repair", "stop"] if failed else ["analyze_prefix", "clarify_or_stop"]})

    def edge(source, target, kind, authority, ref=None):
        if source != target:
            edges.append({"source": source, "target": target, "kind": kind, "authority": authority, "ref": ref})
    producers = defaultdict(list)
    for record in records:
        for output in record["outputs"]:
            if output["local_token"] is not None:
                producers[canonical_sha256(output["local_token"])].append(record["occurrence_id"])
    for record in records:
        for value in record["inputs"]:
            if value["local_token"] is not None:
                for producer in producers[canonical_sha256(value["local_token"])]:
                    edge(producer, record["occurrence_id"], "local_value", "local_binding_observation", value["ref"])
                    if value["ref"] in record["facts"]["verification"]["required_evidence"]:
                        edge(producer, record["occurrence_id"], "verification_evidence", "local_binding_observation", value["ref"])
        # Unknown future operations can refer to one producer in the SAME rule.
        # This advisory edge does not assert availability or equate other scopes.
        for value in record["inputs"]:
            if value["local_token"] is None:
                candidates = [p for p in records if p["location"]["source_step_index"] == record["location"]["source_step_index"]
                    and any(v["ref"] == value["ref"] for v in p["outputs"])]
                if len(candidates) == 1:
                    edge(candidates[0]["occurrence_id"], record["occurrence_id"], "candidate_local_value", "candidate_dependency_not_availability", value["ref"])
                    if value["ref"] in record["facts"]["verification"]["required_evidence"]:
                        edge(candidates[0]["occurrence_id"], record["occurrence_id"], "candidate_verification_evidence", "candidate_dependency_not_verification", value["ref"])
        for producer in records:
            if (record["kind"] == "receive_message" and producer["kind"] == "send_message"
                    and record["message_id"] in env.messages and record["message_id"] == producer["message_id"]):
                edge(producer["occurrence_id"], record["occurrence_id"], "declared_message", "requirement_declaration_not_sender_authentication", record["message_id"])
            if (record["kind"] in {"consume_state", "read_persistent_state"} and producer["kind"] == "create_state"
                    and record["state_id"] in env.states and record["state_id"] == producer["state_id"]):
                edge(producer["occurrence_id"], record["occurrence_id"], "state_resource", "declared_state_resource_not_runtime_session_proof", record["state_id"])
    # A rule-local observed schedule is not a strand/session identifier. Never
    # join two rules merely because they have the same role or textual values.
    local = defaultdict(list)
    for record in records:
        loc = record["location"]
        if loc["scheduled_step_id"] is not None:
            local[(loc["scheduled_step_index"], loc["scheduled_step_id"])].append(record)
    for group in local.values():
        group.sort(key=lambda r: r["location"]["scheduled_operation_index"])
        for left, right in zip(group, group[1:]):
            edge(left["occurrence_id"], right["occurrence_id"], "local_order", "observed_rule_local_schedule_not_runtime_order")
    repair = dependency_neighborhood([r["occurrence_id"] for r in records], edges,
        [r["occurrence_id"] for r in records if r["result"] == "unsatisfied"])
    repair.update(binding=deepcopy(binding), rollback=None,
        edit_authority="none_use_existing_host_patch_policy",
        scope="provided_static_edges_only_not_complete_behavior_dependencies")
    body = {"schema_version": "sylph-tr.semantic-analysis/1.0", "binding": binding,
        "analysis_rule_version": RELATION_RULE_VERSION, "stage": "candidate_static",
        "execution_trace": {"status": "not_provided", "bundle_checked": False},
        "repair_context": repair,
        "status": "not_run" if source_plan is None else "rejected" if error else "checked",
        "prefix_status": "unknown_not_yet_generated" if source_plan is None else "observed_prefix_only" if error else "complete_locally_checked_candidate",
        "diagnostic": deepcopy(error), "records": records,
        "edges": list({canonical_sha256(e): e for e in edges}.values()), "complete": True,
        "complete_scope": "projection_not_truncated_not_all_premises_satisfied",
        "omissions": {"count": 0, "ranges": {}}, "proof_authority": "none",
        "limits": ["finite_local_analysis_not_trace_causality", "no_source_fidelity_or_refinement_proof"]}
    body["full_analysis_sha256"] = canonical_sha256(body)
    body["analysis_sha256"] = canonical_sha256(body)
    return body
