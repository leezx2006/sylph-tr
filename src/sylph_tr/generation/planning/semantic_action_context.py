"""Bounded, advisory views of existing declarations and compiler observations.

Not another language or verifier. Static candidate edges are not attack-trace
causality, and network sources are not authentication evidence. Local frontiers
come exclusively from the existing elaborator, including its actual schedule.
"""
from copy import deepcopy
from collections import Counter
import json
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.planning.semantic_action_plan import RequirementEnvironment
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError
from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import elaborate_semantic_action_plan
from sylph_tr.compiler.semantic_analysis import build_semantic_analysis

PUBLIC_ENV_FIELDS = ("schema_version", "protocol_id", "roles", "values", "keys", "messages", "states",
                     "events", "semantic_relations", "translation_profile")
_INPUTS = {
    "fresh_value": (), "receive_message": (), "send_message": (), "create_state": (),
    "consume_state": (), "read_persistent_state": (), "build_transcript": ("components",),
    "bind_identity": ("transcript_ref", "identity_ref"), "bind_context": ("transcript_ref", "context_ref"),
    "sign_registered": ("message_ref",), "derive_public_key": (),
    "verify_registered_signature": ("message_ref", "signature_ref", "public_key_ref"),
    "verify_received_signature": ("message_ref", "signature_ref", "public_key_ref"),
    "compute_mac": ("message_ref",), "verify_mac": ("message_ref", "mac_ref"),
    "encrypt_registered": ("message_ref",), "decrypt_owned": ("ciphertext_ref",),
    "build_pair": ("left_ref", "right_ref"), "project_pair": ("pair_ref",),
    "contribute_dh_share": ("exponent_ref",), "derive_session_key": ("exponent_ref", "peer_share_ref"),
    "hash_value": ("input_ref",), "confirm_session_key": ("key_ref",),
    "compare_bound_field": ("left_ref", "right_ref"), "emit_running": (), "emit_commit": (),
    "emit_secret": (), "terminate": (),
}
PUBLIC_OPERATION_REFERENCE_KINDS={kind:{"role":"role",**{field:"value" for field in fields if field!="components"}}
    for kind,fields in _INPUTS.items()}
for _kind in ("sign_registered","derive_public_key","verify_registered_signature","verify_received_signature",
              "compute_mac","verify_mac","encrypt_registered","decrypt_owned"):
    PUBLIC_OPERATION_REFERENCE_KINDS[_kind]["key_ref"]="key"
for _kind in ("create_state","consume_state","read_persistent_state"):
    PUBLIC_OPERATION_REFERENCE_KINDS[_kind]["state_id"]="state"
PUBLIC_OPERATION_DECLARATION_KINDS = {
    **{kind: {"event_id": "event"} for kind in ("emit_running", "emit_commit", "emit_secret")},
    **{kind: {"message_id": "message"} for kind in ("send_message", "receive_message")},
}


def public_requirement_environment(environment):
    """Project only the existing public interface; never copy proof goals."""
    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    return {key: deepcopy(env.normalized[key]) for key in PUBLIC_ENV_FIELDS if key in env.normalized}


def protocol_requirement_brief(dependencies, *, document_constraints, task_mode,
                               source_sha256, candidate_id):
    """Six reading sections over already-public inputs, never a second AST.

    Called with the current host-built dependency view and the existing public
    document projection. References point into the SAME provider payload; raw
    requirements and constraints remain authoritative and are not rewritten.
    No natural-language extraction, property inference, catalog or I/O occurs.
    """
    from sylph_tr.generation.planning.signature_source_admission import validate_task_mode

    mode = validate_task_mode(task_mode)
    view = dependencies or {}
    if view and view.get("candidate_id") != candidate_id:
        raise ValueError("protocol_brief.candidate: dependency view belongs to another candidate")
    constraints = document_constraints or {}
    relations = view.get("relations", {})
    omissions = deepcopy(view.get("omissions", {"count": 0, "ranges": {}}))
    categories = {
        "roles_and_identity": "participants", "cryptographic_structure": "cryptography",
        "signature_coverage": "cryptography", "transcript_binding": "cryptography",
        "keys_and_trust": "initial_trust", "message_flow": "interaction",
        "freshness": "state_and_threat", "state_lifecycle": "state_and_threat",
        "compromise_conditions": "state_and_threat", "security_goal": "goals",
    }
    sections = {}
    for name, question, paths in (
        ("participants", "Which roles participate, and what does each role do?", ["initial_knowledge"]),
        ("cryptography", "Which primitives and protected message bindings are specified?", ["relations.capability", "relations.data"]),
        ("initial_trust", "Who initially knows each value/key, and how is trust established?", ["initial_knowledge", "relations.capability"]),
        ("interaction", "Who sends what, under which checks, branches and completion conditions?", ["relations.data", "relations.verification", "schedule_edges"]),
        ("state_and_threat", "What state is created/consumed, and what attacker and compromise conditions are specified?", ["relations.state"]),
        ("goals", "What normal behavior and security properties does the public requirement request?", ["relations.verification"]),
    ):
        sections[name] = {"question": question,
            "context_refs": ["dependency_context." + path for path in paths] if view else [],
            "fixed_obligation_ids": [], "declared_design_hole_ids": [],
            "status": "not_structurally_extracted", "limits": []}
    # Classify only IDs of public obligations; their exact values and source
    # spans stay in document_constraints. No hidden formula is summarized.
    for row in constraints.get("obligations", []):
        name = categories.get(row.get("category"))
        if name:
            sections[name]["fixed_obligation_ids"].append(row["id"])
    roots = {"roles": "participants", "values": "cryptography", "keys": "initial_trust",
             "messages": "interaction", "states": "state_and_threat", "events": "goals",
             "semantic_relations": "cryptography"}
    for row in constraints.get("holes", []):
        target = row["target"]
        parts = target["pointer"].split("/")
        name = "interaction" if target["artifact"] == "semantic_action_plan" else roots.get(parts[1] if len(parts) > 1 else "")
        if name:
            sections[name]["declared_design_hole_ids"].append(row["id"])
    role_ids = sorted({row["role"] for row in view.get("initial_knowledge", [])})
    sections["participants"].update(role_ids=role_ids,
        role_count=len(role_ids) if view and not omissions.get("ranges", {}).get("initial_knowledge") else None)
    sections["participants"]["limits"] = ["role_count_is_not_agent_instance_or_session_count"]
    key_kinds = sorted({row["kind"] for row in relations.get("capability", [])
                        if row.get("status") == "declared_key_capability" and "kind" in row})
    sections["cryptography"].update(declared_key_kinds=key_kinds)
    sections["cryptography"]["limits"] = ["key_kinds_do_not_exhaust_primitives_or_equational_theories"]
    sections["interaction"]["message_ids"] = [row["message_id"] for row in relations.get("data", [])
        if row.get("status") == "declared_untrusted_network_edge"]
    sections["interaction"]["limits"] = ["message_list_is_not_an_execution_order", "candidate_schedule_is_not_source_authority"]
    sections["state_and_threat"]["state_ids"] = [row["state_id"] for row in relations.get("state", [])
        if row.get("status") == "declared_lifecycle"]
    sections["state_and_threat"]["threat_status"] = (
        "public_obligations_only" if any(row.get("category") == "compromise_conditions"
            for row in constraints.get("obligations", [])) else "not_structurally_extracted")
    sections["state_and_threat"]["limits"] = ["missing_compromise_conditions_do_not_mean_uncompromised_keys"]
    sections["goals"].update(functional_goal_status="not_structurally_extracted",
        security_goal_status="public_obligations_only" if sections["goals"]["fixed_obligation_ids"] else "not_structurally_extracted")
    sections["goals"]["limits"] = ["event_preconditions_are_not_security_goals", "goal_coverage_requires_source_review"]
    for name, section in sections.items():
        if section["fixed_obligation_ids"] or section["declared_design_hole_ids"]:
            section["context_refs"].append("document_constraints")
            section["status"] = "public_constraints_only"
        if view:
            section["status"] = "partial_structured_view"
    body = {"schema_version": "sylph-tr.protocol-requirement-brief/1.0", "task_mode": mode,
        "binding": {"source_sha256": source_sha256, "candidate_id": candidate_id,
            "candidate_sha256": view.get("candidate_sha256"),
            "public_requirement_sha256": view.get("declared_public_requirement_sha256", view.get("public_requirement_sha256")),
            "document_contract_sha256": constraints.get("document_contract_sha256"),
            "dependency_omissions": omissions},
        "coverage": "partial_dependency_view" if omissions.get("count") else "public_structured_fields_only_not_full_source_coverage",
        "instruction": "Read the original requirement using these six sections. Context refs point to sibling input fields, not files. Keep original constraints and output schema unchanged. Missing structured information may still be in the source; do not invent assumptions or reinterpret observation events as proven goals.",
        "decision_policy": {
            "unspecified": "clarify_or_leave_unknown_not_design_permission",
            "existing_protocol": "preserve_source_behavior_including_vulnerabilities",
            "design_permissions": "only_explicit_public_contract_holes",
            "permission_scope": "additional_permissions_only_existing_action_schema_choices_unchanged",
            "unmapped_source_details": "use_existing_requirement_analysis_and_clarification_not_silent_defaults"},
        "sections": sections, "authority": "public_input_navigation_not_acceptance"}
    return {**body, "brief_sha256": canonical_sha256(body)}


def _bounded(body, max_chars):
    def size():
        return len(json.dumps(body, ensure_ascii=False, sort_keys=True))
    if max_chars < 1500:
        raise ValueError("dependency context budget must be at least 1500 characters")
    # Keep complete rows. Omitted suffix intervals refer to deterministic
    # pre-truncation collection indices and are bound to a full-view hash.
    collections = [("schedule_edges", body["schedule_edges"]),
                   ("operation_frontiers", body["operation_frontiers"]),
                   ("initial_knowledge", body["initial_knowledge"]),
                   ("unknown_operations", body["unknown_operations"])]
    collections += [("relations." + key, body["relations"][key]) for key in ("data", "capability", "state", "verification")]
    analysis = body.get("semantic_analysis")
    if analysis:
        collections += [("semantic_analysis." + key, analysis[key]) for key in ("records", "edges")]
        if analysis.get("repair_context"):
            collections += [("semantic_analysis.repair_context." + key, analysis["repair_context"][key])
                            for key in ("focus", "backward_inputs", "forward_impact")]
    counts = {name: len(rows) for name, rows in collections}
    while size() > max_chars:
        nonempty = [(name, rows) for name, rows in collections if rows]
        if not nonempty:
            if analysis and "repair_context" in analysis:
                del analysis["repair_context"]
                body["omissions"]["count"] += 1
                body["omissions"]["ranges"]["semantic_analysis.repair_context"] = {"start_inclusive": 0, "end_exclusive": 1}
                analysis["complete"] = False
                continue
            raise ValueError("dependency context identity exceeds size budget")
        # Drop the largest last row, preserving high-priority rows sorted first.
        name, rows = max(nonempty, key=lambda pair: len(json.dumps(pair[1][-1], sort_keys=True)))
        rows.pop()
        body["omissions"]["count"] += 1
        body["omissions"]["ranges"][name] = {"start_inclusive": len(rows), "end_exclusive": counts[name]}
        if analysis:
            analysis["complete"] = False
            if name.startswith("semantic_analysis."):
                analysis["omissions"]["count"] += 1
                analysis["omissions"]["ranges"][name.split(".", 1)[1]] = deepcopy(body["omissions"]["ranges"][name])
    if analysis:
        analysis["analysis_sha256"] = canonical_sha256({k: v for k, v in analysis.items() if k != "analysis_sha256"})
    return body


def dependency_context(environment, *, plan=None, candidate_id: str,
                       failed_step_id: str | None = None, max_chars: int = 20000,
                       include_operation_bindings: bool = False,
                       include_declaration_bindings: bool = False,
                       public_contract_sha256: str | None = None) -> dict[str, Any]:
    if type(include_operation_bindings) is not bool:
        raise ValueError("dependency context operation binding switch must be boolean")
    if (type(include_declaration_bindings) is not bool
            or include_declaration_bindings and not include_operation_bindings):
        raise ValueError("dependency context declaration binding requires boolean operation binding")
    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    if not isinstance(candidate_id, str) or not candidate_id or len(candidate_id) > 256:
        raise ValueError("candidate identity is required and bounded")
    public = public_requirement_environment(env)
    observations, ir = [], None
    check = {"status": "not_run", "code": None}
    analysis_error = None
    original_steps = plan.get("steps") if isinstance(plan, Mapping) else None
    well_shaped = isinstance(original_steps, list) and all(
        isinstance(step, Mapping) and isinstance(step.get("operations"), list)
        and all(isinstance(op, Mapping) and isinstance(op.get("kind"), str) for op in step["operations"])
        for step in original_steps)
    if plan is not None and not well_shaped:
        check = {"status": "rejected", "code": "context.malformed_candidate"}
        analysis_error = {"code": "context.malformed_candidate", "path": "semantic_action_plan"}
    elif plan is not None:
        try:
            ir = elaborate_semantic_action_plan(plan, env, _observations=observations)
            check = {"status": "passed", "code": None}
        except SemanticActionError as exc:
            # Error messages/paths can contain private property contents; the
            # compiler error class alone is sufficient in this public view.
            check = {"status": "rejected", "code": exc.code}
            # Only public operation paths are exported. Property diagnostics can
            # contain hidden target names or formulas and remain in the verifier.
            analysis_error = {"code": exc.code, "path": exc.path if exc.path.startswith("steps") else "candidate"}
    semantic_analysis = build_semantic_analysis(env, plan, observations, analysis_error,
        candidate_id=candidate_id, public_requirement_sha256=canonical_sha256(public),
        public_contract_sha256=public_contract_sha256)
    # The scheduler may move inputs within a step. Bind by operation content
    # and occurrence, never attach a scheduled observation to a raw index.
    checked = {}
    original_steps = original_steps if isinstance(original_steps, list) else []
    step_counts = Counter(step['step_id'] for step in original_steps if isinstance(step, Mapping) and isinstance(step.get('step_id'), str))
    observations = [row for row in observations if step_counts[row['step_id']] == 1]
    for row in observations:
        positions = [i for step in original_steps if isinstance(step, Mapping) and step.get("step_id") == row["step_id"]
                     for i, op in enumerate(step.get("operations", [])) if canonical_sha256(op) == row["operation_sha256"]]
        used = sum(1 for prior in checked.values() if prior["step_id"] == row["step_id"] and prior["operation_sha256"] == row["operation_sha256"])
        row["model_operation_index"] = positions[used] if used < len(positions) else None
        if include_operation_bindings and row["model_operation_index"] is not None:
            operation=next(step for step in original_steps if step["step_id"]==row["step_id"])["operations"][row["model_operation_index"]]
            # Only declared input references and actor identity. Outputs,
            # verification evidence and private goal/profile fields are absent.
            bindings={"kind":operation["kind"],"role":row["role"]}
            if operation["kind"] in _INPUTS:
                domains={"value":env.values,"key":env.keys,"state":env.states,"role":env.roles}
                for field,domain_kind in PUBLIC_OPERATION_REFERENCE_KINDS[operation["kind"]].items():
                    domain=domains[domain_kind]
                    ref=operation.get(field)
                    if isinstance(ref,str) and ref in domain:
                        bindings[field]=ref
            if include_declaration_bindings:
                domains = {"event": env.events, "message": env.messages}
                for field, domain_kind in PUBLIC_OPERATION_DECLARATION_KINDS.get(operation["kind"], {}).items():
                    ref = operation.get(field)
                    if isinstance(ref, str) and ref in domains[domain_kind]:
                        bindings[field] = ref
            row["public_operation_bindings"]=bindings
        checked[(row["step_id"], row["model_operation_index"])] = row
    relations = {key: [] for key in ("data", "capability", "state", "verification")}
    # Public requirements constrain both first generation and repair. These
    # are declarations, not claims about an actual execution.
    for message_id, message in sorted(env.messages.items()):
        relations["data"].append({"message_id": message_id, "fields": list(message["fields"]),
            "sender": message["sender"], "receiver": message["receiver"], "status": "declared_untrusted_network_edge"})
    for output, inputs in sorted((env.semantic_relations or {}).get("transcripts", {}).items()):
        relations["data"].append({"output_ref": output, "ordered_inputs": list(inputs), "status": "declared_transcript_binding"})
    for key_id, key in sorted(env.keys.items()):
        relations["capability"].append({"key_ref": key_id, **{k: deepcopy(key[k]) for k in
            ("kind", "owner", "owners", "trust_source", "paired_with") if k in key}, "status": "declared_key_capability"})
    for state_id, state in sorted(env.states.items()):
        relations["state"].append({"state_id": state_id, **{k: deepcopy(state[k]) for k in
            ("owner", "access_roles", "fields", "persistent", "initial")},
            "session_fields": [ref for ref in state["fields"] if env.values[ref].kind == "SessionId"],
            "session_identity": "declared_fields_only_no_invented_session", "status": "declared_lifecycle"})
    for event_id, event in sorted(env.events.items()):
        relations["verification"].append({"event_id": event_id, "arguments": list(event["arguments"]),
            "required_evidence": list(event["guard_verified"]), "roles": list(event["emitter_roles"]),
            "status": "declared_event_preconditions_not_security_proof"})
    unknown = ([{"reason": "malformed_candidate_structure"}] if plan is not None and not well_shaped else [])
    steps = plan.get("steps", []) if isinstance(plan, Mapping) else []
    if not isinstance(steps, list):
        steps = []
    # Use elaborated operations when available, not any model-supplied IR.
    if ir is not None:
        steps = ir["transitions"]
    for si, step in enumerate(steps):
        if not isinstance(step, Mapping) or not isinstance(step.get("operations"), list):
            unknown.append({"step_index": si, "reason": "malformed_step"})
            continue
        step_id, role = step.get("step_id"), step.get("role")
        if not isinstance(step_id, str) or len(step_id) > 128 or role not in env.roles or step_counts[step_id] != 1:
            unknown.append({"step_index": si, "reason": "invalid_identity"})
            continue
        for oi, operation in enumerate(step["operations"]):
            identity = {"step_id": step_id, "operation_index": oi, "role": role}
            if not isinstance(operation, Mapping) or not isinstance(operation.get("kind"), str) or operation["kind"] not in _INPUTS:
                unknown.append({**identity, "reason": "unsupported_operation"})
                continue
            kind = operation["kind"]
            if ir is not None:
                observation = next((r for r in observations if r["step_id"] == step_id and r["operation_index"] == oi), {})
            else:
                observation = checked.get((step_id, oi), {})
            identity["model_operation_index"] = observation.get("model_operation_index", oi)
            base = {**identity, "kind": kind, "status": "locally_checked_operation" if observation.get("checked") else "candidate_claim_unverified"}
            inputs = []
            for field in _INPUTS[kind]:
                refs = operation.get(field, []) if field == "components" else [operation.get(field)]
                if isinstance(refs, list):
                    inputs.extend(ref for ref in refs if isinstance(ref, str) and ref in env.values)
            message = env.messages.get(operation.get("message_id")) if isinstance(operation.get("message_id"), str) else None
            state = env.states.get(operation.get("state_id")) if isinstance(operation.get("state_id"), str) else None
            event = env.events.get(operation.get("event_id")) if isinstance(operation.get("event_id"), str) else None
            outputs = []
            ref = operation.get("value_ref") if kind == "fresh_value" else operation.get("output_ref")
            if isinstance(ref, str) and ref in env.values:
                outputs.append(ref)
            if message:
                (outputs if kind == "receive_message" else inputs).extend(message["fields"])
            if state:
                (inputs if kind == "create_state" else outputs).extend(state["fields"])
                relations["state"].append({**base, "state_id": operation["state_id"], "owner": state["owner"], "fields": list(state["fields"])})
            if event:
                inputs.extend(event["arguments"])
                relations["verification"].append({**base, "event_id": operation["event_id"], "requires": list(event["guard_verified"])})
            key_id = operation.get("key_ref")
            if isinstance(key_id, str) and key_id in env.keys:
                key = env.keys[key_id]
                relations["capability"].append({**base, "key_ref": key_id, "key_kind": key["kind"], "owner": key["owner"], "owners": list(key["owners"]), "trust_source": key["trust_source"]})
            source = ("freshly_generated" if kind == "fresh_value" else
                      "received_from_untrusted_network_unknown_actual_sender" if kind == "receive_message" else
                      "loaded_from_state" if kind in {"consume_state", "read_persistent_state"} else
                      "cryptographically_derived" if kind in {"sign_registered", "verify_registered_signature", "verify_received_signature", "compute_mac", "verify_mac", "encrypt_registered", "decrypt_owned", "derive_session_key"} else
                      "deterministically_derived")
            relations["data"].append({**base, "inputs": inputs, "outputs": outputs, "value_source_kind": source,
                "content_dependencies": {ref: observation.get("content_dependencies", {}).get(ref, []) for ref in outputs},
                "dependency_scope": "content_only_not_key_capability_or_authentication"})
            if kind in {"verify_registered_signature", "verify_received_signature", "verify_mac"}:
                relations["verification"].append({**base, "evidence_outputs": outputs, "checked_inputs": inputs,
                    "message_dependencies": observation.get("verification_dependencies", {}),
                    "evidence_scope": ("signature_integrity_only_no_identity_or_authorization"
                                       if kind == "verify_received_signature" else "trusted_operation_contract")})
    # Relevant step rows first, then shared-value producers/consumers. This is a
    # conservative static range, not a proof that a patch fixes an attack.
    touched = {ref for row in relations["data"] if row.get("step_id") == failed_step_id
               for ref in row.get("inputs", []) + row.get("outputs", [])} if failed_step_id else set()
    def priority(row):
        if failed_step_id and row.get("step_id") == failed_step_id:
            return 0
        if touched.intersection(row.get("inputs", []) + row.get("outputs", []) + row.get("fields", [])):
            return 1
        return 2
    for rows in relations.values():
        rows.sort(key=priority)
    observations.sort(key=priority)
    version = "1.2" if include_declaration_bindings else "1.1" if include_operation_bindings else "1.0"
    body = {"schema_version": "sylph-tr.semantic-dependency-context/" + version, "candidate_id": candidate_id,
        "candidate_sha256": canonical_sha256(plan) if plan is not None else None,
        "public_requirement_sha256": canonical_sha256(public), "public_requirement_version": public["schema_version"],
        "candidate_status": "not_generated" if plan is None else "complete_locally_checked" if ir is not None else "failed_candidate",
        "analysis_status": "candidate_static_unverified", "local_check": check,
        "typed_action_ir_sha256": ir["typed_action_ir_sha256"] if ir else None,
        "scope": "host-local checks only; not Tamarin trace causality, semantic fidelity or proof",
        "relations": relations, "operation_frontiers": observations,
        "initial_knowledge": [{"role": role, "values": sorted(set(env.initial_values[role]) | set(env.public_values))} for role in sorted(env.roles)],
        "unknown_operations": unknown,
        "schedule_edges": [deepcopy(edge) for edge in ir["deterministic_schedule"].get("edges", [])
                           if edge.get("kind") != "running_before_commit"] if ir else [],
        "failed_step_id": failed_step_id, "proof_authority": "none",
        "semantic_analysis": semantic_analysis}
    body["full_view_sha256"] = canonical_sha256(body)
    body["omissions"] = {"count": 0, "ranges": {}}
    return _bounded(body, max_chars)
