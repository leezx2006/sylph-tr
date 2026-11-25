"""Host-owned repair capabilities over existing semantic analysis.

Hashes bind an in-process request, not a transferable credential. Callers must
build this record themselves and never accept an authority supplied by a model.
The graph is a conservative local/declaration dependency view, not an attack
root cause, complete repair space, or behavior preservation theorem.
"""
from __future__ import annotations

from collections import Counter, deque
from copy import deepcopy
import re
from time import monotonic
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.compiler.semantic_failure import diagnostic_identity
from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.requirements.protocol_document_contract import check_document_obligations

VERSION = "sylph-tr.semantic-repair-authority/1.1"
LOCAL_CODES = frozenset({
    "scope.unbound_value", "requirement.authentication_relation_mismatch",
    "requirement.transcript_component_mismatch", "event.commit_before_verification",
    "event.verification_binding_lost", "lifecycle.state_unavailable",
    "lifecycle.terminal_state_output", "lifecycle.same_transition_linear_state",
    "event.secret_before_key_confirmation", "event.secret_without_authenticated_peer_share",
    "capability.private_key_owner", "capability.shared_key_owner", "trust.network_key",
    "type.verification_key", "type.signature_key_identity", "type.mismatch",
    "type.encryption_key", "type.decryption_key_pair", "type.pair_operand", "type.pair_index",
    "requirement.pair_relation_mismatch", "requirement.pair_projection_mismatch",
    "requirement.hash_relation_mismatch", "requirement.encryption_relation_mismatch",
})
GLOBAL_CODES = frozenset({"plan.cyclic_step_dependencies", "lifecycle.no_terminal_transition"})
PROTECTED_KINDS = frozenset({"send_message", "receive_message", "emit_running", "emit_commit", "emit_secret",
    "fresh_value", "create_state", "consume_state", "read_persistent_state"})


class RepairAuthorityError(ValueError):
    def __init__(self, code: str, message: str):
        self.code, self.message = code, message
        super().__init__(f"{code}: {message}")

    def to_data(self):
        return {"code": self.code, "path": "repair_authority", "message": self.message}


def _binding(plan, environment, diagnostic, job, candidate_id, host_contract):
    return {
        "candidate_id": candidate_id, "parent_candidate_sha256": canonical_sha256(plan),
        "task_id": str((host_contract or {}).get("task_id") or getattr(job, "workflow_id", candidate_id)),
        "workflow_id": str(getattr(job, "workflow_id", candidate_id)),
        "task_mode": getattr(job, "task_mode", None),
        "source_sha256": text_sha256(job.natural_language),
        "requirement_sha256": canonical_sha256(environment.normalized),
        "host_contract_sha256": canonical_sha256(host_contract) if host_contract else None,
        "document_contract_sha256": canonical_sha256(job.document_contract) if getattr(job, "document_contract", None) else None,
        "clarification_id": getattr(job, "clarification_id", None),
        "fixed_plan_sha256": canonical_sha256(getattr(job, "fixed_semantic_action_plan", None)),
        "synthesis_constraints_sha256": canonical_sha256(getattr(job, "synthesis_constraints", {})),
        "isolation_sha256": canonical_sha256({"benchmark_mode": getattr(job, "benchmark_mode", False),
            "excluded_family_ids": getattr(job, "excluded_family_ids", [])}),
        "diagnostic_sha256": canonical_sha256(diagnostic_identity(diagnostic)),
    }


def build_repair_authority(plan, environment, diagnostic, *, job, candidate_id,
                           phase="local", host_contract=None, result=None,
                           previous=None, max_nodes=512, max_edges=2048, max_seconds=2.0):
    """Intersect a bounded host analysis closure with the existing task policy.

    The record deliberately contains no frozen formulas, reference models, or
    source contract expected values. Its complete flag refers only to this
    finite analysis graph, never to all executions or possible repairs.
    """
    if phase not in {"local", "cross", "global"}:
        raise ValueError("unsupported repair phase")
    if max_nodes < 1 or max_edges < 1 or max_seconds <= 0:
        raise ValueError("positive repair analysis limits required")
    start = monotonic()
    binding = _binding(plan, environment, diagnostic, job, candidate_id, host_contract)
    steps = plan.get("steps", [])
    code = str(diagnostic.get("code", ""))
    match = re.match(r"^steps\[(\d+)\](?:\.operations\[(\d+)\])?", str(diagnostic.get("path", "")))
    failed_step = steps[int(match[1])].get("step_id") if match and int(match[1]) < len(steps) else None
    failed_op = int(match[2]) if match and match[2] else None
    total = sum(len(row.get("operations", [])) for row in steps if isinstance(row, Mapping))
    decision, blockers, analysis, records, edges, relevant = "allowed", [], {}, [], [], set()
    if total > max_nodes or len(steps) > max_nodes:
        decision = "analysis_budget_exhausted"
    else:
        context = dependency_context(environment, plan=plan, candidate_id=candidate_id, max_chars=200000,
            public_contract_sha256=binding["document_contract_sha256"])
        analysis = context.get("semantic_analysis", {})
        records = analysis.get("records", [])
        edges = analysis.get("edges", [])
        if not analysis or analysis.get("complete") is not True or context.get("omissions", {}).get("count"):
            decision = "analysis_incomplete"
        if len(records) > max_nodes or len(edges) > max_edges or monotonic() - start > max_seconds:
            decision = "analysis_budget_exhausted"
    nodes = {row["occurrence_id"]: row for row in records}
    # Compiler diagnostics index the scheduled plan. Prefer its explicit source
    # occurrence mapping over interpreting that index as a model-array index.
    failed_records = [row for row in records if row.get("constraint_id") == code and row.get("result") == "unsatisfied"]
    if len(failed_records) == 1:
        failed_step = failed_records[0]["location"]["source_step_id"]
        failed_op = failed_records[0]["location"]["source_operation_index"]
    seeds = []
    for node_id, row in nodes.items():
        loc = row.get("location", {})
        if (failed_step == loc.get("source_step_id") and
                (failed_op is None or failed_op == loc.get("source_operation_index"))):
            seeds.append(node_id)
    # A global scheduling diagnostic concerns the finite candidate schedule.
    # It authorizes only reordering, not arbitrary action replacement.
    if phase == "global" and code in GLOBAL_CODES:
        seeds = list(nodes)
    adjacency = {node: set() for node in nodes}
    for edge in edges[:max_edges]:
        source, target = edge.get("source"), edge.get("target")
        if source in nodes and target in nodes:
            adjacency[source].add(target)
            adjacency[target].add(source)
    queue = deque(sorted(seeds))
    while queue and decision == "allowed":
        if monotonic() - start > max_seconds:
            decision = "analysis_budget_exhausted"
            break
        node = queue.popleft()
        if node not in relevant:
            relevant.add(node)
            queue.extend(sorted(adjacency[node] - relevant))
    if not seeds and phase != "cross" and decision == "allowed":
        decision = "unsupported_diagnostic_location"
    related_steps = sorted({nodes[node]["location"]["source_step_id"] for node in relevant})
    editable = ([failed_step] if phase == "local" and failed_step else related_steps)
    if phase == "local" and code not in LOCAL_CODES:
        decision = "unsupported_repair_diagnostic"
    if (decision == "allowed" and phase == "local" and code in LOCAL_CODES
            and (analysis.get("diagnostic") or {}).get("code") != code):
        decision = "diagnostic_not_reproduced"
    if phase == "cross":
        # Requirement rewriting cannot inherit edit rights from action errors.
        if (host_contract or getattr(job, "clarification_id", None) or getattr(job, "document_contract", None)
                or binding["task_mode"] == "model_existing"):
            decision = "needs_authorized_revision"
            blockers.append("requirement_contract_is_immutable")
        elif code != "lifecycle.missing_continuation_state":
            decision = "needs_authorized_revision"
            blockers.append("cross_requirement_change_not_a_host_authorized_internal_continuation")
    if getattr(job, "fixed_semantic_action_plan", None) is not None:
        decision = "needs_authorized_revision"
        blockers.append("frozen_action_plan")
    if binding["task_mode"] == "model_existing" and (
            code.startswith("verifier.") or (result or {}).get("attack_found") is True):
        decision = "preserve_attack" if (result or {}).get("semantic_fidelity_passed") is True else "needs_fidelity_review"
        blockers.append("attack_is_not_source_backed_model_deviation")
    if binding["task_mode"] not in {"model_existing", "synthesize_new"}:
        decision = "unsupported_task_mode"
    if host_contract is not None and (
            host_contract.get('requirement_environment') != environment.normalized
            or host_contract.get('natural_language') != job.natural_language
            or host_contract.get('task_mode') != job.task_mode
            or host_contract.get('document_contract') != getattr(job, 'document_contract', None)):
        decision = 'needs_authorized_revision'
        blockers.append('frozen_host_contract_drift')
    complete = bool(analysis) and analysis.get("complete") is True and total <= max_nodes and len(edges) <= max_edges
    if decision in {"analysis_budget_exhausted", "analysis_incomplete"}:
        complete = False
    if decision != "allowed":
        editable = []
    immutable_ops = []
    for node, row in nodes.items():
        loc = row["location"]
        if node not in relevant or loc["source_step_id"] not in editable:
            immutable_ops.append({"occurrence_id": node, **loc})
    body = {"schema_version": VERSION, "binding": binding, "phase": phase,
        "decision": decision, "repair_allowed": decision == "allowed", "complete": complete,
        "analysis_sha256": canonical_sha256(analysis), "relevant_occurrence_ids": sorted(relevant),
        "failed_step_id": failed_step, "failed_operation_index": failed_op,
        "missing_input_refs": sorted({item["ref"] for row in failed_records for item in row.get("inputs", []) if item.get("local_token") is None}),
        "relevant_step_ids": related_steps, "editable_step_ids": editable,
        "immutable_operations": immutable_ops, "immutable_contract_blockers": blockers,
        "immutable_requirement_sha256": binding["requirement_sha256"],
        "claim": "conservative_related_range_not_root_cause", "minimality": "not_claimed",
        "behavior_preservation": "requires_full_reanalysis_proofs_and_independent_fidelity",
        "limits": {"nodes": max_nodes, "edges": max_edges, "seconds": max_seconds},
        "counts": {"nodes": len(records), "edges": len(edges)},
        "expansion": {"parent_scope_sha256": (previous or {}).get("scope_sha256"),
            "reason": "dependency_closure_within_unchanged_contract", "phase": phase},
    }
    return {**body, "scope_sha256": canonical_sha256(body)}


def _validate_identity(authority, parent, environment, diagnostic, *, job, candidate_id, host_contract):
    body = {key: value for key, value in authority.items() if key != "scope_sha256"}
    if (authority.get("schema_version") != VERSION or canonical_sha256(body) != authority.get("scope_sha256")
            or authority.get("binding") != _binding(parent, environment, diagnostic, job, candidate_id, host_contract)):
        raise RepairAuthorityError("repair.identity_mismatch", "parent, task, contract, diagnostic or scope changed")
    if authority.get("repair_allowed") is not True or authority.get("complete") is not True:
        raise RepairAuthorityError("repair.not_authorized", str(authority.get("decision")))


def _ops(plan, *, protected=False):
    return Counter((step.get("role"), canonical_sha256(op)) for step in plan.get("steps", [])
        for op in step.get("operations", []) if not protected or op.get("kind") in PROTECTED_KINDS)


def _local_semantic_delta(authority, parent, candidate, environment, diagnostic):
    """An error grants a concrete edit profile, not every edit in its slice."""
    old, new = _ops(parent), _ops(candidate)
    removed, added = old - new, new - old
    if not removed and not added:
        return  # Reordering still needs full knowledge/state/property checks.
    step = next(row for row in parent["steps"] if row["step_id"] == authority["failed_step_id"])
    index = authority["failed_operation_index"]
    target = step["operations"][index] if isinstance(index, int) else None
    code = diagnostic.get("code")
    relations = environment.semantic_relations or {}
    for row in candidate["steps"]:
        for op in row["operations"]:
            key = (row["role"], canonical_sha256(op))
            if not added[key]:
                continue
            permitted = False
            if target and removed[(step["role"], canonical_sha256(target))] and row["role"] == step["role"] and op.get("kind") == target.get("kind"):
                changed = {name for name in set(target) | set(op) if target.get(name) != op.get(name)}
                key_codes = {"capability.private_key_owner", "capability.shared_key_owner", "trust.network_key",
                    "type.verification_key", "type.signature_key_identity", "type.encryption_key", "type.decryption_key_pair"}
                permitted = code in key_codes and changed == {"key_ref"}
                if code == "requirement.transcript_component_mismatch":
                    permitted = (op.get("kind") == "build_transcript" and changed == {"components"}
                        and op.get("components") == relations.get("transcripts", {}).get(op.get("output_ref")))
                if code == "requirement.authentication_relation_mismatch":
                    permitted = changed <= {"message_ref", "signature_ref", "mac_ref", "key_ref"} and bool(relations.get("authentications"))
                if permitted:
                    removed[(step["role"], canonical_sha256(target))] -= 1
            if not permitted and code in {"scope.unbound_value", "event.commit_before_verification", "event.verification_binding_lost"}:
                missing = set(authority.get("missing_input_refs", []))
                kind = op.get("kind")
                output = op.get("output_ref")
                if kind == "fresh_value":
                    ref = op.get("value_ref")
                    origin = next((v.get('source') for v in environment.normalized['values'] if v['id'] == ref), None)
                    permitted = ref in missing and environment.value_creators.get(ref) == row["role"] and origin in {None, 'fresh'}
                elif kind == "build_transcript":
                    permitted = output in missing and op.get("components") == relations.get("transcripts", {}).get(output)
                elif kind == "hash_value":
                    permitted = output in missing and op.get("input_ref") == relations.get("hash_bindings", {}).get(output)
                elif kind == "receive_message":
                    message = environment.messages.get(op.get("message_id"), {})
                    permitted = message.get("receiver") == row["role"] and bool(missing.intersection(message.get('receive_fields', message.get('fields', []))))
                elif kind in {"consume_state", "read_persistent_state"}:
                    state = environment.states.get(op.get("state_id"), {})
                    permitted = row["role"] in state.get("access_roles", []) and bool(missing.intersection(state.get("fields", [])))
                elif kind in {"verify_registered_signature", "verify_mac"}:
                    relation = relations.get("authentications", {}).get(output, {})
                    evidence = "signature_ref" if kind == "verify_registered_signature" else "mac_ref"
                    permitted = (output in missing and relation.get("verifier_role") == row["role"]
                        and relation.get("message_ref") == op.get("message_ref") and relation.get("evidence_ref") == op.get(evidence))
            if not permitted:
                raise RepairAuthorityError("repair.semantic_change_not_authorized", "diagnostic does not authorize this message/crypto/relationship change")
            added[key] -= 1
    if +removed or +added:
        raise RepairAuthorityError("repair.semantic_change_not_authorized", "the diagnosed edit cannot remove other operations")


def validate_repair_candidate(authority, parent, candidate, environment, diagnostic, *, job,
                              candidate_id, host_contract=None):
    """Check captured host authority BEFORE invoking any compiler/prover."""
    _validate_identity(authority, parent, environment, diagnostic, job=job,
        candidate_id=candidate_id, host_contract=host_contract)
    if not isinstance(candidate, Mapping) or {k: v for k, v in candidate.items() if k != "steps"} != {k: v for k, v in parent.items() if k != "steps"}:
        raise RepairAuthorityError("repair.plan_identity", "plan header is immutable")
    old = {row["step_id"]: row for row in parent["steps"]}
    rows = candidate.get("steps", [])
    if not isinstance(rows, list) or any(not isinstance(row, Mapping) for row in rows):
        raise RepairAuthorityError("repair.shape", "steps must be objects")
    new = {row.get("step_id"): row for row in rows}
    if set(old) != set(new) or len(new) != len(rows):
        raise RepairAuthorityError("repair.step_identity", "this scope preserves step identities")
    for step_id in old:
        if {k: v for k, v in old[step_id].items() if k != "operations"} != {k: v for k, v in new[step_id].items() if k != "operations"}:
            raise RepairAuthorityError("repair.step_identity", "role and step metadata are immutable")
        if step_id not in authority["editable_step_ids"] and old[step_id] != new[step_id]:
            raise RepairAuthorityError("repair.out_of_scope", step_id)
    if authority["phase"] == "local" and [r["step_id"] for r in rows] != [r["step_id"] for r in parent["steps"]]:
        raise RepairAuthorityError("repair.out_of_scope", "local repair cannot reorder steps")
    for step_id in old:
        immutable = Counter(canonical_sha256(old[step_id]["operations"][loc["source_operation_index"]])
            for loc in authority["immutable_operations"] if loc["source_step_id"] == step_id)
        if immutable - Counter(canonical_sha256(op) for op in new[step_id]["operations"]):
            raise RepairAuthorityError("repair.immutable_operation", step_id)
    if _ops(parent, protected=True) - _ops(candidate, protected=True):
        raise RepairAuthorityError("repair.behavior_removed", "events, messages, fresh values and state resources cannot be erased")
    if authority["phase"] == "local":
        _local_semantic_delta(authority, parent, candidate, environment, diagnostic)
    if authority["phase"] == "global" and diagnostic.get("code") == "plan.cyclic_step_dependencies" and _ops(parent) != _ops(candidate):
        raise RepairAuthorityError("repair.global_not_reordering", "cycle repair can only redistribute unchanged operations within their role")
    # Role-local reference validity remains a full compiler check. Here reject
    # new undeclared identifiers before accepting a patch or invoking Tamarin.
    known = set(environment.values) | set(environment.keys)
    for row in rows:
        for op in row.get("operations", []):
            if not isinstance(op, Mapping):
                raise RepairAuthorityError("repair.shape", "operation must be an object")
            for key, value in op.items():
                refs = value if key == "components" and isinstance(value, list) else [value] if key.endswith("_ref") else []
                if any(not isinstance(ref, str) or ref not in known for ref in refs):
                    raise RepairAuthorityError("repair.undeclared_reference", key)
            for field, declarations in (("state_id", environment.states), ("message_id", environment.messages), ("event_id", environment.events)):
                if field in op and op[field] not in declarations:
                    raise RepairAuthorityError("repair.undeclared_reference", field)
    contract = getattr(job, "document_contract", None)
    if contract:
        before = check_document_obligations(contract, source_text=job.natural_language,
            artifacts={"requirement_environment": environment.normalized, "semantic_action_plan": parent})
        after = check_document_obligations(contract, source_text=job.natural_language,
            artifacts={"requirement_environment": environment.normalized, "semantic_action_plan": candidate})
        for pre, post in zip(before["obligations"], after["obligations"]):
            if pre["target"]["artifact"] not in {"requirement_environment", "semantic_action_plan"}:
                continue  # Compiler artifacts are checked by the full pipeline.
            if pre["status"] == "matched" and post["status"] != "matched":
                raise RepairAuthorityError("repair.immutable_contract", pre["id"])
        if contract["ambiguities"] or contract["unsupported_requirements"]:
            raise RepairAuthorityError("repair.needs_clarification", "contract remains unresolved")
    return {"authority_sha256": authority["scope_sha256"], "parent_candidate_sha256": canonical_sha256(parent),
        "candidate_sha256": canonical_sha256(candidate), "structural_authority_checked": True,
        "binding": deepcopy(authority['binding']), "allowed_locations": list(authority['editable_step_ids']),
        "actual_delta": _actual_delta(parent, candidate),
        "classification": "modeling_correction", "evidence_reuse": "none_without_checked_preservation_dependencies",
        "requires_complete_reverification": True, "semantic_preservation_proved": False}


def validate_continuation_requirement_repair(authority, parent_actions, parent_requirement,
        candidate_requirement, environment, diagnostic, *, job, candidate_id, host_contract=None):
    """Only host-diagnosed internal state additions to an unconfirmed proposal.

    No new message, trust, crypto, goal or compromise relation is authorized.
    Explicitly confirmed/registered requirements require a revision instead.
    """
    _validate_identity(authority, parent_actions, environment, diagnostic, job=job,
        candidate_id=candidate_id, host_contract=host_contract)
    old_ids = {s['state_id'] for s in parent_requirement.get('states',[])}
    additions = {s['state_id']:s for s in candidate_requirement.get('states',[]) if s['state_id'] not in old_ids}
    stripped_groups = deepcopy(candidate_requirement.get('atomic_groups'))
    if stripped_groups is not None:
        added_operations = Counter()
        for group in stripped_groups:
            kept=[]
            for operation in group['operations']:
                state=additions.get(operation['ref'])
                if state and operation['kind'] in {'create_state','consume_state'}:
                    if group['role'] != state['owner']:
                        raise RepairAuthorityError('repair.immutable_requirement','continuation actor changed')
                    added_operations[operation['ref'],operation['kind']] += 1
                else: kept.append(operation)
            group['operations']=kept
        if (stripped_groups != parent_requirement.get('atomic_groups') or any(
                added_operations[s,kind]!=1 for s in additions for kind in ('create_state','consume_state'))):
            raise RepairAuthorityError('repair.immutable_requirement','source atomic boundaries and original effects are frozen')
    if {k: v for k, v in parent_requirement.items() if k not in {"states","atomic_groups"}} != {k: v for k, v in candidate_requirement.items() if k not in {"states","atomic_groups"}}:
        raise RepairAuthorityError("repair.immutable_requirement", "only diagnosed internal continuation states may be added")
    old, new = parent_requirement.get("states", []), candidate_requirement.get("states", [])
    if new[:len(old)] != old or not len(old) < len(new) <= len(old) + 16:
        raise RepairAuthorityError("repair.immutable_requirement", "existing state declarations must remain exact")
    from sylph_tr.generation.repair.failure_evidence import replay_failure
    from sylph_tr.domain.semantic_types import SemanticActionError
    try:
        replayed = replay_failure(parent_actions, environment, diagnostic)
    except SemanticActionError as error:
        raise RepairAuthorityError('repair.diagnostic_evidence', str(error)) from error
    evidence = (replayed.get('evidence') or {}).get('details', {})
    requirements = evidence.get("requirements", []) if isinstance(evidence, Mapping) else []
    for state in new[len(old):]:
        if (state.get("initial") is not False or state.get("lifecycle") != "linear"
                or state.get("access_roles") != [state.get("owner")]
                or not any(state.get("owner") == row.get("role") and state.get("fields") == row.get("missing_value_refs") for row in requirements)):
            raise RepairAuthorityError("repair.unjustified_state", "state must exactly carry host-diagnosed missing values for its owner")
    if len({row.get("state_id") for row in new}) != len(new):
        raise RepairAuthorityError("repair.duplicate_state", "state IDs must be unique")
    return {"authority_sha256": authority["scope_sha256"], "scope": "unconfirmed_internal_continuation_only",
        'failure_evidence': deepcopy(replayed.get('evidence')),
        "semantic_preservation_proved": False, "requires_complete_reverification": True}


def validate_continuation_action_repair(parent, candidate, added_states, evidence):
    """Regeneration may wire the authorized state, not rewrite the protocol."""
    stripped = deepcopy(candidate)
    allowed = {}
    for state in added_states:
        matches = [row for row in evidence.get("requirements", [])
            if row.get("role") == state.get("owner") and row.get("missing_value_refs") == state.get("fields")]
        if len(matches) != 1:
            raise RepairAuthorityError("repair.continuation_evidence", "state source is not uniquely diagnosed")
        row = matches[0]
        producers = set(row.get("producer_steps", {}).values())
        if len(producers) != 1:
            raise RepairAuthorityError("repair.continuation_evidence", "multi-source continuation needs a separately authorized composition")
        allowed[state["state_id"]] = {"create_state": next(iter(producers)), "consume_state": row["consumer_step_id"]}
    seen = Counter()
    for step in stripped.get("steps", []):
        retained = []
        for op in step.get("operations", []):
            state_id, kind = op.get("state_id"), op.get("kind")
            if state_id in allowed:
                if allowed[state_id].get(kind) != step.get("step_id") or set(op) != {"kind", "state_id"}:
                    raise RepairAuthorityError("repair.continuation_placement", "new state is outside host-diagnosed producer/consumer")
                seen[state_id, kind] += 1
            else:
                retained.append(op)
        step["operations"] = retained
    if stripped != parent or any(seen[state_id, kind] != 1 for state_id in allowed for kind in ("create_state", "consume_state")):
        raise RepairAuthorityError("repair.continuation_actions_changed", "all existing actions must remain exact and each new state used once")
    return {"existing_actions_preserved": True, "added_state_ids": sorted(allowed),
        "requires_complete_reverification": True, "semantic_preservation_proved": False}


def validate_deterministic_repair(parent, candidate, environment, diagnostic, *, job, host_contract=None):
    """Recheck the exact existing operator, then the immutable source contract.

    This permits the existing proven-by-checking local producer reordering and
    state split, rather than pretending that all repairs have one-step shape.
    It does not prove their full trace refinement.
    """
    from sylph_tr.generation.repair import semantic_action_repairs as operators
    if getattr(job, "task_mode", None) not in {"model_existing", "synthesize_new"}:
        raise RepairAuthorityError("repair.unsupported_task_mode", "explicit supported task mode required")
    if getattr(job, "fixed_semantic_action_plan", None) is not None:
        raise RepairAuthorityError("repair.frozen_plan", "frozen model is analysis-only")
    if host_contract is not None and (
            host_contract.get('requirement_environment') != environment.normalized
            or host_contract.get('natural_language') != job.natural_language
            or host_contract.get('task_mode') != job.task_mode
            or host_contract.get('document_contract') != getattr(job, 'document_contract', None)):
        raise RepairAuthorityError('repair.immutable_requirement', 'frozen host contract drift')
    code = diagnostic.get("code")
    simple = {"lifecycle.terminal_state_output": operators.apply_terminal_state_output_repair,
        "lifecycle.same_transition_linear_state": operators.split_same_transition_linear_state_repair}
    semantic = {"scope.unbound_value": operators.reorder_local_value_producers_repair,
        "requirement.transcript_component_mismatch": operators.enforce_requirement_transcript_components_repair,
        "event.secret_before_key_confirmation": operators.relocate_secret_events_after_confirmation_repair}
    if code in simple:
        expected = simple[code](parent, diagnostic)
    elif code in semantic:
        expected = semantic[code](parent, diagnostic, environment)
    else:
        raise RepairAuthorityError("repair.unsupported_deterministic", str(code))
    if canonical_sha256(expected) != canonical_sha256(candidate) or _ops(parent, protected=True) != _ops(candidate, protected=True):
        raise RepairAuthorityError("repair.deterministic_boundary", "patch differs from the closed host operator or changes protected actions")
    contract = getattr(job, "document_contract", None)
    checks = []
    if contract:
        before = check_document_obligations(contract, source_text=job.natural_language,
            artifacts={"requirement_environment": environment.normalized, "semantic_action_plan": parent})
        after = check_document_obligations(contract, source_text=job.natural_language,
            artifacts={"requirement_environment": environment.normalized, "semantic_action_plan": candidate})
        for pre, post in zip(before["obligations"], after["obligations"]):
            if pre["target"]["artifact"] not in {"requirement_environment", "semantic_action_plan"}:
                continue
            if pre["status"] == "matched" and post["status"] != "matched":
                raise RepairAuthorityError("repair.immutable_contract", pre["id"])
            checks.append({"id": pre["id"], "before": pre["status"], "after": post["status"]})
        if contract["ambiguities"] or contract["unsupported_requirements"]:
            raise RepairAuthorityError("repair.needs_clarification", "source contract unresolved")
    if (getattr(job, "task_mode", "synthesize_new") == "model_existing"
            and code == "event.secret_before_key_confirmation"
            and not any(row["before"] != "matched" and row["after"] == "matched" for row in checks)):
        raise RepairAuthorityError("repair.needs_authorized_revision", "moving a secrecy observation requires source-backed correction, not a stronger checker preference")
    return {"binding": _binding(parent, environment, diagnostic, job,
            f"{getattr(job, 'workflow_id', '')}:{canonical_sha256(parent)}", host_contract),
        "candidate_sha256": canonical_sha256(candidate), "closed_operator_checked": True,
        "actual_delta": _actual_delta(parent, candidate),
        "classification": ("representation_preserving" if code in {"scope.unbound_value", "lifecycle.same_transition_linear_state"} else "modeling_correction"),
        "preservation_status": "requires_full_reanalysis_not_a_trace_equivalence_proof",
        "document_obligations": checks, "requires_complete_reverification": True,
        "semantic_preservation_proved": False}


def _actual_delta(parent, candidate):
    from sylph_tr.evaluation.local_repair import actual_repair_delta
    return actual_repair_delta(parent, candidate)


def apply_registered_semantic_repair(parent, environment, *, template_id, parameters,
                                     job, host_contract, cancel_event=None, deadline=None):
    """Host entry for actual correction contracts, including the carry kernel gate."""
    from sylph_tr.generation.repair.semantic_repair_contract import apply_semantic_repair_template
    return apply_semantic_repair_template(parent, environment, template_id=template_id,
        parameters=parameters, job=job, host_contract=host_contract,
        cancel_event=cancel_event, deadline=deadline)


def _changed_paths(before, after, path=()):
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        paths = []
        for key in sorted(set(before) | set(after)):
            paths.extend(_changed_paths(before[key], after[key], (*path, key))
                if key in before and key in after else [(*path, key)])
        return paths
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        return [p for i, (left, right) in enumerate(zip(before, after))
            for p in _changed_paths(left, right, (*path, str(i))) ]
    return [path]


def validate_design_repair(parent, candidate, environment, candidate_environment, *, job, host_contract=None):
    """CEGIS alternatives cannot treat synthesis mode as a design permission."""
    if getattr(job, "task_mode", "synthesize_new") != "synthesize_new":
        raise RepairAuthorityError("repair.needs_authorized_revision", "existing protocol analysis cannot redesign")
    contract = getattr(job, "document_contract", None)
    if not contract:
        raise RepairAuthorityError("repair.needs_authorized_revision", "explicit design contract required")
    if host_contract and canonical_sha256(environment.normalized) != canonical_sha256(candidate_environment.normalized):
        raise RepairAuthorityError("repair.needs_authorized_revision", "registered frozen requirement environment needs a new contract revision")
    before = {"requirement_environment": environment.normalized, "semantic_action_plan": parent}
    after = {"requirement_environment": candidate_environment.normalized, "semantic_action_plan": candidate}
    pre = check_document_obligations(contract, source_text=job.natural_language, artifacts=before)
    post = check_document_obligations(contract, source_text=job.natural_language, artifacts=after)
    if contract["ambiguities"] or contract["unsupported_requirements"]:
        raise RepairAuthorityError("repair.needs_clarification", "design contract is unresolved")
    for row in post["obligations"]:
        if row["target"]["artifact"] in after and row["status"] != "matched":
            raise RepairAuthorityError("repair.immutable_contract", row["id"])
    holes = [(row["target"]["artifact"], tuple(part.replace("~1", "/").replace("~0", "~")
        for part in row["target"]["pointer"][1:].split("/")) if row["target"]["pointer"] else ())
        for row in contract["holes"]]
    if not holes:
        if before["requirement_environment"] != after["requirement_environment"] or _ops(parent) != _ops(candidate):
            raise RepairAuthorityError("repair.needs_authorized_revision", "without design holes only unchanged-role action reordering can be explored")
    else:
        for artifact in before:
            for path in _changed_paths(before[artifact], after[artifact]):
                if not any(artifact == name and path[:len(prefix)] == prefix for name, prefix in holes):
                    raise RepairAuthorityError("repair.outside_design_hole", f"{artifact}/{'/'.join(path)}")
    return {"parent_candidate_sha256": canonical_sha256(parent), "candidate_sha256": canonical_sha256(candidate),
        "parent_requirement_sha256": canonical_sha256(environment.normalized),
        "candidate_requirement_sha256": canonical_sha256(candidate_environment.normalized),
        "document_contract_sha256": pre["document_contract_sha256"],
        "requires_complete_reverification": True, "semantic_preservation_proved": False}
