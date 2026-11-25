"""Finite signature design search from goals, not a supplied protocol topology.

The grammar is two-role signature agreement with trusted signing keys, with
injective or noninjective goals selected by the frozen requirement.
It searches transfers from local knowledge obligations and optional signed-input
subsets around the required binding closure. Event formulas remain host-owned and
unchanged across transport choices. No symbolic proof is inferred here.
"""

from __future__ import annotations

from copy import deepcopy
from itertools import combinations
import json
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.domain.semantic_types import IDENTIFIER
from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_VERSION
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.generation.planning.compiled_candidate import CompiledCandidate
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.generation.search.knowledge_transfer_search import KnowledgeDerivation
from sylph_tr.generation.search.knowledge_transfer_search import DeliveryRequirement
from sylph_tr.generation.search.knowledge_transfer_search import search_knowledge_transfers
from sylph_tr.generation.search.rule_state_search import search_rule_state_schedule
from sylph_tr.generation.search.search_budget import SearchBudget
from sylph_tr.generation.search.search_budget import SearchStopped
from sylph_tr.generation.search.search_budget import STOP_STATUSES


SIGNATURE_GOAL_VERSION = "sylph-tr.signature-goal/3.0"
KEY_CAPABILITY_GOAL_VERSION = "sylph-tr.signature-goal/2.0"
LEGACY_SIGNATURE_GOAL_VERSION = "sylph-tr.signature-goal/1.0"
_FIELDS = {
    "schema_version", "protocol_id", "signer", "verifier", "inputs",
    "agreement_fields", "trusted_key_source", "injective", "freshness_allowed",
    "before_challenge", "confirmation_required", "max_messages", "threat_model",
}
_NEGATIVE_FIELDS = {"commit_order", "anonymity_required", "unavailable_verifier_fields"}


def signature_goal_contract(protocol_id: str) -> dict[str, Any]:
    """Closed model-facing requirement schema; it contains no protocol construction."""
    if not isinstance(protocol_id, str) or not IDENTIFIER.fullmatch(protocol_id):
        raise SemanticActionError("signature_goal.invalid", "protocol_id", "expected ASCII identifier")
    identifier = {"type": "string", "pattern": IDENTIFIER.pattern}
    value = {
        "type": "object", "additionalProperties": False,
        "properties": {
            "value_id": identifier,
            "kind": {"type": "string", "enum": ["payload", "request", "session_id"]},
            "source": {"type": "string", "enum": ["initial", "public"]},
            "source_role": {"oneOf": [identifier, {"type": "null"}]},
        },
        "required": ["value_id", "kind", "source", "source_role"],
    }
    return {
        "type": "object", "additionalProperties": False,
        "properties": {
            "schema_version": {"type": "string", "const": SIGNATURE_GOAL_VERSION},
            "protocol_id": {"type": "string", "const": protocol_id},
            "signer": identifier, "verifier": identifier,
            "inputs": {"type": "array", "items": value, "maxItems": 8},
            "agreement_fields": {"type": "array", "items": identifier, "uniqueItems": True},
            "trusted_key_source": {"type": "string", "enum": ["certificate", "initial", "registered"]},
            "signing_key_available": {"type": "boolean"},
            "key_initialization": {"type": ["string", "null"], "enum": ["repeatable", "at_most_once", None],
                "description": "Source-supported registration cardinality. Null means unknown and blocks search; never choose a default to obtain a proof."},
            "commit_order": {"type": "string", "enum": ["after_verification", "before_verification"]},
            "anonymity_required": {"type": "boolean"},
            "unavailable_verifier_fields": {"type": "array", "items": identifier, "uniqueItems": True,
                                            "description": "Agreed input fields the verifier is explicitly unable or forbidden to obtain."},
            "injective": {"type": "boolean"}, "freshness_allowed": {"type": "boolean"},
            "before_challenge": {"type": "array", "items": identifier, "uniqueItems": True},
            "confirmation_required": {"type": "boolean"},
            "max_messages": {"type": "integer", "minimum": 1, "maximum": 8},
            "threat_model": {
                "type": "object", "additionalProperties": False,
                "properties": {
                    "network": {"type": "string", "const": "active"},
                    "signing_keys": {"type": "string", "const": "uncompromised"},
                },
                "required": ["network", "signing_keys"],
            },
        },
        "required": sorted(_FIELDS | {"signing_key_available", "key_initialization"} | _NEGATIVE_FIELDS),
    }


def validate_signature_goal(raw: Mapping[str, Any]) -> dict[str, Any]:
    def fail(message: str) -> None:
        raise SemanticActionError("signature_goal.invalid", "signature_goal", message)

    if not isinstance(raw, Mapping):
        fail("the goal must be a requirement object")
    version = raw.get("schema_version")
    if version not in (LEGACY_SIGNATURE_GOAL_VERSION, KEY_CAPABILITY_GOAL_VERSION, SIGNATURE_GOAL_VERSION):
        fail("unsupported signature goal version")
    fields = _FIELDS | ({"signing_key_available"} if version != LEGACY_SIGNATURE_GOAL_VERSION else set())
    if version == SIGNATURE_GOAL_VERSION:
        fields |= _NEGATIVE_FIELDS
    # Old goals remain inspectable, but missing policy never grants a new
    # executable registration assumption. New model requests require it.
    fields |= {'key_initialization'} & set(raw)
    if set(raw) != fields:
        fail("the goal must use the closed requirement-only field set")
    goal = deepcopy(dict(raw))
    if 'key_initialization' in goal and goal['key_initialization'] not in (None, 'repeatable', 'at_most_once'):
        fail('key_initialization must be repeatable, at_most_once or an explicit unknown')
    if version != LEGACY_SIGNATURE_GOAL_VERSION and type(goal["signing_key_available"]) is not bool:
        fail("signing_key_available must be boolean")
    for field in ("protocol_id", "signer", "verifier"):
        if not isinstance(goal[field], str) or not IDENTIFIER.fullmatch(goal[field]):
            fail(f"{field} must be an ASCII identifier")
    if goal["signer"] == goal["verifier"]:
        fail("signer and verifier must be distinct roles")
    for field in ("injective", "freshness_allowed", "confirmation_required"):
        if not isinstance(goal[field], bool):
            fail(f"{field} must be boolean")
    if type(goal["max_messages"]) is not int or not 1 <= goal["max_messages"] <= 8:
        fail("max_messages must be an integer in 1..8")
    if goal["trusted_key_source"] not in {"registered", "certificate", "initial"}:
        fail("verification keys must have an explicit trusted source")
    if goal["threat_model"] != {"network": "active", "signing_keys": "uncompromised"}:
        fail("v1 supports an active public network and uncompromised signing keys only")
    if not isinstance(goal["inputs"], list) or len(goal["inputs"]) > 8:
        fail("inputs must be an array of at most eight exogenous values")
    ids: set[str] = set()
    for row in goal["inputs"]:
        if not isinstance(row, dict) or set(row) != {"value_id", "kind", "source", "source_role"}:
            fail("each input must declare exactly value_id, kind, source and source_role")
        ref = row["value_id"]
        if not isinstance(ref, str) or not IDENTIFIER.fullmatch(ref) or ref.startswith("Host") or ref in ids:
            fail("input identifiers must be unique and outside the reserved Host namespace")
        ids.add(ref)
        if row["kind"] not in {"request", "payload", "session_id"}:
            fail("v1 inputs are request, payload or session_id atoms")
        if row["source"] == "public":
            if row["source_role"] is not None:
                fail("public inputs must not have a source_role")
        elif row["source"] == "initial":
            if row["source_role"] not in {goal["signer"], goal["verifier"]}:
                fail("initial inputs need a declared owner")
        else:
            fail("freshness is a host design choice, not a pre-supplied protocol value")
    for field in ("agreement_fields", "before_challenge"):
        values = goal[field]
        if not isinstance(values, list) or any(not isinstance(ref, str) or ref not in ids for ref in values):
            fail(f"{field} must reference declared input values")
        if len(values) != len(set(values)):
            fail(f"{field} must not contain duplicates")
    signer_inputs = {
        row["value_id"] for row in goal["inputs"]
        if row["source"] == "initial" and row["source_role"] == goal["signer"]
    }
    if not set(goal["before_challenge"]) <= signer_inputs & set(goal["agreement_fields"]):
        fail("before_challenge must reference agreed signer-owned inputs")
    if version == SIGNATURE_GOAL_VERSION:
        if goal["commit_order"] not in ("after_verification", "before_verification"):
            fail("commit_order must specify before_verification or after_verification")
        if type(goal["anonymity_required"]) is not bool:
            fail("anonymity_required must be boolean")
        unavailable = goal["unavailable_verifier_fields"]
        if (not isinstance(unavailable, list)
                or any(not isinstance(ref, str) or ref not in goal["agreement_fields"] for ref in unavailable)
                or len(unavailable) != len(set(unavailable))):
            fail("unavailable_verifier_fields must uniquely reference agreed input fields")
    return goal


def _failure(code: str, message: str, audit: Mapping[str, Any] | None = None) -> dict[str, Any]:
    stop_status = code.removeprefix("signature_goal.")
    decision = (stop_status if stop_status in STOP_STATUSES
                else "invalid" if code in {"signature_goal.invalid", "signature_goal.invalid_constraints"}
                else "unsatisfiable_in_grammar" if code in {
                    "signature_goal.unsatisfiable", "signature_goal.signing_key_unavailable",
                    "signature_goal.commit_before_verification", "signature_goal.verifier_input_unavailable"}
                else "unsupported")
    return {
        "schema_version": "sylph-tr.signature-operator-search/1.0",
        "supported": False,
        "decision": decision,
        "decision_scope": "bounded_signature_grammar_not_general_cryptographic_impossibility",
        "diagnostics": [{"code": code, "message": message}],
        "goal_search": dict(audit or {}),
        "proof_authority": "none",
    }


def _goal_environment(
    goal: Mapping[str, Any], *, challenge_owner: str | None = None,
    additional_signed_fields: tuple[str, ...] = (),
) -> dict[str, Any]:
    if goal.get('key_initialization') not in ('repeatable', 'at_most_once'):
        raise SemanticActionError('signature_goal.key_initialization_unknown', 'key_initialization',
            'explicit registration cardinality is required before requirement lowering')
    signer, verifier = goal["signer"], goal["verifier"]
    challenge = "HostSignatureChallenge"
    transcript, evidence, verified = (
        "HostSignatureTranscript", "HostSignatureEvidence", "HostSignatureVerified"
    )
    identities = ["HostSignerIdentity", "HostVerifierIdentity"]
    agreed = list(goal["agreement_fields"])
    components = [*identities, *agreed, *([challenge] if goal["injective"] else [])]
    signed_components = [*identities, *agreed, *([challenge] if challenge_owner is not None else []), *additional_signed_fields]
    agreement_id = "HostInjectiveAgreement" if goal["injective"] else "HostNoninjectiveAgreement"
    semantic_plan = {
        "schema_version": "sylph-tr.requirement-semantic-plan/1.0",
        "protocol_id": goal["protocol_id"],
        "roles": [{"role_id": signer}, {"role_id": verifier}],
        "base_values": [
            *[{"value_id": ref, "kind": "agent", "source": "public", "source_role": None} for ref in identities],
            *deepcopy(goal["inputs"]),
            *([{"value_id": challenge, "kind": "challenge", "source": "fresh", "source_role": challenge_owner}]
              if challenge_owner is not None else []),
        ],
        "transcripts": [{"transcript_id": transcript, "components": signed_components}],
        "hash_bindings": [],
        "authentications": [{
            "authentication_id": "HostSignatureAuthentication", "kind": "signature",
            "producer_role": signer, "verifier_role": verifier, "message_ref": transcript,
            "evidence_ref": evidence, "verified_ref": verified,
            "verification_trust_source": goal["trusted_key_source"],
            "key_initialization": goal['key_initialization'],
        }],
        "dh_exchanges": [], "messages": [], "states": [],
        "security_intents": [
            {"goal_id": "HostExecutable", "kind": "exists_trace"},
            {"goal_id": agreement_id, "kind": "injective_agreement" if goal["injective"] else "noninjective_agreement",
             "agreement_fields": components, "verified_ref": verified},
        ],
        "threat_assumptions": ["The adversary controls the public network."],
        "threat_model": {"network": "active_dolev_yao", "compromises": []},
        "modeling_abstractions": [
            "Two fixed role identities; trusted verification key; uncompromised signing key.",
            "Symbolic ordinary signatures and tuples; no computational or implementation claim.",
            "Optional confirmation is a post-verification notification, not authenticated key confirmation.",
        ],
    }
    return elaborate_requirement_semantic_plan(
        semantic_plan, source_text=json.dumps(goal, sort_keys=True)
    )["requirement_environment"]


def _staged_transcript_derivations(environment: dict[str, Any], components: list[str]) -> list[KnowledgeDerivation]:
    """Build a finite pair grammar, not a message or state topology.

    A seed joins a signer identity with a challenge (or first data input), then
    each remaining identity/context is a distinct locally enabled derivation.
    Both roles independently construct isomorphic terms with disjoint local IDs.
    """
    auth = next(iter(environment["semantic_relations"]["authentications"].values()))
    nonidentity = [ref for ref in components if ref not in {"HostSignerIdentity", "HostVerifierIdentity"}]
    seed = "HostSignatureChallenge" if "HostSignatureChallenge" in nonidentity else (nonidentity[0] if nonidentity else "HostVerifierIdentity")
    ordered = ["HostSignerIdentity", seed, *[ref for ref in components if ref not in {"HostSignerIdentity", seed}]]
    types = {row["id"]: row["type"]["kind"] for row in environment["values"]}
    rules = []
    for role, root, operator in (
        (auth["producer_role"], "HostSignatureTranscript", "construct_transcript"),
        (auth["verifier_role"], "HostSignatureLocalReconstruction", "reconstruct_transcript"),
    ):
        previous = None
        for index in range(1, len(ordered)):
            output = root if index == len(ordered) - 1 else f"{root}Part{index:03d}"
            inputs = ordered[:2] if previous is None else [previous, ordered[index]]
            kind = operator if previous is None else ("bind_identity" if types[ordered[index]] == "Agent" else "bind_context")
            if output not in types:
                environment["values"].append({"id": output, "type": {"kind": "Transcript"}, "creator": None, "public": False})
                types[output] = "Transcript"
            environment["semantic_relations"]["transcripts"][output] = list(inputs)
            rules.append(KnowledgeDerivation(f"construct:{output}", role, tuple(inputs), (output,), kind))
            previous = output
    return rules


def _lower_knowledge_witness(
    environment: Mapping[str, Any], witness: Mapping[str, Any], *, state_plan: Mapping[str, Any]
) -> dict[str, Any]:
    """Lower the selected generic witness without reclassifying its messages."""
    from sylph_tr.generation.search.signature_operator_search import _atomic_origin
    from sylph_tr.generation.search.signature_operator_search import SIGNATURE_TYPED_CONTRACT_VERSION
    from sylph_tr.generation.search.signature_operator_search import validate_signature_atomic_application

    augmented = deepcopy(dict(environment))
    verified, auth = next(iter(augmented["semantic_relations"]["authentications"].items()))
    signer, verifier = auth["producer_role"], auth["verifier_role"]
    transcript, evidence = auth["message_ref"], auth["evidence_ref"]
    advertised_key = "HostSignaturePublicKey" if any(row["id"] == "HostSignaturePublicKey" for row in augmented["values"]) else None
    components = list(augmented["semantic_relations"]["transcripts"][transcript])
    local = "HostSignatureLocalReconstruction"
    if not any(row["id"] == local for row in augmented["values"]):
        augmented["values"].append({"id": local, "type": {"kind": "Transcript"}, "creator": None, "public": False})
        augmented["semantic_relations"]["transcripts"][local] = components
    messages = list(augmented["messages"])
    if len(messages) != len(witness["messages"]):
        raise SemanticActionError("search.witness_message_mismatch", "messages", "witness/message count mismatch")
    message_ids = [row["id"] for row in messages]
    key_by_kind = {row["kind"]: row["id"] for row in augmented["keys"]}
    goal = next(row for row in augmented["security_goals"] if row["kind"] in {"injective_agreement", "noninjective_agreement"})
    running_event, commit_event = goal["running_event"], goal["commit_event"]
    if augmented["states"]:
        raise SemanticActionError("search.predeclared_states", "states", "Goal state search requires an empty state topology")
    declarations = state_plan["frontier"]["state_frontier"]["slot_declarations"]
    augmented["states"] = [{"id": slot["state_id"], "owner": slot["owner"], "access_roles": [slot["owner"]],
                            "persistent": slot["persistent"], "initial": False, "fields": list(slot["fields"])}
                           for slot in declarations.values()]

    steps: list[dict[str, Any]] = []
    origins: list[dict[str, Any]] = []
    graph_nodes: list[dict[str, Any]] = []
    graph_edges: list[dict[str, str]] = []
    current_step: dict[str, Any] | None = None
    node_counter = 0

    def add(role: str, operation: Mapping[str, Any], operator: str) -> None:
        nonlocal node_counter
        if current_step is None or current_step["role"] != role:
            raise SemanticActionError("search.state_block_role_mismatch", "state_plan.blocks", role)
        operation_index = len(current_step["operations"])
        current_step["operations"].append(dict(operation))
        node_counter += 1
        node_id = f"witnessAction{node_counter:03d}"
        if graph_nodes:
            graph_edges.append({"source": graph_nodes[-1]["node_id"], "target": node_id, "kind": "selected_witness_order"})
        graph_nodes.append({"node_id": node_id, "operator": operator, "role": role,
                            "operation_kind": operation["kind"]})
        version = SIGNATURE_TYPED_CONTRACT_VERSION
        origins.append({"step_id": current_step["step_id"], "operation_index": operation_index,
                        "operation_kind": operation["kind"],
                        "origin": _atomic_origin(operator, f"{augmented['protocol_id']}:knowledge-witness:{node_id}",
                                                 **({"version": version} if version else {}))})

    def lower_action(action):
        role = action["role"]
        if action["kind"] == "state":
            operator = action["operator"]
            kind = "read_persistent_state" if operator == "load_state" else operator
            add(role, {"kind": kind, "state_id": action["state_id"]}, operator)
            return
        if action["kind"] in {"send", "receive"}:
            add(role, {"kind": action["kind"] + "_message", "message_id": message_ids[action["message_index"]]}, action["kind"])
            return
        operator = action["operator"]
        if operator == "fresh":
            add(role, {"kind": "fresh_value", "value_ref": action["produces"][0]}, "fresh")
        elif operator == "derive_public_key":
            add(role, {"kind": "derive_public_key", "key_ref": action["requires"][0], "output_ref": action["produces"][0]}, operator)
        elif operator in {"construct_transcript", "reconstruct_transcript"}:
            add(role, {"kind": "build_transcript", "output_ref": action["produces"][0], "components": list(action["requires"])}, operator)
        elif operator in {"bind_identity", "bind_context"}:
            field = "identity_ref" if operator == "bind_identity" else "context_ref"
            add(role, {"kind": operator, "transcript_ref": action["requires"][0], field: action["requires"][1],
                       "output_ref": action["produces"][0]}, operator)
        elif operator == "sign":
            add(role, {"kind": "sign_registered", "key_ref": key_by_kind["signing_private"],
                       "message_ref": transcript, "output_ref": evidence}, "sign")
        elif operator == "verify_signature":
            add(role, {"kind": "compare_bound_field", "left_ref": local, "right_ref": transcript}, "check_equality")
            add(role, {"kind": "verify_registered_signature", "key_ref": key_by_kind["verification_public"],
                       "message_ref": local, "signature_ref": evidence, "output_ref": verified,
                       **({"public_key_ref": advertised_key} if advertised_key else {})}, "verify_signature")
        elif operator in {"emit_running", "emit_commit"}:
            event_id = running_event if operator == "emit_running" else commit_event
            add(role, {"kind": operator, "event_id": event_id}, operator)
        else:
            raise SemanticActionError("search.unsupported_witness_operator", "knowledge_plan.actions", operator)
    for block in state_plan["blocks"]:
        current_step = {"step_id": f"witnessTransition{len(steps) + 1:03d}", "role": block["role"], "operations": []}
        steps.append(current_step)
        for action in block["actions"]:
            lower_action(action)
    if current_step is None:
        raise SemanticActionError("search.empty_witness", "knowledge_plan.actions", "empty witness")
    add(current_step["role"], {"kind": "terminate"}, "terminate")
    validated = validate_requirement_environment(augmented)
    plan = {"schema_version": SEMANTIC_ACTION_PLAN_VERSION, "protocol_id": validated.protocol_id, "steps": steps}
    indexed_steps = {step["step_id"]: step for step in steps}
    for origin in origins:
        step = indexed_steps[origin["step_id"]]
        validate_signature_atomic_application(origin["origin"]["operator_id"],
            step["operations"][origin["operation_index"]], step["role"], validated)
    projection = compile_semantic_action_plan(plan, validated)
    return CompiledCandidate({
        "augmented_requirement_environment": validated.normalized,
        "semantic_action_plan": plan, "action_origins": origins,
        "operator_graph": {"nodes": graph_nodes, "edges": graph_edges},
        "operator_scheduler": {"algorithm": "knowledge_witness_direct", "scheduled_action_ids": [row["node_id"] for row in graph_nodes],
                               "expanded_states": witness["expanded_nodes"], "generated_states": witness["generated_nodes"],
                               "goal_satisfied": True},
    }, projection)


def _attach_search_costs(result: dict[str, Any], attempts: list[dict[str, Any]]) -> dict[str, Any]:
    """Account for real work in both search stages, including rejected designs."""
    knowledge = sum(row["expanded_nodes"] for row in attempts)
    state = sum(row["expanded_state_nodes"] for row in attempts)
    result.setdefault("goal_search", {}).update({
        "total_expanded_knowledge_nodes": knowledge,
        "total_expanded_state_nodes": state,
    })
    result.setdefault("search", {}).update({
        "expanded_nodes": knowledge + state,
        "expanded_knowledge_nodes": knowledge,
        "expanded_state_nodes": state,
        "generated_knowledge_nodes": sum(row["generated_knowledge_nodes"] for row in attempts),
        "generated_state_nodes": sum(row["generated_nodes"] for attempt in attempts for row in attempt["state_search_attempts"]),
        "generated_candidates": sum(int(row["found"]) for attempt in attempts for row in attempt["state_search_attempts"]),
        "candidate_count_unit": "completed_knowledge_and_state_design_before_blocking_or_lowering",
        "cost_scope": "all_attempted_designs_and_state_policies_in_this_call",
    })
    if "composition_sha256" in result:
        result["composition_sha256"] = canonical_sha256({key: value for key, value in result.items() if key != "composition_sha256"})
    return result


def synthesize_signature_goal(
    raw: Mapping[str, Any], *, max_candidates: int = 128,
    synthesis_constraints: Mapping[str, Any] | None = None,
    operator_priority: Sequence[str] = (),
    search_budget: SearchBudget | None = None,
    candidate_kernel_checker=None,
) -> dict[str, Any]:
    """Search ordered designs with one cumulative cooperative resource budget."""
    if type(max_candidates) is not int or max_candidates < 1:
        return _failure("signature_goal.invalid_constraints", "max_candidates must be a positive integer")
    budget = search_budget if search_budget is not None else SearchBudget.for_candidates(max_candidates)
    try:
        with budget.run():
            budget.check()
            result = _synthesize_signature_goal(
                raw, max_candidates=max_candidates, synthesis_constraints=synthesis_constraints,
                operator_priority=operator_priority, search_budget=budget,
                candidate_kernel_checker=candidate_kernel_checker,
            )
            if result.get("decision") not in STOP_STATUSES:
                budget.check()
    except SearchStopped as stopped:
        result = _failure("signature_goal." + stopped.status, stopped.reason)
    result["budget_report"] = budget.report()
    if "composition_sha256" in result:
        result["composition_sha256"] = canonical_sha256({key: value for key, value in result.items() if key != "composition_sha256"})
    return result


def _signature_field_sets(optional_fields, field_order):
    """Yield the original cardinality/lexical ordering without a power set list."""
    if field_order == "minimal_first":
        for size in range(len(optional_fields) + 1):
            yield from combinations(optional_fields, size)
        return
    count = len(optional_fields)
    for size in range(count, -1, -1):
        indices = list(range(count - size, count))
        while True:
            yield tuple(optional_fields[index] for index in indices)
            for index in range(size - 1, -1, -1):
                if indices[index] > (indices[index - 1] + 1 if index else 0):
                    indices[index] -= 1
                    indices[index + 1:] = range(count - size + index + 1, count)
                    break
            else:
                break


def _synthesize_signature_goal(
    raw: Mapping[str, Any], *, max_candidates: int,
    synthesis_constraints: Mapping[str, Any] | None,
    operator_priority: Sequence[str], search_budget: SearchBudget,
    candidate_kernel_checker=None,
) -> dict[str, Any]:
    """Enumerate challenge origins; each candidate still needs actual proof.

    Default order is a verifier-first heuristic, not an optimality or safety
    claim. Changing the order cannot change the frozen authentication target.
    """
    from sylph_tr.generation.search.signature_operator_search import _validate_operator_priority
    try:
        operator_priority = _validate_operator_priority(operator_priority)
    except SemanticActionError as exc:
        return _failure(exc.code, exc.message)
    try:
        goal = validate_signature_goal(raw)
    except (SemanticActionError, TypeError) as exc:
        return _failure("signature_goal.invalid", str(exc))
    if type(max_candidates) is not int or max_candidates < 1:
        return _failure("signature_goal.invalid_constraints", "max_candidates must be a positive integer")
    goal_binding = {"goal_sha256": canonical_sha256(goal), "proof_authority": "none"}
    if goal.get("commit_order") == "before_verification":
        return _failure("signature_goal.commit_before_verification",
                        "required Commit before verification contradicts this grammar's authenticated Commit contract",
                        {**goal_binding, "conflicting_requirements": ["commit_order", "verified_peer_evidence_before_commit"]})
    if goal.get("anonymity_required") is True:
        return _failure("signature_goal.anonymity_unsupported",
                        "this grammar has explicit fixed public identities and no defined anonymous identity mechanism",
                        {**goal_binding, "unsupported_requirement": "anonymity_required"})
    if goal.get("unavailable_verifier_fields"):
        return _failure("signature_goal.verifier_input_unavailable",
                        "local reconstruction requires agreed atoms the verifier is explicitly unable to obtain; ordinary signatures cannot recover them",
                        {**goal_binding, "unavailable_fields": list(goal["unavailable_verifier_fields"]),
                         "conflicting_requirements": ["agreement_fields", "unavailable_verifier_fields", "local_transcript_reconstruction"]})
    if goal.get("signing_key_available") is False:
        return _failure("signature_goal.signing_key_unavailable",
                        "unsatisfiable in this grammar: the signer has no signing key and key provisioning or delegation is not allowed",
                        {"goal_sha256": canonical_sha256(goal), "missing_capability": "signing_private_key",
                         "proof_authority": "none"})
    if goal.get('key_initialization') not in ('repeatable', 'at_most_once'):
        return _failure('signature_goal.key_initialization_unknown',
                        'needs_clarification: select source-supported repeatable or at_most_once registration before search', goal_binding)
    if not goal["freshness_allowed"] and (goal["injective"] or goal["before_challenge"]):
        return _failure("signature_goal.unsatisfiable", "the requested uniqueness or prechallenge ordering requires protocol freshness in this grammar", goal_binding)
    constraints = dict(synthesis_constraints or {})
    construction_order = constraints.pop("transcript_construction_order", ["flat"])
    if (not isinstance(construction_order, list) or not construction_order
            or any(item not in ("flat", "staged") for item in construction_order)
            or len(construction_order) != len(set(construction_order))):
        return _failure("signature_goal.invalid_constraints", "transcript_construction_order must be a nonempty unique list of flat/staged")
    field_order = constraints.pop("signature_field_order", "minimal_first")
    if field_order not in ("minimal_first", "maximal_first"):
        return _failure("signature_goal.invalid_constraints", "signature_field_order must be minimal_first or maximal_first")
    order = constraints.pop("challenge_owner_order", [goal["verifier"], goal["signer"]])
    if (not isinstance(order, list) or len(order) != 2 or any(not isinstance(role, str) for role in order)
            or set(order) != {goal["signer"], goal["verifier"]}):
        return _failure("signature_goal.invalid_constraints", "challenge_owner_order must contain both roles exactly once")
    if not goal["injective"] and not goal["before_challenge"]:
        order = [None, *order] if goal["freshness_allowed"] else [None]
    optional_fields = sorted(row["value_id"] for row in goal["inputs"] if row["value_id"] not in goal["agreement_fields"])
    attempts, failures = [], []
    excluded_histories: dict[tuple, list[str]] = {}
    exhausted_designs: set[tuple] = set()
    structural_design_count = len(order) * (1 << len(optional_fields)) * len(construction_order)
    # Round-robin structural designs before trying a second history of each.
    designs = ((rank, owner, fields, construction) for rank in range(max_candidates) for owner in order
               for fields in _signature_field_sets(optional_fields, field_order) for construction in construction_order)
    for rank, owner, fields, construction in designs:
        search_budget.attempt()
        design_key = (owner, fields, construction)
        if design_key in exhausted_designs:
            continue
        if len(attempts) >= max_candidates:
            return _attach_search_costs(_failure("signature_goal.budget_exhausted", "unvisited designs or knowledge histories remain", {
                "owner_attempts": attempts, "challenge_owner_order": order,
                "design_budget": max_candidates, "finite_design_count": structural_design_count,
            }), attempts)
        if owner != goal["verifier"] and goal["before_challenge"]:
            result = _failure("signature_goal.unsupported_owner_ordering",
                              "signer-origin freshness with verifier prechallenge receipt needs a cross-role receipt witness")
        else:
            result = _synthesize_signature_goal_for_owner(
                goal, challenge_owner=owner, max_candidates=max_candidates,
                synthesis_constraints=constraints, additional_signed_fields=fields,
                excluded_witness_sha256=excluded_histories.get(design_key, []),
                transcript_construction=construction,
                operator_priority=operator_priority,
                search_budget=search_budget,
                candidate_kernel_checker=candidate_kernel_checker,
            )
        attempts.append({"challenge_owner": owner, "additional_signed_fields": list(fields),
                         "transcript_construction": construction,
                         "knowledge_witness_rank": rank,
                         "expanded_nodes": result.get("goal_search", {}).get("knowledge_plan", {}).get("expanded_nodes", 0),
                         "generated_knowledge_nodes": result.get("goal_search", {}).get("knowledge_plan", {}).get("generated_nodes", 0),
                         "expanded_state_nodes": sum(row["expanded_nodes"] for row in result.get("goal_search", {}).get("state_search_attempts", [])),
                         "state_search_attempts": deepcopy(result.get("goal_search", {}).get("state_search_attempts", [])),
                         "supported": result.get("supported") is True,
                         "diagnostics": deepcopy(result.get("diagnostics", [])),
                         "pruned_candidates": deepcopy(result.get("goal_search", {}).get("pruned_candidates", []))})
        if result.get("supported") is True:
            result["goal_search"].update({
                "freshness_owner_policy": "finite_role_origin_enumeration_verifier_first_by_default",
                "challenge_owner_order": list(order), "owner_attempts": attempts,
                "transcript_selection": "required_binding_closure_plus_enumerated_optional_input_subsets",
                "optional_signed_field_universe": optional_fields,
                "signature_field_order": field_order,
                "transcript_construction_order": construction_order,
                "knowledge_witness_rank": rank,
                "knowledge_history_policy": "round_robin_designs_then_alternative_histories",
                "total_expanded_knowledge_nodes": sum(row["expanded_nodes"] for row in attempts),
                "design_budget": max_candidates, "finite_design_count": structural_design_count,
                "total_knowledge_node_budget": max_candidates * max_candidates * 32,
            })
            return _attach_search_costs(result, attempts)
        failures.append(result)
        if (result.get("decision") in STOP_STATUSES
                or result.get("goal_search", {}).get("certificate_search_check", {}).get("disposition") == "stop"):
            result.setdefault("goal_search", {}).update({"challenge_owner_order": list(order), "owner_attempts": attempts})
            return _attach_search_costs(result, attempts)
        failed_witness = result.get("goal_search", {}).get("knowledge_plan", {})
        if failed_witness.get("found") is True and any(
            row["code"] == "signature_goal.no_valid_candidate" for row in result.get("diagnostics", [])
        ):
            # All supported state policies for this history were rejected or
            # explicitly blocked; do not exclude other histories with equal knowledge.
            excluded_histories.setdefault(design_key, []).append(failed_witness["witness_sha256"])
        else:
            exhausted_designs.add(design_key)
        if len(exhausted_designs) == structural_design_count:
            break
    # Keep timeout/exhaustion distinct from a proved absence in this bounded grammar.
    if len(exhausted_designs) < structural_design_count:
        return _attach_search_costs(_failure("signature_goal.budget_exhausted", "knowledge history enumeration budget exhausted", {
            "owner_attempts": attempts, "challenge_owner_order": order,
            "design_budget": max_candidates, "finite_design_count": structural_design_count,
        }), attempts)
    result = next((row for row in failures if any(d["code"] == "signature_goal.budget_exhausted"
                  for d in row["diagnostics"])), failures[0])
    result.setdefault("goal_search", {}).update({"challenge_owner_order": list(order), "owner_attempts": attempts})
    return _attach_search_costs(result, attempts)


def _synthesize_signature_goal_for_owner(
    raw: Mapping[str, Any], *, challenge_owner: str | None, max_candidates: int,
    synthesis_constraints: Mapping[str, Any] | None = None,
    additional_signed_fields: tuple[str, ...] = (),
    excluded_witness_sha256: list[str] | None = None,
    transcript_construction: str = "flat",
    operator_priority: Sequence[str] = (),
    search_budget: SearchBudget,
    candidate_kernel_checker=None,
) -> dict[str, Any]:
    search_budget.check()
    try:
        goal = validate_signature_goal(raw)
    except SemanticActionError as exc:
        return _failure(exc.code, exc.message)
    if not goal["freshness_allowed"] and goal["injective"]:
        return _failure("signature_goal.unsatisfiable", "injective authentication needs a permitted freshness source in this grammar")
    constraints = dict(synthesis_constraints or {})
    derivation_policy = constraints.pop("derivation_policy", "eager_closure")
    public_key_mode = constraints.pop("public_key_mode", "registered")
    if public_key_mode not in ("registered", "derived_pinned"):
        return _failure("signature_goal.invalid_constraints", "public_key_mode must be registered or derived_pinned")
    if derivation_policy not in ("eager_closure", "interleaved"):
        return _failure("signature_goal.invalid_constraints", "derivation_policy must be eager_closure or interleaved")
    environment = _goal_environment(goal, challenge_owner=challenge_owner, additional_signed_fields=additional_signed_fields)
    signer, verifier = goal["signer"], goal["verifier"]
    challenge, transcript, evidence, verified = (
        "HostSignatureChallenge", "HostSignatureTranscript", "HostSignatureEvidence", "HostSignatureVerified"
    )
    components = environment["semantic_relations"]["transcripts"][transcript]
    event_by_kind = {row["kind"]: row for row in environment["events"]}
    running_event, commit_event = event_by_kind["running"], event_by_kind["commit"]
    local = "HostSignatureLocalReconstruction"
    keys = {row["kind"]: row["id"] for row in environment["keys"]}
    advertised_keys = ["HostSignaturePublicKey"] if public_key_mode == "derived_pinned" else []
    if advertised_keys:
        environment["values"].append({"id": advertised_keys[0], "type": {"kind": "VerificationKey", "owner": signer}, "creator": None, "public": False})
    initial = {row["id"]: set(row["initial_values"]) for row in environment["roles"]}
    initial[signer].add(keys["signing_private"])
    initial[verifier].add(keys["verification_public"])
    for row in environment["values"]:
        if row["public"]:
            initial[signer].add(row["id"])
            initial[verifier].add(row["id"])
    constructions = (_staged_transcript_derivations(environment, list(components)) if transcript_construction == "staged" else [
        KnowledgeDerivation("construct", signer, tuple(components), (transcript,), "construct_transcript"),
        KnowledgeDerivation("reconstruct", verifier, tuple(components), (local,), "reconstruct_transcript"),
    ])
    rules = [
        *([KnowledgeDerivation("derive_public_key", signer, (keys["signing_private"],), tuple(advertised_keys), "derive_public_key")] if advertised_keys else []),
        *([KnowledgeDerivation("fresh", challenge_owner, tuple(goal["before_challenge"]), (challenge,), "fresh")]
          if challenge_owner is not None else []),
        *constructions,
        KnowledgeDerivation("sign", signer, (transcript, keys["signing_private"]), (evidence,), "sign"),
        KnowledgeDerivation("verify", verifier, (local, transcript, evidence, keys["verification_public"], *advertised_keys), (verified,), "verify_signature"),
        # Events are explicit local successors. Their output tokens are planning
        # markers only: never transferable data, IR values, or proof authority.
        KnowledgeDerivation("running", signer, (evidence, *running_event["arguments"]),
                            (running_event["id"],), "emit_running"),
        KnowledgeDerivation("commit", verifier, (verified, *commit_event["arguments"]),
                            (commit_event["id"],), "emit_commit"),
    ]
    notification_ref = challenge if challenge_owner is not None else transcript
    deliveries = [DeliveryRequirement("notification", verifier, signer, (notification_ref,), ("commit",))] if goal["confirmation_required"] else []
    value_types = {row["id"]: row["type"]["kind"] for row in environment["values"]}
    value_types[local] = "Transcript"
    value_owners = {row["id"]: owner for row in environment["values"]
                    if (owner := row.get("creator") or row["type"].get("signer") or row["type"].get("owner"))}
    for row in environment["keys"]:
        value_types[row["id"]] = "SigningKey" if row["kind"] == "signing_private" else "VerificationKey"
        value_owners[row["id"]] = row["owner"]
    value_owners[verified] = verifier
    for event, kind, owner in ((running_event, "RunningEvent", signer), (commit_event, "CommitEvent", verifier)):
        value_types[event["id"]], value_owners[event["id"]] = kind, owner
    witness = search_knowledge_transfers(
        initial_knowledge=initial, derivations=rules,
        required_knowledge={signer: {running_event["id"]}, verifier: {commit_event["id"]}},
        transferable_values={*goal["agreement_fields"], *additional_signed_fields,
                             *advertised_keys,
                             *([challenge] if challenge_owner is not None else []), transcript, evidence},
        max_messages=goal["max_messages"], max_nodes=max_candidates * 32,
        required_deliveries=deliveries,
        excluded_witness_sha256=excluded_witness_sha256 or (),
        derivation_policy=derivation_policy,
        value_types=value_types, value_owners=value_owners,
        operator_priority=operator_priority,
        search_budget=search_budget,
    )
    audit: dict[str, Any] = {
        "algorithm": "bounded_goal_guided_partial_expansion",
        "search_policy": deepcopy(witness["search_policy"]),
        **({"retrieval_guidance": deepcopy(witness["retrieval_guidance"])} if operator_priority else {}),
        "goal_sha256": canonical_sha256(goal),
        "input_contains_message_topology": False, "input_contains_transcript": False,
        "input_contains_state_or_events": False,
        "transcript_selection": "closure_of_identity_agreement_and_freshness_obligations",
        "knowledge_plan": witness, "knowledge_node_budget": max_candidates * 32,
        "derivation_policy": derivation_policy,
        "event_scheduling": "explicit_local_search_actions_not_implicit_lowering",
        "public_key_mode": public_key_mode,
        "excluded_knowledge_witness_sha256": list(excluded_witness_sha256 or []),
        "freshness_owner_policy": "current_enumerated_role_origin",
        "max_candidates": max_candidates,
        "proof_authority": "none",
    }
    if not witness["found"]:
        status = "timeout" if witness["status"] == "timed_out" else witness["status"]
        code = "signature_goal." + (status if status in STOP_STATUSES else
            "unsatisfiable" if status == "exhausted_finite_space" else "knowledge_search_incomplete")
        return _failure(code, "no positive knowledge witness in the bounded transfer grammar", audit)
    environment["messages"] = [{"id": f"HostTransfer{index:03d}", **row} for index, row in enumerate(witness["messages"], 1)]
    if set(constraints) - {"explore_state_reuse_first", "blocked_candidate_ids", "counterexample_constraints"}:
        return _failure("signature_goal.invalid_constraints", "unsupported goal-search constraint", audit)
    blocked = constraints.get("blocked_candidate_ids", [])
    counterexamples = constraints.get("counterexample_constraints", [])
    if not isinstance(blocked, list) or any(not isinstance(row, str) or not row for row in blocked):
        return _failure("signature_goal.invalid_constraints", "blocked candidate IDs must be nonempty strings", audit)
    if not isinstance(counterexamples, list) or any(not isinstance(row, Mapping) for row in counterexamples):
        return _failure("signature_goal.invalid_constraints", "counterexample constraints must be records", audit)
    policies = ["persistent", "linear"] if constraints.get("explore_state_reuse_first") is True else ["linear"]
    audit["pruned_candidates"] = []
    audit["state_search_attempts"] = []
    for state_policy in policies:
        search_budget.attempt()
        state_plan = search_rule_state_schedule(environment, witness, state_policy=state_policy, max_nodes=max_candidates,
                                              search_budget=search_budget)
        audit["state_search_attempts"].append({
            "state_policy": state_policy, "found": state_plan["found"],
            "expanded_nodes": state_plan["expanded_nodes"],
            "generated_nodes": state_plan["generated_nodes"],
            "status": state_plan.get("status", "found"),
        })
        if state_plan.get("found") is not True:
            status = "timeout" if state_plan.get("status") == "timed_out" else state_plan.get("status")
            if status == "exhausted_finite_space":
                audit["pruned_candidates"].append({"state_policy": state_policy,
                                                   "reason": "search.state_schedule_exhausted",
                                                   "decision_class": "finite_enumeration_failure_not_stable_error_certificate", "semantic_prune": False})
                continue
            code = "signature_goal." + (status if status in STOP_STATUSES else "state_search_incomplete")
            return _failure(code, "state scheduling returned without a candidate", audit)
        candidate_id = canonical_sha256({"knowledge_witness": witness["witness_sha256"], "state_policy": state_policy,
                                         "state_plan_sha256": state_plan["plan_sha256"]})[:16]
        if candidate_id in blocked:
            audit["pruned_candidates"].append({"candidate_id": candidate_id, "reason": "search.blocked_by_counterexample",
                "decision_class": "exact_candidate_exclusion_not_static_error_certificate", "semantic_prune": False})
            continue
        try:
            materialized = _lower_knowledge_witness(environment, witness, state_plan=state_plan)
        except SemanticActionError as exc:
            audit["pruned_candidates"].append({"candidate_id": candidate_id, "reason": exc.code,
                                                  "path": exc.path, "message": exc.message,
                                                  "decision_class": "candidate_rejected_not_stable_error", "semantic_prune": False})
            continue
        final_messages = {row["id"]: row for row in materialized["augmented_requirement_environment"]["messages"]}
        actual = [final_messages[op["message_id"]] for step in materialized["semantic_action_plan"]["steps"]
                  for op in step["operations"] if op["kind"] == "send_message"]
        normalized = [{"sender": row["sender"], "receiver": row["receiver"], "fields": sorted(row["fields"])} for row in actual]
        if normalized != witness["messages"]:
            audit["pruned_candidates"].append({"candidate_id": candidate_id, "reason": "signature_goal.lowering_changed_transfers"})
            continue
        kernel_report = None
        if candidate_kernel_checker is not None:
            kernel_report = candidate_kernel_checker(materialized, candidate_id)
            search_budget.check()
            if kernel_report["disposition"] == "stop":
                audit["certificate_search_check"] = kernel_report
                return _failure("signature_goal.kernel_check_stopped", kernel_report.get("diagnostic", kernel_report.get("stop_reason", "kernel check stopped")), audit)
            if kernel_report["disposition"] == "semantic_prune" and kernel_report["branch_prunable"] is True:
                audit["pruned_candidates"].append({"candidate_id": candidate_id, "reason": "search.checked_stable_error",
                    "decision_class": "checked_stable_error", "semantic_prune": True, "certificate_search_check": kernel_report})
                continue
        result = {
            "schema_version": "sylph-tr.signature-operator-search/1.0", "supported": True,
            **materialized,
            "search": {"algorithm": "goal_guided_partial_knowledge_then_bounded_state_search",
                       "search_policy": deepcopy(witness["search_policy"]),
                       **({"retrieval_guidance": deepcopy(witness["retrieval_guidance"])} if operator_priority else {}),
                       "topology_mode": "synthesized_from_role_knowledge", "lowering_mode": "knowledge_witness_direct",
                       "accepted_candidate_id": candidate_id, "accepted_state_policy": state_policy,
                       "certificate_search_check": kernel_report,
                       "expanded_nodes": witness["expanded_nodes"], "generated_candidates": witness["generated_nodes"] + len(policies),
                       "pruned_candidates": deepcopy(audit["pruned_candidates"]), "max_candidates": max_candidates,
                       "blocked_candidate_ids": list(blocked), "counterexample_constraints": deepcopy(counterexamples),
                       "operator_scheduler": materialized["operator_scheduler"]},
            "diagnostics": [], "authority": "host_generated_candidate_requires_rule_seal_and_tamarin",
            "proof_authority": "none",
        }
        audit["accepted_design"] = {"challenge_owner": challenge_owner, "message_count": len(witness["messages"]),
                                    "transcript_construction": transcript_construction,
                                    "additional_signed_fields": list(additional_signed_fields),
                                    "state_policy": state_policy, "candidate_id": candidate_id}
        audit["frozen_security_goals_sha256"] = canonical_sha256(environment["security_goals"])
        audit["state_plan"] = state_plan
        body = {key: value for key, value in result.items() if key != "composition_sha256"}
        body.update({"signature_goal": goal, "goal_search": audit, "goal_requirement_environment": environment})
        return {**body, "composition_sha256": canonical_sha256(body)}
    return _failure("signature_goal.no_valid_candidate", "all directly lowered candidates were rejected or blocked", audit)
