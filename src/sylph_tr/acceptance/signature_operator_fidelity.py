"""Candidate-bound structural fidelity review for the signature pilot.

This reviewer is deliberately separate from graph synthesis and has no access
to search internals beyond the frozen composition artifact.  Its result still
belongs to the evaluator trust boundary and must be signed by an allowlisted
key before the canonical pipeline accepts it.
"""

from __future__ import annotations

from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment

from sylph_tr.acceptance.semantic_fidelity import REQUIRED_SEMANTIC_FIDELITY_CHECKS
from sylph_tr.verification.candidate_projection import semantic_action_fidelity_binding_for_candidate
from sylph_tr.acceptance.signature_knowledge_review import review_signature_knowledge_witness
from sylph_tr.acceptance.signature_knowledge_review import review_signature_state_carry
from sylph_tr.acceptance.signature_knowledge_review import reviewed_signature_components
from sylph_tr.acceptance.signature_knowledge_review import reviewed_transcript_tree
from sylph_tr.acceptance.signature_state_review import review_signature_state_schedule


SIGNATURE_OPERATOR_FIDELITY_REVIEW_VERSION = (
    "sylph-tr.signature-operator-fidelity-review/1.0"
)

SIGNATURE_GOAL_FIDELITY_REVIEW_VERSION = "sylph-tr.signature-goal-fidelity-review/11.0"


def _check_frozen_goal_obligations(goal, environment, plan):
    """Check actual declarations/actions against input, not synthesis assertions.

    This is a bounded structural check, not a trace-refinement proof. In
    particular, a notification here is a send/receive after verification, not
    authenticated key confirmation or guaranteed delivery on a hostile network.
    """
    signer, verifier = goal["signer"], goal["verifier"]
    values = {row["id"]: row for row in environment["values"]}
    roles = {row["id"]: row for row in environment["roles"]}
    expected_initial = {signer: set(), verifier: set()}
    expected_public = {"HostSignerIdentity", "HostVerifierIdentity"}
    type_names = {"request": "Request", "payload": "Payload", "session_id": "SessionId"}
    inputs_preserved = True
    for row in goal["inputs"]:
        ref = row["value_id"]
        public = row["source"] == "public"
        if public:
            expected_public.add(ref)
        else:
            expected_initial[row["source_role"]].add(ref)
        inputs_preserved &= values.get(ref) == {
            "id": ref, "type": {"kind": type_names[row["kind"]]},
            "creator": row["source_role"], "public": public,
        }
    inputs_preserved &= set(roles) == {signer, verifier}
    inputs_preserved &= all(
        set(roles.get(role, {}).get("initial_values", [])) == refs
        for role, refs in expected_initial.items()
    )
    inputs_preserved &= {ref for ref, row in values.items() if row["public"]} == expected_public
    operations = _operation_inventory(plan)
    messages = _messages_by_id(environment)
    fresh = [i for i, op in enumerate(operations) if op["kind"] == "fresh_value"]
    challenge_fresh = [i for i in fresh if operations[i].get("value_ref") == "HostSignatureChallenge"]
    challenge_value = values.get("HostSignatureChallenge", {})
    challenge_owner = challenge_value.get("creator")
    freshness = goal["freshness_allowed"] or not fresh
    freshness &= (challenge_owner in {signer, verifier} and challenge_value.get("type") == {"kind": "Challenge"}
                  and challenge_value.get("public") is False and len(challenge_fresh) == 1
                  and all(operations[i]["role"] == challenge_owner for i in challenge_fresh))
    if not goal["injective"] and not challenge_value:
        freshness = not fresh
    ordering = len(challenge_fresh) == 1 and all(
        any(
            op["kind"] == "receive_message" and op["role"] == verifier
            and messages[op["message_id"]]["sender"] == signer
            and ref in messages[op["message_id"]]["fields"]
            for op in operations[:challenge_fresh[0]]
        ) for ref in goal["before_challenge"]
    )
    if not goal["before_challenge"]:
        ordering = True
    verified = [i for i, op in enumerate(operations)
                if op["kind"] == "verify_registered_signature" and op["role"] == verifier
                and op.get("output_ref") == "HostSignatureVerified"]
    notified = False
    if len(verified) == 1:
        for i, op in enumerate(operations):
            if i <= verified[0] or op["kind"] != "send_message" or op["role"] != verifier:
                continue
            message = messages[op["message_id"]]
            notification_ref = "HostSignatureChallenge" if challenge_value else "HostSignatureTranscript"
            if message["receiver"] != signer or notification_ref not in message["fields"]:
                continue
            notified |= any(later["kind"] == "receive_message" and later["role"] == signer
                            and later["message_id"] == op["message_id"] for later in operations[i + 1:])
    return {
        "protocol_identity": environment["protocol_id"] == goal["protocol_id"] == plan["protocol_id"],
        "input_declarations": bool(inputs_preserved),
        "freshness_permission": bool(freshness),
        "prechallenge_receipt": bool(ordering),
        "required_notification": not goal["confirmation_required"] or notified,
        "message_budget": sum(op["kind"] == "send_message" for op in operations) <= goal["max_messages"],
    }


def review_signature_goal_fidelity(
    *, signature_goal: Mapping[str, Any], operator_composition: Mapping[str, Any], evaluator: str
) -> dict[str, Any]:
    """Review a frozen structured goal without treating generated topology as input."""
    from sylph_tr.generation.search.signature_goal_search import validate_signature_goal

    checks = {name: False for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}
    evidence: dict[str, Any] = {}
    violations: list[dict[str, Any]] = []
    try:
        goal = validate_signature_goal(signature_goal)
        if canonical_sha256({key: value for key, value in operator_composition.items()
                if key != 'composition_sha256'}) != operator_composition.get('composition_sha256'):
            raise SemanticActionError('fidelity.composition_hash_invalid', 'composition_sha256',
                'composition digest must bind the complete artifact including audit metadata')
        # Independent admission boundary: never trust the generator's refusal
        # or a recomputed composition hash to enforce negative requirements.
        if (goal.get("commit_order", "after_verification") != "after_verification"
                or goal.get("anonymity_required", False)
                or goal.get("unavailable_verifier_fields", [])):
            raise SemanticActionError(
                "fidelity.unsupported_goal", "signature_goal",
                "this explicit-identity, post-verification grammar cannot certify these negative constraints",
            )
        if operator_composition.get("signature_goal") != goal:
            raise SemanticActionError("fidelity.goal_changed", "signature_goal", "composition does not bind the frozen goal")
        augmented = validate_requirement_environment(operator_composition["augmented_requirement_environment"])
        structural = review_signature_operator_fidelity(
            original_requirement_environment=operator_composition["goal_requirement_environment"],
            operator_composition=operator_composition, evaluator=evaluator,
        )
        witness = operator_composition["goal_search"]["knowledge_plan"]
        obligations = _check_frozen_goal_obligations(
            goal, augmented.normalized, operator_composition["semantic_action_plan"]
        )
        witness_review = review_signature_knowledge_witness(
            goal, augmented.normalized, operator_composition["semantic_action_plan"], witness
        )
        state_schedule_review = review_signature_state_schedule(
            goal, augmented.normalized, operator_composition["semantic_action_plan"], witness,
            operator_composition["goal_search"].get("state_plan"),
        )
        state_carry_review = review_signature_state_carry(
            augmented.normalized, operator_composition["semantic_action_plan"]
        )
        signed_components = reviewed_signature_components(goal, augmented.normalized)
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError, SemanticActionError) as exc:
        return {
            "schema_version": SIGNATURE_GOAL_FIDELITY_REVIEW_VERSION,
            "evaluator": evaluator, "passed": False, "checks": checks, "evidence": evidence,
            "violations": [{"code": "fidelity.candidate_invalid", "message": str(exc)}],
            "binding": None, "original_requirement_sha256": canonical_sha256(signature_goal),
            "review_scope": "structured_signature_goal_to_candidate_not_natural_language_review",
        }

    signer, verifier = goal["signer"], goal["verifier"]
    expected_components = ["HostSignerIdentity", "HostVerifierIdentity", *goal["agreement_fields"],
                           *(["HostSignatureChallenge"] if goal["injective"] else [])]
    auths = augmented.semantic_relations.get("authentications", {})
    auth_ok = len(auths) == 1
    if auth_ok:
        verified, auth = next(iter(auths.items()))
        auth_ok = (
            auth["kind"] == "signature" and auth["producer_role"] == signer
            and auth["verifier_role"] == verifier
            and auth["message_ref"] == "HostSignatureTranscript"
            and auth["evidence_ref"] == "HostSignatureEvidence"
            and verified == "HostSignatureVerified"
        )
    key_rows = list(augmented.keys.values())
    key_ok = goal.get("signing_key_available", True) is True and (
        len(key_rows) == 2
        and len([row for row in key_rows if row["kind"] == "signing_private" and row["owner"] == signer]) == 1
        and len([row for row in key_rows if row["kind"] == "verification_public" and row["owner"] == signer
                 and row["trust_source"] == goal["trusted_key_source"]]) == 1
    )
    checks["roles_and_trust_preserved"] = (
        set(augmented.roles) == {signer, verifier} and key_ok
        and obligations["input_declarations"] and obligations["protocol_identity"]
    )

    sends = [
        augmented.messages[op["message_id"]]
        for step in operator_composition["semantic_action_plan"]["steps"]
        for op in step["operations"] if op["kind"] == "send_message"
    ]
    normalized_sends = [{"sender": row["sender"], "receiver": row["receiver"], "fields": sorted(row["fields"])} for row in sends]
    checks["message_flow_preserved"] = (
        witness.get("found") is True and normalized_sends == witness.get("messages")
        and structural["checks"]["message_flow_preserved"]
        and obligations["prechallenge_receipt"] and obligations["required_notification"]
        and obligations["message_budget"]
    )
    transcripts = augmented.semantic_relations.get("transcripts", {})
    checks["cryptographic_bindings_preserved"] = (
        auth_ok and reviewed_transcript_tree(augmented.normalized, "HostSignatureTranscript")
        == reviewed_transcript_tree(augmented.normalized, "HostSignatureLocalReconstruction")
        and structural["checks"]["cryptographic_bindings_preserved"]
    )
    checks["state_lifecycle_preserved"] = (
        operator_composition.get("search", {}).get("accepted_state_policy") == "linear"
        and (structural["checks"]["state_lifecycle_preserved"]
             or (not goal["injective"] and not augmented.states and structural["binding"] is not None))
        and state_carry_review["passed"]
    )
    agreement_id = "HostInjectiveAgreement" if goal["injective"] else "HostNoninjectiveAgreement"
    agreement_kind = "injective_agreement" if goal["injective"] else "noninjective_agreement"
    running = augmented.events.get(agreement_id + "Running", {})
    commit = augmented.events.get(agreement_id + "Commit", {})
    frozen_goals = [
        {"id": "HostExecutable", "kind": "exists_trace", "running_event": None,
         "commit_event": None, "secret_ref": None},
        {"id": agreement_id, "kind": agreement_kind,
         "running_event": agreement_id + "Running", "commit_event": agreement_id + "Commit", "secret_ref": None},
    ]
    checks["security_intent_preserved"] = (
        list(augmented.security_goals) == frozen_goals
        and set(augmented.events) == {agreement_id + "Running", agreement_id + "Commit"}
        and running.get("kind") == "running" and running.get("emitter_roles") == [signer]
        and running.get("guard_verified") == []
        and commit.get("kind") == "commit" and commit.get("emitter_roles") == [verifier]
        and obligations["freshness_permission"]
        and running.get("arguments") == expected_components
        and commit.get("arguments") == expected_components
        and commit.get("guard_verified") == ["HostSignatureVerified"]
        and structural["checks"]["security_intent_preserved"]
    )
    provenance = augmented.provenance or {}
    checks["threat_model_and_abstractions_recorded"] = (
        goal["threat_model"] == {"network": "active", "signing_keys": "uncompromised"}
        and "The adversary controls the public network." in provenance.get("threat_assumptions", [])
        and any("uncompromised signing key" in row for row in provenance.get("modeling_abstractions", []))
        and structural["checks"]["threat_model_and_abstractions_recorded"]
    )
    evidence.update({
        "goal_sha256": canonical_sha256(goal), "expected_transcript_components": expected_components,
        "actual_signed_components": signed_components,
        "knowledge_witness_sha256": witness.get("witness_sha256"),
        "structural_review_sha256": canonical_sha256(structural),
        "natural_language_reviewed": False,
        "signing_key_availability": {
            "available": goal.get("signing_key_available", True),
            "source": "explicit_goal" if "signing_key_available" in goal else "legacy_v1_assumption",
        },
        "frozen_goal_obligations": obligations,
        "knowledge_witness_review": witness_review,
        "state_carry_review": state_carry_review,
        "state_schedule_review": state_schedule_review,
    })
    violations.extend({"code": f"fidelity.{name}"} for name, passed in checks.items() if not passed)
    return {
        "schema_version": SIGNATURE_GOAL_FIDELITY_REVIEW_VERSION, "evaluator": evaluator,
        "passed": all(checks.values()), "checks": checks, "evidence": evidence,
        "violations": violations, "binding": structural["binding"],
        "original_requirement_sha256": canonical_sha256(goal),
        "final_requirement_sha256": canonical_sha256(augmented.normalized),
        "composition_sha256": operator_composition.get("composition_sha256"),
        "review_scope": "structured_signature_goal_to_candidate_not_natural_language_review",
    }


def _messages_by_id(environment: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(row["id"]): dict(row)
        for row in environment.get("messages", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }


def _operation_inventory(plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        {"role": step.get("role"), **dict(operation)}
        for step in plan.get("steps", [])
        if isinstance(step, Mapping)
        for operation in step.get("operations", [])
        if isinstance(operation, Mapping)
    ]


def review_signature_operator_fidelity(
    *,
    original_requirement_environment: Mapping[str, Any],
    operator_composition: Mapping[str, Any],
    evaluator: str,
) -> dict[str, Any]:
    """Check six candidate-bound structural preservation domains."""

    if not evaluator.strip():
        raise ValueError("evaluator must be non-empty")
    checks = {name: False for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}
    evidence: dict[str, Any] = {}
    violations: list[dict[str, Any]] = []
    try:
        original = validate_requirement_environment(
            original_requirement_environment
        )
        augmented = validate_requirement_environment(
            operator_composition["augmented_requirement_environment"]
        )
        plan = operator_composition["semantic_action_plan"]
        projection = compile_semantic_action_plan(plan, augmented)
    except (KeyError, TypeError, SemanticActionError) as exc:
        violations.append(
            {
                "code": "fidelity.candidate_invalid",
                "message": str(exc),
            }
        )
        return {
            "schema_version": SIGNATURE_OPERATOR_FIDELITY_REVIEW_VERSION,
            "evaluator": evaluator,
            "passed": False,
            "checks": checks,
            "evidence": evidence,
            "violations": violations,
            "binding": None,
            "review_scope": (
                "deterministic_structural_review_not_external_expert_review"
            ),
        }

    original_roles = list(original.roles)
    augmented_roles = list(augmented.roles)
    roles_and_trust = (
        original_roles == augmented_roles
        and original.keys == augmented.keys
        and original.public_values == augmented.public_values
        and original.initial_values == augmented.initial_values
    )
    checks["roles_and_trust_preserved"] = roles_and_trust
    evidence["roles_and_trust"] = {
        "original_roles": original_roles,
        "final_roles": augmented_roles,
        "original_keys_sha256": canonical_sha256(original.normalized["keys"]),
        "final_keys_sha256": canonical_sha256(augmented.normalized["keys"]),
    }

    original_messages = _messages_by_id(original.normalized)
    augmented_messages = _messages_by_id(augmented.normalized)
    operations = _operation_inventory(plan)
    sends = [
        str(row["message_id"])
        for row in operations
        if row.get("kind") == "send_message"
    ]
    receives = [
        str(row["message_id"])
        for row in operations
        if row.get("kind") == "receive_message"
    ]
    topology_synthesized = (
        not original_messages
        and operator_composition.get("search", {}).get("topology_mode")
        == "synthesized_from_semantic_obligations"
    )
    endpoints_preserved = (
        set(original_messages) == set(augmented_messages)
        and all(
            original_messages[message_id]["sender"]
            == augmented_messages[message_id]["sender"]
            and original_messages[message_id]["receiver"]
            == augmented_messages[message_id]["receiver"]
            and set(original_messages[message_id]["fields"])
            <= set(augmented_messages[message_id]["fields"])
            for message_id in original_messages
        )
    ) or (
        topology_synthesized
        and bool(augmented_messages)
        and all(
            row["sender"] in augmented.roles
            and row["receiver"] in augmented.roles
            and bool(row["fields"])
            for row in augmented_messages.values()
        )
    )
    flow_closed = bool(augmented_messages) and all(
        sends.count(message_id) == 1 and receives.count(message_id) == 1
        for message_id in augmented_messages
    )
    checks["message_flow_preserved"] = endpoints_preserved and flow_closed
    evidence["message_flow"] = {
        "endpoints_preserved": endpoints_preserved,
        "topology_synthesized": topology_synthesized,
        "every_declared_message_sent_and_received_once": (
            flow_closed if original_messages else None
        ),
        "every_final_message_sent_and_received_once": flow_closed,
        "sent_message_ids": sends,
        "received_message_ids": receives,
    }

    original_relations = original.semantic_relations or {}
    final_relations = augmented.semantic_relations or {}
    transcript_relations_preserved = all(
        final_relations.get("transcripts", {}).get(ref) == components
        for ref, components in original_relations.get("transcripts", {}).items()
    )
    authentication_relations_preserved = (
        original_relations.get("authentications", {})
        == final_relations.get("authentications", {})
    )
    signature_operations = [
        row for row in operations if row.get("kind") == "sign_registered"
    ]
    verification_operations = [
        row
        for row in operations
        if row.get("kind") == "verify_registered_signature"
    ]
    binding_comparisons = [
        row for row in operations if row.get("kind") == "compare_bound_field"
    ]
    crypto_closed = (
        len(signature_operations) == 1
        and len(verification_operations) == 1
        and len(binding_comparisons) == 1
        and verification_operations[0]["message_ref"]
        != binding_comparisons[0]["right_ref"]
    )
    checks["cryptographic_bindings_preserved"] = (
        transcript_relations_preserved
        and authentication_relations_preserved
        and crypto_closed
    )
    evidence["cryptographic_bindings"] = {
        "transcript_relations_preserved": transcript_relations_preserved,
        "authentication_relations_preserved": (
            authentication_relations_preserved
        ),
        "local_reconstruction_compared_before_verification": crypto_closed,
    }

    lifecycle = projection["typed_action_ir"].get("state_lifecycle", {})
    lifecycle_closed = bool(lifecycle) and all(
        row.get("persistent") is False
        and row.get("initial") is False
        and row.get("create_count") == 1
        and row.get("consume_count") == 1
        and row.get("available_at_end") is False
        for row in lifecycle.values()
        if isinstance(row, Mapping)
    )
    checks["state_lifecycle_preserved"] = lifecycle_closed
    evidence["state_lifecycle"] = lifecycle

    security_preserved = (
        original.events == augmented.events
        and original.security_goals == augmented.security_goals
        and projection["typed_action_ir"].get("security_goals")
        == list(augmented.security_goals)
    )
    checks["security_intent_preserved"] = security_preserved
    evidence["security_intent"] = {
        "events_sha256": canonical_sha256(augmented.normalized["events"]),
        "security_goals_sha256": canonical_sha256(
            augmented.normalized["security_goals"]
        ),
    }

    original_abstractions = (
        list(original.provenance.get("modeling_abstractions", []))
        if original.provenance is not None
        else []
    )
    final_abstractions = (
        list(augmented.provenance.get("modeling_abstractions", []))
        if augmented.provenance is not None
        else []
    )
    provenance_preserved = (
        original.provenance is not None
        and augmented.provenance is not None
        and original.provenance.get("threat_assumptions")
        == augmented.provenance.get("threat_assumptions")
        and all(row in final_abstractions for row in original_abstractions)
    )
    checks["threat_model_and_abstractions_recorded"] = provenance_preserved
    evidence["threat_model"] = {
        "original_provenance_sha256": canonical_sha256(original.provenance),
        "final_provenance_sha256": canonical_sha256(augmented.provenance),
        "original_abstractions_preserved": all(
            row in final_abstractions for row in original_abstractions
        ),
        "appended_modeling_abstractions": [
            row for row in final_abstractions if row not in original_abstractions
        ],
    }

    for name, passed in checks.items():
        if not passed:
            violations.append({"code": f"fidelity.{name}"})
    binding = semantic_action_fidelity_binding_for_candidate(
        requirement_environment=augmented.normalized,
        semantic_action_plan=plan,
        operator_composition=operator_composition,
    )
    return {
        "schema_version": SIGNATURE_OPERATOR_FIDELITY_REVIEW_VERSION,
        "evaluator": evaluator,
        "passed": all(checks.values()),
        "checks": checks,
        "evidence": evidence,
        "violations": violations,
        "binding": binding,
        "original_requirement_sha256": canonical_sha256(original.normalized),
        "final_requirement_sha256": canonical_sha256(augmented.normalized),
        "composition_sha256": operator_composition.get("composition_sha256"),
        "review_scope": (
            "deterministic_structural_review_not_external_expert_review"
        ),
    }


__all__ = [
    "SIGNATURE_OPERATOR_FIDELITY_REVIEW_VERSION",
    "review_signature_goal_fidelity",
    "review_signature_operator_fidelity",
]
