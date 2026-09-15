"""Method-independent structural Goal review for the finite signature grammar.

This does not prove natural-language fidelity or adversarial trace semantics.
Search witness validity is a separate audit, not an input to this score.
"""

from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.signature_goal_search import validate_signature_goal
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.runtime.workflow.semantic_action_pipeline import REQUIRED_SEMANTIC_FIDELITY_CHECKS
from sylph_tr.runtime.workflow.semantic_action_pipeline import semantic_action_fidelity_binding_for_candidate
from sylph_tr.acceptance.signature_operator_fidelity import _check_frozen_goal_obligations
from sylph_tr.acceptance.signature_operator_fidelity import _operation_inventory
from sylph_tr.acceptance.signature_knowledge_review import reviewed_signature_components
from sylph_tr.acceptance.signature_knowledge_review import reviewed_transcript_tree
from sylph_tr.acceptance.signature_knowledge_review import review_signature_state_carry


def review_signature_goal_candidate(
    *, signature_goal: Mapping[str, Any], requirement_environment: Mapping[str, Any],
    semantic_action_plan: Mapping[str, Any], evaluator: str,
    operator_composition: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not evaluator.strip():
        raise ValueError("evaluator must be nonempty")
    checks = {name: False for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}
    evidence = {"natural_language_reviewed": False, "search_witness_used_for_scoring": False}
    violations = []
    binding = None
    try:
        goal = validate_signature_goal(signature_goal)
        if (goal.get("signing_key_available", True) is not True
                or goal.get("commit_order", "after_verification") != "after_verification"
                or goal.get("anonymity_required", False) or goal.get("unavailable_verifier_fields", [])):
            raise SemanticActionError("fidelity.unsupported_goal", "signature_goal", "negative constraints cannot be certified by this grammar")
        env = validate_requirement_environment(requirement_environment)
        projection = compile_semantic_action_plan(semantic_action_plan, env)
        operations = _operation_inventory(semantic_action_plan)
        operation_steps = [index for index, step in enumerate(semantic_action_plan["steps"])
                           for _ in step["operations"]]
        permitted = {"fresh_value", "send_message", "receive_message", "build_transcript", "bind_identity",
                     "bind_context", "sign_registered", "verify_registered_signature", "compare_bound_field",
                     "derive_public_key", "create_state", "consume_state", "emit_running", "emit_commit", "terminate"}
        if any(op["kind"] not in permitted for op in operations):
            raise SemanticActionError("fidelity.unsupported_operation", "semantic_action_plan", "outside the finite signature review grammar")
        obligations = _check_frozen_goal_obligations(goal, env.normalized, semantic_action_plan)
        components = reviewed_signature_components(goal, env.normalized)
        signer, verifier = goal["signer"], goal["verifier"]
        private = [key for key, row in env.keys.items() if row["kind"] == "signing_private" and row["owner"] == signer]
        public = [key for key, row in env.keys.items() if row["kind"] == "verification_public"
                  and row["owner"] == signer and row["trust_source"] == goal["trusted_key_source"]]
        checks["roles_and_trust_preserved"] = (len(env.keys) == 2 and len(private) == len(public) == 1
            and set(env.roles) == {signer, verifier} and obligations["input_declarations"] and obligations["protocol_identity"])

        sends = [op["message_id"] for op in operations if op["kind"] == "send_message"]
        receives = [op["message_id"] for op in operations if op["kind"] == "receive_message"]
        checks["message_flow_preserved"] = (bool(env.messages)
            and all(sends.count(mid) == receives.count(mid) == 1 for mid in env.messages)
            and obligations["message_budget"] and obligations["prechallenge_receipt"] and obligations["required_notification"])

        signatures = [(i, op) for i, op in enumerate(operations) if op["kind"] == "sign_registered"]
        verifications = [(i, op) for i, op in enumerate(operations) if op["kind"] == "verify_registered_signature"]
        comparisons = [(i, op) for i, op in enumerate(operations) if op["kind"] == "compare_bound_field"]
        auths = env.semantic_relations.get("authentications", {})
        auth = auths.get("HostSignatureVerified", {})
        crypto = len(signatures) == len(verifications) == len(comparisons) == 1 and len(private) == len(public) == 1
        if crypto:
            _, sign = signatures[0]
            vi, verify = verifications[0]
            ci, compare = comparisons[0]
            received = "HostSignatureTranscript"
            local = compare["left_ref"] if compare["left_ref"] != received else compare["right_ref"]
            crypto = (len(auths) == 1 and auth.get("kind") == "signature"
                and auth.get("producer_role") == signer and auth.get("verifier_role") == verifier
                and auth.get("message_ref") == "HostSignatureTranscript" and auth.get("evidence_ref") == "HostSignatureEvidence"
                and sign["role"] == signer and sign["key_ref"] == private[0]
                and sign["message_ref"] == "HostSignatureTranscript" and sign["output_ref"] == "HostSignatureEvidence"
                and verify["role"] == verifier and verify["key_ref"] == public[0]
                and verify["signature_ref"] == "HostSignatureEvidence" and verify["output_ref"] == "HostSignatureVerified"
                # In this single rule Eq(local, received) makes verification on
                # either operand equivalent by equality substitution. Do not
                # infer equality across unrelated rule instances or sessions.
                and local != received and ci < vi and compare["role"] == verifier
                and operation_steps[ci] == operation_steps[vi]
                and {compare["left_ref"], compare["right_ref"]} == {local, received}
                and verify["message_ref"] in {local, received}
                and any(op["role"] == verifier and op["kind"] in {"build_transcript", "bind_identity", "bind_context"}
                        and op.get("output_ref") == local for op in operations[:ci])
                and reviewed_transcript_tree(env.normalized, local) == reviewed_transcript_tree(env.normalized, "HostSignatureTranscript"))
            if crypto:
                evidence["verification_equality"] = {
                    "scope": "same_rule_prior_equality_not_general_trace_refinement",
                    "local_ref": local, "received_ref": received,
                    "verified_message_ref": verify["message_ref"],
                    "step_index": operation_steps[vi],
                }
        checks["cryptographic_bindings_preserved"] = bool(crypto)

        lifecycle = projection["typed_action_ir"]["state_lifecycle"]
        carry = review_signature_state_carry(env.normalized, semantic_action_plan)
        checks["state_lifecycle_preserved"] = (bool(lifecycle) or not goal["injective"]) and carry["passed"] and all(
            row.get("persistent") is False and row.get("initial") is False
            and row.get("create_count") == 1 and row.get("consume_count") == 1
            and row.get("available_at_end") is False for row in lifecycle.values())

        agreement = "HostInjectiveAgreement" if goal["injective"] else "HostNoninjectiveAgreement"
        arguments = ["HostSignerIdentity", "HostVerifierIdentity", *goal["agreement_fields"],
                     *(["HostSignatureChallenge"] if goal["injective"] else [])]
        expected_goals = [
            {"id": "HostExecutable", "kind": "exists_trace", "running_event": None, "commit_event": None, "secret_ref": None},
            {"id": agreement, "kind": "injective_agreement" if goal["injective"] else "noninjective_agreement",
             "running_event": agreement + "Running", "commit_event": agreement + "Commit", "secret_ref": None},
        ]
        running, commit = env.events.get(agreement + "Running", {}), env.events.get(agreement + "Commit", {})
        running_ops = [(i, op) for i, op in enumerate(operations) if op["kind"] == "emit_running"]
        commit_ops = [(i, op) for i, op in enumerate(operations) if op["kind"] == "emit_commit"]
        event_order = len(running_ops) == len(commit_ops) == len(signatures) == len(verifications) == 1
        if event_order:
            ri, ro = running_ops[0]
            ci, co = commit_ops[0]
            event_order = (signatures[0][0] < ri < ci and verifications[0][0] < ci
                and ro["role"] == signer and co["role"] == verifier
                and ro["event_id"] == agreement + "Running" and co["event_id"] == agreement + "Commit")
        checks["security_intent_preserved"] = (list(env.security_goals) == expected_goals
            and projection["typed_action_ir"]["security_goals"] == expected_goals
            and set(env.events) == {agreement + "Running", agreement + "Commit"}
            and running.get("kind") == "running" and running.get("emitter_roles") == [signer]
            and running.get("guard_verified") == [] and running.get("arguments") == arguments
            and commit.get("kind") == "commit" and commit.get("emitter_roles") == [verifier]
            and commit.get("guard_verified") == ["HostSignatureVerified"] and commit.get("arguments") == arguments
            and obligations["freshness_permission"] and event_order)
        provenance = env.provenance or {}
        checks["threat_model_and_abstractions_recorded"] = (
            goal["threat_model"] == {"network": "active", "signing_keys": "uncompromised"}
            and "The adversary controls the public network." in provenance.get("threat_assumptions", [])
            and any("uncompromised signing key" in note for note in provenance.get("modeling_abstractions", [])))
        evidence.update(goal_sha256=canonical_sha256(goal), frozen_goal_obligations=obligations,
                        signed_components=components, state_carry=carry, state_lifecycle=lifecycle)
        violations.extend({"code": "fidelity." + key} for key, passed in checks.items() if not passed)
        if all(checks.values()):
            binding = semantic_action_fidelity_binding_for_candidate(requirement_environment=env.normalized,
                semantic_action_plan=semantic_action_plan, operator_composition=operator_composition)
    except (SemanticActionError, ValueError, KeyError, TypeError) as exc:
        violations.append({"code": "fidelity.candidate_invalid", "message": str(exc)})
    return {"schema_version": "sylph-tr.signature-common-goal-review/1.1", "evaluator": evaluator,
            "passed": not violations and binding is not None, "checks": checks, "evidence": evidence,
            "binding": binding, "violations": violations,
            "original_requirement_sha256": canonical_sha256(signature_goal),
            "review_scope": "method_independent_finite_structural_goal_review_not_natural_language_or_refinement_proof"}
