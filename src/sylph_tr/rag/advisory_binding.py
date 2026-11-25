"""Read existing atomic contracts; advisory checks never confer execution authority."""
from collections import Counter
from collections.abc import Mapping

from sylph_tr.generation.planning.signature_atomic_contract import (
    typed_atomic_contract, validate_signature_atomic_application,
)
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.hashing import canonical_sha256


def check_advisory_binding(metadata, environment, *, candidate_plan=None, candidate_id=None):
    """Reject known port contradictions; require real host-checked applications.

    ir_operations rows bind operator_id/role_id/operation using the host's
    actual operation fields. Textual preconditions remain unproved obligations.
    No contextual compiler, lifecycle or proof result is inferred here.
    """
    assumptions = metadata["assumptions"]
    contracts = {name: typed_atomic_contract(name) for name in metadata["operator_ids"]}
    pending, receipts, bound_keys = [], [], set()
    selected_keys = [k for k in environment.get("keys", []) if all(
        assumptions.get(a) in (None, "unknown", k.get(b))
        for a, b in (("key_kind", "kind"), ("role_id", "owner"), ("trust_source", "trust_source")))]
    for contract in contracts.values():
        for port, descriptor in contract["ports"].items():
            if descriptor["domain"] == "keys":
                wanted = descriptor["types"].get("kind", [])
                if (assumptions.get("key_kind") not in (None, "unknown") and selected_keys
                        and not any(k.get("kind") in wanted for k in selected_keys)):
                    return {"reason": "host_key_type_conflict", "pending": []}
                if len([k for k in selected_keys if k.get("kind") in wanted]) != 1:
                    pending.append("exact_key_instance_binding")
            if descriptor["domain"] == "states":
                state = next((s for s in environment.get("states", [])
                              if s.get("id") == assumptions.get("state_id")), None)
                for rule in contract["static_constraints"]:
                    if state is not None and rule["port"] == port and rule["predicate"] == "field_is":
                        if rule["field"] in state and state[rule["field"]] is not rule["value"]:
                            return {"reason": "host_state_mode_conflict", "pending": []}
    # Nonempty unsupported requirements must never silently become compatible.
    pending.extend("unverified_metadata:" + key for key in
                   ("preconditions", "negative_conditions", "state_effects", "inputs", "outputs", "abstractions")
                   if metadata.get(key))
    applications = metadata.get("ir_operations")
    if not isinstance(applications, list) or not applications:
        pending.append("target_operator_bindings")
    else:
        covered = set()
        for row in applications:
            if (not isinstance(row, Mapping) or set(row) != {"operator_id", "role_id", "operation"}
                    or not isinstance(row["operator_id"], str) or not isinstance(row["role_id"], str)
                    or row["operator_id"] not in contracts or not isinstance(row["operation"], Mapping)):
                return {"reason": "invalid_target_operator_binding", "pending": []}
            operation, name, role = row["operation"], row["operator_id"], row["role_id"]
            contract = contracts[name]
            # role_id in assumptions is the historical key-owner selector;
            # role_id on this application is its executor. Verification may
            # legitimately execute at Bob using Alice's registered public key.
            # The host port contract alone decides executor ownership/access.
            for port, descriptor in contract["ports"].items():
                if descriptor["domain"] == "keys" and port in operation:
                    if not isinstance(operation[port], str):
                        return {"reason": "invalid_target_operator_binding", "pending": []}
                    if operation[port] not in {k.get("id") for k in selected_keys}:
                        return {"reason": "target_key_binding_conflict", "pending": []}
                if descriptor["domain"] == "states" and assumptions.get("state_id") not in (None, operation.get(port)):
                    return {"reason": "target_state_binding_conflict", "pending": []}
            try:
                receipt = validate_signature_atomic_application(name, operation, role, environment)
            except SemanticActionError as exc:
                # A partial public projection is an unknown environment, not
                # evidence of a valid application. Explicit atomic conflicts fail.
                if exc.code.startswith("atomic."):
                    return {"reason": "host_atomic_binding_conflict", "diagnostic": exc.to_data(), "pending": []}
                pending.append("host_environment_validation:" + exc.code)
            else:
                receipts.append({**receipt, "binding_sha256": canonical_sha256(row)})
                bound_keys.update(operation[port] for port, descriptor in contract["ports"].items()
                                  if descriptor["domain"] == "keys" and port in operation)
                covered.add(name)
        if set(contracts) - covered:
            pending.append("target_operator_bindings")
        elif bound_keys:
            pending = [name for name in pending if name != "exact_key_instance_binding"]
    # Static port checks intentionally do not resolve whole-plan requirements.
    contextual = None
    if candidate_plan is not None:
        contextual = check_contextual_binding(metadata, environment,
            candidate_plan=candidate_plan, candidate_id=candidate_id)
        if contextual.get("reason"):
            return {"reason": contextual["reason"], "pending": [], "contextual_check": contextual}
        pending.extend(contextual["pending"])
    pending.append("contextual_plan_and_dependency_validation")
    return {"pending": list(dict.fromkeys(pending)), "receipts": receipts,
            "bound_key_ids": sorted(bound_keys),
            "environment_sha256": canonical_sha256(environment), "contracts": contracts,
            **({"contextual_check": contextual} if contextual is not None else {})}


def check_contextual_binding(metadata, environment, *, candidate_plan, candidate_id):
    """Recompute public host plan checks; never trust a reference's own receipt.

    Hidden goals are excluded exactly as in the existing advisory dependency
    projection. The complete host acceptance gate remains separate and intact.
    """
    from sylph_tr.generation.planning.semantic_action_context import (
        dependency_context, public_requirement_environment,
    )
    public = public_requirement_environment(environment)
    analysis = {**public, "security_goals": []}
    analysis.pop("translation_profile", None)
    analysis.pop("source_semantics", None)
    context = dependency_context(analysis, plan=candidate_plan, candidate_id=candidate_id)
    result = {"candidate_id": candidate_id, "candidate_sha256": canonical_sha256(candidate_plan),
        "public_requirement_sha256": canonical_sha256(public), "local_check": context["local_check"],
        "pending": ["source_semantic_qualification_and_complete_dependency_binding"],
        "scope": "public host plan scope/lifecycle checks; not full acceptance, compilation or proof",
        "proof_authority": "none", "mechanism_adoption_approved": False}
    if context["local_check"]["status"] != "passed":
        result["pending"].append("host_contextual_check:" + str(context["local_check"].get("code")))
        return result
    applications = metadata.get("ir_operations", [])
    if not isinstance(applications, list) or not applications:
        result["pending"].append("target_operator_bindings")
        return result
    available = Counter((step["role"], canonical_sha256(op))
        for step in candidate_plan["steps"] for op in step["operations"])
    used = Counter()
    for row in applications:
        key = (row["role_id"], canonical_sha256(row["operation"]))
        used[key] += 1
        if used[key] > available[key]:
            result["reason"] = "target_binding_not_in_current_candidate"
            return result
        if available[key] > 1:
            result["pending"].append("operation_occurrence_binding")
    return result
