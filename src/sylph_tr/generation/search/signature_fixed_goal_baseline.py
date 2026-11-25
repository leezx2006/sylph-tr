"""An explicitly fixed template baseline from the same public signature Goal.

This is arm B, not a searcher. It must never receive or call a searched graph.
It shares the requirement elaborator, but fixes a verifier-origin challenge,
flat binding closure, linear pending state and registered public-key lookup.
"""

from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.planning.executable_protocol_operator import compose_signed_challenge_vertical_slice
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.generation.search.signature_goal_search import SIGNATURE_GOAL_VERSION
from sylph_tr.generation.search.signature_goal_search import _goal_environment
from sylph_tr.generation.search.signature_goal_search import validate_signature_goal


def compose_signature_goal_fixed_baseline(raw: Mapping[str, Any]) -> dict[str, Any]:
    def reject(reason: str) -> dict[str, Any]:
        return {"supported": False, "decision": "unsupported", "proof_authority": "none",
                "diagnostics": [{"code": "fixed_goal.unsupported", "message": reason}]}

    try:
        goal = validate_signature_goal(raw)
    except (SemanticActionError, TypeError) as exc:
        return reject(str(exc))
    if goal.get('key_initialization') not in ('repeatable', 'at_most_once'):
        return reject('needs_clarification: explicit signing-key registration cardinality is required')
    # These are fixed-template applicability conditions, not impossibility
    # theorems. Do not upgrade noninjective goals or provision a missing key.
    if (goal["schema_version"] != SIGNATURE_GOAL_VERSION
            or goal.get("signing_key_available") is not True
            or goal.get("commit_order") != "after_verification"
            or goal.get("anonymity_required") is not False
            or goal.get("unavailable_verifier_fields")
            or not goal["injective"] or not goal["freshness_allowed"]
            or goal["trusted_key_source"] != "registered"):
        return reject("fixed baseline requires explicit v3, available registered signing key, public identities, obtainable agreed inputs, freshness and post-verification injective authentication")
    rounds = 2 + bool(goal["before_challenge"]) + bool(goal["confirmation_required"])
    if rounds > goal["max_messages"]:
        return reject("fixed template exceeds the frozen message budget")

    # Requirement lowering only: this function neither enumerates graphs nor
    # invokes any search function. Message edges below are the baseline prior.
    original = _goal_environment(goal, challenge_owner=goal["verifier"])
    environment = deepcopy(original)
    signer, verifier = goal["signer"], goal["verifier"]
    challenge = "HostSignatureChallenge"
    messages = []
    if goal["before_challenge"]:
        fields = [row["value_id"] for row in goal["inputs"]
                  if row["source"] == "initial" and row["source_role"] == signer
                  and row["value_id"] in goal["agreement_fields"]]
        messages.append({"id": "FixedPriorRequest", "sender": signer, "receiver": verifier, "fields": fields})
    messages.extend([
        {"id": "FixedChallenge", "sender": verifier, "receiver": signer, "fields": [challenge]},
        {"id": "FixedResponse", "sender": signer, "receiver": verifier,
         "fields": ["HostSignatureTranscript", "HostSignatureEvidence"]},
    ])
    if goal["confirmation_required"]:
        messages.append({"id": "FixedNotification", "sender": verifier, "receiver": signer, "fields": [challenge]})
    environment["messages"] = messages
    result = compose_signed_challenge_vertical_slice(environment)
    if result.get("supported") is not True:
        return {**result, "decision": "unsupported"}
    # Composition is not a compiler certificate. In particular, a prior
    # request may leave overlapping dynamic state/network bindings that this
    # fixed template cannot relate. Preserve the compiler boundary and report
    # the applicability limit before exposing a supposedly supported plan.
    try:
        compile_semantic_action_plan(result["semantic_action_plan"], result["augmented_requirement_environment"])
    except SemanticActionError as exc:
        return reject(f"fixed template does not compile: {exc}")
    body = {key: value for key, value in result.items() if key != "composition_sha256"}
    body.update({
        "signature_goal": deepcopy(goal), "goal_requirement_environment": original,
        "baseline_requirement_environment": environment,
        "baseline": {
            "method": "fixed_vertical_slice_goal_adapter", "public_goal_sha256": canonical_sha256(goal),
            "target_topology_supplied": False, "search_invoked": False,
            "fixed_policy": "verifier_challenge_flat_binding_linear_state_registered_key_optional_request_and_notification",
            "message_count": rounds,
            "fidelity_status": "requires_arm_independent_goal_review_not_template_self_certification",
        },
    })
    return {**body, "composition_sha256": canonical_sha256(body)}
