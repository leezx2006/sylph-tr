"""Closed admission profile for the first complete signed-authentication slice.

Admission restricts the supported language; it is NOT a semantic-fidelity,
security, standards-compliance, or compiler-refinement certificate. The existing
elaborator, Rule Seal, proof queue and strict verdict remain authoritative.
"""
from __future__ import annotations

from copy import deepcopy
from collections import Counter
from typing import Any, Mapping

PROFILE_VERSION = "sylph-tr.translation-profile/1.0"
PROFILE_ID = "signed-authentication-v1"
TRIGGER_PREFIX = "ProfileTriggerReachable_"
_ATOMS = frozenset({"Agent", "SessionId", "Nonce", "Challenge", "Request", "Payload", "Transcript"})
SUPPORTED_OPERATIONS = frozenset({
    "fresh_value", "receive_message", "send_message", "build_transcript",
    "bind_identity", "bind_context", "sign_registered", "verify_registered_signature",
    "create_state", "consume_state", "emit_running", "emit_commit", "terminate",
})


def _fail(code: str, path: str, message: str) -> None:
    # Shared leaf type; do not re-enter the compiler facade on error paths.
    from sylph_tr.domain.semantic_types import SemanticActionError
    raise SemanticActionError(code, path, message)


def validate_translation_profile(raw: Any, environment) -> dict[str, Any]:
    """Validate the entire declared slice, including unused declarations."""
    if environment.normalized.get('threat_model', {}).get('compromises'):
        _fail('profile.threat_model', 'threat_model', 'the bounded uncompromised-key profile cannot include executable reveals')
    fields = {"schema_version", "profile_id", "threat_model", "identity_bindings"}
    if not isinstance(raw, Mapping) or set(raw) != fields:
        _fail("profile.fields", "translation_profile", "a closed, complete profile declaration is required")
    if raw["schema_version"] != PROFILE_VERSION or raw["profile_id"] != PROFILE_ID:
        _fail("profile.version", "translation_profile", "unknown translation profile or version")
    if raw["threat_model"] != {"network": "active", "signing_keys": "uncompromised"}:
        _fail("profile.threat_model", "translation_profile.threat_model", "only the declared active network and uncompromised signing keys are supported")
    env = environment
    if len(env.roles) != 2:
        _fail("profile.roles", "roles", "this slice supports exactly two distinct roles")
    identities = raw["identity_bindings"]
    if (not isinstance(identities, Mapping) or set(identities) != set(env.roles)
        or any(not isinstance(ref, str) for ref in identities.values())
        or len(set(identities.values())) != 2
        or any(ref not in env.values or env.values[ref].kind != "Agent"
               or ref not in env.public_values or env.value_creators[ref] is not None
               for ref in identities.values())):
        _fail("profile.identity", "translation_profile.identity_bindings", "each role needs a distinct declared fixed public Agent value")
    keys = list(env.keys.values())
    private = [key for key in keys if key["kind"] == "signing_private"]
    public = [key for key in keys if key["kind"] == "verification_public"]
    if (len(keys) != 2 or len(private) != 1 or len(public) != 1
        or private[0]["owner"] != public[0]["owner"]
        or any(key["owners"] or key["trust_source"] not in {"initial", "registered"} for key in keys)
        or public[0].get("paired_with", private[0]["id"]) != private[0]["id"]):
        _fail("profile.keys", "keys", "one unambiguous signing key pair with explicit initial/registered trust is required")
    signer = private[0]["owner"]
    verifier = next(role for role in env.roles if role != signer)

    def supported_type(typ) -> bool:
        if typ.kind in _ATOMS:
            return True
        if typ.kind == "Signature":
            return (typ.signer == signer and typ.key_ref in {None, private[0]["id"]}
                    and typ.message_type is not None and typ.message_type.kind == "Transcript")
        return typ.kind == "Verified" and typ.message_type is not None and typ.message_type.kind == "Transcript"

    for ref, typ in env.values.items():
        if not supported_type(typ) or (typ.kind == "Verified" and ref in env.public_values):
            _fail("profile.type", f"values.{ref}", "unsupported type, even if unused by this candidate")
    for role, refs in env.initial_values.items():
        if any(env.values[ref].kind in {"Verified", "Signature", "Transcript", "Nonce", "Challenge"}
               and ref not in env.public_values for ref in refs):
            _fail("profile.initial_values", f"roles.{role}", "initial values cannot manufacture session or verification evidence")
    for ref, state in env.states.items():
        if (state["persistent"] or state["initial"] or state["access_roles"] != [state["owner"]]
            or any(env.values[field].kind == "Verified" for field in state["fields"])):
            _fail("profile.state", f"states.{ref}", "only non-initial, owner-local linear session states without stored Verified capabilities are supported")
    if not env.states:
        _fail("profile.state", "states", "an explicit linear session state is required")
    if not env.messages or any(row["sender"] == row["receiver"] or
                              any(env.values[ref].kind == "Verified" for ref in row["fields"])
                              for row in env.messages.values()):
        _fail("profile.messages", "messages", "explicit messages between the two roles are required")
    goals = list(env.security_goals)
    if (len(goals) != 1 or goals[0]["kind"] != "noninjective_agreement" or goals[0]["secret_ref"] is not None
        or "argument_correspondence" in goals[0] or len(goals[0]["id"]) > 90
        or goals[0]["id"] == "HostDerivedExecutability" or goals[0]["id"].startswith(TRIGGER_PREFIX)):
        _fail("profile.goals", "security_goals", "v1 requires one explicit binary noninjective agreement; it never drops other goals")
    goal = goals[0]
    running, commit = env.events[goal["running_event"]], env.events[goal["commit_event"]]
    arguments = running["arguments"]
    if (len(env.events) != 2 or running["emitter_roles"] != [signer]
        or commit["emitter_roles"] != [verifier]
        or arguments != commit["arguments"]
        or arguments[:2] != [identities[signer], identities[verifier]]
        or not any(env.values[ref].kind in {"Nonce", "Challenge"} for ref in arguments)
        or not any(env.values[ref].kind == "Transcript" for ref in arguments)):
        _fail("profile.events", "events", "running/commit must have explicit signer/verifier emitters and the same ordered identity, freshness and transcript fields")
    relations = env.semantic_relations or {}
    for name, values in relations.items():
        if values and name not in {"transcripts", "authentications"}:
            _fail("profile.relations", f"semantic_relations.{name}", "this relation is outside the signed-authentication slice")
    for output, components in relations.get("transcripts", {}).items():
        if any(env.values[ref].kind == "Verified" for ref in components):
            _fail("profile.local_capability", f"semantic_relations.transcripts.{output}", "Verified is local evidence, not a serializable transcript field")
    if env.provenance and env.provenance["threat_assumptions"]:
        _fail("profile.unstructured_threat", "provenance.threat_assumptions", "free-text threats require review into the explicit profile; they cannot be silently ignored or erased")
    return deepcopy(dict(raw))


def check_bounded_signature_plan(plan: Any, environment) -> None:
    """Check before elaboration; no operation may escape through a fallback."""
    profile = environment.normalized.get("translation_profile")
    if profile is None:
        return
    validate_translation_profile(profile, environment)
    if not isinstance(plan, Mapping) or not isinstance(plan.get("steps"), list):
        _fail("profile.plan", "steps", "expected an explicit semantic action plan")
    coverage: Counter[tuple[str, Any]] = Counter()
    constructed_transcripts: set[str] = set()
    verified_outputs: set[str] = set()
    for i, step in enumerate(plan["steps"]):
        if not isinstance(step, Mapping) or not isinstance(step.get("operations"), list):
            _fail("profile.plan", f"steps[{i}]", "expected a step with explicit operations")
        for j, operation in enumerate(step["operations"]):
            if not isinstance(operation, Mapping) or operation.get("kind") not in SUPPORTED_OPERATIONS:
                _fail("profile.operation", f"steps[{i}].operations[{j}]", "operation is outside signed-authentication-v1")
            kind = operation["kind"]
            output = operation.get("output_ref")
            if isinstance(output, str):
                if kind in {"build_transcript", "bind_identity", "bind_context"}:
                    constructed_transcripts.add(output)
                elif kind == "verify_registered_signature":
                    verified_outputs.add(output)
            if kind == "build_transcript" and (not isinstance(operation.get("components"), list)
                                                or len(operation["components"]) < 2):
                _fail("profile.operation", f"steps[{i}].operations[{j}]", "transcripts require at least two fields, encoded as right-associated binary tuples")
            # Reject at the construction boundary, before any nesting, signing,
            # network export or state storage can hide a local capability.
            if kind == "build_transcript" and any(
                isinstance(ref, str) and ref in environment.values
                and environment.values[ref].kind == "Verified"
                for ref in operation["components"]
            ):
                _fail("profile.local_capability", f"steps[{i}].operations[{j}]", "Verified cannot be embedded in serializable transcripts")
            if kind in {"send_message", "receive_message", "create_state", "consume_state"}:
                ref = operation.get("message_id" if kind.endswith("message") else "state_id")
                if not isinstance(ref, str):
                    _fail("profile.coverage", f"steps[{i}].operations[{j}]", "coverage needs an explicit declared identifier")
                coverage[(kind, ref)] += 1
    for collection, kinds in ((environment.messages, ("send_message", "receive_message")),
                              (environment.states, ("create_state", "consume_state"))):
        for ref in collection:
            if any(coverage[(kind, ref)] != 1 for kind in kinds):
                _fail("profile.coverage", ref, "every declared message/state needs exactly one source send/receive or create/consume; declarations cannot be dropped")
    relations = environment.semantic_relations or {}
    if (set(relations.get("transcripts", {})) - constructed_transcripts
        or set(relations.get("authentications", {})) - verified_outputs):
        _fail("profile.coverage", "semantic_relations", "every declared transcript and authentication relation must be implemented")


def append_trigger_reachability(properties: list[dict[str, Any]]) -> None:
    """Require the actual authentication trigger, not merely some rule, to occur.

    This is a per-goal existential check, not a general non-vacuity theorem.
    The caller invokes it only after profile validation, before freezing goals.
    """
    authentication = [row for row in properties if row["kind"] == "noninjective_agreement"]
    for row in authentication:
        properties.append({"id": TRIGGER_PREFIX + row["id"], "kind": "exists_trace",
                           "events": [deepcopy(row["events"][1])], "compromise_exceptions": []})
