"""Development interpretations of the already-seen Sigfox public description.

These are not standard-conformance models or blind tasks. They preserve the
two alternative inner fields, add no replay cache, and do not auto-repair.
Security events/goals are explicit analyst instrumentation, not wire messages.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.semantic_action_plan import (
    REQUIREMENT_ENVIRONMENT_VERSION, SEMANTIC_ACTION_PLAN_VERSION,
    compile_semantic_action_plan, validate_requirement_environment,
)
from sylph_tr.generation.protocol_document_contract import DOCUMENT_CONTRACT_VERSION
from sylph_tr.hashing import text_sha256


def sigfox_frozen_payload(branch, source_text):
    env, plan = sigfox_branch_fixture(branch)
    contract = {
        "schema_version": DOCUMENT_CONTRACT_VERSION, "protocol_id": env["protocol_id"], "task_mode": "model_existing",
        "source": {"id": "autosm-sigfox-public-description", "revision": "development-interpretations-1", "sha256": text_sha256(source_text)},
        "obligations": [
            {"id": name, "category": "cryptographic_structure",
             "source_spans": [{"start": 0, "end": len(source_text), "quote": source_text}],
             "target": {"artifact": name, "pointer": ""}, "expected": deepcopy(value)}
            for name, value in (("requirement_environment", env), ("semantic_action_plan", plan))
        ],
        "holes": [], "ambiguities": [], "unsupported_requirements": [],
        "assumptions": [
            {"id": "selected_interpretation", "origin": "modeling", "source_spans": [],
             "description": f"Development branch selects {branch} for the first encrypted field. The original conflicting descriptions are retained as separate branches; this is not an independently approved interpretation."},
            {"id": "symbolic_scope", "origin": "modeling", "source_spans": [],
             "description": "Two fixed identities, initially known corresponding public keys, uncompromised private keys, perfect symbolic primitives, arbitrary concurrent notifications and network replay. No unstated replay cache or identity comparison is added."},
            {"id": "analyst_goals", "origin": "modeling", "source_spans": [],
             "description": "Secrecy, ciphertext-origin noninjective agreement, and ciphertext-delivery injectivity are analyst-selected probes. Events are local instrumentation, not additional wire messages; they do not assert full application authentication or standard conformance."},
        ],
    }
    return {"natural_language": source_text, "requirement_environment": env, "fixed_semantic_action_plan": plan,
            "document_contract": contract, "task_mode": "model_existing", "proof_timeout_seconds": 180,
            "static_timeout_seconds": 60, "rule_seal_timeout_seconds": 60}


def sigfox_branch_fixture(branch):
    if branch not in {"public_key", "identity"}:
        raise ValueError("select an explicit source interpretation")
    identity_type = ({"kind": "VerificationKey", "owner": "A", "key_ref": "ltkA"}
                     if branch == "public_key" else {"kind": "Agent"})
    pair_type = {"kind": "Pair", "items": [identity_type, {"kind": "Nonce"}]}
    cipher_type = {"kind": "Ciphertext", "owner": "B", "key_ref": "pkB", "message_type": pair_type}
    signature_type = {"kind": "Signature", "signer": "A", "key_ref": "ltkA", "message_type": cipher_type}
    value_specs = [
        ("na", {"kind": "Nonce"}, "A", False),
        ("plaintext", pair_type, None, False),
        ("ciphertext", cipher_type, None, False),
        ("signature", signature_type, None, False),
        ("verified", {"kind": "Verified", "message_type": cipher_type}, None, False),
        ("recovered_pair", pair_type, None, False),
        ("recovered_identity", identity_type, None, False),
        ("recovered_na", {"kind": "Nonce"}, None, False),
        ("pkA_value" if branch == "public_key" else "A", identity_type, None, branch == "identity"),
    ]
    env = {
        "schema_version": REQUIREMENT_ENVIRONMENT_VERSION,
        "protocol_id": "SigfoxPublicKeyBranch" if branch == "public_key" else "SigfoxIdentityBranch",
        "roles": [{"id": "A", "initial_values": []}, {"id": "B", "initial_values": []}],
        "values": [{"id": ref, "type": deepcopy(t), "creator": creator, "public": public}
                   for ref, t, creator, public in value_specs],
        "keys": [
            {"id": "ltkA", "kind": "signing_private", "owner": "A", "owners": [], "trust_source": "initial"},
            {"id": "pkA", "kind": "verification_public", "owner": "A", "owners": [], "trust_source": "initial", "paired_with": "ltkA"},
            {"id": "ltkB", "kind": "decryption_private", "owner": "B", "owners": [], "trust_source": "initial"},
            {"id": "pkB", "kind": "encryption_public", "owner": "B", "owners": [], "trust_source": "initial", "paired_with": "ltkB"},
        ],
        "messages": [{"id": "Notification", "sender": "A", "receiver": "B", "fields": ["ciphertext", "signature"]}],
        "states": [],
        "events": [
            {"id": "NotificationRunning", "kind": "running", "arguments": ["ciphertext"], "guard_verified": [], "emitter_roles": ["A"]},
            {"id": "NotificationCommit", "kind": "commit", "arguments": ["ciphertext"], "guard_verified": ["verified"], "emitter_roles": ["B"]},
            {"id": "NotificationSecret", "kind": "secret", "arguments": ["na"], "guard_verified": [], "emitter_roles": ["A"]},
        ],
        "security_goals": [
            {"id": "NotificationSecrecy", "kind": "secrecy", "secret_ref": "na", "running_event": None, "commit_event": None},
            {"id": "NotificationOrigin", "kind": "noninjective_agreement", "secret_ref": None, "running_event": "NotificationRunning", "commit_event": "NotificationCommit"},
            {"id": "NotificationReplayResistance", "kind": "injective_agreement", "secret_ref": None, "running_event": "NotificationRunning", "commit_event": "NotificationCommit"},
        ],
    }
    sender = [{"kind": "fresh_value", "value_ref": "na"}]
    if branch == "public_key":
        sender.append({"kind": "derive_public_key", "key_ref": "ltkA", "output_ref": "pkA_value"})
    sender.extend([
        {"kind": "build_pair", "left_ref": "pkA_value" if branch == "public_key" else "A", "right_ref": "na", "output_ref": "plaintext"},
        {"kind": "encrypt_registered", "key_ref": "pkB", "message_ref": "plaintext", "output_ref": "ciphertext"},
        {"kind": "sign_registered", "key_ref": "ltkA", "message_ref": "ciphertext", "output_ref": "signature"},
        {"kind": "emit_running", "event_id": "NotificationRunning"},
        {"kind": "emit_secret", "event_id": "NotificationSecret"},
        {"kind": "send_message", "message_id": "Notification"},
    ])
    receiver = [
        {"kind": "receive_message", "message_id": "Notification"},
        {"kind": "verify_registered_signature", "key_ref": "pkA", "message_ref": "ciphertext", "signature_ref": "signature", "output_ref": "verified"},
        {"kind": "decrypt_owned", "key_ref": "ltkB", "ciphertext_ref": "ciphertext", "output_ref": "recovered_pair"},
        {"kind": "project_pair", "pair_ref": "recovered_pair", "index": 0, "output_ref": "recovered_identity"},
        {"kind": "project_pair", "pair_ref": "recovered_pair", "index": 1, "output_ref": "recovered_na"},
        {"kind": "emit_commit", "event_id": "NotificationCommit"},
        {"kind": "terminate"},
    ]
    plan = {"schema_version": SEMANTIC_ACTION_PLAN_VERSION, "protocol_id": env["protocol_id"],
            "steps": [{"step_id": "PushNotification", "role": "A", "operations": sender},
                      {"step_id": "AcceptNotification", "role": "B", "operations": receiver}]}
    return dict(validate_requirement_environment(env).normalized), plan


@pytest.mark.parametrize("branch", ["public_key", "identity"])
def test_sigfox_branches_preserve_ciphertext_signature_and_per_notification_freshness(branch):
    env, plan = sigfox_branch_fixture(branch)
    compiled = compile_semantic_action_plan(plan, env)
    sender = compiled["protocol_dsl"]["transitions"][0]
    terms = {b["name"]: b["term"] for b in sender["let_bindings"]}
    assert terms["signature"]["message"]["name"] == "ciphertext"
    assert terms["ciphertext"]["message"]["name"] == "plaintext"
    assert [row["name"] for row in sender["fresh"]] == ["na"]
    assert env["states"] == []  # A replay cache would change the given protocol.
    assert len(env["messages"]) == 1 and env["messages"][0]["fields"] == ["ciphertext", "signature"]
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True
