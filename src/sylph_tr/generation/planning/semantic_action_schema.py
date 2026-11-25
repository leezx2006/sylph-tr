"""Model-facing, role-bound action and local patch schemas.

Implementation extracted from semantic_action_plan; the legacy module reexports
these definitions. No additional protocol semantics or proof authority.
"""
from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping, Sequence

from sylph_tr.domain.semantic_types import IDENTIFIER
from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_PATCH_VERSION
from sylph_tr.domain.semantic_types import SEMANTIC_ACTION_PLAN_VERSION
from sylph_tr.domain.semantic_types import _identifier

from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


def _closed_object(properties: Mapping[str, Any], required: Sequence[str]) -> dict[str, Any]:
    return {"type": "object", "additionalProperties": False, "properties": dict(properties), "required": list(required)}


def _static_operation_domains(operations, env, role=None):
    """Necessary static conditions only; never infer availability from text order.

    Complete elaboration still checks dependent types, equality, scope and
    lifecycle. In particular a declared producer need not precede its consumer
    in the submitted plan if the existing scheduler can reorder it.
    """
    if role is not None and role not in env.roles:
        raise ValueError("unknown role for action schema")
    value_kinds = {
        "fresh_value": {"value_ref": {"SessionId", "Nonce", "Challenge", "DhExponent"}},
        "build_transcript": {"output_ref": {"Transcript"}},
        "bind_identity": {"output_ref": {"Transcript"}, "transcript_ref": {"Transcript"}, "identity_ref": {"Agent"}},
        "bind_context": {"output_ref": {"Transcript"}, "transcript_ref": {"Transcript"}, "context_ref": {"Request", "Payload", "SessionId"}},
        "sign_registered": {"output_ref": {"Signature"}},
        "verify_registered_signature": {"signature_ref": {"Signature"}, "output_ref": {"Verified"}, "public_key_ref": {"VerificationKey"}},
        "derive_public_key": {"output_ref": {"VerificationKey"}},
        "encrypt_registered": {"output_ref": {"Ciphertext"}},
        "decrypt_owned": {"ciphertext_ref": {"Ciphertext"}},
        "compute_mac": {"output_ref": {"Mac"}},
        "verify_mac": {"mac_ref": {"Mac"}, "output_ref": {"Verified"}},
        "encrypt_shared": {"output_ref": {"AeadCiphertext"}},
        "decrypt_shared": {"ciphertext_ref": {"AeadCiphertext"}},
        "verify_shared_ciphertext": {"ciphertext_ref": {"AeadCiphertext"}, "output_ref": {"Verified"}},
        "build_pair": {"output_ref": {"Pair"}},
        "project_pair": {"pair_ref": {"Pair"}},
        "contribute_dh_share": {"exponent_ref": {"DhExponent"}, "output_ref": {"DhShare"}},
        "derive_session_key": {"exponent_ref": {"DhExponent"}, "peer_share_ref": {"DhShare"}, "output_ref": {"SessionKey"}},
        "confirm_session_key": {"key_ref": {"SessionKey"}},
        "hash_value": {"output_ref": {"Hash"}},
    }
    key_kinds = {"sign_registered": "signing_private", "derive_public_key": "signing_private",
                 "verify_registered_signature": "verification_public", "encrypt_registered": "encryption_public",
                 "decrypt_owned": "decryption_private", "compute_mac": "shared", "verify_mac": "shared",
                 "encrypt_shared": "shared", "decrypt_shared": "shared", "verify_shared_ciphertext": "shared"}
    result = []
    for original in operations:
        row = deepcopy(original)
        props = row["properties"]
        kind = props["kind"]["enum"][0]
        for field, kinds in value_kinds.get(kind, {}).items():
            props[field] = {"type": "string", "enum": sorted(ref for ref, typ in env.values.items() if typ.kind in kinds)}
        if kind == "fresh_value":
            props["value_ref"]["enum"] = [ref for ref in props["value_ref"]["enum"]
                if env.value_creators[ref] in env.roles and (role is None or env.value_creators[ref] == role)
                and next(v.get('source') for v in env.normalized['values'] if v['id'] == ref) in {None, 'fresh'}]
        if kind in key_kinds:
            keys = []
            for ref, key in env.keys.items():
                if key["kind"] != key_kinds[kind]:
                    continue
                if key["kind"] in {"verification_public", "encryption_public"} and key["trust_source"] not in {"initial", "registered", "certificate"}:
                    continue
                if role is not None and (key["kind"] in {"signing_private", "decryption_private"} and key["owner"] != role
                    or key["kind"] == "shared" and role not in key["owners"]):
                    continue
                keys.append(ref)
            props["key_ref"] = {"type": "string", "enum": sorted(keys)}
        if role is not None:
            if kind in {"sign_registered", "derive_public_key", "contribute_dh_share"}:
                field = "signer" if kind == "sign_registered" else "owner"
                props["output_ref"]["enum"] = [ref for ref in props["output_ref"]["enum"] if getattr(env.values[ref], field) == role]
            if kind in {"receive_message", "send_message"}:
                field = "receiver" if kind == "receive_message" else "sender"
                props["message_id"]["enum"] = [ref for ref in props["message_id"]["enum"] if env.messages[ref][field] == role]
            if "state_id" in props:
                props["state_id"]["enum"] = [ref for ref in props["state_id"]["enum"] if role in env.states[ref]["access_roles"]]
        if kind == "create_state":
            props["state_id"]["enum"] = [ref for ref in props["state_id"]["enum"] if not env.states[ref]["initial"]]
        if kind in {"emit_running", "emit_commit", "emit_secret"}:
            props["event_id"]["enum"] = [ref for ref in props["event_id"]["enum"]
                if env.events[ref]["kind"] == kind.removeprefix("emit_")
                and (role is None or role in env.events[ref]["emitter_roles"])]
        impossible = False
        for field in list(props):
            if props[field].get("enum") == []:
                if field in row["required"]:
                    impossible = True
                else:
                    del props[field]
        if not impossible:
            result.append(row)
    return result


def semantic_action_plan_contract(environment: RequirementEnvironment | Mapping[str, Any], *, role: str | None = None) -> dict[str, Any]:
    """Return the dynamic model schema; all references are host enumerations."""

    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    value_ref = {"type": "string", "enum": sorted(env.values)}
    key_ref = {"type": "string", "enum": sorted(env.keys)}
    message_ref = {"type": "string", "enum": sorted(env.messages)}
    state_ref = {"type": "string", "enum": sorted(env.states)}
    linear_state_ref = {
        "type": "string",
        "enum": sorted(
            state_id
            for state_id, state in env.states.items()
            if state.get("persistent") is not True
        ),
    }
    persistent_state_ref = {
        "type": "string",
        "enum": sorted(
            state_id
            for state_id, state in env.states.items()
            if state.get("persistent") is True
        ),
    }
    event_ref = {"type": "string", "enum": sorted(env.events)}
    role_ref = {"type": "string", "enum": sorted(env.roles)}

    def op(kind: str, fields: Mapping[str, Any], required: Sequence[str]) -> dict[str, Any]:
        return _closed_object({"kind": {"type": "string", "enum": [kind]}, **fields}, ["kind", *required])

    operations = [
        op("fresh_value", {"value_ref": value_ref}, ["value_ref"]),
        op("receive_message", {"message_id": message_ref}, ["message_id"]),
        op("send_message", {"message_id": message_ref}, ["message_id"]),
        op("create_state", {"state_id": state_ref}, ["state_id"]),
        *(
            [op("consume_state", {"state_id": linear_state_ref}, ["state_id"])]
            if linear_state_ref["enum"]
            else []
        ),
        *(
            [
                op(
                    "read_persistent_state",
                    {"state_id": persistent_state_ref},
                    ["state_id"],
                )
            ]
            if persistent_state_ref["enum"]
            else []
        ),
        op("build_transcript", {"output_ref": value_ref, "components": {"type": "array", "items": value_ref, "minItems": 1, "uniqueItems": True}}, ["output_ref", "components"]),
        op("bind_identity", {"output_ref": value_ref, "transcript_ref": value_ref, "identity_ref": value_ref}, ["output_ref", "transcript_ref", "identity_ref"]),
        op("bind_context", {"output_ref": value_ref, "transcript_ref": value_ref, "context_ref": value_ref}, ["output_ref", "transcript_ref", "context_ref"]),
        op("sign_registered", {"key_ref": key_ref, "message_ref": value_ref, "output_ref": value_ref}, ["key_ref", "message_ref", "output_ref"]),
        op("encrypt_registered", {"key_ref": key_ref, "message_ref": value_ref, "output_ref": value_ref}, ["key_ref", "message_ref", "output_ref"]),
        op("decrypt_owned", {"key_ref": key_ref, "ciphertext_ref": value_ref, "output_ref": value_ref}, ["key_ref", "ciphertext_ref", "output_ref"]),
        op("build_pair", {"left_ref": value_ref, "right_ref": value_ref, "output_ref": value_ref}, ["left_ref", "right_ref", "output_ref"]),
        op("project_pair", {"pair_ref": value_ref, "index": {"type": "integer", "enum": [0, 1]}, "output_ref": value_ref}, ["pair_ref", "index", "output_ref"]),
        op("derive_public_key", {"key_ref": key_ref, "output_ref": value_ref}, ["key_ref", "output_ref"]),
        op("verify_registered_signature", {"key_ref": key_ref, "message_ref": value_ref, "signature_ref": value_ref, "output_ref": value_ref, "public_key_ref": value_ref}, ["key_ref", "message_ref", "signature_ref", "output_ref"]),
        op("compute_mac", {"key_ref": key_ref, "message_ref": value_ref, "output_ref": value_ref}, ["key_ref", "message_ref", "output_ref"]),
        op("verify_mac", {"key_ref": key_ref, "message_ref": value_ref, "mac_ref": value_ref, "output_ref": value_ref}, ["key_ref", "message_ref", "mac_ref", "output_ref"]),
        op("encrypt_shared", {"key_ref": key_ref, "message_ref": value_ref, "output_ref": value_ref}, ["key_ref", "message_ref", "output_ref"]),
        op("decrypt_shared", {"key_ref": key_ref, "ciphertext_ref": value_ref, "output_ref": value_ref}, ["key_ref", "ciphertext_ref", "output_ref"]),
        op("verify_shared_ciphertext", {"key_ref": key_ref, "message_ref": value_ref, "ciphertext_ref": value_ref, "output_ref": value_ref}, ["key_ref", "message_ref", "ciphertext_ref", "output_ref"]),
        op("contribute_dh_share", {"exponent_ref": value_ref, "output_ref": value_ref}, ["exponent_ref", "output_ref"]),
        op("derive_session_key", {"exponent_ref": value_ref, "peer_share_ref": value_ref, "output_ref": value_ref}, ["exponent_ref", "peer_share_ref", "output_ref"]),
        op("hash_value", {"input_ref": value_ref, "output_ref": value_ref}, ["input_ref", "output_ref"]),
        op("confirm_session_key", {"key_ref": value_ref}, ["key_ref"]),
        op("compare_bound_field", {"left_ref": value_ref, "right_ref": value_ref}, ["left_ref", "right_ref"]),
        op("emit_running", {"event_id": event_ref}, ["event_id"]),
        op("emit_commit", {"event_id": event_ref}, ["event_id"]),
        op("emit_secret", {"event_id": event_ref}, ["event_id"]),
        op("terminate", {}, []),
    ]
    if "translation_profile" in env.normalized:
        from sylph_tr.domain.signature_profile import SUPPORTED_OPERATIONS
        operations = [row for row in operations if row["properties"]["kind"]["enum"][0] in SUPPORTED_OPERATIONS]
        for row in operations:
            if row["properties"]["kind"]["enum"] == ["build_transcript"]:
                row["properties"]["components"]["minItems"] = 2
                row["properties"]["components"]["items"] = {
                    "type": "string", "enum": sorted(ref for ref, typ in env.values.items() if typ.kind != "Verified"),
                }
    operations = _static_operation_domains(operations, env, role)
    step_shape = _closed_object(
        {"step_id": {"type": "string", "pattern": IDENTIFIER.pattern},
         "role": {"type": "string", "enum": [role]} if role is not None else role_ref,
         "operations": {"type": "array", "minItems": 1, "items": {"oneOf": operations}}},
        ["step_id", "role", "operations"])
    if role is None:
        # Complete closed branches encode the same necessary capabilities
        # without if/then (unsupported by the structured-output transport).
        # The role constants make branches mutually exclusive.  Keep the
        # common operation domain above for unknown-role patch contracts;
        # every branch repeats all step constraints so local validators that
        # select an anyOf branch do not lose required/closed-object checks.
        # This constrains capabilities, never the submitted execution order.
        step_shape["anyOf"] = [
            _closed_object(
                {
                    "step_id": {"type": "string", "pattern": IDENTIFIER.pattern},
                    "role": {"type": "string", "const": executing_role},
                    "operations": {
                        "type": "array",
                        "minItems": 1,
                        "items": {"oneOf": _static_operation_domains(operations, env, executing_role)},
                    },
                },
                ["step_id", "role", "operations"],
            )
            for executing_role in sorted(env.roles)
        ]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "x-sylph-tr-structured-output": "required",
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "schema_version": {"type": "string", "enum": [SEMANTIC_ACTION_PLAN_VERSION]},
            "protocol_id": {"type": "string", "enum": [env.protocol_id]},
            "steps": {
                "type": "array",
                "minItems": 1,
                "items": step_shape,
            },
        },
        "required": ["schema_version", "protocol_id", "steps"],
    }


def semantic_action_plan_patch_contract(
    environment: RequirementEnvironment | Mapping[str, Any],
    *,
    failed_step_id: str,
    role: str | None = None,
) -> dict[str, Any]:
    """Return a closed schema that can replace only one step's operations."""

    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    step_id = _identifier(failed_step_id, path="failed_step_id")
    plan_contract = semantic_action_plan_contract(env, role=role)
    operation_schema = plan_contract["properties"]["steps"]["items"]["properties"]["operations"]["items"]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "x-sylph-tr-structured-output": "required",
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "schema_version": {"type": "string", "enum": [SEMANTIC_ACTION_PLAN_PATCH_VERSION]},
            "protocol_id": {"type": "string", "enum": [env.protocol_id]},
            "step_id": {"type": "string", "enum": [step_id]},
            "operations": {
                "type": "array",
                "minItems": 1,
                "items": operation_schema,
            },
        },
        "required": ["schema_version", "protocol_id", "step_id", "operations"],
    }
