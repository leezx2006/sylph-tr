"""Closed requirement semantics with deterministic environment elaboration.

The model may name protocol concepts and select relations between them, but it
cannot supply semantic type objects, key objects, event guards, Property ASTs,
Tamarin syntax, state argument vectors, or proof claims.  Those objects are
derived here by a deterministic host elaborator.
"""

from __future__ import annotations

from copy import deepcopy
import json
import re
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.threat_model import threat_model_contract, elaborate_threat_model

from sylph_tr.domain.semantic_types import IDENTIFIER
from sylph_tr.domain.semantic_types import REQUIREMENT_ENVIRONMENT_VERSION
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


REQUIREMENT_SEMANTIC_PLAN_VERSION = "sylph-tr.requirement-semantic-plan/3.0"
PREVIOUS_REQUIREMENT_SEMANTIC_PLAN_VERSION = "sylph-tr.requirement-semantic-plan/2.0"
LEGACY_REQUIREMENT_SEMANTIC_PLAN_VERSION = "sylph-tr.requirement-semantic-plan/1.0"
REQUIREMENT_ELABORATION_VERSION = "sylph-tr.requirement-elaboration/1.0"
REQUIREMENT_PROVENANCE_VERSION = "sylph-tr.requirement-provenance/1.0"

BASE_VALUE_KINDS = frozenset(
    {"agent", "session_id", "nonce", "challenge", "request", "payload"}
)
BASE_TYPE_NAMES = {
    "agent": "Agent",
    "session_id": "SessionId",
    "nonce": "Nonce",
    "challenge": "Challenge",
    "request": "Request",
    "payload": "Payload",
}
BASE_SOURCES = frozenset({"public", "fresh", "initial", "received"})
AUTHENTICATION_KINDS = frozenset({"signature", "mac", "aead"})
TRUSTED_VERIFICATION_SOURCES = frozenset({"registered", "certificate", "initial", "derived"})
SECURITY_INTENT_KINDS = frozenset(
    {"exists_trace", "secrecy", "injective_agreement", "noninjective_agreement", "session_key_consistency"}
)


def _closed_object(properties: Mapping[str, Any], required: Sequence[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": dict(properties),
        "required": list(required),
    }


def requirement_semantic_plan_contract(protocol_id: str) -> dict[str, Any]:
    """Return the model-facing closed schema for public requirement semantics."""

    if not isinstance(protocol_id, str) or IDENTIFIER.fullmatch(protocol_id) is None:
        raise SemanticActionError("requirement_plan.protocol_id", "protocol_id", "expected an ASCII identifier")
    identifier = {"type": "string", "pattern": IDENTIFIER.pattern}
    nullable_identifier = {"oneOf": [identifier, {"type": "null"}]}
    identifier_array = {
        "type": "array",
        "items": identifier,
        "uniqueItems": True,
    }
    role = _closed_object({"role_id": identifier}, ["role_id"])
    base_value = _closed_object(
        {
            "value_id": identifier,
            "kind": {"type": "string", "enum": sorted(BASE_VALUE_KINDS)},
            "source": {
                "type": "string",
                "enum": sorted(BASE_SOURCES),
                "description": (
                    "public means globally known and requires source_role=null; initial means an "
                    "exogenous role input; fresh is restricted to session_id, nonce, or challenge; received names an untrusted receiver-local variable and confers no initial knowledge or literal match"
                ),
            },
            "source_role": {
                **nullable_identifier,
                "description": (
                    "null exactly when source=public; otherwise the declared role that initially "
                    "owns or freshly creates this exogenous value"
                ),
            },
        },
        ["value_id", "kind", "source", "source_role"],
    )
    base_value["description"] = (
        "Exogenous atomic inputs only. Never list transcript IDs, authentication evidence or "
        "verified outputs, DH shares/session keys, or hash outputs here; the host creates those "
        "deterministically from the relation that declares them."
    )
    transcript = _closed_object(
        {"transcript_id": identifier, "components": {**identifier_array, "minItems": 2}},
        ["transcript_id", "components"],
    )
    authentication = _closed_object(
        {
            "authentication_id": identifier,
            "kind": {"type": "string", "enum": sorted(AUTHENTICATION_KINDS)},
            "producer_role": identifier,
            "verifier_role": identifier,
            "message_ref": {**identifier, "description": "Data value or transcript ID being authenticated, NOT a network message_id. For example SignedPayload, not BobToAlice. Preserve the source-specified signed fields."},
            "evidence_ref": identifier,
            "verified_ref": identifier,
            "verification_trust_source": {
                "type": "string",
                "enum": sorted(TRUSTED_VERIFICATION_SOURCES),
            },
        },
        [
            "authentication_id", "kind", "producer_role", "verifier_role",
            "message_ref", "evidence_ref", "verified_ref", "verification_trust_source",
        ],
    )
    authentication["properties"]["evidence_ref"] = {
        **identifier,
        "description": "Fresh host-derived signature, MAC or authenticated ciphertext output ID; do not repeat it in base_values.",
    }
    authentication["properties"]["verified_ref"] = {
        **identifier,
        "description": "Host-derived verification witness ID; do not repeat it in base_values.",
    }
    authentication["properties"]["key_pair_id"] = {
        **identifier,
        "description": "Signature key declaration identity: equal IDs share a declaration, and different IDs select distinct declarations. Actual fixed-instance reuse requires at_most_once registration; repeatable creates fresh instances and permits per-rule selection. Required when one role signs more than once; never invent a split, alias or uniqueness policy.",
    }
    key_initialization = {"type": "string", "enum": ["repeatable", "at_most_once"],
        "description": "Explicit asymmetric key-pair registration policy from the requirements. Missing or null is unknown in a partial review and cannot enter executable elaboration. at_most_once is an experimental trace restriction, not existence, rotation, or a security conclusion; never add it merely to eliminate an attack."}
    authentication["properties"]["key_initialization"] = key_initialization
    signature_authentication = deepcopy(authentication)
    signature_authentication["properties"]["kind"] = {"const": "signature"}
    # Preserve the explicitly typed source vocabulary for review/transport.
    # Executable elaboration below rejects unsupported kind/trust pairs rather
    # than dropping the source assumption or misclassifying it as extraction.
    signature_authentication["required"].append("key_initialization")
    mac_authentication = deepcopy(authentication)
    mac_authentication["properties"]["kind"] = {"const": "mac"}
    del mac_authentication["properties"]["key_initialization"]
    aead_authentication = deepcopy(mac_authentication)
    aead_authentication["properties"]["kind"] = {"const": "aead"}
    aead_authentication["properties"].pop("key_pair_id", None)
    aead_authentication["properties"]["decrypted_ref"] = {
        **identifier, "description": "Explicit receiver-local recovered plaintext ID. It may reuse message_ref; the host never infers identity with the sender's plaintext from a type or decryption alone."}
    aead_authentication["required"].append("decrypted_ref")
    authentication = {"anyOf": [signature_authentication, mac_authentication, aead_authentication]}
    dh_exchange = _closed_object(
        {
            "exchange_id": identifier,
            "role_a": identifier,
            "role_b": identifier,
            "exponent_a_ref": identifier,
            "exponent_b_ref": identifier,
            "share_a_ref": identifier,
            "share_b_ref": identifier,
            "session_key_ref": identifier,
        },
        [
            "exchange_id", "role_a", "role_b", "exponent_a_ref", "exponent_b_ref",
            "share_a_ref", "share_b_ref", "session_key_ref",
        ],
    )
    for field in ("share_a_ref", "share_b_ref", "session_key_ref"):
        dh_exchange["properties"][field] = {
            **identifier,
            "description": "Host-derived DH output ID; do not repeat it in base_values.",
        }
    for field in ("exponent_a_ref", "exponent_b_ref"):
        dh_exchange["properties"][field] = {
            **identifier,
            "description": (
                "Host-derived fresh DH exponent ID owned by the corresponding role; do not "
                "repeat it in base_values."
            ),
        }
    hash_binding = _closed_object(
        {"binding_id": identifier, "input_ref": identifier, "output_ref": identifier},
        ["binding_id", "input_ref", "output_ref"],
    )
    hash_binding["properties"]["output_ref"] = {
        **identifier,
        "description": (
            "New host-derived hash output ID; it must not already occur in base_values or as "
            "another relation output."
        ),
    }
    encryption = _closed_object(
        {
            **{field: identifier for field in ("encryption_id", "key_pair_id", "producer_role", "recipient_role", "message_ref", "ciphertext_ref", "decrypted_ref")},
            "encryption_trust_source": {"type": "string", "enum": ["registered","certificate","initial"]},
        },
        ["encryption_id", "key_pair_id", "producer_role", "recipient_role", "message_ref", "ciphertext_ref", "decrypted_ref", "encryption_trust_source"],
    )
    encryption["description"] = (
        "Experimental asymmetric encryption relation. The host derives a distinct encryption/decryption key pair, "
        "a Ciphertext type bound to that pair, and a recovered local value. It does not confer authentication. "
        "decrypted_ref may reuse message_ref or declare a new local alias. No implicit signing-key reuse."
    )
    encryption["properties"]["key_initialization"] = key_initialization
    encryption["required"].append("key_initialization")
    message = _closed_object(
        {
            "message_id": identifier,
            "sender": identifier,
            "receiver": identifier,
            "fields": {**identifier_array, "minItems": 1},
        },
        ["message_id", "sender", "receiver", "fields"],
    )
    state = _closed_object(
        {
            "state_id": identifier,
            "owner": identifier,
            "access_roles": {**identifier_array, "description": "Exact operation permissions; ownership grants no implicit access. An empty list grants nobody access."},
            "lifecycle": {"type": "string", "enum": ["linear", "persistent"]},
            "initial": {"type": "boolean"},
            "fields": {**identifier_array, "minItems": 1},
        },
        ["state_id", "owner", "access_roles", "lifecycle", "initial", "fields"],
    )
    exists_intent = _closed_object(
        {
            "goal_id": identifier,
            "kind": {"type": "string", "enum": ["exists_trace"]},
        },
        ["goal_id", "kind"],
    )
    secrecy_intent = _closed_object(
        {
            "goal_id": identifier,
            "kind": {"type": "string", "enum": ["secrecy"]},
            "secret_ref": identifier,
        },
        ["goal_id", "kind", "secret_ref"],
    )
    agreement_intent = _closed_object(
        {
            "goal_id": identifier,
            "kind": {
                "type": "string",
                "enum": ["injective_agreement", "noninjective_agreement", "session_key_consistency"],
            },
            "agreement_fields": {**identifier_array, "minItems": 1},
            "received_agreement_fields": {**identifier_array, "minItems": 1,
                "description": "Optional receiver-local observations, in one-to-one order with agreement_fields. Only authentication agreement; this states what to prove, not an assumed equality or automatic authentication claim."},
            "verified_ref": identifier,
        },
        [
            "goal_id", "kind", "agreement_fields", "verified_ref",
        ],
    )
    intent = {"anyOf": [exists_intent, secrecy_intent, agreement_intent]}
    string_array = {"type": "array", "items": {"type": "string", "minLength": 1}}
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "x-sylph-tr-structured-output": "required",
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "schema_version": {"type": "string", "enum": [REQUIREMENT_SEMANTIC_PLAN_VERSION]},
            "protocol_id": {"type": "string", "enum": [protocol_id]},
            "roles": {"type": "array", "minItems": 2, "items": role},
            "base_values": {
                "type": "array",
                "items": base_value,
                "description": "Only exogenous public, initial, or allowed fresh atomic inputs.",
            },
            "transcripts": {"type": "array", "items": transcript},
            "pairs": {"type": "array", "items": _closed_object({"output_ref": identifier, "left_ref": identifier, "right_ref": identifier}, ["output_ref", "left_ref", "right_ref"])},
            "pair_projections": {"type": "array", "items": _closed_object({"output_ref": identifier, "pair_ref": identifier, "index": {"type": "integer", "enum": [0, 1]}}, ["output_ref", "pair_ref", "index"])},
            "authentications": {"type": "array", "items": authentication},
            "dh_exchanges": {"type": "array", "items": dh_exchange},
            "hash_bindings": {"type": "array", "items": hash_binding},
            "encryptions": {"type": "array", "items": encryption},
            "messages": {"type": "array", "minItems": 1, "items": message},
            "states": {"type": "array", "items": state},
            "security_intents": {"type": "array", "minItems": 1, "items": intent},
            "threat_assumptions": string_array,
            "modeling_abstractions": string_array,
            "threat_model": threat_model_contract(),
        },
        "required": [
            "schema_version", "protocol_id", "roles", "base_values", "transcripts",
            "authentications", "dh_exchanges", "hash_bindings", "messages", "states",
            "security_intents", "threat_assumptions", "modeling_abstractions",
        ],
    }
    from sylph_tr.requirements.source_semantics import extend_plan_schema
    schema = extend_plan_schema(schema)
    from sylph_tr.requirements.shared_associations import association_schema
    schema['properties']['shared_associations'] = association_schema()
    schema['properties']['states']['items']['properties']['initialization_scope']['enum'].append('association')
    schema['properties']['public_key_values'] = {'type': 'array', 'items': _closed_object(
        {'key_pair_id': identifier, 'output_ref': identifier}, ['key_pair_id', 'output_ref']),
        'description': 'Explicit public counterparts of declared signing key pairs. Outputs are derived, not globally trusted inputs. derive_public_key requires the private-key owner; a received output still needs the declared verification trust and checks.'}
    return schema


def _object(raw: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise SemanticActionError("requirement_plan.object", path, "expected an object")
    return raw


def _array(raw: Any, path: str) -> list[Any]:
    if not isinstance(raw, list):
        raise SemanticActionError("requirement_plan.array", path, "expected an array")
    return raw


def _identifier(raw: Any, path: str) -> str:
    if not isinstance(raw, str) or IDENTIFIER.fullmatch(raw) is None:
        raise SemanticActionError("requirement_plan.identifier", path, "expected an ASCII identifier")
    return raw


def _exact(raw: Mapping[str, Any], expected: set[str], path: str) -> None:
    actual = set(raw)
    if actual != expected:
        raise SemanticActionError(
            "requirement_plan.fields",
            path,
            f"expected {sorted(expected)}, got {sorted(actual)}",
        )


def elaborate_requirement_semantic_plan(
    raw: Any,
    *,
    source_text: str,
) -> dict[str, Any]:
    """Validate semantic choices and deterministically build a host environment."""

    plan = _object(raw, "requirement_semantic_plan")
    top_fields = {
        "schema_version", "protocol_id", "roles", "base_values", "transcripts",
        "authentications", "dh_exchanges", "hash_bindings", "messages", "states",
        "security_intents", "threat_assumptions", "modeling_abstractions",
    }
    current = plan.get('schema_version') in {REQUIREMENT_SEMANTIC_PLAN_VERSION,PREVIOUS_REQUIREMENT_SEMANTIC_PLAN_VERSION}
    if 'public_key_values' in plan:
        if plan.get('schema_version') != REQUIREMENT_SEMANTIC_PLAN_VERSION:
            raise SemanticActionError('requirement_plan.public_key_version', 'public_key_values', 'explicit public-key values require the current v3 source contract')
        top_fields.add('public_key_values')
    if current:
        if not {'shared_keys', 'behavior_constraints'} <= set(plan):
            raise SemanticActionError('requirement_plan.source_semantics_unknown', 'requirement_semantic_plan', 'current plans require explicit shared-key declarations and behavior constraints; re-review legacy input')
        top_fields |= {'shared_keys', 'behavior_constraints'}
        if plan['schema_version'] == REQUIREMENT_SEMANTIC_PLAN_VERSION:
            if 'atomic_groups' not in plan:
                raise SemanticActionError('requirement_plan.atomic_scope_unknown','atomic_groups','source atomic boundaries require review')
            top_fields.add('atomic_groups')
            if 'shared_associations' in plan:
                top_fields.add('shared_associations')
    _exact(plan, top_fields | ({"encryptions", "pairs", "pair_projections", "threat_model"} & set(plan)), "requirement_semantic_plan")
    if plan.get("schema_version") not in {REQUIREMENT_SEMANTIC_PLAN_VERSION, PREVIOUS_REQUIREMENT_SEMANTIC_PLAN_VERSION, LEGACY_REQUIREMENT_SEMANTIC_PLAN_VERSION}:
        raise SemanticActionError("requirement_plan.version", "schema_version", "unsupported version")
    protocol_id = _identifier(plan.get("protocol_id"), "protocol_id")
    if not isinstance(source_text, str) or not source_text.strip():
        raise SemanticActionError("requirement_plan.source", "source_text", "source text is required")

    role_ids: list[str] = []
    for index, raw_role in enumerate(_array(plan.get("roles"), "roles")):
        row = _object(raw_role, f"roles[{index}]")
        _exact(row, {"role_id"}, f"roles[{index}]")
        role = _identifier(row.get("role_id"), f"roles[{index}].role_id")
        if role in role_ids:
            raise SemanticActionError("requirement_plan.duplicate_role", f"roles[{index}]", role)
        role_ids.append(role)
    if len(role_ids) < 2:
        raise SemanticActionError("requirement_plan.roles", "roles", "at least two roles are required")
    role_set = set(role_ids)

    association_component = {'associations': []}
    if 'shared_associations' in plan:
        from sylph_tr.requirements.shared_associations import validate_shared_associations
        association_component = validate_shared_associations(plan)

    values: list[dict[str, Any]] = []
    value_types: dict[str, dict[str, Any]] = {}
    value_creators: dict[str, str | None] = {}
    initial_values: dict[str, list[str]] = {role: [] for role in role_ids}

    def add_value(value_id: str, semantic_type: Mapping[str, Any], creator: str | None, public: bool, path: str, *, source=None) -> None:
        if value_id in value_types:
            raise SemanticActionError("requirement_plan.duplicate_value", path, value_id)
        value_types[value_id] = deepcopy(dict(semantic_type))
        value_creators[value_id] = creator
        values.append({
            "id": value_id,
            "type": deepcopy(dict(semantic_type)),
            "creator": creator,
            "public": public,
            **({'source': source if source is not None else 'derived'} if current else {}),
        })

    from sylph_tr.requirements.association_instances import association_values, association_key
    for item in association_component['associations']:
        for value in association_values(item['declaration']):
            add_value(value['id'], value['type'], None, False, 'shared_associations', source='association')
            values[-1]['association_id'] = value['association_id']

    base_fields = {"value_id", "kind", "source", "source_role"}
    for index, raw_value in enumerate(_array(plan.get("base_values"), "base_values")):
        path = f"base_values[{index}]"
        row = _object(raw_value, path)
        _exact(row, base_fields | ({'initialization'} & set(row)), path)
        value_id = _identifier(row.get("value_id"), f"{path}.value_id")
        kind = str(row.get("kind"))
        source = str(row.get("source"))
        if kind not in BASE_VALUE_KINDS or source not in BASE_SOURCES:
            raise SemanticActionError("requirement_plan.base_value", path, "unsupported base kind or source")
        source_role = row.get("source_role")
        if (plan['schema_version'] == REQUIREMENT_SEMANTIC_PLAN_VERSION and source == 'initial'
                and 'initialization' not in row):
            raise SemanticActionError('requirement_plan.value_initialization_unknown',path,
                'initial values require explicit provisioning policy, instance scope and holders')
        if source == "public":
            if source_role is not None:
                raise SemanticActionError("requirement_plan.public_owner", path, "public values have no source_role")
            creator = None
            public = True
        else:
            source_role = _identifier(source_role, f"{path}.source_role")
            if source_role not in role_set:
                raise SemanticActionError("requirement_plan.unknown_role", f"{path}.source_role", source_role)
            creator = source_role
            public = False
            if source == "fresh" and kind not in {"session_id", "nonce", "challenge"}:
                raise SemanticActionError("requirement_plan.invalid_fresh_kind", path, kind)
            if source == "initial":
                initial_values[source_role].append(value_id)
        add_value(value_id, {"kind": BASE_TYPE_NAMES[kind]}, creator, public, path, source=source if current else None)
        if 'initialization' in row:
            if source != 'initial':
                raise SemanticActionError('requirement_plan.value_initialization',path,'provisioning applies only to initial values')
            initialization = deepcopy(row['initialization'])
            if not isinstance(initialization,dict) or not isinstance(initialization.get('holders'),list):
                raise SemanticActionError('requirement_plan.value_initialization',path,'explicit holder distribution required')
            for holder in initialization['holders']:
                if holder not in role_set:
                    raise SemanticActionError('requirement_plan.unknown_role',path,str(holder))
                if value_id not in initial_values[holder]: initial_values[holder].append(value_id)
            values[-1]['initialization'] = initialization

    # Reserve every derived output before elaboration.  This makes the value
    # namespace single-assignment even when relation dependencies are resolved
    # later by the deterministic fixpoint below.
    declared_value_ids = set(value_types)

    def reserve_output(value_id: str, path: str) -> None:
        if value_id in declared_value_ids:
            raise SemanticActionError("requirement_plan.duplicate_value", path, value_id)
        declared_value_ids.add(value_id)

    # DH relation outputs are host-owned and dependency-free, so they are
    # materialized first and may be referenced by later transcript bindings.
    dh_ids: set[str] = set()
    for index, raw_exchange in enumerate(_array(plan.get("dh_exchanges"), "dh_exchanges")):
        path = f"dh_exchanges[{index}]"
        row = _object(raw_exchange, path)
        fields = {
            "exchange_id", "role_a", "role_b", "exponent_a_ref", "exponent_b_ref",
            "share_a_ref", "share_b_ref", "session_key_ref",
        }
        _exact(row, fields, path)
        exchange_id = _identifier(row.get("exchange_id"), f"{path}.exchange_id")
        if exchange_id in dh_ids:
            raise SemanticActionError("requirement_plan.duplicate_exchange", path, exchange_id)
        dh_ids.add(exchange_id)
        role_a = _identifier(row.get("role_a"), f"{path}.role_a")
        role_b = _identifier(row.get("role_b"), f"{path}.role_b")
        if role_a not in role_set or role_b not in role_set or role_a == role_b:
            raise SemanticActionError("requirement_plan.dh_roles", path, "DH roles must be distinct declared roles")
        exponent_a = _identifier(row.get("exponent_a_ref"), f"{path}.exponent_a_ref")
        exponent_b = _identifier(row.get("exponent_b_ref"), f"{path}.exponent_b_ref")
        share_a = _identifier(row.get("share_a_ref"), f"{path}.share_a_ref")
        share_b = _identifier(row.get("share_b_ref"), f"{path}.share_b_ref")
        session_key = _identifier(row.get("session_key_ref"), f"{path}.session_key_ref")
        for output_ref in (exponent_a, exponent_b, share_a, share_b, session_key):
            reserve_output(output_ref, path)
        add_value(exponent_a, {"kind": "DhExponent", "owner": role_a}, role_a, False, path, source='fresh')
        add_value(exponent_b, {"kind": "DhExponent", "owner": role_b}, role_b, False, path, source='fresh')
        add_value(share_a, {"kind": "DhShare", "owner": role_a}, None, False, path)
        add_value(share_b, {"kind": "DhShare", "owner": role_b}, None, False, path)
        add_value(session_key, {"kind": "SessionKey", "owners": sorted([role_a, role_b])}, None, False, path)

    transcript_ids: set[str] = set()
    derived_specs: list[dict[str, Any]] = []
    for field, kind, refs in (("pairs", "pair", ("left_ref", "right_ref")), ("pair_projections", "pair_projection", ("pair_ref",))):
        for index, raw in enumerate(_array(plan.get(field, []), field)):
            path = f"{field}[{index}]"
            row = _object(raw, path)
            _exact(row, {"output_ref", *refs} | ({"index"} if kind == "pair_projection" else set()), path)
            output = _identifier(row.get("output_ref"), f"{path}.output_ref")
            dependencies = [_identifier(row.get(ref), f"{path}.{ref}") for ref in refs]
            reserve_output(output, path)
            if kind == "pair_projection" and (type(row["index"]) is not int or row["index"] not in (0, 1)):
                raise SemanticActionError("type.pair_index", path, "binary pair index must be integer 0 or 1")
            derived_specs.append({"kind": kind, "path": path, "output_ref": output, "dependencies": dependencies,
                                  **({"index": row["index"]} if kind == "pair_projection" else {})})
    for index, raw_transcript in enumerate(_array(plan.get("transcripts"), "transcripts")):
        path = f"transcripts[{index}]"
        row = _object(raw_transcript, path)
        _exact(row, {"transcript_id", "components"}, path)
        transcript_id = _identifier(row.get("transcript_id"), f"{path}.transcript_id")
        components = [_identifier(item, f"{path}.components") for item in _array(row.get("components"), f"{path}.components")]
        if transcript_id in transcript_ids or len(components) < 2 or len(set(components)) != len(components):
            raise SemanticActionError("requirement_plan.transcript", path, "transcript must be unique and bind at least two unique components")
        transcript_ids.add(transcript_id)
        reserve_output(transcript_id, path)
        derived_specs.append({
            "kind": "transcript",
            "path": path,
            "output_ref": transcript_id,
            "dependencies": components,
        })

    hash_ids: set[str] = set()
    for index, raw_binding in enumerate(_array(plan.get("hash_bindings"), "hash_bindings")):
        path = f"hash_bindings[{index}]"
        row = _object(raw_binding, path)
        _exact(row, {"binding_id", "input_ref", "output_ref"}, path)
        binding_id = _identifier(row.get("binding_id"), f"{path}.binding_id")
        input_ref = _identifier(row.get("input_ref"), f"{path}.input_ref")
        output_ref = _identifier(row.get("output_ref"), f"{path}.output_ref")
        if binding_id in hash_ids:
            raise SemanticActionError("requirement_plan.hash_binding", path, "duplicate binding")
        hash_ids.add(binding_id)
        reserve_output(output_ref, path)
        derived_specs.append({
            "kind": "hash",
            "path": path,
            "output_ref": output_ref,
            "dependencies": [input_ref],
        })

    from sylph_tr.requirements.source_semantics import declared_shared_keys
    keys: list[dict[str, Any]] = declared_shared_keys(plan, role_set) if current else []
    keys.extend(association_key(item['declaration']) for item in association_component['associations'])
    authentication_ids: set[str] = set()
    signature_owners: dict[str, bool] = {}
    signature_pairs: dict[str, tuple[str, str]] = {}
    signature_initializations: dict[str, str] = {}
    verified_ref_participants: dict[str, tuple[str, str]] = {}
    for index, raw_auth in enumerate(_array(plan.get("authentications"), "authentications")):
        path = f"authentications[{index}]"
        row = _object(raw_auth, path)
        fields = {
            "authentication_id", "kind", "producer_role", "verifier_role", "message_ref",
            "evidence_ref", "verified_ref", "verification_trust_source",
        }
        _exact(row, fields | ({"key_pair_id", "key_initialization", "shared_key_id", "verification_key_id", "decrypted_ref"} & set(row)), path)
        auth_id = _identifier(row.get("authentication_id"), f"{path}.authentication_id")
        kind = str(row.get("kind"))
        initialization = row.get("key_initialization")
        if (kind == "signature" and initialization not in ("repeatable", "at_most_once")) or ("key_initialization" in row and kind != "signature"):
            raise SemanticActionError("requirement_plan.key_initialization", path + ".key_initialization", "asymmetric registration must explicitly select repeatable or at_most_once; omitted/null remains unknown; MAC does not use this field")
        producer = _identifier(row.get("producer_role"), f"{path}.producer_role")
        verifier = _identifier(row.get("verifier_role"), f"{path}.verifier_role")
        message_ref = _identifier(row.get("message_ref"), f"{path}.message_ref")
        evidence_ref = _identifier(row.get("evidence_ref"), f"{path}.evidence_ref")
        verified_ref = _identifier(row.get("verified_ref"), f"{path}.verified_ref")
        trust_source = str(row.get("verification_trust_source"))
        if auth_id in authentication_ids or kind not in AUTHENTICATION_KINDS:
            raise SemanticActionError("requirement_plan.authentication", path, "duplicate or unsupported authentication")
        if producer not in role_set or verifier not in role_set or producer == verifier:
            raise SemanticActionError("requirement_plan.authentication_roles", path, "authentication roles must be distinct and declared")
        if trust_source not in TRUSTED_VERIFICATION_SOURCES:
            raise SemanticActionError("requirement_plan.untrusted_verification", path, trust_source)
        if trust_source=='derived' and kind not in {'mac','aead'}:
            raise SemanticActionError('requirement_plan.semantics_unsupported',path,'derived shared-key trust requires an explicit MAC or AEAD relation')
        authentication_ids.add(auth_id)
        explicit_pair = "key_pair_id" in row
        pair_id = _identifier(row["key_pair_id"], f"{path}.key_pair_id") if explicit_pair else auth_id
        if kind == "signature":
            if pair_id in signature_initializations and signature_initializations[pair_id] != initialization:
                raise SemanticActionError("requirement_plan.key_initialization_conflict", path, pair_id)
            signature_initializations[pair_id] = initialization
            if producer in signature_owners and not (explicit_pair and signature_owners[producer]):
                raise SemanticActionError("requirement_plan.ambiguous_signing_key", path, "multiple signature relations require explicit key_pair_id on every relation; no automatic reuse or split")
            signature_owners[producer] = explicit_pair
            identity = (producer, trust_source)
            if pair_id in signature_pairs and signature_pairs[pair_id] != identity:
                raise SemanticActionError("requirement_plan.signing_key_identity", path, "reused key pair has inconsistent owner or trust assumptions")
            signature_pairs[pair_id] = identity
        elif explicit_pair:
            raise SemanticActionError("requirement_plan.signing_key_identity", path, "key_pair_id is currently supported only for signature relations")
        if kind == 'aead' and plan['schema_version'] != REQUIREMENT_SEMANTIC_PLAN_VERSION:
            raise SemanticActionError('requirement_plan.aead_version', path, 'shared AEAD requires current v3 source declarations')
        if kind in {'mac', 'aead'} and current:
            if trust_source not in {'initial','derived'}:
                raise SemanticActionError('requirement_plan.semantics_unsupported', path,
                    'Shared-key authentication trust must explicitly describe the pre-shared key; registration or certificate trust cannot be lowered as initial')
            for field in ('shared_key_id', 'verification_key_id'):
                ref = row.get(field)
                key = next((k for k in keys if k['id'] == ref), None)
                if not key or key['owners'] != sorted([producer, verifier]):
                    raise SemanticActionError('requirement_plan.shared_key_identity', path + '.' + field,
                        'Shared-key authentication must name an explicitly declared same-participant key; missing identity is unknown')
                if key['trust_source']!=trust_source:
                    raise SemanticActionError('requirement_plan.shared_key_trust',path,'authentication trust must match initial/derived source key origin')
        elif kind not in {'mac', 'aead'} and ('shared_key_id' in row or 'verification_key_id' in row):
            raise SemanticActionError('requirement_plan.shared_key_identity', path, 'only MAC and AEAD relations reference shared keys')
        reserve_output(evidence_ref, path)
        reserve_output(verified_ref, path)
        if kind == 'aead':
            recovered = _identifier(row.get('decrypted_ref'), path + '.decrypted_ref')
            if row['shared_key_id'] != row['verification_key_id']:
                raise SemanticActionError('requirement_plan.aead_key_identity', path, 'AEAD decryption and verification require the exact declared encryption key')
            if recovered != message_ref:
                reserve_output(recovered, path)
        elif 'decrypted_ref' in row:
            raise SemanticActionError('requirement_plan.aead_relation', path, 'decrypted_ref is only valid for an AEAD relation')
        verified_ref_participants[verified_ref] = (producer, verifier)
        derived_specs.append({
            "kind": "authentication",
            "path": path,
            "output_ref": evidence_ref,
            "verified_ref": verified_ref,
            "dependencies": [message_ref]+[k['derivation_ref'] for k in keys if k.get('derivation_ref') and k['id'] in {row.get('shared_key_id'),row.get('verification_key_id')}],
            "authentication_id": auth_id,
            "authentication_kind": kind,
            "key_pair_id": pair_id,
            "explicit_key_pair": explicit_pair,
            **({"key_initialization": initialization} if "key_initialization" in row else {}),
            "producer": producer,
            "verifier": verifier,
            "trust_source": trust_source,
            **({"shared_key_id": row['shared_key_id'], "verification_key_id": row['verification_key_id']} if kind in {'mac', 'aead'} and current else {}),
            **({'decrypted_ref': recovered} if kind == 'aead' else {}),
        })

    encryption_ids: set[str] = set()
    encryption_pairs: dict[str, tuple[str, str]] = {}
    encryption_initializations: dict[str, str] = {}
    encryption_relations: dict[str, dict[str, str]] = {}
    for index, raw_encryption in enumerate(_array(plan.get("encryptions", []), "encryptions")):
        path = f"encryptions[{index}]"
        row = _object(raw_encryption, path)
        identifier_fields = {"encryption_id", "key_pair_id", "producer_role", "recipient_role", "message_ref", "ciphertext_ref", "decrypted_ref"}
        _exact(row, identifier_fields | {"encryption_trust_source"} | ({"key_initialization"} & set(row)), path)
        fields = {field: _identifier(row[field], f"{path}.{field}") for field in identifier_fields}
        enc_id, pair_id = fields["encryption_id"], fields["key_pair_id"]
        initialization = row.get("key_initialization")
        if initialization not in ("repeatable", "at_most_once"):
            raise SemanticActionError("requirement_plan.key_initialization", path + ".key_initialization", "asymmetric registration must explicitly select repeatable or at_most_once; omitted/null remains unknown")
        if pair_id in encryption_initializations and encryption_initializations[pair_id] != initialization:
            raise SemanticActionError("requirement_plan.key_initialization_conflict", path, pair_id)
        encryption_initializations[pair_id] = initialization
        producer, recipient = fields["producer_role"], fields["recipient_role"]
        trust = row["encryption_trust_source"]
        if enc_id in encryption_ids or producer not in role_set or recipient not in role_set or producer == recipient:
            raise SemanticActionError("requirement_plan.encryption", path, "unique relation and distinct declared participants required")
        if trust not in TRUSTED_VERIFICATION_SOURCES:
            raise SemanticActionError("requirement_plan.untrusted_encryption", path, str(trust))
        encryption_ids.add(enc_id)
        pair_contract = (recipient, trust)
        if pair_id in encryption_pairs and encryption_pairs[pair_id] != pair_contract:
            raise SemanticActionError("requirement_plan.key_pair_conflict", path, pair_id)
        if pair_id not in encryption_pairs:
            encryption_pairs[pair_id] = pair_contract
            keys.extend([
                {"id": pair_id + "DecryptionPrivateKey", "kind": "decryption_private", "owner": recipient, "owners": [], "trust_source": "initial", **({"initialization": initialization} if "key_initialization" in row else {})},
                {"id": pair_id + "EncryptionPublicKey", "kind": "encryption_public", "owner": recipient, "owners": [], "trust_source": trust, "paired_with": pair_id + "DecryptionPrivateKey"},
            ])
        plaintext, ciphertext, recovered = fields["message_ref"], fields["ciphertext_ref"], fields["decrypted_ref"]
        reserve_output(ciphertext, path)
        if recovered != plaintext:
            reserve_output(recovered, path)
        derived_specs.append({"kind": "encryption", "path": path, "output_ref": ciphertext, "dependencies": [plaintext], "recovered": recovered, "recipient": recipient, "public_key": pair_id + "EncryptionPublicKey"})
        encryption_relations[ciphertext] = {
            "producer_role": producer, "recipient_role": recipient,
            "message_ref": plaintext, "decrypted_ref": recovered,
            "public_key_ref": pair_id + "EncryptionPublicKey",
        }

    for index, raw_public in enumerate(_array(plan.get('public_key_values', []), 'public_key_values')):
        path = f'public_key_values[{index}]'
        row = _object(raw_public, path)
        _exact(row, {'key_pair_id', 'output_ref'}, path)
        pair_id = _identifier(row.get('key_pair_id'), path + '.key_pair_id')
        output = _identifier(row.get('output_ref'), path + '.output_ref')
        if pair_id not in signature_pairs:
            raise SemanticActionError('requirement_plan.public_key_identity', path, 'public-key values must name an explicitly declared signing key pair')
        reserve_output(output, path)
        producer, _ = signature_pairs[pair_id]
        # Pair ownership is resolved from the declaration before the data
        # dependency fixpoint, so a transcript may itself contain this value.
        # This does not distribute the value or make network keys trusted.
        add_value(output, {'kind': 'VerificationKey', 'owner': producer,
            'key_ref': pair_id + 'SigningPrivateKey'}, None, False, path)

    # Resolve transcript/hash/authentication/encryption dependencies as a stable fixpoint.
    # This permits, for example, a possession transcript to bind a previously
    # generated authorization signature without allowing cycles or implicit
    # variables.  The source order is retained whenever several nodes are ready.
    pending = list(derived_specs)
    while pending:
        unresolved: list[dict[str, Any]] = []
        progressed = False
        for spec in pending:
            dependencies = [str(ref) for ref in spec["dependencies"]]
            missing = [ref for ref in dependencies if ref not in value_types]
            if missing:
                unresolved.append({**spec, "missing": missing})
                continue
            path = str(spec["path"])
            output_ref = str(spec["output_ref"])
            if spec["kind"] == "transcript":
                if any(value_types[ref].get("kind") == "Verified" for ref in dependencies):
                    raise SemanticActionError(
                        "requirement_plan.local_evidence_in_transcript",
                        path,
                        "Verified evidence is local and cannot be transcript material",
                    )
                add_value(output_ref, {"kind": "Transcript"}, None, False, path)
            elif spec["kind"] == "pair":
                add_value(output_ref, {"kind": "Pair", "items": [deepcopy(value_types[ref]) for ref in dependencies]}, None, False, path)
            elif spec["kind"] == "pair_projection":
                source_type = value_types[dependencies[0]]
                if source_type["kind"] != "Pair":
                    raise SemanticActionError("type.pair_operand", path, "field access requires a structural Pair, not an opaque Transcript")
                add_value(output_ref, source_type["items"][spec["index"]], None, False, path)
            elif spec["kind"] == "hash":
                input_ref = dependencies[0]
                from sylph_tr.requirements.derived_shared_keys import key_type_for_output
                derived_key_type=key_type_for_output(keys,output_ref)
                add_value(
                    output_ref,
                    derived_key_type.to_data() if derived_key_type else {"kind": "Hash", "message_type": deepcopy(value_types[input_ref])},
                    None,
                    False,
                    path,
                )
            elif spec["kind"] == "encryption":
                message_type = deepcopy(value_types[dependencies[0]])
                if message_type["kind"] == "Verified":
                    raise SemanticActionError("requirement_plan.local_evidence_in_encryption", path, "verification capabilities are local, not encryptable payloads")
                add_value(output_ref, {"kind": "Ciphertext", "owner": spec["recipient"], "key_ref": spec["public_key"], "message_type": message_type}, None, False, path)
                if spec["recovered"] != dependencies[0]:
                    add_value(str(spec["recovered"]), message_type, None, False, path)
            else:
                message_ref = dependencies[0]
                message_type = deepcopy(value_types[message_ref])
                producer = str(spec["producer"])
                verifier = str(spec["verifier"])
                auth_id = str(spec["authentication_id"])
                auth_kind = str(spec["authentication_kind"])
                trust_source = str(spec["trust_source"])
                if auth_kind == "signature":
                    pair_id = str(spec["key_pair_id"])
                    private_id = f"{pair_id}SigningPrivateKey"
                    public_id = f"{pair_id}VerificationKey"
                    add_value(
                        output_ref,
                        {
                            "kind": "Signature",
                            "signer": producer,
                            "message_type": message_type,
                            **({"key_ref": private_id} if spec["explicit_key_pair"] else {}),
                        },
                        None,
                        False,
                        path,
                    )
                    if not any(key["id"] == private_id for key in keys):
                        keys.extend([
                            {
                                "id": private_id,
                                "kind": "signing_private",
                                "owner": producer,
                                "owners": [],
                                "trust_source": "initial",
                                **({"initialization": spec["key_initialization"]} if "key_initialization" in spec else {}),
                            },
                            {
                                "id": public_id,
                                "kind": "verification_public",
                                "owner": producer,
                                "owners": [],
                                "trust_source": trust_source,
                                **({"paired_with": private_id} if spec["explicit_key_pair"] else {}),
                            },
                        ])
                else:
                    add_value(
                        output_ref,
                        {
                            "kind": "AeadCiphertext" if auth_kind == 'aead' else "Mac",
                            "owners": sorted([producer, verifier]),
                            "message_type": message_type,
                            **({'key_ref': spec['shared_key_id']} if 'shared_key_id' in spec else {}),
                        },
                        None,
                        False,
                        path,
                    )
                    if not current:
                        keys.append({
                            "id": f"{auth_id}SharedKey",
                            "kind": "shared",
                            "owner": None,
                            "owners": sorted([producer, verifier]),
                            "trust_source": "initial",
                        })
                    if auth_kind == 'aead' and spec['decrypted_ref'] != message_ref:
                        add_value(spec['decrypted_ref'], message_type, None, False, path)
                add_value(
                    str(spec["verified_ref"]),
                    {"kind": "Verified", "message_type": message_type},
                    None,
                    False,
                    path,
                )
            progressed = True
        if not progressed:
            # Preserve the useful distinction between a reference that was
            # never declared and a cycle among otherwise declared derived
            # outputs.  The former is a spelling/contract error; only the
            # latter is a derived-relation dependency error.
            unknown = sorted({
                ref
                for spec in unresolved
                for ref in spec["missing"]
                if ref not in declared_value_ids
            })
            if unknown:
                raise SemanticActionError(
                    "requirement_plan.unknown_value",
                    "derived_relations",
                    ",".join(unknown),
                )
            evidence = [
                {
                    "kind": str(spec["kind"]),
                    "path": str(spec["path"]),
                    "output_ref": str(spec["output_ref"]),
                    "missing": list(spec["missing"]),
                }
                for spec in unresolved
            ]
            raise SemanticActionError(
                "requirement_plan.derived_dependency",
                "derived_relations",
                json.dumps(evidence, ensure_ascii=False, sort_keys=True),
            )
        pending = unresolved

    messages: list[dict[str, Any]] = []
    message_ids: set[str] = set()
    for index, raw_message in enumerate(_array(plan.get("messages"), "messages")):
        path = f"messages[{index}]"
        row = _object(raw_message, path)
        _exact(row, {"message_id", "sender", "receiver", "fields"}, path)
        message_id = _identifier(row.get("message_id"), f"{path}.message_id")
        sender = _identifier(row.get("sender"), f"{path}.sender")
        receiver = _identifier(row.get("receiver"), f"{path}.receiver")
        fields = [_identifier(item, f"{path}.fields") for item in _array(row.get("fields"), f"{path}.fields")]
        if message_id in message_ids or sender not in role_set or receiver not in role_set or sender == receiver:
            raise SemanticActionError("requirement_plan.message", path, "messages need unique IDs and distinct declared endpoints")
        if not fields or len(set(fields)) != len(fields):
            raise SemanticActionError("requirement_plan.message_fields", path, "message fields must be non-empty and unique")
        unknown = [ref for ref in fields if ref not in value_types]
        if unknown:
            raise SemanticActionError("requirement_plan.unknown_value", f"{path}.fields", str(unknown))
        if any(value_types[ref].get("kind") == "Verified" for ref in fields):
            raise SemanticActionError("requirement_plan.local_evidence_on_wire", f"{path}.fields", "Verified evidence is local and cannot be sent")
        message_ids.add(message_id)
        message = {"id": message_id, "sender": sender, "receiver": receiver, "fields": fields}
        if current:
            occurrence = next((r for r in plan['behavior_constraints'] if r.get('kind') == 'message_occurrence'
                               and r.get('message_id') == message_id and r.get('direction') == 'receive_message'), None)
            if occurrence is not None and not isinstance(occurrence.get('receive_fields'), list):
                raise SemanticActionError('requirement_plan.receive_pattern_unknown', path, 'explicit receiver field bindings are required')
            message['receive_fields'] = deepcopy(occurrence['receive_fields']) if occurrence else []
        messages.append(message)

    states: list[dict[str, Any]] = []
    state_ids: set[str] = set()
    for index, raw_state in enumerate(_array(plan.get("states"), "states")):
        path = f"states[{index}]"
        row = _object(raw_state, path)
        optional_initial = {'initialization', 'initialization_scope', 'session_ref'} & set(row)
        _exact(row, {"state_id", "owner", "access_roles", "lifecycle", "initial", "fields"} | optional_initial, path)
        state_id = _identifier(row.get("state_id"), f"{path}.state_id")
        owner = _identifier(row.get("owner"), f"{path}.owner")
        access = [_identifier(item, f"{path}.access_roles") for item in _array(row.get("access_roles"), f"{path}.access_roles")]
        fields = [_identifier(item, f"{path}.fields") for item in _array(row.get("fields"), f"{path}.fields")]
        lifecycle = str(row.get("lifecycle"))
        initial = row.get("initial")
        if current and initial is True and row.get('initialization') not in {'repeatable', 'at_most_once'}:
            raise SemanticActionError('requirement_plan.state_initialization_unknown', path, 'initial states require an explicit initialization/reset policy; linearity supplies no default')
        if current and initial is True and not {'initialization_scope', 'session_ref'} <= set(row):
            raise SemanticActionError('requirement_plan.state_initialization_unknown', path, 'initialization scope and session must be explicit')
        if optional_initial and initial is not True:
            raise SemanticActionError('requirement_plan.state_initialization', path, 'initialization metadata applies only to an initial state')
        if 'initialization' in row and (initial is not True or row['initialization'] not in {'repeatable', 'at_most_once'}):
            raise SemanticActionError('requirement_plan.state_initialization', path, 'initialization policy applies only to an initial state')
        if state_id in state_ids or owner not in role_set or any(role not in role_set for role in access):
            raise SemanticActionError("requirement_plan.state", path, "duplicate state or unknown role")
        if lifecycle not in {"linear", "persistent"} or not isinstance(initial, bool):
            raise SemanticActionError("requirement_plan.state_lifecycle", path, "invalid lifecycle or initial flag")
        if not fields or len(set(fields)) != len(fields) or any(ref not in value_types for ref in fields):
            raise SemanticActionError("requirement_plan.state_fields", path, "state fields must be unique known values")
        state_ids.add(state_id)
        states.append({
            "id": state_id, "owner": owner, "access_roles": sorted(set(access)),
            "persistent": lifecycle == "persistent", "initial": initial, "fields": fields,
            **({'initialization': row['initialization']} if 'initialization' in row else {}),
            **({'initialization_scope': row['initialization_scope']} if 'initialization_scope' in row else {}),
            **({'session_ref': row['session_ref']} if 'session_ref' in row else {}),
        })

    events: list[dict[str, Any]] = []
    goals: list[dict[str, Any]] = []
    goal_ids: set[str] = set()
    for index, raw_intent in enumerate(_array(plan.get("security_intents"), "security_intents")):
        path = f"security_intents[{index}]"
        row = _object(raw_intent, path)
        goal_id = _identifier(row.get("goal_id"), f"{path}.goal_id")
        kind = str(row.get("kind"))
        if goal_id in goal_ids or kind not in SECURITY_INTENT_KINDS:
            raise SemanticActionError("requirement_plan.security_intent", path, "duplicate or unsupported goal")
        goal_ids.add(goal_id)
        if kind in {"injective_agreement", "noninjective_agreement", "session_key_consistency"}:
            required_intent_fields = {
                "goal_id",
                "kind",
                "agreement_fields",
                "verified_ref",
            }
            allowed_intent_fields = required_intent_fields | {
                "claimant_role",
                "verifier_role",
                "received_agreement_fields",
                "session_ref", "acceptance_id",
            }
            if plan['schema_version'] == REQUIREMENT_SEMANTIC_PLAN_VERSION:
                allowed_intent_fields.add('authentication_exceptions')
            if current:
                if any(row.get(field) is None for field in ('claimant_role', 'verifier_role', 'session_ref', 'acceptance_id')):
                    raise SemanticActionError('requirement_plan.goal_context_unknown', path, 'independent goal participants, session and acceptance are required')
                required_intent_fields |= {'claimant_role', 'verifier_role', 'session_ref', 'acceptance_id'}
            actual_intent_fields = set(row)
            if (
                not required_intent_fields.issubset(actual_intent_fields)
                or not actual_intent_fields.issubset(allowed_intent_fields)
            ):
                raise SemanticActionError(
                    "requirement_plan.fields",
                    path,
                    (
                        f"required {sorted(required_intent_fields)}, optional "
                        "['claimant_role', 'verifier_role'], "
                        f"got {sorted(actual_intent_fields)}"
                    ),
                )
            agreement_fields = [
                _identifier(item, f"{path}.agreement_fields")
                for item in _array(row.get("agreement_fields"), f"{path}.agreement_fields")
            ]
            verified_ref = _identifier(row.get("verified_ref"), f"{path}.verified_ref")
            if not agreement_fields or any(ref not in value_types for ref in agreement_fields):
                raise SemanticActionError("requirement_plan.agreement_fields", path, "agreement fields must be known and non-empty")
            received_fields = agreement_fields
            if "received_agreement_fields" in row:
                received_fields = [_identifier(ref, f"{path}.received_agreement_fields") for ref in _array(row["received_agreement_fields"], f"{path}.received_agreement_fields")]
                if (kind not in {"injective_agreement", "noninjective_agreement", "session_key_consistency"}
                    or len(received_fields) != len(agreement_fields) or len(set(received_fields)) != len(received_fields)
                    or any(ref not in value_types for ref in received_fields)):
                    raise SemanticActionError("requirement_plan.agreement_correspondence", path, "receiver-local fields must be unique known values paired with every sender field")
            if verified_ref not in value_types or value_types[verified_ref].get("kind") != "Verified":
                raise SemanticActionError("requirement_plan.goal_guard", path, "agreement requires local Verified evidence")
            evidence_participants = verified_ref_participants.get(verified_ref)
            if evidence_participants is None:
                raise SemanticActionError(
                    "requirement_plan.goal_guard",
                    f"{path}.verified_ref",
                    f"{verified_ref} has no authentication provenance",
                )
            evidence_claimant, evidence_verifier = evidence_participants
            supplied_claimant = row.get("claimant_role")
            if supplied_claimant is not None:
                supplied_claimant = _identifier(
                    supplied_claimant, f"{path}.claimant_role"
                )
            supplied_verifier = row.get("verifier_role")
            if supplied_verifier is not None:
                supplied_verifier = _identifier(
                    supplied_verifier, f"{path}.verifier_role"
                )
            if (
                supplied_claimant is not None
                and evidence_claimant != supplied_claimant
            ) or (
                supplied_verifier is not None
                and evidence_verifier != supplied_verifier
            ):
                raise SemanticActionError(
                    "requirement_plan.goal_guard_role",
                    f"{path}.verified_ref",
                    (
                        f"{verified_ref} binds authentication participants "
                        f"{(evidence_claimant, evidence_verifier)!r}, not supplied "
                        f"{(supplied_claimant, supplied_verifier)!r}"
                    ),
                )
            if current and (supplied_claimant is None or supplied_verifier is None):
                raise SemanticActionError('requirement_plan.goal_context_unknown', path,
                    'declare goal participants independently; verification is not goal authority')
            claimant = supplied_claimant if current else evidence_claimant
            verifier = str(supplied_verifier if current else evidence_verifier)
            if (
                claimant not in role_set
                or verifier not in role_set
                or claimant == verifier
            ):
                raise SemanticActionError(
                    "requirement_plan.goal_roles",
                    path,
                    "host-derived authentication participants must be distinct declared roles",
                )
            running = f"{goal_id}Running"
            commit = f"{goal_id}Commit"
            guards = [verified_ref]
            if current:
                acceptance = next((r for r in plan['behavior_constraints'] if r.get('constraint_id') == row['acceptance_id']), {})
                guards = acceptance.get('verified_refs', [])
                if (verified_ref not in guards or any(ref not in value_types or value_types[ref].get('kind') != 'Verified' for ref in guards)):
                    raise SemanticActionError('requirement_plan.behavior_conflict', path,
                        'acceptance must explicitly include its selected verification and only declared verification results')
            events.extend([
                {
                    "id": running,
                    "kind": "running",
                    "arguments": agreement_fields,
                    "guard_verified": [],
                    "emitter_roles": [claimant],
                },
                {
                    "id": commit,
                    "kind": "commit",
                    "arguments": received_fields,
                    "guard_verified": list(guards),
                    "emitter_roles": [verifier],
                },
            ])
            goals.append({
                "id": goal_id, "kind": kind, "running_event": running,
                "commit_event": commit, "secret_ref": None,
                **({'authentication_exceptions': deepcopy(row['authentication_exceptions'])} if 'authentication_exceptions' in row else {}),
                **({"argument_correspondence": [{"running_ref": left, "commit_ref": right} for left, right in zip(agreement_fields, received_fields)]} if "received_agreement_fields" in row else {}),
            })
        elif kind == "secrecy":
            context_fields = {'observer_role', 'scope', 'session_ref', 'trigger_kind', 'trigger_ref', 'data_refs', 'compromise_exceptions'} if current else set()
            if set(row) - ({'goal_id', 'kind', 'secret_ref'} | context_fields):
                raise SemanticActionError('requirement_plan.fields', path, 'unexpected cross-kind secrecy fields')
            if current and not context_fields <= set(row):
                raise SemanticActionError('requirement_plan.goal_context_unknown', path, 'secrecy requires an independent observer, trigger, scope, data and exception policy')
            _exact(row, {"goal_id", "kind", "secret_ref"} | context_fields, path)
            secret_ref = _identifier(row.get("secret_ref"), f"{path}.secret_ref")
            if secret_ref not in value_types:
                raise SemanticActionError("requirement_plan.unknown_value", f"{path}.secret_ref", secret_ref)
            secret_event = f"{goal_id}Secret"
            events.append({"id": secret_event, "kind": "secret", "arguments": deepcopy(row['data_refs']) if current else [secret_ref], "guard_verified": [],
                           **({'emitter_roles': [row['observer_role']]} if current else {})})
            goals.append({
                "id": goal_id, "kind": kind, "running_event": None,
                "commit_event": None, "secret_ref": secret_ref,
                "secret_event": secret_event,
            })
        else:
            _exact(row, {"goal_id", "kind"}, path)
            goals.append({
                "id": goal_id, "kind": kind, "running_event": None,
                "commit_event": None, "secret_ref": None,
            })

    for field in ("threat_assumptions", "modeling_abstractions"):
        rows = _array(plan.get(field), field)
        if any(not isinstance(item, str) or not item.strip() for item in rows):
            raise SemanticActionError("requirement_plan.audit_text", field, "entries must be non-empty strings")

    semantic_plan_body = deepcopy(dict(plan))
    semantic_plan_sha256 = canonical_sha256(semantic_plan_body)
    environment = {
        "schema_version": REQUIREMENT_ENVIRONMENT_VERSION,
        "protocol_id": protocol_id,
        "roles": [{"id": role, "initial_values": initial_values[role]} for role in role_ids],
        "values": values,
        "keys": keys,
        **({'shared_associations': deepcopy(plan['shared_associations'])} if 'shared_associations' in plan else {}),
        "messages": messages,
        "states": states,
        "events": events,
        "security_goals": goals,
        "threat_model": elaborate_threat_model(plan, keys, goals),
        "semantic_relations": {
            **({"pairs": {str(row["output_ref"]): [str(row["left_ref"]), str(row["right_ref"])] for row in plan["pairs"]}} if "pairs" in plan else {}),
            **({"pair_projections": {str(row["output_ref"]): {"pair_ref": str(row["pair_ref"]), "index": row["index"]} for row in plan["pair_projections"]}} if "pair_projections" in plan else {}),
            "transcripts": {
                str(row["transcript_id"]): list(row["components"])
                for row in plan["transcripts"]
            },
            "hash_bindings": {
                str(row["output_ref"]): str(row["input_ref"])
                for row in plan["hash_bindings"]
            },
            "authentications": {
                str(row["verified_ref"]): {
                    "kind": str(row["kind"]),
                    "producer_role": str(row["producer_role"]),
                    "verifier_role": str(row["verifier_role"]),
                    "message_ref": str(row["message_ref"]),
                    "evidence_ref": str(row["evidence_ref"]),
                    **({'key_ref': row['shared_key_id'], 'verification_key_ref': row['verification_key_id']}
                       if row['kind'] in {'mac', 'aead'} and current else {}),
                    **({'decrypted_ref': row['decrypted_ref']} if row['kind'] == 'aead' else {}),
                }
                for row in plan["authentications"]
            },
            "dh_exchanges": {
                str(row["session_key_ref"]): {
                    field: str(row[field])
                    for field in (
                        "role_a",
                        "role_b",
                        "exponent_a_ref",
                        "exponent_b_ref",
                        "share_a_ref",
                        "share_b_ref",
                    )
                }
                for row in plan["dh_exchanges"]
            },
        },
        "provenance": {
            "schema_version": REQUIREMENT_PROVENANCE_VERSION,
            "source_kind": "model_candidate",
            "natural_language_sha256": canonical_sha256(source_text.strip()),
            "requirement_semantic_plan_sha256": semantic_plan_sha256,
            "threat_assumptions": list(plan["threat_assumptions"]),
            "modeling_abstractions": list(plan["modeling_abstractions"]),
        },
    }
    if "encryptions" in plan:
        environment["semantic_relations"]["encryptions"] = encryption_relations
    if current:
        from sylph_tr.requirements.source_semantics import build_source_semantics
        environment['source_semantics'] = build_source_semantics(plan, environment)
    validated = validate_requirement_environment(environment)
    from sylph_tr.requirements.threat_model import check_source_adversary_declarations
    check_source_adversary_declarations(source_text, validated.normalized['threat_model'],
        role_names=[r['id'] for r in validated.normalized['roles']])
    artifact_body = {
        "schema_version": REQUIREMENT_ELABORATION_VERSION,
        "requirement_semantic_plan": semantic_plan_body,
        "requirement_semantic_plan_sha256": semantic_plan_sha256,
        "requirement_environment": deepcopy(dict(validated.normalized)),
        "requirement_environment_sha256": canonical_sha256(validated.normalized),
        "deterministic": True,
        "llm_supplied_types_keys_events_or_property_ast": False,
    }
    return {**artifact_body, "elaboration_sha256": canonical_sha256(artifact_body)}


__all__ = [
    "AUTHENTICATION_KINDS",
    "BASE_SOURCES",
    "BASE_VALUE_KINDS",
    "REQUIREMENT_ELABORATION_VERSION",
    "REQUIREMENT_PROVENANCE_VERSION",
    "REQUIREMENT_SEMANTIC_PLAN_VERSION",
    "SECURITY_INTENT_KINDS",
    "elaborate_requirement_semantic_plan",
    "requirement_semantic_plan_contract",
]
