"""Typed, non-Lambda protocol state-machine DSL and deterministic compiler.

The DSL is the semantic source of truth for the production generation path.
Language models may propose ``ProtocolIntent`` and this bounded JSON document,
but they never choose Tamarin identifiers, fact arities, variable prefixes,
rule ASTs, lemma formula ASTs, or source text.  All of those artifacts are
derived here and are hash-bound to the canonical DSL.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
import json
import re
from typing import Any, Iterable, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint
from .tamarin_ast import render_tamarin_unit
from sylph_tr.hashing import canonical_sha256, text_sha256


SCHEMA_VERSION = "1.0"
IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
TERM_KINDS = frozenset(
    {
        "variable",
        "agent",
        "public_constant",
        "tuple",
        "hash",
        "symmetric_encrypt",
        "symmetric_decrypt",
        "asymmetric_encrypt",
        "asymmetric_decrypt",
        "signature",
        "signature_verify",
        "mac",
        "public_key",
        "long_term_private_key",
        "shared_key",
        "dh_exponent",
        "dh_share",
        "dh_power",
        "projection",
        "attacker_knowledge",
    }
)
PROPERTY_KINDS = frozenset(
    {
        "exists_trace",
        "secrecy",
        "aliveness",
        "weak_agreement",
        "noninjective_agreement",
        "injective_agreement",
        "session_key_consistency",
    }
)
KNOWLEDGE_ORIGINS = frozenset(
    {
        "initial",
        "fresh",
        "received",
        "persistent_fact",
        "linear_state",
        "public",
        "derived",
        "compromised",
    }
)


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_hash(value: Any) -> str:
    return canonical_sha256(value)


def _issue(code: str, path: str, message: str, **facts: Any) -> dict[str, Any]:
    actual = facts.get("actual", facts.get("observed", facts.get("current")))
    expected = facts.get("expected", facts.get("expected_condition", message))
    enriched_facts = dict(facts)
    enriched_facts.setdefault("current", actual)
    enriched_facts.setdefault("expected_condition", expected)
    enriched_facts.setdefault(
        "impact",
        "violating this constraint makes the typed protocol semantics ambiguous, unsafe, or non-compilable",
    )
    return make_verifier_constraint(
        code, message, source="protocol_dsl", target=path,
        expected=expected, actual=actual,
        allowed_values=facts.get("allowed_values"), facts=enriched_facts,
    )


def protocol_intent_contract() -> dict[str, Any]:
    """Return the reusable JSON Schema for model-proposed protocol intent."""

    identifier = {"type": "string", "pattern": IDENTIFIER.pattern}
    text = {"type": "string"}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sylph-tr.local/schema/protocol-intent-1.0.json",
        "title": "Sylph-TR ProtocolIntent",
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "schema_version": {"type": "string", "enum": [SCHEMA_VERSION]},
            "protocol_family": identifier,
            "roles": {"type": "array", "items": identifier, "minItems": 2, "uniqueItems": True},
            "message_topology": {
                "type": "array",
                "items": {
                    "type": "object", "additionalProperties": False,
                    "properties": {
                        "step": {"type": "integer", "minimum": 1},
                        "sender": identifier, "receiver": identifier, "purpose": text,
                    },
                    "required": ["step", "sender", "receiver", "purpose"],
                },
            },
            "primitives": {"type": "array", "items": text, "uniqueItems": True},
            "threat_model": {"type": "array", "items": text, "minItems": 1, "uniqueItems": True},
            "security_goals": {"type": "array", "items": text},
            "ambiguities": {
                "type": "array",
                "items": {
                    "type": "object", "additionalProperties": False,
                    "properties": {
                        "id": identifier, "question": text,
                        "resolution": {"type": ["string", "null"]},
                        "blocking": {"type": "boolean"},
                    },
                    "required": ["id", "question", "resolution", "blocking"],
                },
            },
        },
        "required": [
            "schema_version", "protocol_family", "roles", "message_topology",
            "primitives", "threat_model", "security_goals", "ambiguities",
        ],
    }


def protocol_dsl_contract() -> dict[str, Any]:
    """Return the executable JSON Schema for the typed Protocol DSL."""

    identifier = {"type": "string", "pattern": IDENTIFIER.pattern}
    semantic_type = {"type": "string", "minLength": 1}
    identifier_array = {"type": "array", "items": identifier, "uniqueItems": True}

    def object_schema(properties: Mapping[str, Any], required: Sequence[str]) -> dict[str, Any]:
        return {
            "type": "object", "additionalProperties": False,
            "properties": dict(properties), "required": list(required),
        }

    term_ref = {"$ref": "#/$defs/term"}
    key_ref = {"$ref": "#/$defs/term"}
    term_variants = [
        object_schema({"kind": {"enum": ["variable"]}, "name": identifier, "type": semantic_type}, ["kind", "name"]),
        object_schema({"kind": {"enum": ["agent"]}, "role": identifier}, ["kind", "role"]),
        object_schema({"kind": {"enum": ["public_constant"]}, "value": identifier, "type": semantic_type}, ["kind", "value"]),
        object_schema({"kind": {"enum": ["tuple"]}, "items": {"type": "array", "items": term_ref, "minItems": 2}}, ["kind", "items"]),
    ]
    for kind in sorted({"hash", "dh_exponent", "dh_share", "attacker_knowledge"}):
        term_variants.append(object_schema({"kind": {"enum": [kind]}, "term": term_ref}, ["kind", "term"]))
    term_variants.append(
        object_schema(
            {"kind": {"enum": ["dh_power"]}, "base": term_ref, "exponent": term_ref},
            ["kind", "base", "exponent"],
        )
    )
    term_variants.append(object_schema({"kind": {"enum": ["projection"]}, "term": term_ref, "index": {"type": "integer", "minimum": 0}, "type": semantic_type}, ["kind", "term", "index"]))
    for kind in sorted({"symmetric_encrypt", "symmetric_decrypt", "asymmetric_encrypt", "asymmetric_decrypt", "signature", "mac"}):
        term_variants.append(object_schema({"kind": {"enum": [kind]}, "message": term_ref, "key": key_ref}, ["kind", "message", "key"]))
    term_variants.append(object_schema({"kind": {"enum": ["signature_verify"]}, "message": term_ref, "signature": term_ref, "key": key_ref}, ["kind", "message", "signature", "key"]))
    for kind in sorted({"public_key", "long_term_private_key", "shared_key"}):
        term_variants.append(object_schema({"kind": {"enum": [kind]}, "key_id": identifier}, ["kind", "key_id"]))

    state_instance = object_schema(
        {"state": identifier, "arguments": {"type": "array", "items": term_ref}},
        ["state", "arguments"],
    )
    action = object_schema(
        {"name": identifier, "arguments": {"type": "array", "items": term_ref}},
        ["name", "arguments"],
    )
    ambiguity = object_schema(
        {"id": identifier, "question": {"type": "string"}, "resolution": {"type": ["string", "null"]}, "blocking": {"type": "boolean"}},
        ["id", "question", "resolution", "blocking"],
    )
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sylph-tr.local/schema/protocol-dsl-1.0.json",
        "title": "Sylph-TR Typed Protocol DSL",
        "type": "object", "additionalProperties": False,
        "$defs": {"term": {"oneOf": term_variants}},
        "properties": {
            "schema_version": {"type": "string", "enum": [SCHEMA_VERSION]},
            "protocol_id": identifier,
            "roles": {"type": "array", "minItems": 2, "items": object_schema({"id": identifier, "initial_knowledge": identifier_array}, ["id", "initial_knowledge"])},
            "terms": {"type": "array", "items": object_schema({"id": identifier, "type": semantic_type, "owner": {"type": ["string", "null"], "pattern": IDENTIFIER.pattern}}, ["id", "type", "owner"])},
            "long_term_keys": {"type": "array", "items": object_schema({"id": identifier, "owner": identifier, "public": identifier}, ["id", "owner", "public"])},
            "shared_keys": {"type": "array", "items": object_schema({"id": identifier, "owners": {"type": "array", "items": identifier, "minItems": 2, "uniqueItems": True}}, ["id", "owners"])},
            "states": {"type": "array", "items": object_schema({"id": identifier, "owner": identifier, "access_roles": identifier_array, "persistent": {"type": "boolean"}, "initial": {"type": "boolean"}, "terminal": {"type": "boolean"}, "fields": {"type": "array", "items": object_schema({"name": identifier, "type": semantic_type}, ["name", "type"])}}, ["id", "owner", "persistent", "initial", "fields"])},
            "transitions": {"type": "array", "minItems": 1, "items": object_schema({
                "id": identifier, "role": identifier,
                "pre_state": {"oneOf": [{"type": "null"}, state_instance]},
                "receive": {"oneOf": [{"type": "null"}, term_ref]},
                "fresh": {"type": "array", "items": object_schema({"name": identifier, "type": semantic_type, "owner": identifier}, ["name", "type", "owner"])},
                "requires_knowledge": identifier_array,
                "let_bindings": {"type": "array", "items": object_schema({"name": identifier, "term": term_ref}, ["name", "term"])},
                "send": {"oneOf": [{"type": "null"}, term_ref]},
                "post_state": {"oneOf": [{"type": "null"}, state_instance]},
                "knowledge_effects": {"type": "array", "items": object_schema({"term": identifier, "origin": {"type": "string", "enum": sorted(KNOWLEDGE_ORIGINS)}}, ["term", "origin"])},
                "emitted_actions": {"type": "array", "items": action},
            }, ["id", "role", "pre_state", "receive", "fresh", "requires_knowledge", "let_bindings", "send", "post_state", "knowledge_effects", "emitted_actions"])},
            "compromise_capabilities": {"type": "array", "items": object_schema({"id": identifier, "kind": {"type": "string", "enum": ["reveal_long_term_key", "reveal_shared_key"]}, "key_id": identifier}, ["id", "kind", "key_id"])},
            "honest_trace": {"type": "array", "minItems": 1, "items": identifier},
            "security_properties": {"type": "array", "minItems": 1, "items": object_schema({
                "id": identifier, "kind": {"type": "string", "enum": sorted(PROPERTY_KINDS)},
                "goal": {"type": "string"}, "events": {"type": "array", "minItems": 1, "items": object_schema({"action": identifier, "arguments": {"type": "array", "items": term_ref}}, ["action", "arguments"])},
                "secret": term_ref, "compromise_exceptions": identifier_array,
            }, ["id", "kind", "events", "compromise_exceptions"])},
            "ambiguities": {"type": "array", "items": ambiguity},
        },
        "required": list(sorted(_PROTOCOL_DSL_FIELDS)),
    }
    return schema


def protocol_generation_schema() -> dict[str, Any]:
    """Return the strict schema for the complete typed generation response."""

    dsl_schema = protocol_dsl_contract()
    term_definitions = dsl_schema.pop("$defs")
    dsl_schema.pop("$schema", None)
    dsl_schema.pop("$id", None)
    intent_schema = protocol_intent_contract()
    intent_schema.pop("$schema", None)
    intent_schema.pop("$id", None)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sylph-tr.local/schema/protocol-generation-1.0.json",
        "title": "Sylph-TR Protocol Generation",
        "type": "object",
        "additionalProperties": False,
        "$defs": term_definitions,
        "properties": {
            "protocol_intent": intent_schema,
            "protocol_dsl": dsl_schema,
        },
        "required": ["protocol_intent", "protocol_dsl"],
    }


_SHORTHAND_KEY_KINDS = {
    "symmetric_encrypt": "shared_key",
    "symmetric_decrypt": "shared_key",
    "mac": "shared_key",
    "asymmetric_encrypt": "public_key",
    "asymmetric_decrypt": "long_term_private_key",
    "signature": "long_term_private_key",
    "signature_verify": "public_key",
}

_UNARY_TERM_KINDS = frozenset(
    {"hash", "dh_exponent", "dh_share", "dh_power", "projection", "attacker_knowledge"}
)

_PROTOCOL_DSL_FIELDS = frozenset(
    {
        "schema_version",
        "protocol_id",
        "roles",
        "terms",
        "long_term_keys",
        "shared_keys",
        "states",
        "transitions",
        "compromise_capabilities",
        "honest_trace",
        "security_properties",
        "ambiguities",
    }
)

# These entries document the prompt contract; a model occasionally echoes them
# into its answer.  Removing them is a representation-only cleanup.  Any other
# unknown top-level field is rejected by ``validate_protocol_dsl`` below.
_PROMPT_ONLY_DSL_FIELDS = frozenset(
    {
        "concrete_term_examples",
        "encrypted_receive_example",
        "knowledge_rule",
        "property_event_rule",
        "state_lifecycle_rule",
        "term_shape_rules",
        "variable_scope_rule",
    }
)


def normalize_protocol_dsl_representation(raw: Any) -> tuple[Any, list[dict[str, Any]]]:
    """Normalize explicit legacy term shorthands without inferring protocol semantics.

    A model may spell ``message`` as ``term`` and a key term as ``key_id``.
    Those spellings contain all information required by the canonical schema,
    so conversion is a representation rewrite.  No missing key, state edge,
    role, property, or message is invented here.
    """

    if not isinstance(raw, Mapping):
        return raw, []
    candidate = deepcopy(dict(raw))
    normalizations: list[dict[str, Any]] = []
    for field in sorted(_PROMPT_ONLY_DSL_FIELDS & candidate.keys()):
        candidate.pop(field)
        normalizations.append(
            {
                "code": "dsl.normalize.prompt_contract_metadata",
                "path": field,
                "justification": "prompt-only schema guidance is not executable protocol semantics",
            }
        )

    def visit(value: Any, path: str) -> Any:
        if isinstance(value, list):
            return [visit(item, f"{path}[{index}]") for index, item in enumerate(value)]
        if not isinstance(value, Mapping):
            return value
        row = {key: visit(item, f"{path}.{key}") for key, item in value.items()}
        kind = row.get("kind")
        if kind in _UNARY_TERM_KINDS:
            if "term" not in row and isinstance(row.get("message"), Mapping):
                row["term"] = row.pop("message")
                normalizations.append({
                    "code": "dsl.normalize.unary_term_message_alias",
                    "path": path,
                    "from": "message",
                    "to": "term",
                    "term_kind": kind,
                })
        if kind in _SHORTHAND_KEY_KINDS:
            if "message" not in row and isinstance(row.get("term"), Mapping):
                row["message"] = row.pop("term")
                normalizations.append({
                    "code": "dsl.normalize.crypto_message_alias",
                    "path": path,
                    "from": "term",
                    "to": "message",
                })
            if "key" not in row and isinstance(row.get("key_id"), str):
                key_id = row.pop("key_id")
                row["key"] = {"kind": _SHORTHAND_KEY_KINDS[str(kind)], "key_id": key_id}
                normalizations.append({
                    "code": "dsl.normalize.crypto_key_alias",
                    "path": path,
                    "key_kind": _SHORTHAND_KEY_KINDS[str(kind)],
                })
        return row

    candidate = visit(candidate, "protocol_dsl")
    transitions = candidate.get("transitions", [])
    if isinstance(transitions, list):
        for transition_index, transition in enumerate(transitions):
            if not isinstance(transition, dict):
                continue
            bindings = transition.get("let_bindings", [])
            if not isinstance(bindings, list):
                continue
            for binding_index, binding in enumerate(bindings):
                if not isinstance(binding, dict) or "term" in binding:
                    continue
                if binding.get("kind") not in TERM_KINDS:
                    continue
                name = binding.get("name")
                term_value = {key: value for key, value in binding.items() if key != "name"}
                bindings[binding_index] = {"name": name, "term": term_value}
                normalizations.append({
                    "code": "dsl.normalize.let_binding_term_wrapper",
                    "path": f"transitions[{transition_index}].let_bindings[{binding_index}]",
                })
            inferred_bindings: dict[str, str] = {}

            def canonicalize_bound_references(value: Any, path: str) -> None:
                if isinstance(value, list):
                    for item_index, item in enumerate(value):
                        canonicalize_bound_references(item, f"{path}[{item_index}]")
                    return
                if not isinstance(value, dict):
                    return
                if (
                    value.get("kind") == "variable"
                    and isinstance(value.get("name"), str)
                    and value["name"] in inferred_bindings
                ):
                    expected_type = inferred_bindings[value["name"]]
                    if value.get("type") != expected_type:
                        observed_type = value.get("type")
                        value["type"] = expected_type
                        normalizations.append({
                            "code": "dsl.normalize.let_binding_reference_type",
                            "path": f"{path}.type",
                            "name": value["name"],
                            "from": observed_type,
                            "to": expected_type,
                            "justification": (
                                "a variable reference type is fixed by its ordered let binding"
                            ),
                        })
                for key, item in value.items():
                    if key not in {"kind", "name", "type"}:
                        canonicalize_bound_references(item, f"{path}.{key}")

            fixed_result_types = {
                "tuple": "tuple",
                "hash": "hash",
                "symmetric_encrypt": "ciphertext",
                "asymmetric_encrypt": "ciphertext",
                "signature": "signature",
                "signature_verify": "boolean",
                "mac": "mac",
                "public_key": "public_key",
                "long_term_private_key": "private_key",
                "shared_key": "symmetric_key",
                "dh_exponent": "exponent",
                "dh_share": "dh_share",
                "dh_power": "dh_share",
                "attacker_knowledge": "boolean",
            }
            for binding_index, binding in enumerate(bindings):
                if not isinstance(binding, dict):
                    continue
                binding_path = (
                    f"transitions[{transition_index}].let_bindings[{binding_index}]"
                )
                canonicalize_bound_references(binding.get("term"), binding_path + ".term")
                if "result_type" in binding:
                    removed_type = binding.pop("result_type")
                    normalizations.append({
                        "code": "dsl.normalize.redundant_let_result_type",
                        "path": binding_path + ".result_type",
                        "from": removed_type,
                        "justification": "let result types are inferred from the bound term",
                    })
                name = binding.get("name")
                term = binding.get("term")
                if not isinstance(name, str) or not isinstance(term, Mapping):
                    continue
                kind = str(term.get("kind", ""))
                inferred_type = fixed_result_types.get(kind)
                if kind in {"symmetric_decrypt", "asymmetric_decrypt"}:
                    claims = _variable_type_claims(transition, name)
                    inferred_type = next(iter(claims)) if len(claims) == 1 else "plaintext"
                elif kind == "projection":
                    inferred_type = str(term.get("type") or "message")
                elif kind == "variable" and isinstance(term.get("name"), str):
                    inferred_type = inferred_bindings.get(
                        str(term["name"]), str(term.get("type") or "message")
                    )
                if inferred_type:
                    inferred_bindings[name] = inferred_type
            for field in ("send", "post_state", "emitted_actions"):
                canonicalize_bound_references(
                    transition.get(field), f"transitions[{transition_index}].{field}"
                )
    return candidate, normalizations


def _walk_terms(value: Any, path: str = "term") -> Iterable[tuple[str, Mapping[str, Any]]]:
    if value is None:
        return
    if not isinstance(value, Mapping):
        return
    yield path, value
    for key in ("term", "message", "key", "base", "exponent", "signature"):
        child = value.get(key)
        if isinstance(child, Mapping):
            yield from _walk_terms(child, f"{path}.{key}")
    items = value.get("items")
    if isinstance(items, list):
        for index, child in enumerate(items):
            if isinstance(child, Mapping):
                yield from _walk_terms(child, f"{path}.items[{index}]")


def _term_variables(value: Any) -> set[str]:
    return {
        str(term.get("name"))
        for _, term in _walk_terms(value)
        if term.get("kind") == "variable" and isinstance(term.get("name"), str)
    }


def _variable_type_claims(value: Any, name: str) -> set[str]:
    claims: set[str] = set()
    if isinstance(value, list):
        for item in value:
            claims.update(_variable_type_claims(item, name))
    elif isinstance(value, Mapping):
        if (
            value.get("kind") == "variable"
            and value.get("name") == name
            and isinstance(value.get("type"), str)
        ):
            claims.add(str(value["type"]))
        for item in value.values():
            claims.update(_variable_type_claims(item, name))
    return claims


def _term_key_ids(value: Any) -> set[str]:
    ids: set[str] = set()
    for _, term in _walk_terms(value):
        if term.get("kind") in {
            "public_key",
            "long_term_private_key",
            "shared_key",
        } and isinstance(term.get("key_id"), str):
            ids.add(str(term["key_id"]))
    return ids


def _network_secret_paths(value: Any, path: str, *, used_as_key: bool = False) -> list[tuple[str, Mapping[str, Any]]]:
    """Return raw key terms that would be disclosed, excluding crypto key slots."""

    if not isinstance(value, Mapping):
        return []
    kind = value.get("kind")
    rows: list[tuple[str, Mapping[str, Any]]] = []
    if kind in {"long_term_private_key", "shared_key"} and not used_as_key:
        rows.append((path, value))
    if kind in {
        "symmetric_encrypt",
        "symmetric_decrypt",
        "asymmetric_encrypt",
        "asymmetric_decrypt",
        "signature",
        "signature_verify",
        "mac",
    }:
        rows.extend(_network_secret_paths(value.get("message"), f"{path}.message"))
        if kind == "signature_verify":
            rows.extend(_network_secret_paths(value.get("signature"), f"{path}.signature"))
        rows.extend(_network_secret_paths(value.get("key"), f"{path}.key", used_as_key=True))
        return rows
    for key in ("term", "base", "signature"):
        rows.extend(_network_secret_paths(value.get(key), f"{path}.{key}"))
    for index, child in enumerate(value.get("items", []) if isinstance(value.get("items"), list) else []):
        rows.extend(_network_secret_paths(child, f"{path}.items[{index}]"))
    return rows


def _type_of(
    term: Any,
    *,
    variables: Mapping[str, str],
    long_term_keys: Mapping[str, Mapping[str, Any]],
    shared_keys: Mapping[str, Mapping[str, Any]],
    issues: list[dict[str, Any]],
    path: str,
) -> str | None:
    if not isinstance(term, Mapping):
        issues.append(_issue("dsl.term.object", path, "term must be an object"))
        return None
    kind = term.get("kind")
    if kind not in TERM_KINDS:
        issues.append(_issue("dsl.term.kind", f"{path}.kind", "unsupported term kind", observed=kind))
        return None
    if kind == "variable":
        name = term.get("name")
        if not isinstance(name, str) or name not in variables:
            issues.append(_issue("dsl.unknown_variable", f"{path}.name", "variable is not in scope", observed=name))
            return None
        declared = variables[name]
        claimed = term.get("type")
        if claimed is not None and claimed != declared:
            issues.append(_issue("dsl.variable_type", f"{path}.type", "variable type differs from its declaration", expected=declared, observed=claimed))
        return declared
    if kind == "agent":
        return "agent"
    if kind == "public_constant":
        return str(term.get("type") or "public_data")
    if kind == "tuple":
        items = term.get("items")
        if not isinstance(items, list) or len(items) < 2:
            issues.append(_issue("dsl.tuple.arity", f"{path}.items", "tuple requires at least two terms"))
            return None
        for index, child in enumerate(items):
            _type_of(child, variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.items[{index}]")
        return "tuple"
    if kind == "hash":
        _type_of(term.get("term"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.term")
        return "hash"
    if kind in {"symmetric_encrypt", "symmetric_decrypt", "mac"}:
        _type_of(term.get("message"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.message")
        key_type = _type_of(term.get("key"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.key")
        if key_type != "symmetric_key":
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.key", "operation requires a symmetric key", observed=key_type))
        return "plaintext" if kind == "symmetric_decrypt" else ("mac" if kind == "mac" else "ciphertext")
    if kind in {"asymmetric_encrypt", "asymmetric_decrypt"}:
        _type_of(term.get("message"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.message")
        key_type = _type_of(term.get("key"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.key")
        expected = "public_key" if kind == "asymmetric_encrypt" else "private_key"
        if key_type != expected:
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.key", f"operation requires {expected}", observed=key_type))
        return "plaintext" if kind == "asymmetric_decrypt" else "ciphertext"
    if kind in {"signature", "signature_verify"}:
        _type_of(term.get("message"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.message")
        if kind == "signature_verify":
            signature_type = _type_of(term.get("signature"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.signature")
            if signature_type != "signature":
                issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.signature", "verification requires a signature value", observed=signature_type))
        key_type = _type_of(term.get("key"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.key")
        expected = "private_key" if kind == "signature" else "public_key"
        if key_type != expected:
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.key", f"operation requires {expected}", observed=key_type))
        return "signature" if kind == "signature" else "boolean"
    if kind == "public_key":
        key_id = term.get("key_id")
        if key_id not in long_term_keys:
            issues.append(_issue("dsl.key.unknown", f"{path}.key_id", "public key must reference a long-term key", observed=key_id))
        return "public_key"
    if kind == "long_term_private_key":
        key_id = term.get("key_id")
        if key_id not in long_term_keys:
            issues.append(_issue("dsl.key.unknown", f"{path}.key_id", "unknown long-term private key", observed=key_id))
        return "private_key"
    if kind == "shared_key":
        key_id = term.get("key_id")
        if key_id not in shared_keys:
            issues.append(_issue("dsl.key.unknown", f"{path}.key_id", "unknown shared key", observed=key_id))
        return "symmetric_key"
    if kind == "dh_exponent":
        child_type = _type_of(term.get("term"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.term")
        if child_type not in {"nonce", "fresh", "exponent"}:
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.term", "DH exponent must be fresh/exponent typed", observed=child_type))
        return "exponent"
    if kind == "dh_share":
        _type_of(term.get("term"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.term")
        return "dh_share"
    if kind == "dh_power":
        base_type = _type_of(term.get("base"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.base")
        exponent_type = _type_of(term.get("exponent"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.exponent")
        if base_type != "dh_share":
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.base", "DH power base must be a DH share", observed=base_type))
        if exponent_type not in {"nonce", "fresh", "exponent"}:
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.exponent", "DH power exponent must be fresh/exponent typed", observed=exponent_type))
        return "dh_share"
    if kind == "projection":
        _type_of(term.get("term"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.term")
        index = term.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            issues.append(_issue("dsl.projection.index", f"{path}.index", "projection index must be a non-negative integer"))
        return str(term.get("type") or "message")
    if kind == "attacker_knowledge":
        _type_of(term.get("term"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.term")
        return "boolean"
    return None


def _validate_identifier(value: Any, path: str, issues: list[dict[str, Any]]) -> str | None:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        issues.append(_issue("dsl.identifier", path, "value must be a bounded identifier", observed=value))
        return None
    return value


def validate_protocol_intent(intent: Any, input_packet: Mapping[str, Any] | None = None) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    if not isinstance(intent, Mapping):
        return {"schema_version": SCHEMA_VERSION, "passed": False, "violations": [_issue("intent.object", "protocol_intent", "ProtocolIntent must be an object")], "protocol_intent": {}, "protocol_intent_sha256": canonical_hash({})}
    roles = intent.get("roles")
    if not isinstance(roles, list) or len(roles) < 2 or any(not isinstance(role, str) or not IDENTIFIER.fullmatch(role) for role in roles):
        issues.append(_issue("intent.roles", "roles", "at least two unique role identifiers are required"))
    elif len(set(roles)) != len(roles):
        issues.append(_issue("intent.roles.duplicate", "roles", "roles must be unique"))
    goals = intent.get("security_goals")
    expected = list((input_packet or {}).get("security_goals", []))
    if not isinstance(goals, list) or (input_packet is not None and Counter(goals) != Counter(expected)):
        issues.append(_issue("intent.goal_bijection", "security_goals", "intent must preserve each exact input security goal", expected=expected, observed=goals))
    ambiguities = intent.get("ambiguities", [])
    if not isinstance(ambiguities, list):
        issues.append(_issue("intent.ambiguities", "ambiguities", "ambiguities must be a list"))
    else:
        for index, row in enumerate(ambiguities):
            if not isinstance(row, Mapping) or not isinstance(row.get("blocking", False), bool):
                issues.append(_issue("intent.ambiguity", f"ambiguities[{index}]", "ambiguity must be a typed object"))
            elif row.get("blocking") and not row.get("resolution"):
                issues.append(_issue("intent.blocking_ambiguity", f"ambiguities[{index}]", "blocking ambiguity needs an explicit resolution"))
    normalized = json.loads(_canonical(dict(intent)))
    return {"schema_version": SCHEMA_VERSION, "passed": not issues, "violations": issues, "protocol_intent": normalized, "protocol_intent_sha256": canonical_hash(normalized)}


def _state_instance(
    raw: Any,
    *,
    path: str,
    states: Mapping[str, Mapping[str, Any]],
    variables: Mapping[str, str],
    long_term_keys: Mapping[str, Mapping[str, Any]],
    shared_keys: Mapping[str, Mapping[str, Any]],
    issues: list[dict[str, Any]],
) -> tuple[str | None, list[Mapping[str, Any]]]:
    if raw is None:
        return None, []
    if not isinstance(raw, Mapping):
        issues.append(_issue("dsl.state.instance", path, "state instance must be an object or null"))
        return None, []
    state_id = raw.get("state")
    arguments = raw.get("arguments")
    if state_id not in states:
        issues.append(_issue("dsl.state.unknown", f"{path}.state", "state is not declared", observed=state_id))
        return None, []
    if not isinstance(arguments, list):
        issues.append(_issue("dsl.state.arguments", f"{path}.arguments", "state arguments must be a list"))
        return str(state_id), []
    fields = states[str(state_id)].get("fields", [])
    if len(arguments) != len(fields):
        issues.append(_issue("dsl.state.arity", f"{path}.arguments", "state argument count must match its declaration", expected=len(fields), observed=len(arguments)))
    for index, term in enumerate(arguments):
        observed = _type_of(term, variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.arguments[{index}]")
        if index < len(fields) and isinstance(fields[index], Mapping):
            expected = fields[index].get("type")
            if observed is not None and expected != observed:
                issues.append(_issue("dsl.state.field_type", f"{path}.arguments[{index}]", "state argument type mismatch", expected=expected, observed=observed))
    return str(state_id), [term for term in arguments if isinstance(term, Mapping)]


def _state_access_roles(state: Mapping[str, Any]) -> frozenset[str]:
    """Return roles explicitly authorized to produce or consume a state."""

    roles = {
        str(role)
        for role in state.get("access_roles", [])
        if isinstance(role, str)
    }
    if isinstance(state.get("owner"), str):
        roles.add(str(state["owner"]))
    return frozenset(roles)


def _is_ordered_subsequence(observed: Sequence[str], expected: Sequence[str]) -> bool:
    """Return whether observed events occur in expected order, including duplicates."""

    cursor = 0
    for action in observed:
        while cursor < len(expected) and expected[cursor] != action:
            cursor += 1
        if cursor >= len(expected):
            return False
        cursor += 1
    return True


def _persistent_knowledge(role: str, long_term_keys: Mapping[str, Mapping[str, Any]], shared_keys: Mapping[str, Mapping[str, Any]]) -> set[str]:
    known: set[str] = set()
    for key_id, row in long_term_keys.items():
        if row.get("owner") == role:
            known.add(key_id)
        known.add(str(row.get("public") or f"pk_{key_id}"))
    for key_id, row in shared_keys.items():
        if role in row.get("owners", []):
            known.add(key_id)
    return known


def analyze_knowledge_flow(dsl: Mapping[str, Any]) -> dict[str, Any]:
    roles = [str(row.get("id")) for row in dsl.get("roles", []) if isinstance(row, Mapping)]
    long_term_keys = {str(row.get("id")): row for row in dsl.get("long_term_keys", []) if isinstance(row, Mapping)}
    shared_keys = {str(row.get("id")): row for row in dsl.get("shared_keys", []) if isinstance(row, Mapping)}
    role_rows = {str(row.get("id")): row for row in dsl.get("roles", []) if isinstance(row, Mapping)}
    known: dict[str, set[str]] = {
        role: set(str(item) for item in role_rows.get(role, {}).get("initial_knowledge", []) if isinstance(item, str)) | _persistent_knowledge(role, long_term_keys, shared_keys)
        for role in roles
    }
    records: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    definitions: dict[tuple[str, str], dict[str, Any]] = {}
    for role in roles:
        for item in sorted(known[role]):
            origin = "persistent_fact" if item in long_term_keys or item in shared_keys else "initial"
            definitions[(role, item)] = {"origin": origin, "introduced_at": "setup", "dependencies": []}
    for index, transition in enumerate(dsl.get("transitions", [])):
        if not isinstance(transition, Mapping):
            continue
        role = str(transition.get("role"))
        transition_id = str(transition.get("id") or f"transition_{index + 1}")
        before = set(known.get(role, set()))
        learned: set[str] = set()
        fresh: set[str] = set()
        recovered: set[str] = set()
        receive = transition.get("receive")
        if isinstance(receive, Mapping):
            learned = _term_variables(receive)
            for name in sorted(learned):
                definitions[(role, name)] = {"origin": "received", "introduced_at": transition_id, "dependencies": sorted(_term_key_ids(receive))}
        for row in transition.get("fresh", []):
            if isinstance(row, Mapping) and isinstance(row.get("name"), str):
                name = str(row["name"])
                fresh.add(name)
                definitions[(role, name)] = {"origin": "fresh", "introduced_at": transition_id, "dependencies": []}
        pre = transition.get("pre_state")
        if isinstance(pre, Mapping):
            recovered = set().union(*(_term_variables(term) for term in pre.get("arguments", []) if isinstance(term, Mapping))) if pre.get("arguments") else set()
            for name in sorted(recovered):
                definitions.setdefault((role, name), {"origin": "linear_state", "introduced_at": transition_id, "dependencies": []})
        available = before | learned | fresh | recovered
        required_ids = {str(item) for item in transition.get("requires_knowledge", []) if isinstance(item, str)}
        for key_id in sorted(_term_key_ids(receive)):
            term_rows = [term for _, term in _walk_terms(receive) if term.get("key_id") == key_id]
            private_use = any(term.get("kind") in {"long_term_private_key", "shared_key"} for term in term_rows)
            if private_use and key_id not in available:
                violations.append(_issue("knowledge.missing_receive_key", f"transitions[{index}].receive", "role cannot decrypt or verify the received pattern", role=role, term=key_id, transition=transition_id))
        available |= required_ids
        derived: set[str] = set()
        for binding in transition.get("let_bindings", []):
            if not isinstance(binding, Mapping) or not isinstance(binding.get("name"), str):
                continue
            dependencies = sorted(_term_variables(binding.get("term")) | _term_key_ids(binding.get("term")))
            public_key_ids = {
                str(term.get("key_id"))
                for _, term in _walk_terms(binding.get("term"))
                if term.get("kind") == "public_key" and isinstance(term.get("key_id"), str)
            }
            missing = sorted((set(dependencies) - available) - public_key_ids)
            if missing:
                violations.append(_issue("knowledge.unknown_derivation_dependency", f"transitions[{index}].let_bindings", "derived value depends on unavailable terms", role=role, transition=transition_id, term=binding["name"], missing=missing))
            else:
                binding_name = str(binding["name"])
                derived.add(binding_name)
                # Tamarin rule-local macros are ordered: later bindings may
                # depend on earlier bindings in the same let block.
                available.add(binding_name)
                definitions[(role, binding_name)] = {"origin": "derived", "introduced_at": transition_id, "dependencies": dependencies}
        available |= derived
        used_locations: dict[str, list[str]] = defaultdict(list)
        for field in ("send",):
            for name in _term_variables(transition.get(field)):
                used_locations[name].append(f"transitions[{index}].{field}")
        for aindex, action in enumerate(transition.get("emitted_actions", [])):
            if isinstance(action, Mapping):
                for term_index, term in enumerate(action.get("arguments", [])):
                    for name in _term_variables(term):
                        used_locations[name].append(f"transitions[{index}].emitted_actions[{aindex}].arguments[{term_index}]")
        for name, paths in sorted(used_locations.items()):
            if name not in available:
                violations.append(_issue("knowledge.unknown_term", paths[0], "role uses a term it does not know", role=role, term=name, transition=transition_id, used_at=paths))
            definition = definitions.get((role, name), {"origin": "unknown", "introduced_at": None, "dependencies": []})
            records.append({"term": name, "owner": role, "origin": definition["origin"], "introduced_at": definition["introduced_at"], "learned_by": role if definition["origin"] == "received" else None, "derivation_dependencies": list(definition["dependencies"]), "used_at": paths, "stored_in_state": False, "live_after": False, "violation": name not in available, "repairability": "add_receive_or_state_binding" if name not in available else "none"})
        post = transition.get("post_state")
        stored: set[str] = set()
        if isinstance(post, Mapping):
            stored = set().union(*(_term_variables(term) for term in post.get("arguments", []) if isinstance(term, Mapping))) if post.get("arguments") else set()
        for row in records:
            if row.get("owner") == role and row.get("term") in stored:
                row["stored_in_state"] = True
                row["live_after"] = True
        known.setdefault(role, set()).update(available)
        records.append({"transition": transition_id, "owner": role, "known_before": sorted(before), "learned_from_receive": sorted(learned), "introduced_by_fresh": sorted(fresh), "available_from_persistent_facts": sorted(_persistent_knowledge(role, long_term_keys, shared_keys)), "recovered_from_linear_state": sorted(recovered), "derived": sorted(derived), "compromised_knowledge": [], "known_after": sorted(known[role]), "def_use_paths": {name: paths for name, paths in sorted(used_locations.items())}})
    return {"schema_version": SCHEMA_VERSION, "passed": not violations, "violations": violations, "records": records, "report_sha256": canonical_hash({"violations": violations, "records": records})}


def analyze_state_lifecycle(dsl: Mapping[str, Any]) -> dict[str, Any]:
    states = {str(row.get("id")): row for row in dsl.get("states", []) if isinstance(row, Mapping)}
    producers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    consumers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    violations: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    transitions = [row for row in dsl.get("transitions", []) if isinstance(row, Mapping)]
    for index, transition in enumerate(transitions):
        transition_id = str(transition.get("id") or f"transition_{index + 1}")
        for field, table in (("pre_state", consumers), ("post_state", producers)):
            instance = transition.get(field)
            if not isinstance(instance, Mapping) or not isinstance(instance.get("state"), str):
                continue
            state_id = str(instance["state"])
            table[state_id].append({"transition": transition_id, "index": index, "arguments": deepcopy(instance.get("arguments", [])), "role": transition.get("role")})
    for state_id, state in states.items():
        state_producers = list(producers.get(state_id, []))
        state_consumers = list(consumers.get(state_id, []))
        authorized_roles = _state_access_roles(state)
        if state.get("initial"):
            state_producers.insert(0, {"transition": "setup", "index": -1, "arguments": [], "role": state.get("owner")})
        state_endpoints = [
            (row, "post_state")
            for row in state_producers
            if row.get("index", -1) >= 0
        ] + [(row, "pre_state") for row in state_consumers]
        for endpoint, field in state_endpoints:
            if endpoint.get("role") not in authorized_roles:
                violations.append(
                    _issue(
                        "lifecycle.access_denied",
                        f"transitions[{endpoint['index']}].{field}",
                        "transition role is not authorized to access this state",
                        state=state_id,
                        expected=sorted(authorized_roles),
                        observed=endpoint.get("role"),
                        transition=endpoint.get("transition"),
                        impact="unauthorized state access changes role ownership and state-flow semantics",
                    )
                )
        if state_consumers and not state_producers:
            violations.append(_issue("lifecycle.missing_producer", f"states.{state_id}", "consumed state has no producer", state=state_id))
        if state.get("terminal") and state_consumers:
            violations.append(
                _issue(
                    "lifecycle.terminal_state_consumed",
                    f"states.{state_id}.terminal",
                    "terminal state must not be consumed by a later transition",
                    state=state_id,
                    expected="no consumers when terminal is true",
                    observed=[row["transition"] for row in state_consumers],
                    impact="consuming a terminal state contradicts its declared lifecycle semantics",
                )
            )
        if state_producers and not state_consumers and not state.get("persistent") and not state.get("terminal"):
            violations.append(
                _issue(
                    "lifecycle.unconsumed_state",
                    f"states.{state_id}",
                    "non-persistent state is produced but never consumed",
                    state=state_id,
                    producers=[row["transition"] for row in state_producers],
                )
            )
        if not state.get("persistent"):
            counts = Counter(row["transition"] for row in state_consumers)
            if any(count > 1 for count in counts.values()):
                violations.append(_issue("lifecycle.duplicate_linear_consumption", f"states.{state_id}", "linear state is consumed more than once by the same transition", state=state_id))
        for consumer in state_consumers:
            prior = [producer for producer in state_producers if producer["index"] < consumer["index"]]
            if not prior:
                violations.append(_issue("lifecycle.unproduced_state", f"transitions[{consumer['index']}].pre_state", "state must be initial or produced by an earlier transition", state=state_id, consumer=consumer["transition"]))
                continue
            producer = prior[-1]
            signature = [
                {
                    "position": position,
                    "field": field.get("name"),
                    "type": field.get("type"),
                }
                for position, field in enumerate(state.get("fields", []))
                if isinstance(field, Mapping)
            ]
            edges.append({
                "state": state_id,
                "producer": producer["transition"],
                "consumer": consumer["transition"],
                "payload_signature": signature,
                "persistent": bool(state.get("persistent")),
                "terminal": bool(state.get("terminal")),
            })
    # Backward liveness: a role-local value needed later must survive in the
    # nearest post-state unless it is persistent/public or received again.
    for index, transition in enumerate(transitions[:-1]):
        role = transition.get("role")
        post = transition.get("post_state")
        if not isinstance(post, Mapping):
            continue
        produced_here = set()
        for row in transition.get("fresh", []):
            if isinstance(row, Mapping) and isinstance(row.get("name"), str):
                produced_here.add(str(row["name"]))
        produced_here |= _term_variables(transition.get("receive"))
        carried = set().union(*(_term_variables(term) for term in post.get("arguments", []) if isinstance(term, Mapping))) if post.get("arguments") else set()
        needed: set[str] = set()
        for future in transitions[index + 1 :]:
            if future.get("role") != role:
                continue
            rebound = _term_variables(future.get("receive")) | {str(row.get("name")) for row in future.get("fresh", []) if isinstance(row, Mapping) and isinstance(row.get("name"), str)}
            state_uses: set[str] = set()
            if isinstance(future.get("pre_state"), Mapping):
                state_uses = set().union(
                    *(
                        _term_variables(term)
                        for term in future["pre_state"].get("arguments", [])
                        if isinstance(term, Mapping)
                    )
                ) if future["pre_state"].get("arguments") else set()
            uses = _term_variables(future.get("send")) | state_uses
            for action in future.get("emitted_actions", []):
                if isinstance(action, Mapping):
                    for term in action.get("arguments", []):
                        uses |= _term_variables(term)
            needed |= (uses - rebound) | state_uses
            break
        dropped = sorted((produced_here & needed) - carried)
        if dropped:
            violations.append(_issue("lifecycle.dropped_future_variable", f"transitions[{index}].post_state.arguments", "future-required variables must be carried by linear state", transition=transition.get("id"), variables=dropped))
    report = {"schema_version": SCHEMA_VERSION, "passed": not violations, "violations": violations, "producer_consumer_edges": edges, "state_signatures": {state_id: {"arity": len(row.get("fields", [])), "field_order": [field.get("name") for field in row.get("fields", []) if isinstance(field, Mapping)], "field_types": [field.get("type") for field in row.get("fields", []) if isinstance(field, Mapping)], "persistent": bool(row.get("persistent")), "terminal": bool(row.get("terminal")), "owner": row.get("owner"), "access_roles": sorted(_state_access_roles(row))} for state_id, row in sorted(states.items())}}
    report["report_sha256"] = canonical_hash(report)
    return report


def validate_protocol_dsl(raw: Any) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        return {"schema_version": SCHEMA_VERSION, "passed": False, "violations": [_issue("dsl.object", "protocol_dsl", "DSL must be an object")], "protocol_dsl": {}, "protocol_dsl_sha256": canonical_hash({}), "knowledge_flow": {}, "state_lifecycle": {}}
    dsl = json.loads(_canonical(dict(raw)))
    normalizations: list[dict[str, Any]] = []
    for field in sorted(set(dsl) - _PROTOCOL_DSL_FIELDS):
        issues.append(
            _issue(
                "dsl.unknown_top_level_field",
                field,
                "top-level field is not part of the executable Typed DSL contract",
                observed=field,
            )
        )

    def normalize_agent_aliases(value: Any, path: str) -> None:
        if isinstance(value, list):
            for index, child in enumerate(value):
                normalize_agent_aliases(child, f"{path}[{index}]")
            return
        if not isinstance(value, dict):
            return
        if (
            value.get("kind") == "agent"
            and "role" not in value
            and isinstance(value.get("name"), str)
        ):
            value["role"] = value.pop("name")
            normalizations.append(
                {
                    "code": "dsl.agent_name_alias",
                    "path": path,
                    "action": "renamed name to role",
                }
            )
        for key, child in list(value.items()):
            normalize_agent_aliases(child, f"{path}.{key}")

    normalize_agent_aliases(dsl, "protocol_dsl")
    if dsl.get("schema_version") != SCHEMA_VERSION:
        issues.append(_issue("dsl.schema_version", "schema_version", "unsupported DSL schema version", expected=SCHEMA_VERSION, observed=dsl.get("schema_version")))
    _validate_identifier(dsl.get("protocol_id"), "protocol_id", issues)
    roles_raw = dsl.get("roles")
    roles: list[str] = []
    if not isinstance(roles_raw, list) or len(roles_raw) < 2:
        issues.append(_issue("dsl.roles", "roles", "at least two role objects are required"))
    else:
        for index, row in enumerate(roles_raw):
            if not isinstance(row, Mapping):
                issues.append(_issue("dsl.role", f"roles[{index}]", "role must be an object"))
                continue
            role = _validate_identifier(row.get("id"), f"roles[{index}].id", issues)
            if role:
                roles.append(role)
        duplicates = sorted(name for name, count in Counter(roles).items() if count > 1)
        if duplicates:
            issues.append(_issue("dsl.roles.duplicate", "roles", "roles must be unique", duplicates=duplicates))

    def normalize_role_variables(value: Any, path: str) -> None:
        """Canonicalize an unambiguous model alias into an agent constant."""

        if isinstance(value, list):
            for index, child in enumerate(value):
                normalize_role_variables(child, f"{path}[{index}]")
            return
        if not isinstance(value, dict):
            return
        if (
            value.get("kind") == "variable"
            and value.get("type") == "agent"
            and value.get("name") in roles
        ):
            role = str(value["name"])
            value.clear()
            value.update({"kind": "agent", "role": role})
            normalizations.append(
                {
                    "code": "dsl.role_variable_alias",
                    "path": path,
                    "action": "canonicalized typed role variable to agent constant",
                    "role": role,
                }
            )
            return
        for key, child in list(value.items()):
            normalize_role_variables(child, f"{path}.{key}")

    normalize_role_variables(dsl, "protocol_dsl")

    def validate_agent_roles(value: Any, path: str) -> None:
        if isinstance(value, list):
            for index, child in enumerate(value):
                validate_agent_roles(child, f"{path}[{index}]")
            return
        if not isinstance(value, Mapping):
            return
        if value.get("kind") == "agent" and value.get("role") not in roles:
            issues.append(
                _issue(
                    "dsl.agent.role",
                    f"{path}.role",
                    "agent term must reference a declared role",
                    observed=value.get("role"),
                )
            )
        for key, child in value.items():
            validate_agent_roles(child, f"{path}.{key}")

    validate_agent_roles(dsl, "protocol_dsl")
    terms: dict[str, str] = {}
    owners: dict[str, str] = {}
    for index, row in enumerate(dsl.get("terms", [])):
        if not isinstance(row, Mapping):
            issues.append(_issue("dsl.term.declaration", f"terms[{index}]", "term declaration must be an object"))
            continue
        name = _validate_identifier(row.get("id"), f"terms[{index}].id", issues)
        term_type = row.get("type")
        owner = row.get("owner")
        if not isinstance(term_type, str) or not term_type:
            issues.append(_issue("dsl.term.type", f"terms[{index}].type", "declared term needs a semantic type"))
        if owner is not None and owner not in roles:
            issues.append(_issue("dsl.term.owner", f"terms[{index}].owner", "term owner must be a declared role", observed=owner))
        if name and isinstance(term_type, str):
            terms[name] = term_type
            if isinstance(owner, str):
                owners[name] = owner
    long_term_keys: dict[str, Mapping[str, Any]] = {}
    for index, row in enumerate(dsl.get("long_term_keys", [])):
        if not isinstance(row, Mapping):
            issues.append(_issue("dsl.long_term_key", f"long_term_keys[{index}]", "key must be an object"))
            continue
        key_id = _validate_identifier(row.get("id"), f"long_term_keys[{index}].id", issues)
        if row.get("owner") not in roles:
            issues.append(_issue("dsl.key.owner", f"long_term_keys[{index}].owner", "key owner must be a declared role", observed=row.get("owner")))
        if key_id:
            long_term_keys[key_id] = row
    shared_keys: dict[str, Mapping[str, Any]] = {}
    for index, row in enumerate(dsl.get("shared_keys", [])):
        if not isinstance(row, Mapping):
            issues.append(_issue("dsl.shared_key", f"shared_keys[{index}]", "shared key must be an object"))
            continue
        key_id = _validate_identifier(row.get("id"), f"shared_keys[{index}].id", issues)
        key_owners = row.get("owners")
        if not isinstance(key_owners, list) or len(set(key_owners)) < 2 or any(owner not in roles for owner in key_owners):
            issues.append(_issue("dsl.shared_key.owners", f"shared_keys[{index}].owners", "shared key requires at least two declared owners"))
        if key_id:
            shared_keys[key_id] = row
    compromise_ids: list[str] = []
    for index, row in enumerate(dsl.get("compromise_capabilities", [])):
        if not isinstance(row, Mapping):
            issues.append(_issue("dsl.compromise.object", f"compromise_capabilities[{index}]", "compromise capability must be an object"))
            continue
        capability_id = _validate_identifier(row.get("id"), f"compromise_capabilities[{index}].id", issues)
        if capability_id:
            compromise_ids.append(capability_id)
        kind = row.get("kind")
        key_id = row.get("key_id")
        expected_kind = (
            "reveal_long_term_key"
            if key_id in long_term_keys
            else "reveal_shared_key"
            if key_id in shared_keys
            else None
        )
        if expected_kind is None:
            issues.append(_issue("dsl.compromise.key_missing", f"compromise_capabilities[{index}].key_id", "compromise capability must reference a declared key", observed=key_id))
        elif kind != expected_kind:
            issues.append(_issue("dsl.compromise.kind", f"compromise_capabilities[{index}].kind", "compromise kind must match the referenced key class", expected=expected_kind, observed=kind))
    if len(compromise_ids) != len(set(compromise_ids)):
        issues.append(_issue("dsl.compromise.duplicate", "compromise_capabilities", "compromise capability ids must be unique"))
    states: dict[str, Mapping[str, Any]] = {}
    for index, row in enumerate(dsl.get("states", [])):
        if not isinstance(row, Mapping):
            issues.append(_issue("dsl.state", f"states[{index}]", "state must be an object"))
            continue
        state_id = _validate_identifier(row.get("id"), f"states[{index}].id", issues)
        if row.get("owner") not in roles:
            issues.append(_issue("dsl.state.owner", f"states[{index}].owner", "state owner must be a declared role", observed=row.get("owner")))
        access_roles = row.get("access_roles", [])
        if not isinstance(access_roles, list):
            issues.append(
                _issue(
                    "dsl.state.access_roles",
                    f"states[{index}].access_roles",
                    "state access_roles must be a list of declared role identifiers",
                    expected="unique declared role identifiers",
                    observed=access_roles,
                    impact="invalid access metadata makes cross-role state ownership ambiguous",
                )
            )
        else:
            invalid_access_roles = [
                role for role in access_roles
                if not isinstance(role, str) or role not in roles
            ]
            if invalid_access_roles or len(access_roles) != len(set(map(str, access_roles))):
                issues.append(
                    _issue(
                        "dsl.state.access_roles",
                        f"states[{index}].access_roles",
                        "state access_roles must contain unique declared roles",
                        expected=sorted(roles),
                        observed=access_roles,
                        invalid=invalid_access_roles,
                        impact="invalid access metadata makes cross-role state ownership ambiguous",
                    )
                )
        if (
            not isinstance(row.get("persistent", False), bool)
            or not isinstance(row.get("initial", False), bool)
            or not isinstance(row.get("terminal", False), bool)
        ):
            issues.append(_issue("dsl.state.flags", f"states[{index}]", "persistent, initial, and terminal must be booleans", observed={key: row.get(key) for key in ("persistent", "initial", "terminal")}))
        fields = row.get("fields")
        if not isinstance(fields, list):
            issues.append(_issue("dsl.state.fields", f"states[{index}].fields", "state fields must be a list"))
        else:
            names = []
            for fidx, field in enumerate(fields):
                if not isinstance(field, Mapping):
                    issues.append(_issue("dsl.state.field", f"states[{index}].fields[{fidx}]", "state field must be an object"))
                    continue
                name = _validate_identifier(field.get("name"), f"states[{index}].fields[{fidx}].name", issues)
                if name:
                    names.append(name)
                if not isinstance(field.get("type"), str):
                    issues.append(_issue("dsl.state.field_type", f"states[{index}].fields[{fidx}].type", "state field needs a type"))
            if len(names) != len(set(names)):
                issues.append(_issue("dsl.state.field_duplicate", f"states[{index}].fields", "state field names must be unique"))
        if state_id:
            states[state_id] = row
    transitions = dsl.get("transitions")
    transition_ids: list[str] = []
    action_signatures: dict[str, tuple[str, ...]] = {}
    if not isinstance(transitions, list) or not transitions:
        issues.append(_issue("dsl.transitions", "transitions", "at least one transition is required"))
        transitions = []
    for index, transition in enumerate(transitions):
        if not isinstance(transition, Mapping):
            issues.append(_issue("dsl.transition", f"transitions[{index}]", "transition must be an object"))
            continue
        transition_id = _validate_identifier(transition.get("id"), f"transitions[{index}].id", issues)
        if transition_id:
            transition_ids.append(transition_id)
        role = transition.get("role")
        if role not in roles:
            issues.append(_issue("dsl.transition.role", f"transitions[{index}].role", "transition role must be declared", observed=role))
        scope = dict(terms)
        for fresh_index, fresh in enumerate(transition.get("fresh", [])):
            if not isinstance(fresh, Mapping):
                issues.append(_issue("dsl.fresh", f"transitions[{index}].fresh[{fresh_index}]", "fresh declaration must be an object"))
                continue
            name = _validate_identifier(fresh.get("name"), f"transitions[{index}].fresh[{fresh_index}].name", issues)
            if fresh.get("owner") != role:
                issues.append(_issue("dsl.fresh.owner", f"transitions[{index}].fresh[{fresh_index}].owner", "fresh value owner must equal transition role", role=role, observed=fresh.get("owner")))
            if name and isinstance(fresh.get("type"), str):
                scope[name] = str(fresh["type"])
        receive = transition.get("receive")
        if isinstance(receive, Mapping):
            fresh_names = {
                str(fresh.get("name"))
                for fresh in transition.get("fresh", [])
                if isinstance(fresh, Mapping) and isinstance(fresh.get("name"), str)
            }
            received_fresh = sorted(_term_variables(receive) & fresh_names)
            if received_fresh:
                issues.append(
                    _issue(
                        "dsl.receive.fresh_conflict",
                        f"transitions[{index}].receive",
                        "a transition cannot require an incoming term containing a value freshly generated by that same rule",
                        variables=received_fresh,
                        remediation=(
                            "receive the peer value without declaring it fresh, or generate the "
                            "fresh value in an earlier transition and carry it in pre_state"
                        ),
                    )
                )
            pre_receive_origins: set[str] = set()
            pre_state = transition.get("pre_state")
            if isinstance(pre_state, Mapping):
                pre_receive_origins.update(
                    name
                    for argument in pre_state.get("arguments", [])
                    for name in _term_variables(argument)
                    if isinstance(argument, Mapping)
                )
            receive_claims = {
                str(term.get("name")): str(term.get("type"))
                for _, term in _walk_terms(receive)
                if term.get("kind") == "variable"
                and isinstance(term.get("name"), str)
                and isinstance(term.get("type"), str)
            }
            for name in _term_variables(receive):
                scope.setdefault(name, terms.get(name, receive_claims.get(name, "message")))
            for term_path, term in _walk_terms(receive, f"transitions[{index}].receive"):
                if term.get("kind") == "hash":
                    hidden = sorted(
                        _term_variables(term.get("term")) - pre_receive_origins
                    )
                    if hidden:
                        issues.append(
                            _issue(
                                "dsl.receive.noninvertible_binding",
                                term_path,
                                "a received hash cannot introduce its preimage variables",
                                variables=hidden,
                                remediation=(
                                    "bind the value in pre_state first or transmit the value "
                                    "separately from its hash"
                                ),
                            )
                        )
                if term.get("kind") in {
                    "symmetric_decrypt",
                    "asymmetric_decrypt",
                    "signature_verify",
                    "projection",
                    "attacker_knowledge",
                }:
                    issues.append(
                        _issue(
                            "dsl.receive.destructor",
                            term_path,
                            "network receive patterns may contain constructors, not destructor computations; use a ciphertext/signature receive plus let_bindings",
                            observed=term.get("kind"),
                        )
                    )
        pre_id, _ = _state_instance(transition.get("pre_state"), path=f"transitions[{index}].pre_state", states=states, variables=scope, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues)
        if pre_id and role not in _state_access_roles(states.get(pre_id, {})):
            issues.append(
                _issue(
                    "dsl.state.access_denied",
                    f"transitions[{index}].pre_state",
                    "transition role is not authorized to consume this state",
                    state=pre_id,
                    expected=sorted(_state_access_roles(states.get(pre_id, {}))),
                    observed=role,
                    impact="unauthorized consumption changes the declared state ownership semantics",
                )
            )
        _type_of(receive, variables=scope, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"transitions[{index}].receive") if receive is not None else None
        bindings = transition.get("let_bindings", [])
        if not isinstance(bindings, list):
            issues.append(_issue("dsl.let_bindings", f"transitions[{index}].let_bindings", "let_bindings must be a list"))
            bindings = []
        for binding_index, binding in enumerate(bindings):
            if not isinstance(binding, Mapping):
                issues.append(_issue("dsl.let_binding", f"transitions[{index}].let_bindings[{binding_index}]", "let binding must be an object"))
                continue
            name = _validate_identifier(binding.get("name"), f"transitions[{index}].let_bindings[{binding_index}].name", issues)
            binding_term = binding.get("term")
            if (
                isinstance(receive, Mapping)
                and receive.get("kind") == "variable"
                and isinstance(binding_term, Mapping)
                and binding_term.get("kind")
                in {"symmetric_decrypt", "asymmetric_decrypt"}
                and isinstance(binding_term.get("message"), Mapping)
                and binding_term["message"].get("kind") == "variable"
                and binding_term["message"].get("name") == receive.get("name")
            ):
                expected_kind = (
                    "symmetric_encrypt"
                    if binding_term.get("kind") == "symmetric_decrypt"
                    else "asymmetric_encrypt"
                )
                issues.append(
                    _issue(
                        "dsl.decrypt.unvalidated_ciphertext",
                        f"transitions[{index}].receive",
                        (
                            "raw received ciphertext must be validated by a matching "
                            "encryption-constructor receive pattern before its plaintext "
                            "can drive acceptance events"
                        ),
                        expected=expected_kind,
                        observed="variable_then_destructor",
                        transition=transition.get("id"),
                        ciphertext=receive.get("name"),
                        impact=(
                            "Tamarin destructors on arbitrary non-ciphertext terms remain "
                            "symbolic and can otherwise create unauthenticated accept traces"
                        ),
                    )
                )
            derived_type = _type_of(binding.get("term"), variables=scope, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"transitions[{index}].let_bindings[{binding_index}].term")
            if name and derived_type:
                declared_result = binding.get("result_type")
                if isinstance(declared_result, str) and declared_result:
                    if derived_type not in {"plaintext", "message"} and declared_result != derived_type:
                        issues.append(_issue(
                            "dsl.let_binding.result_type",
                            f"transitions[{index}].let_bindings[{binding_index}].result_type",
                            "result_type may refine only an erased plaintext/message result",
                            derived=derived_type,
                            observed=declared_result,
                        ))
                    else:
                        scope[name] = declared_result
                else:
                    explicit_claims = _variable_type_claims(transition, name)
                    if derived_type in {"plaintext", "message"} and len(explicit_claims) == 1:
                        scope[name] = next(iter(explicit_claims))
                        normalizations.append({
                            "code": "dsl.let_binding_explicit_type_refinement",
                            "path": f"transitions[{index}].let_bindings[{binding_index}]",
                            "from": derived_type,
                            "to": scope[name],
                        })
                    else:
                        scope[name] = derived_type
        required_knowledge = transition.get("requires_knowledge", [])
        if not isinstance(required_knowledge, list):
            issues.append(
                _issue(
                    "dsl.knowledge.list",
                    f"transitions[{index}].requires_knowledge",
                    "requires_knowledge must be an array of identifier strings",
                    observed_type=type(required_knowledge).__name__,
                )
            )
            required_knowledge = []
        for required_index, key_id in enumerate(required_knowledge):
            if not isinstance(key_id, str):
                issues.append(
                    _issue(
                        "dsl.knowledge.identifier",
                        f"transitions[{index}].requires_knowledge[{required_index}]",
                        "required knowledge must be a declared identifier string, not a term object",
                        observed=key_id,
                    )
                )
                continue
            # Role identifiers denote public agent constants.  They may be
            # listed explicitly in initial/requires knowledge by a model, but
            # they do not require a setup fact and are ignored by the compiler.
            if (
                key_id not in long_term_keys
                and key_id not in shared_keys
                and key_id not in terms
                and key_id not in roles
            ):
                issues.append(_issue("dsl.knowledge.unknown", f"transitions[{index}].requires_knowledge[{required_index}]", "required knowledge is not declared", observed=key_id))
            if key_id in long_term_keys and long_term_keys[key_id].get("owner") != role:
                issues.append(_issue("dsl.invalid_key_ownership", f"transitions[{index}].requires_knowledge[{required_index}]", "role cannot require another role's private key", role=role, key_id=key_id, owner=long_term_keys[key_id].get("owner")))
            if key_id in shared_keys and role not in shared_keys[key_id].get("owners", []):
                issues.append(_issue("dsl.invalid_key_ownership", f"transitions[{index}].requires_knowledge[{required_index}]", "role is not an owner of this shared key", role=role, key_id=key_id))
        explicit_requirements = {
            item for item in required_knowledge if isinstance(item, str)
        }
        private_uses = {
            str(term.get("key_id"))
            for value in (
                transition.get("receive"),
                transition.get("send"),
                *(binding.get("term") for binding in bindings if isinstance(binding, Mapping)),
            )
            for _, term in _walk_terms(value)
            if term.get("kind") in {"shared_key", "long_term_private_key"}
            and isinstance(term.get("key_id"), str)
        }
        for key_id in sorted(private_uses - explicit_requirements):
            issues.append(
                _issue(
                    "dsl.knowledge.requirement_missing",
                    f"transitions[{index}].requires_knowledge",
                    "private/shared key use must be declared explicitly in requires_knowledge",
                    role=role,
                    key_id=key_id,
                )
            )
        send = transition.get("send")
        if send is not None:
            _type_of(send, variables=scope, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"transitions[{index}].send")
            for term_path, term in _network_secret_paths(send, f"transitions[{index}].send"):
                if term.get("kind") == "long_term_private_key":
                    issues.append(_issue("dsl.private_key_network_leak", term_path, "long-term private keys cannot be output to the network", key_id=term.get("key_id")))
                if term.get("kind") == "shared_key":
                    issues.append(_issue("dsl.shared_key_network_leak", term_path, "shared keys cannot be output to the network", key_id=term.get("key_id")))
            for term_path, term in _walk_terms(send, f"transitions[{index}].send"):
                if term.get("kind") == "long_term_private_key" and long_term_keys.get(str(term.get("key_id")), {}).get("owner") != role:
                    issues.append(_issue("dsl.invalid_key_ownership", term_path, "role cannot use another role's private key", role=role, key_id=term.get("key_id")))
        post_id, _ = _state_instance(transition.get("post_state"), path=f"transitions[{index}].post_state", states=states, variables=scope, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues)
        if post_id and role not in _state_access_roles(states.get(post_id, {})):
            issues.append(
                _issue(
                    "dsl.state.access_denied",
                    f"transitions[{index}].post_state",
                    "transition role is not authorized to produce this state",
                    state=post_id,
                    expected=sorted(_state_access_roles(states.get(post_id, {}))),
                    observed=role,
                    impact="unauthorized production changes the declared state ownership semantics",
                )
            )
        actions = transition.get("emitted_actions")
        if not isinstance(actions, list):
            issues.append(_issue("dsl.actions", f"transitions[{index}].emitted_actions", "emitted_actions must be a list", expected="an array, which may be empty for an internal transition", observed=actions))
        else:
            for aindex, action in enumerate(actions):
                if not isinstance(action, Mapping):
                    issues.append(_issue("dsl.action", f"transitions[{index}].emitted_actions[{aindex}]", "action must be an object"))
                    continue
                name = _validate_identifier(action.get("name"), f"transitions[{index}].emitted_actions[{aindex}].name", issues)
                args = action.get("arguments")
                if not isinstance(args, list):
                    issues.append(_issue("dsl.action.arguments", f"transitions[{index}].emitted_actions[{aindex}].arguments", "action arguments must be a list"))
                    continue
                types = tuple(_type_of(term, variables=scope, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"transitions[{index}].emitted_actions[{aindex}].arguments[{term_index}]") or "unknown" for term_index, term in enumerate(args))
                if name and name in action_signatures and action_signatures[name] != types:
                    issues.append(_issue("dsl.action.arity_type_drift", f"transitions[{index}].emitted_actions[{aindex}]", "action signature must be stable", action=name, expected=action_signatures[name], observed=types))
                elif name:
                    action_signatures[name] = types
    duplicates = sorted(name for name, count in Counter(transition_ids).items() if count > 1)
    if duplicates:
        issues.append(_issue("dsl.transition.duplicate", "transitions", "transition ids must be unique", duplicates=duplicates))
    honest_trace = dsl.get("honest_trace")
    if not isinstance(honest_trace, list) or not honest_trace or any(item not in transition_ids for item in honest_trace):
        issues.append(_issue("dsl.honest_trace", "honest_trace", "honest trace must reference declared transitions", observed=honest_trace))
    properties = dsl.get("security_properties")
    property_ids: list[str] = []
    if not isinstance(properties, list) or not properties:
        issues.append(_issue("dsl.properties", "security_properties", "at least one security property is required"))
        properties = []
    for index, prop in enumerate(properties):
        if not isinstance(prop, Mapping):
            issues.append(_issue("dsl.property", f"security_properties[{index}]", "property must be an object"))
            continue
        prop_id = _validate_identifier(prop.get("id"), f"security_properties[{index}].id", issues)
        if prop_id:
            property_ids.append(prop_id)
        if prop.get("kind") not in PROPERTY_KINDS:
            issues.append(_issue("dsl.property.kind", f"security_properties[{index}].kind", "unsupported property kind", observed=prop.get("kind")))
        events = prop.get("events")
        exceptions = prop.get("compromise_exceptions", [])
        if not isinstance(exceptions, list) or any(item not in compromise_ids for item in exceptions):
            issues.append(
                _issue(
                    "dsl.property.compromise_exception",
                    f"security_properties[{index}].compromise_exceptions",
                    "compromise exceptions must reference declared capability ids",
                    observed=exceptions,
                    declared=sorted(compromise_ids),
                )
            )
        if not isinstance(events, list) or not events:
            issues.append(_issue("dsl.property.events", f"security_properties[{index}].events", "property requires bound action events"))
            continue
        for eindex, event in enumerate(events):
            if not isinstance(event, Mapping) or event.get("action") not in action_signatures:
                issues.append(_issue("dsl.property.action_missing", f"security_properties[{index}].events[{eindex}].action", "property action must be emitted by a transition", observed=event.get("action") if isinstance(event, Mapping) else None))
                continue
            args = event.get("arguments")
            if not isinstance(args, list) or len(args) != len(action_signatures[str(event["action"])]):
                issues.append(_issue("dsl.property.action_arity", f"security_properties[{index}].events[{eindex}].arguments", "property action arity must match emission", expected=len(action_signatures[str(event["action"])]), observed=len(args) if isinstance(args, list) else None))
    if isinstance(honest_trace, list) and honest_trace and all(item in transition_ids for item in honest_trace):
        by_id = {
            str(row.get("id")): row
            for row in transitions
            if isinstance(row, Mapping) and isinstance(row.get("id"), str)
        }
        expected_witness_actions = [
            str(action.get("name"))
            for transition_id in honest_trace
            for action in by_id[transition_id].get("emitted_actions", [])
            if isinstance(action, Mapping) and isinstance(action.get("name"), str)
        ]
        honest_action_positions: dict[str, list[int]] = {}
        for trace_position, transition_id in enumerate(honest_trace):
            for action in by_id[transition_id].get("emitted_actions", []):
                if isinstance(action, Mapping) and isinstance(action.get("name"), str):
                    honest_action_positions.setdefault(str(action["name"]), []).append(trace_position)
        ordered_property_kinds = {
            "aliveness",
            "weak_agreement",
            "noninjective_agreement",
            "injective_agreement",
            "session_key_consistency",
        }
        for property_index, prop in enumerate(properties):
            if not isinstance(prop, Mapping) or prop.get("kind") not in ordered_property_kinds:
                continue
            events = prop.get("events")
            if not isinstance(events, list) or len(events) < 2:
                continue
            first = events[0] if isinstance(events[0], Mapping) else {}
            last = events[-1] if isinstance(events[-1], Mapping) else {}
            first_positions = honest_action_positions.get(str(first.get("action")), [])
            last_positions = honest_action_positions.get(str(last.get("action")), [])
            if first_positions and last_positions and not any(
                witness <= trigger
                for witness in first_positions
                for trigger in last_positions
            ):
                issues.append(
                    _issue(
                        "dsl.property.event_order",
                        f"security_properties[{property_index}].events",
                        "agreement events are reversed: events[0] must be the earlier witness and events[-1] the later trigger",
                        witness_action=first.get("action"),
                        trigger_action=last.get("action"),
                    )
                )
        witnesses = [
            (index, row)
            for index, row in enumerate(properties)
            if isinstance(row, Mapping) and row.get("kind") == "exists_trace"
        ]
        if not witnesses:
            issues.append(
                _issue(
                    "dsl.honest_trace.witness_missing",
                    "security_properties",
                    "honest_trace requires an exists_trace witness property",
                    expected=expected_witness_actions,
                    observed=[],
                    impact="without an exists-trace witness the declared honest execution is never checked for reachability",
                )
            )
        canonical_witnesses: list[str] = []
        observed_witnesses: list[list[str]] = []
        for witness_index, (property_index, witness) in enumerate(witnesses):
            observed_actions = [
                str(event.get("action"))
                for event in witness.get("events", [])
                if isinstance(event, Mapping) and isinstance(event.get("action"), str)
            ]
            observed_witnesses.append(observed_actions)
            if observed_actions == expected_witness_actions:
                canonical_witnesses.append(str(witness.get("id")))
            elif not _is_ordered_subsequence(observed_actions, expected_witness_actions):
                issues.append(
                    _issue(
                        "dsl.honest_trace.witness_order",
                        f"security_properties[{property_index}].events",
                        "focused exists_trace events must be an ordered subsequence of honest_trace actions",
                        expected=expected_witness_actions,
                        observed=observed_actions,
                        witness_index=witness_index,
                        impact="events outside the honest trace or in a conflicting order do not describe the declared execution",
                    )
                )
        if witnesses and not canonical_witnesses:
            issues.append(
                _issue(
                    "dsl.honest_trace.witness_coverage",
                    "security_properties",
                    "at least one canonical exists_trace witness must cover every observable honest_trace action in order",
                    expected=expected_witness_actions,
                    observed=observed_witnesses,
                    impact="a canonical witness is required to check reachability of the complete declared honest execution",
                )
            )
    if len(property_ids) != len(set(property_ids)):
        issues.append(_issue("dsl.property.duplicate", "security_properties", "property ids must be unique"))
    knowledge = analyze_knowledge_flow(dsl)
    lifecycle = analyze_state_lifecycle(dsl)
    issues.extend(deepcopy(knowledge.get("violations", [])))
    issues.extend(deepcopy(lifecycle.get("violations", [])))
    return {"schema_version": SCHEMA_VERSION, "passed": not issues, "checked_constraints": ["typed_terms", "key_ownership", "crypto_operand_types", "explicit_key_requirements", "network_constructor_receive", "receive_fresh_disjointness", "network_secrets", "knowledge_constructability", "state_producer_consumer", "explicit_state_access", "explicit_terminal_state", "unconsumed_linear_state", "backward_liveness", "action_property_binding", "property_event_order", "honest_trace_witness_order", "honest_trace_witness_coverage", "typed_compromise_mapping"], "violations": issues, "normalizations": normalizations, "protocol_dsl": dsl, "protocol_dsl_sha256": canonical_hash(dsl), "knowledge_flow": knowledge, "state_lifecycle": lifecycle, "action_signatures": {name: list(types) for name, types in sorted(action_signatures.items())}}


def _safe_name(prefix: str, value: str) -> str:
    return prefix + "_" + re.sub(r"[^A-Za-z0-9_]", "_", value)


def render_typed_term(
    term: Mapping[str, Any],
    *,
    role_constants: Mapping[str, str],
    fresh_names: frozenset[str] = frozenset(),
    private_key_ids: frozenset[str] = frozenset(),
) -> str:
    kind = term["kind"]
    if kind == "variable":
        name = str(term["name"])
        return "~" + name if name in fresh_names else name
    if kind == "agent":
        return role_constants[str(term["role"])]
    if kind == "public_constant":
        return "'" + str(term["value"]).replace("'", "") + "'"
    if kind == "tuple":
        return "<" + ", ".join(render_typed_term(item, role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) for item in term["items"]) + ">"
    if kind == "hash":
        return "h(" + render_typed_term(term["term"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "symmetric_encrypt":
        return "senc(" + render_typed_term(term["message"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["key"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "symmetric_decrypt":
        return "sdec(" + render_typed_term(term["message"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["key"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "asymmetric_encrypt":
        return "aenc(" + render_typed_term(term["message"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["key"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "asymmetric_decrypt":
        return "adec(" + render_typed_term(term["message"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["key"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "signature":
        return "sign(" + render_typed_term(term["message"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["key"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "signature_verify":
        return "verify(" + render_typed_term(term["signature"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["message"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["key"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "mac":
        return "mac(" + render_typed_term(term["message"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ", " + render_typed_term(term["key"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "public_key":
        key_id = str(term["key_id"])
        return "pk(ltk_" + key_id + ")" if key_id in private_key_ids else "pk_" + key_id
    if kind == "long_term_private_key":
        return "ltk_" + str(term["key_id"])
    if kind == "shared_key":
        return "key_" + str(term["key_id"])
    if kind == "dh_exponent":
        return render_typed_term(term["term"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids)
    if kind == "dh_share":
        return "'g' ^ " + render_typed_term(term["term"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids)
    if kind == "dh_power":
        return "(" + render_typed_term(term["base"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ") ^ " + render_typed_term(term["exponent"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids)
    if kind == "projection":
        return "proj" + str(term["index"] + 1) + "(" + render_typed_term(term["term"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) + ")"
    if kind == "attacker_knowledge":
        return render_typed_term(term["term"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids)
    raise ValueError(f"unsupported typed term kind: {kind}")


def _fact(name: str, arguments: Sequence[str], *, persistent: bool = False) -> dict[str, Any]:
    return {"name": name, "arguments": list(arguments), "persistent": persistent}


def _formula_event(action: str, args: Sequence[str], timepoint: str) -> dict[str, Any]:
    return {"kind": "action", "fact": _fact(action, args), "timepoint": "#" + timepoint}


def _combine(kind: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    if not rows:
        return {"kind": "boolean", "value": True}
    if len(rows) == 1:
        return dict(rows[0])
    return {"kind": kind, "operands": [dict(row) for row in rows]}


def _formula_variables(terms: Sequence[Mapping[str, Any]], timepoints: Sequence[str]) -> list[dict[str, str]]:
    names: list[str] = []
    for term in terms:
        names.extend(sorted(_term_variables(term)))
    rows = [{"name": name, "sort": "message"} for name in dict.fromkeys(names)]
    rows.extend(
        {"name": name, "sort": "time"} for name in dict.fromkeys(timepoints)
    )
    return rows


def compile_property_ast(dsl: Mapping[str, Any], action_signatures: Mapping[str, Sequence[str]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    role_constants = {str(row["id"]): "'" + str(row["id"]) + "'" for row in dsl.get("roles", []) if isinstance(row, Mapping)}
    action_producers: dict[str, set[str]] = defaultdict(set)
    for transition in dsl.get("transitions", []):
        if not isinstance(transition, Mapping) or not isinstance(
            transition.get("id"), str
        ):
            continue
        for action in transition.get("emitted_actions", []):
            if isinstance(action, Mapping) and isinstance(action.get("name"), str):
                action_producers[str(action["name"])].add(str(transition["id"]))
    property_rows: list[dict[str, Any]] = []
    lemma_units: list[dict[str, Any]] = []
    for prop in dsl.get("security_properties", []):
        if not isinstance(prop, Mapping):
            continue
        events = [row for row in prop.get("events", []) if isinstance(row, Mapping)]
        compiled_events: list[tuple[dict[str, Any], list[Mapping[str, Any]], str]] = []
        timepoint_by_producer: dict[tuple[str, str | int], str] = {}
        for index, event in enumerate(events):
            action_name = str(event["action"])
            producers = action_producers.get(action_name, set())
            producer_key: tuple[str, str | int] = (
                ("transition", next(iter(producers)))
                if len(producers) == 1
                else ("event", index)
            )
            if producer_key not in timepoint_by_producer:
                timepoint_by_producer[producer_key] = chr(
                    ord("i") + len(timepoint_by_producer)
                )
            timepoint = timepoint_by_producer[producer_key]
            raw_terms = [term for term in event.get("arguments", []) if isinstance(term, Mapping)]
            args = [render_typed_term(term, role_constants=role_constants) for term in raw_terms]
            compiled_events.append((_formula_event(action_name, args, timepoint), raw_terms, timepoint))
        kind = str(prop["kind"])
        trace_quantifier = "exists-trace" if kind == "exists_trace" else "all-traces"
        def compromise_exception_formulas(bound_timepoint: str) -> list[dict[str, Any]]:
            exceptions = [row for row in prop.get("compromise_exceptions", []) if isinstance(row, str)]
            compromise_map = {
                str(row.get("id")): row
                for row in dsl.get("compromise_capabilities", [])
                if isinstance(row, Mapping)
            }
            formulas: list[dict[str, Any]] = []
            for eindex, exception in enumerate(exceptions):
                capability = compromise_map.get(exception)
                if not capability:
                    continue
                action = _safe_name("Reveal", str(capability.get("key_id") or exception))
                key_id = str(capability.get("key_id"))
                key_row = next((row for row in dsl.get("long_term_keys", []) if isinstance(row, Mapping) and str(row.get("id")) == key_id), None)
                shared_row = next((row for row in dsl.get("shared_keys", []) if isinstance(row, Mapping) and str(row.get("id")) == key_id), None)
                args = (
                    [role_constants[str(key_row["owner"])]]
                    if isinstance(key_row, Mapping)
                    else [role_constants[str(owner)] for owner in shared_row.get("owners", [])]
                    if isinstance(shared_row, Mapping)
                    else []
                )
                timepoint = "r" + str(eindex)
                formulas.append(
                    {
                        "kind": "quantifier",
                        "quantifier": "exists",
                        "variables": [{"name": timepoint, "sort": "time"}],
                        "body": _combine(
                            "and",
                            [
                                _formula_event(action, args, timepoint),
                                {"kind": "order", "left": "#" + timepoint, "right": "#" + bound_timepoint, "operator": "<"},
                            ],
                        ),
                    }
                )
            return formulas

        if kind == "exists_trace":
            ordered_events: list[Mapping[str, Any]] = [row[0] for row in compiled_events]
            ordered_timepoints = list(
                dict.fromkeys(row[2] for row in compiled_events)
            )
            ordered_events.extend(
                {
                    "kind": "order",
                    "left": "#" + ordered_timepoints[index],
                    "right": "#" + ordered_timepoints[index + 1],
                    "operator": "<",
                }
                for index in range(len(ordered_timepoints) - 1)
            )
            body = _combine("and", ordered_events)
            all_terms = [term for _, terms, _ in compiled_events for term in terms]
            formula = {"kind": "quantifier", "quantifier": "exists", "variables": _formula_variables(all_terms, [row[2] for row in compiled_events]), "body": body}
        elif kind == "secrecy":
            trigger, trigger_terms, trigger_time = compiled_events[0]
            secret_term = prop.get("secret")
            if not isinstance(secret_term, Mapping) and trigger_terms:
                secret_term = trigger_terms[-1]
            secret_text = render_typed_term(secret_term, role_constants=role_constants) if isinstance(secret_term, Mapping) else "secret"
            know = _formula_event("K", [secret_text], "j")
            exception_events = compromise_exception_formulas("j")
            right = _combine("or", exception_events) if exception_events else {"kind": "boolean", "value": False}
            implication = {"kind": "implies", "left": _combine("and", [trigger, know]), "right": right}
            formula_terms = [*trigger_terms, secret_term] if isinstance(secret_term, Mapping) else trigger_terms
            formula = {"kind": "quantifier", "quantifier": "all", "variables": _formula_variables(formula_terms, [trigger_time, "j"]), "body": implication}
        else:
            trigger, trigger_terms, trigger_time = compiled_events[-1]
            peer, peer_terms, peer_time = compiled_events[0]
            if kind in {"aliveness", "weak_agreement"}:
                # Positional convention for correspondence properties:
                # argument 0 is the participating peer, argument 1 is the
                # claimed counterpart, and remaining arguments are agreement
                # data. Aliveness binds only the peer; weak agreement binds
                # both identities; stronger variants bind every argument.
                keep_prefix = 1 if kind == "aliveness" else 2

                def decouple(term: Mapping[str, Any], suffix: str, slot: int) -> dict[str, Any]:
                    row = deepcopy(dict(term))
                    if row.get("kind") == "agent":
                        return {"kind": "variable", "name": f"agent_slot_{slot}{suffix}", "type": "agent"}
                    if row.get("kind") == "public_constant":
                        return {"kind": "variable", "name": f"public_slot_{slot}{suffix}", "type": str(row.get("type") or "public_data")}
                    if row.get("kind") == "variable" and isinstance(row.get("name"), str):
                        row["name"] = str(row["name"]) + suffix
                    for key in ("term", "message", "key", "base", "exponent", "signature"):
                        if isinstance(row.get(key), Mapping):
                            row[key] = decouple(row[key], suffix, slot)
                    if isinstance(row.get("items"), list):
                        row["items"] = [decouple(item, suffix, slot) if isinstance(item, Mapping) else item for item in row["items"]]
                    return row

                peer_terms = [
                    term if index < keep_prefix else decouple(term, "_peer", index)
                    for index, term in enumerate(peer_terms)
                ]
                peer_args = [render_typed_term(term, role_constants=role_constants) for term in peer_terms]
                peer = _formula_event(str(events[0]["action"]), peer_args, peer_time)
            peer_body: dict[str, Any] = peer
            if (
                kind in {"aliveness", "weak_agreement", "noninjective_agreement", "injective_agreement", "session_key_consistency"}
                and peer_time != trigger_time
            ):
                peer_body = _combine("and", [peer, {"kind": "order", "left": "#" + peer_time, "right": "#" + trigger_time, "operator": "<"}])
            trigger_names = set().union(*(_term_variables(term) for term in trigger_terms)) if trigger_terms else set()
            exists_variables = [
                row
                for row in _formula_variables(peer_terms, [peer_time])
                if row["sort"] == "time" or row["name"] not in trigger_names
            ]
            if kind == "injective_agreement":
                duplicate_time = "k"
                duplicate = _formula_event(str(events[-1]["action"]), [render_typed_term(term, role_constants=role_constants) for term in trigger_terms], duplicate_time)
                uniqueness = {
                    "kind": "not",
                    "operand": {
                        "kind": "quantifier",
                        "quantifier": "exists",
                        "variables": [{"name": duplicate_time, "sort": "time"}],
                        "body": _combine(
                            "and",
                            [
                                duplicate,
                                {
                                    "kind": "not",
                                    "operand": {"kind": "equality", "left": "#" + duplicate_time, "right": "#" + trigger_time, "operator": "="},
                                },
                            ],
                        ),
                    },
                }
                peer_body = _combine("and", [peer_body, uniqueness])
            consequent = {"kind": "quantifier", "quantifier": "exists", "variables": exists_variables, "body": peer_body}
            exceptions = compromise_exception_formulas(trigger_time)
            right = _combine("or", [consequent, *exceptions]) if exceptions else consequent
            formula = {"kind": "quantifier", "quantifier": "all", "variables": _formula_variables(trigger_terms, [trigger_time]), "body": {"kind": "implies", "left": trigger, "right": right}}
        unit = {"kind": "lemma", "name": str(prop["id"]), "trace_quantifier": trace_quantifier, "attributes": [], "formula": formula}
        property_rows.append({"id": prop["id"], "kind": kind, "events": deepcopy(events), "formula_ast": formula, "trace_quantifier": trace_quantifier})
        lemma_units.append(unit)
    ast = {"schema_version": SCHEMA_VERSION, "source": "deterministic_protocol_dsl_compiler", "properties": property_rows, "action_signatures": {name: list(types) for name, types in sorted(action_signatures.items())}}
    ast["property_ast_sha256"] = canonical_hash(ast)
    return ast, lemma_units


def compile_protocol_dsl(raw: Mapping[str, Any]) -> dict[str, Any]:
    validation = validate_protocol_dsl(raw)
    if not validation["passed"]:
        codes = ", ".join(row["code"] for row in validation["violations"][:8])
        raise ValueError(f"protocol DSL validation failed: {codes}")
    dsl = validation["protocol_dsl"]
    role_constants = {str(row["id"]): "'" + str(row["id"]) + "'" for row in dsl["roles"]}
    long_term_keys = {str(row["id"]): row for row in dsl.get("long_term_keys", [])}
    shared_keys = {str(row["id"]): row for row in dsl.get("shared_keys", [])}
    states = {str(row["id"]): row for row in dsl.get("states", [])}
    builtins: set[str] = set()
    functions: set[tuple[str, int]] = set()
    for transition in dsl["transitions"]:
        crypto_roots = [transition.get("receive"), transition.get("send")]
        crypto_roots.extend(
            binding.get("term")
            for binding in transition.get("let_bindings", [])
            if isinstance(binding, Mapping)
        )
        for root in crypto_roots:
            for _, term in _walk_terms(root):
                kind = term.get("kind")
                builtins |= {
                    "hash": {"hashing"},
                    "symmetric_encrypt": {"symmetric-encryption"},
                    "symmetric_decrypt": {"symmetric-encryption"},
                    "asymmetric_encrypt": {"asymmetric-encryption"},
                    "asymmetric_decrypt": {"asymmetric-encryption"},
                    "signature": {"signing"},
                    "signature_verify": {"signing"},
                    "dh_exponent": {"diffie-hellman"},
                    "dh_share": {"diffie-hellman"},
                    "dh_power": {"diffie-hellman"},
                }.get(str(kind), set())
                if kind == "mac":
                    functions.add(("mac", 2))
                if kind == "projection":
                    functions.add(("proj" + str(int(term.get("index", 0)) + 1), 1))
    units: list[dict[str, Any]] = []
    plan_rules: list[dict[str, Any]] = []
    for key_id, row in sorted(long_term_keys.items()):
        owner = str(row["owner"])
        action = _safe_name("Registered", key_id)
        rule = {"kind": "rule", "name": _safe_name("SetupLtk", key_id), "let_bindings": [], "premises": [_fact("Fr", ["~ltk_" + key_id])], "actions": [_fact(action, [role_constants[owner]])], "conclusions": [_fact(_safe_name("Ltk", key_id), [role_constants[owner], "~ltk_" + key_id], persistent=True), _fact(_safe_name("Pk", key_id), [role_constants[owner], "pk(~ltk_" + key_id + ")"], persistent=True), _fact("Out", ["pk(~ltk_" + key_id + ")"])]}
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "setup", "key_id": key_id})
    for key_id, row in sorted(shared_keys.items()):
        owners_list = [str(owner) for owner in row["owners"]]
        rule = {"kind": "rule", "name": _safe_name("SetupShared", key_id), "let_bindings": [], "premises": [_fact("Fr", ["~key_" + key_id])], "actions": [_fact(_safe_name("Registered", key_id), [role_constants[owner] for owner in owners_list])], "conclusions": [_fact(_safe_name("Shared", key_id), [*(role_constants[owner] for owner in owners_list), "~key_" + key_id], persistent=True)]}
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "setup", "key_id": key_id})
    for state_id, state in sorted(states.items()):
        if not state.get("initial"):
            continue
        owner = str(state["owner"])
        args = [role_constants[owner]]
        premises: list[dict[str, Any]] = []
        for field in state.get("fields", []):
            name = str(field["name"])
            premises.append(_fact("Fr", ["~" + name]))
            args.append("~" + name)
        fact_name = _safe_name("State", state_id)
        rule = {"kind": "rule", "name": _safe_name("SetupState", state_id), "let_bindings": [], "premises": premises, "actions": [_fact(_safe_name("Initialized", state_id), [role_constants[owner]])], "conclusions": [_fact(fact_name, args, persistent=bool(state.get("persistent")))]}
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "state_setup", "state": state_id})
    # Tamarin encodes fresh-name variables with the ``~`` sort marker.  When a
    # fresh value is carried through a state fact, the consuming rule must use
    # that same sort even though it does not contain a new ``Fr`` premise.
    # Track direct state-field provenance so the marker is preserved across
    # protocol steps instead of silently changing ``~x`` into message-sort
    # ``x`` at the state boundary.
    state_fresh_positions: dict[str, set[int]] = {
        state_id: (set(range(len(state.get("fields", [])))) if state.get("initial") else set())
        for state_id, state in states.items()
    }
    for producer in dsl["transitions"]:
        post = producer.get("post_state")
        if not isinstance(post, Mapping):
            continue
        producer_fresh = {
            str(row["name"])
            for row in producer.get("fresh", [])
            if isinstance(row, Mapping) and isinstance(row.get("name"), str)
        }
        for position, argument in enumerate(post.get("arguments", [])):
            if (
                isinstance(argument, Mapping)
                and argument.get("kind") == "variable"
                and str(argument.get("name")) in producer_fresh
            ):
                state_fresh_positions.setdefault(str(post["state"]), set()).add(position)
    for index, transition in enumerate(dsl["transitions"]):
        role = str(transition["role"])
        fresh_name_set = {
            str(row["name"])
            for row in transition.get("fresh", [])
            if isinstance(row, Mapping) and isinstance(row.get("name"), str)
        }
        pre_state_for_sorts = transition.get("pre_state")
        if isinstance(pre_state_for_sorts, Mapping):
            carried_positions = state_fresh_positions.get(str(pre_state_for_sorts["state"]), set())
            for position, argument in enumerate(pre_state_for_sorts.get("arguments", [])):
                if (
                    position in carried_positions
                    and isinstance(argument, Mapping)
                    and argument.get("kind") == "variable"
                    and isinstance(argument.get("name"), str)
                ):
                    fresh_name_set.add(str(argument["name"]))
        fresh_names = frozenset(fresh_name_set)
        private_key_ids = frozenset(
            str(item)
            for item in transition.get("requires_knowledge", [])
            if str(item) in long_term_keys
        )
        premises: list[dict[str, Any]] = []
        conclusions: list[dict[str, Any]] = []
        for fresh in transition.get("fresh", []):
            premises.append(_fact("Fr", ["~" + str(fresh["name"])]))
        for key_id in sorted(set(str(item) for item in transition.get("requires_knowledge", []))):
            if key_id in long_term_keys:
                owner = str(long_term_keys[key_id]["owner"])
                premises.append(_fact(_safe_name("Ltk", key_id), [role_constants[owner], "ltk_" + key_id], persistent=True))
            elif key_id in shared_keys:
                owners_list = [str(owner) for owner in shared_keys[key_id]["owners"]]
                premises.append(_fact(_safe_name("Shared", key_id), [*(role_constants[owner] for owner in owners_list), "key_" + key_id], persistent=True))
        public_key_ids = {
            str(term.get("key_id"))
            for field in ("receive", "send")
            for _, term in _walk_terms(transition.get(field))
            if term.get("kind") == "public_key" and isinstance(term.get("key_id"), str)
        }
        for binding in transition.get("let_bindings", []):
            if isinstance(binding, Mapping):
                public_key_ids |= {
                    str(term.get("key_id"))
                    for _, term in _walk_terms(binding.get("term"))
                    if term.get("kind") == "public_key" and isinstance(term.get("key_id"), str)
                }
        for key_id in sorted(public_key_ids - private_key_ids):
            owner = str(long_term_keys[key_id]["owner"])
            premises.append(_fact(_safe_name("Pk", key_id), [role_constants[owner], "pk_" + key_id], persistent=True))
        pre = transition.get("pre_state")
        if isinstance(pre, Mapping):
            state = states[str(pre["state"])]
            args = [role_constants[role], *(render_typed_term(term, role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) for term in pre.get("arguments", []))]
            premises.append(_fact(_safe_name("State", str(pre["state"])), args, persistent=bool(state.get("persistent"))))
        receive = transition.get("receive")
        if isinstance(receive, Mapping):
            premises.append(_fact("In", [render_typed_term(receive, role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids)]))
        actions = [_fact(str(action["name"]), [render_typed_term(term, role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) for term in action.get("arguments", [])]) for action in transition.get("emitted_actions", [])]
        send = transition.get("send")
        if isinstance(send, Mapping):
            conclusions.append(_fact("Out", [render_typed_term(send, role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids)]))
        post = transition.get("post_state")
        if isinstance(post, Mapping):
            state = states[str(post["state"])]
            args = [role_constants[role], *(render_typed_term(term, role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids) for term in post.get("arguments", []))]
            conclusions.append(_fact(_safe_name("State", str(post["state"])), args, persistent=bool(state.get("persistent"))))
        let_bindings = [{"name": str(binding["name"]), "term": render_typed_term(binding["term"], role_constants=role_constants, fresh_names=fresh_names, private_key_ids=private_key_ids)} for binding in transition.get("let_bindings", []) if isinstance(binding, Mapping)]
        for binding in transition.get("let_bindings", []):
            if isinstance(binding, Mapping) and isinstance(binding.get("term"), Mapping) and binding["term"].get("kind") == "signature_verify":
                # `true` is the nullary constructor provided by Tamarin's
                # signing builtin. Quoting it creates an unrelated constant.
                actions.append(_fact("Eq", [str(binding["name"]), "true"]))
        rule = {"kind": "rule", "name": _safe_name("Step", str(transition["id"])), "let_bindings": let_bindings, "premises": premises, "actions": actions, "conclusions": conclusions}
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "transition", "transition_id": transition["id"], "step": index + 1, "consumes_state": pre.get("state") if isinstance(pre, Mapping) else None, "produces_state": post.get("state") if isinstance(post, Mapping) else None, "actions": [action["name"] for action in transition.get("emitted_actions", [])]})
    # Compromise rules are backend-owned and cannot be omitted or silently altered.
    compromise_actions: dict[str, str] = {}
    for capability in dsl.get("compromise_capabilities", []):
        if not isinstance(capability, Mapping):
            continue
        key_id = str(capability.get("key_id"))
        action = _safe_name("Reveal", key_id)
        compromise_actions[str(capability["id"])] = action
        if key_id in long_term_keys:
            owner = str(long_term_keys[key_id]["owner"])
            rule = {"kind": "rule", "name": _safe_name("Compromise", str(capability["id"])), "let_bindings": [], "premises": [_fact(_safe_name("Ltk", key_id), [role_constants[owner], "ltk_" + key_id], persistent=True)], "actions": [_fact(action, [role_constants[owner]])], "conclusions": [_fact("Out", ["ltk_" + key_id])]}
        elif key_id in shared_keys:
            owners_list = [str(owner) for owner in shared_keys[key_id]["owners"]]
            rule = {"kind": "rule", "name": _safe_name("Compromise", str(capability["id"])), "let_bindings": [], "premises": [_fact(_safe_name("Shared", key_id), [*(role_constants[owner] for owner in owners_list), "key_" + key_id], persistent=True)], "actions": [_fact(action, [role_constants[owner] for owner in owners_list])], "conclusions": [_fact("Out", ["key_" + key_id])]}
        else:
            continue
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "compromise", "capability_id": capability["id"]})
    property_ast, lemma_units = compile_property_ast(dsl, validation["action_signatures"])
    if any(
        isinstance(binding, Mapping)
        and isinstance(binding.get("term"), Mapping)
        and binding["term"].get("kind") == "signature_verify"
        for transition in dsl.get("transitions", [])
        if isinstance(transition, Mapping)
        for binding in transition.get("let_bindings", [])
    ):
        units.append({"kind": "restriction", "name": "Equality", "formula": {"kind": "quantifier", "quantifier": "all", "variables": [{"name": "x", "sort": "message"}, {"name": "y", "sort": "message"}, {"name": "i", "sort": "time"}], "body": {"kind": "implies", "left": _formula_event("Eq", ["x", "y"], "i"), "right": {"kind": "equality", "left": "x", "right": "y", "operator": "="}}}})
    units.extend(lemma_units)
    theory_name = "SylphTR_" + str(dsl["protocol_id"])
    lines = [f"theory {theory_name}", "begin"]
    if builtins:
        lines.extend(["", "builtins: " + ", ".join(sorted(builtins))])
    if functions:
        lines.extend(["", "functions: " + ", ".join(f"{name}/{arity}" for name, arity in sorted(functions))])
    for unit in units:
        lines.extend(["", render_tamarin_unit(unit)])
    lines.extend(["", "end", ""])
    source = "\n".join(lines)
    dsl_hash = validation["protocol_dsl_sha256"]
    plan = {"schema_version": SCHEMA_VERSION, "source": "deterministic_protocol_dsl_compiler", "dsl_sha256": dsl_hash, "theory_name": theory_name, "builtins": sorted(builtins), "functions": [{"name": name, "arity": arity} for name, arity in sorted(functions)], "rules": plan_rules, "properties": [{"id": row["id"], "kind": row["kind"]} for row in dsl["security_properties"]]}
    rule_ast = {"schema_version": SCHEMA_VERSION, "source": "deterministic_protocol_dsl_compiler", "units": [unit for unit in units if unit["kind"] == "rule"]}
    plan_hash = canonical_hash(plan)
    rule_hash = canonical_hash(rule_ast)
    property_hash = property_ast["property_ast_sha256"]
    model_hash = text_sha256(source)
    compiler_report = {"schema_version": SCHEMA_VERSION, "passed": True, "compiler": "typed-protocol-dsl-v1", "deterministic": True, "llm_codegen": False, "dsl_sha256": dsl_hash, "plan_sha256": plan_hash, "rule_ast_sha256": rule_hash, "property_ast_sha256": property_hash, "model_sha256": model_hash, "builtins": sorted(builtins), "rule_count": len(rule_ast["units"]), "lemma_count": len(lemma_units), "artifact_binding": canonical_hash({"dsl": dsl_hash, "plan": plan_hash, "rules": rule_hash, "properties": property_hash, "model": model_hash})}
    return {"schema_version": SCHEMA_VERSION, "protocol_dsl": dsl, "dsl_validation": validation, "knowledge_flow": validation["knowledge_flow"], "state_lifecycle": validation["state_lifecycle"], "tamarin_plan": plan, "rule_ast": rule_ast, "property_ast": property_ast, "model_spthy": source, "compiler_report": compiler_report, "protocol_dsl_sha256": dsl_hash, "model_sha256": model_hash, "codegen_units": units}


def protocol_ir_projection(dsl: Mapping[str, Any], compiled: Mapping[str, Any]) -> dict[str, Any]:
    """Compatibility projection; it is never an independent semantic truth."""

    actions: dict[str, int] = {}
    for transition in dsl.get("transitions", []):
        if not isinstance(transition, Mapping):
            continue
        for action in transition.get("emitted_actions", []):
            if isinstance(action, Mapping):
                actions[str(action["name"])] = len(action.get("arguments", []))
    properties: list[dict[str, Any]] = []
    for prop in dsl.get("security_properties", []):
        if not isinstance(prop, Mapping):
            continue
        events = prop.get("events", [])
        properties.append(
            {
                "goal": str(prop.get("goal") or prop["id"]),
                "lemma": prop["id"],
                "kind": prop["kind"],
                "trigger_action": events[-1]["action"] if events else None,
                "peer_action": events[0]["action"] if events else None,
            }
        )

    state_facts = [
        {
            "name": _safe_name("State", str(row["id"])),
            "arity": 1 + len(row.get("fields", [])),
            "parameters": ["owner", *(field["name"] for field in row.get("fields", []))],
            "persistent": bool(row.get("persistent")),
            "initially_available": bool(row.get("initial")),
        }
        for row in dsl.get("states", [])
        if isinstance(row, Mapping)
    ]
    # The legacy static gate treats every user fact as a state symbol.  Key
    # setup facts are therefore projected as backend-owned persistent facts;
    # omitting them would make a valid typed model fail only after projection.
    for row in dsl.get("long_term_keys", []):
        if not isinstance(row, Mapping):
            continue
        key_id = str(row["id"])
        state_facts.extend(
            [
                {"name": _safe_name("Ltk", key_id), "arity": 2, "parameters": ["owner", "private_key"], "persistent": True, "initially_available": True},
                {"name": _safe_name("Pk", key_id), "arity": 2, "parameters": ["owner", "public_key"], "persistent": True, "initially_available": True},
            ]
        )
    for row in dsl.get("shared_keys", []):
        if not isinstance(row, Mapping):
            continue
        owners = list(row.get("owners", []))
        state_facts.append(
            {
                "name": _safe_name("Shared", str(row["id"])),
                "arity": len(owners) + 1,
                "parameters": [*(f"owner_{index + 1}" for index in range(len(owners))), "shared_key"],
                "persistent": True,
                "initially_available": True,
            }
        )

    messages = []
    for index, transition in enumerate(dsl.get("transitions", [])):
        if not isinstance(transition, Mapping):
            continue
        actions_for_transition = transition.get("emitted_actions", [])
        messages.append(
            {
                "step": index + 1,
                "message_id": transition["id"],
                "sender": transition["role"],
                "receiver": transition["role"],
                "payload": "typed_term",
                "message_term": transition.get("send"),
                "fresh": [row["name"] for row in transition.get("fresh", [])],
                "reads": list(transition.get("requires_knowledge", [])),
                "input_state": [_safe_name("State", str(transition["pre_state"]["state"]))] if isinstance(transition.get("pre_state"), Mapping) else [],
                "output_state": [_safe_name("State", str(transition["post_state"]["state"]))] if isinstance(transition.get("post_state"), Mapping) else [],
                "action": actions_for_transition[0]["name"] if actions_for_transition else None,
            }
        )

    return {
        "schema_version": "dsl-projection-1.0",
        "source": "typed_protocol_dsl_projection",
        "protocol_dsl_sha256": compiled["protocol_dsl_sha256"],
        "theory_name": compiled["tamarin_plan"]["theory_name"],
        "roles": [row["id"] for row in dsl.get("roles", [])],
        "builtins": compiled["tamarin_plan"]["builtins"],
        "functions": compiled["tamarin_plan"]["functions"],
        "action_facts": [
            {"name": name, "arity": arity, "parameters": [f"arg_{index + 1}" for index in range(arity)]}
            for name, arity in sorted(actions.items())
        ],
        "state_facts": state_facts,
        "messages": messages,
        "honest_trace_actions": [
            action["name"]
            for transition in dsl.get("transitions", [])
            if transition.get("id") in dsl.get("honest_trace", [])
            for action in transition.get("emitted_actions", [])
        ],
        "parameter_classes": ["default"],
        "witness_lemma_map": {
            "default": next(
                (row["id"] for row in dsl.get("security_properties", []) if row.get("kind") == "exists_trace"),
                "executable",
            )
        },
        "goal_lemma_map": [
            {"goal": str(row["goal"]), "lemma": row["id"]}
            for row in dsl.get("security_properties", [])
            if isinstance(row, Mapping) and isinstance(row.get("goal"), str)
        ],
        "security_properties": properties,
        "compromises": [
            {"action": _safe_name("Reveal", str(row.get("key_id")))}
            for row in dsl.get("compromise_capabilities", [])
            if isinstance(row, Mapping)
        ],
    }


__all__ = [
    "KNOWLEDGE_ORIGINS",
    "PROPERTY_KINDS",
    "SCHEMA_VERSION",
    "TERM_KINDS",
    "analyze_knowledge_flow",
    "analyze_state_lifecycle",
    "canonical_hash",
    "compile_protocol_dsl",
    "protocol_dsl_contract",
    "protocol_intent_contract",
    "protocol_ir_projection",
    "render_typed_term",
    "validate_protocol_dsl",
    "validate_protocol_intent",
]
