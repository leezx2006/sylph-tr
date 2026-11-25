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
from sylph_tr.compiler.semantic_core import SemanticDiagnostic
from sylph_tr.compiler.semantic_core import is_ordered_subsequence
from sylph_tr.compiler.semantic_core import state_interface_signature
from sylph_tr.compiler.semantic_core import validate_state_access
from sylph_tr.compiler.semantic_core import validate_state_declaration
from sylph_tr.compiler.semantic_core import validate_state_lifecycle_end
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.compiler.property_ast import compile_event_relation_formula
from sylph_tr.compiler.scoped_protocol_ir import elaborate_scoped_protocol_ir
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
        "symmetric_key_hash",
        "symmetric_encrypt",
        "symmetric_decrypt",
        "asymmetric_encrypt",
        "asymmetric_decrypt",
        "signature",
        "revealing_signature",
        "signature_verify",
        "mac",
        "public_key",
        "long_term_private_key",
        "shared_key",
        "dh_exponent",
        "dh_share",
        "dh_shared",
        "projection",
        "checked_pair_projection",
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
        "authentication_evidence",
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


class ScopedDerivabilityError(ValueError):
    """Structured fail-closed result from the scoped IR elaborator."""

    def __init__(self, report: Mapping[str, Any]) -> None:
        self.report = deepcopy(dict(report))
        codes = ", ".join(
            str(row.get("code", "unknown"))
            for row in self.report.get("violations", [])[:8]
            if isinstance(row, Mapping)
        )
        super().__init__(f"scoped IR derivability failed: {codes}")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def canonical_hash(value: Any) -> str:
    return canonical_sha256(value)


def _issue(code: str, path: str, message: str, **facts: Any) -> dict[str, Any]:
    return make_verifier_constraint(
        code, message, source="protocol_dsl", target=path,
        expected=facts.get("expected"), actual=facts.get("actual", facts.get("observed")),
        allowed_values=facts.get("allowed_values"), facts=facts,
    )


def _semantic_issue(diagnostic: SemanticDiagnostic) -> dict[str, Any]:
    return _issue(
        diagnostic.code,
        diagnostic.path,
        diagnostic.message,
        expected=diagnostic.expected,
        actual=diagnostic.actual,
        impact=diagnostic.impact,
        **dict(diagnostic.facts),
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
    for kind in sorted({"hash", "symmetric_key_hash", "dh_exponent", "dh_share", "attacker_knowledge"}):
        term_variants.append(object_schema({"kind": {"enum": [kind]}, "term": term_ref}, ["kind", "term"]))
    term_variants.append(
        object_schema(
            {"kind": {"enum": ["dh_shared"]}, "share": term_ref, "exponent": term_ref},
            ["kind", "share", "exponent"],
        )
    )
    term_variants.append(object_schema({"kind": {"enum": ["projection"]}, "term": term_ref, "index": {"type": "integer", "minimum": 0}, "type": semantic_type}, ["kind", "term", "index"]))
    term_variants.append(object_schema({"kind": {"enum": ["checked_pair_projection"]}, "term": term_ref, "index": {"type": "integer", "enum": [0, 1]}, "item_types": {"type": "array", "items": semantic_type, "minItems": 2, "maxItems": 2}}, ["kind", "term", "index", "item_types"]))
    for kind in sorted({"symmetric_encrypt", "symmetric_decrypt", "asymmetric_encrypt", "asymmetric_decrypt", "signature", "revealing_signature", "mac"}):
        term_variants.append(object_schema({"kind": {"enum": [kind]}, "message": term_ref, "key": key_ref}, ["kind", "message", "key"]))
    term_variants.append(object_schema({"kind": {"enum": ["signature_verify"]}, "message": term_ref, "signature": term_ref, "key": key_ref}, ["kind", "message", "signature", "key"]))
    for kind in sorted({"public_key", "long_term_private_key", "shared_key"}):
        term_variants.append(object_schema({"kind": {"enum": [kind]}, "key_id": identifier}, ["kind", "key_id"]))

    state_instance = object_schema(
        {"state": identifier, "arguments": {"type": "array", "items": term_ref}},
        ["state", "arguments"],
    )
    action = object_schema(
        {
            "name": identifier,
            "arguments": {"type": "array", "items": term_ref},
            "witness_marker": {"type": "boolean"},
        },
        ["name", "arguments"],
    )
    property_event = object_schema(
        {
            "action": identifier,
            "arguments": {"type": "array", "items": term_ref},
            "producer_transition": identifier,
            "occurrence": {"type": "integer", "minimum": 0},
        },
        ["action", "arguments"],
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
            "long_term_keys": {"type": "array", "items": object_schema({"id": identifier, "owner": identifier, "public": identifier, "initialization": {"type": "string", "enum": ["repeatable", "at_most_once"]}}, ["id", "owner", "public"])},
            "shared_keys": {"type": "array", "items": object_schema({"id": identifier, "owners": {"type": "array", "items": identifier, "minItems": 2, "uniqueItems": True}, "initialization": {"enum": ["repeatable", "at_most_once"]}}, ["id", "owners"])},
            "states": {"type": "array", "items": object_schema({"id": identifier, "owner": identifier, "access_roles": identifier_array, "persistent": {"type": "boolean"}, "initial": {"type": "boolean"}, "initialization": {"enum": ["repeatable", "at_most_once"]}, "terminal": {"type": "boolean"}, "fields": {"type": "array", "items": object_schema({"name": identifier, "type": semantic_type}, ["name", "type"])}}, ["id", "owner", "persistent", "initial", "fields"])},
            "transitions": {"type": "array", "minItems": 1, "items": object_schema({
                "id": identifier, "role": identifier,
                "pre_state": {"oneOf": [{"type": "null"}, state_instance]},
                "receive": {"oneOf": [{"type": "null"}, term_ref]},
                "fresh": {"type": "array", "items": object_schema({"name": identifier, "type": semantic_type, "owner": identifier}, ["name", "type", "owner"])},
                "requires_knowledge": identifier_array,
                "let_bindings": {"type": "array", "items": object_schema({"name": identifier, "term": term_ref, "result_type": semantic_type}, ["name", "term"])},
                "send": {"oneOf": [{"type": "null"}, term_ref]},
                "post_state": {"oneOf": [{"type": "null"}, state_instance]},
                "knowledge_effects": {"type": "array", "items": object_schema({"term": identifier, "origin": {"type": "string", "enum": sorted(KNOWLEDGE_ORIGINS)}}, ["term", "origin"])},
                "emitted_actions": {"type": "array", "items": action},
            }, ["id", "role", "pre_state", "receive", "fresh", "requires_knowledge", "let_bindings", "send", "post_state", "knowledge_effects", "emitted_actions"])},
            "compromise_capabilities": {"type": "array", "items": object_schema({"id": identifier, "kind": {"type": "string", "enum": ["reveal_long_term_key", "reveal_shared_key"]}, "key_id": identifier, "after_event": identifier}, ["id", "kind", "key_id"])},
            "honest_trace": {"type": "array", "minItems": 1, "items": identifier},
            "security_properties": {"type": "array", "minItems": 1, "items": object_schema({
                "id": identifier, "kind": {"type": "string", "enum": sorted(PROPERTY_KINDS)},
                "goal": {"type": "string"}, "events": {"type": "array", "minItems": 1, "items": property_event},
                "secret": term_ref, "compromise_exceptions": identifier_array,
                "authentication_compromise_timing": {"type": "string", "enum": ["before_commit"]},
            }, ["id", "kind", "events", "compromise_exceptions"])},
            "ambiguities": {"type": "array", "items": ambiguity},
        },
        "required": list(sorted(_PROTOCOL_DSL_FIELDS)),
    }
    old_property = schema["properties"]["security_properties"]["items"]
    secrecy_property = deepcopy(old_property)
    from sylph_tr.requirements.authentication_exceptions import authentication_exception_schema
    old_property['properties']['authentication_exceptions'] = authentication_exception_schema(identifier)
    secrecy_property["properties"]["kind"] = {"const": "secrecy"}
    secrecy_property["properties"]["events"]["maxItems"] = 1
    secrecy_property["description"] = "One trigger per secrecy property. Declare separate properties explicitly for independent claims; multiple triggers are not implicitly combined."
    old_property["properties"]["kind"]["enum"] = sorted(PROPERTY_KINDS - {"authentication_evidence", "secrecy"})
    schema["properties"]["security_properties"]["items"] = {"oneOf": [old_property, secrecy_property,
        object_schema({"id": identifier, "kind": {"const": "authentication_evidence"}, "evidence": {"type": "object"}}, ["id", "kind", "evidence"])]}
    from sylph_tr.requirements.value_initialization import initialization_schema
    schema['properties']['terms']['items']['properties'].update(
        source={'enum':['public','fresh','initial','received','derived','association']},initialization=initialization_schema(identifier))
    from sylph_tr.requirements.shared_associations import association_schema
    schema['properties']['shared_associations'] = association_schema()
    schema['properties']['task_mode'] = {'type': 'string', 'enum': ['model_existing', 'synthesize_new']}
    schema['properties']['states']['items']['properties']['fields']['items']['properties']['initial_value'] = term_ref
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
    {"hash", "symmetric_key_hash", "dh_exponent", "dh_share", "projection", "checked_pair_projection", "attacker_knowledge"}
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
    return candidate, normalizations


def _walk_terms(value: Any, path: str = "term") -> Iterable[tuple[str, Mapping[str, Any]]]:
    if value is None:
        return
    if not isinstance(value, Mapping):
        return
    yield path, value
    for key in ("term", "message", "key", "base", "signature", "share", "exponent"):
        child = value.get(key)
        if isinstance(child, Mapping):
            yield from _walk_terms(child, f"{path}.{key}")
    items = value.get("items")
    if isinstance(items, list):
        for index, child in enumerate(items):
            if isinstance(child, Mapping):
                yield from _walk_terms(child, f"{path}.items[{index}]")


def _secrecy_secret(prop, action_signatures, *, path, issues):
    """Validate formula terms against their single event binder; no repairs."""
    events = prop.get("events")
    if not isinstance(events, list) or len(events) != 1:
        issues.append(_issue("dsl.property.secrecy_event_count", path + ".events",
            "secrecy requires exactly one trigger; declare separate properties explicitly for independent claims"))
        return None
    event = events[0]
    args = event.get("arguments") if isinstance(event, Mapping) else None
    if not isinstance(args, list):
        return None  # The common event validator reports the malformed event.
    scope = {}
    expected = action_signatures.get(str(event.get("action")), ())
    for index, term in enumerate(args):
        for term_path, node in _walk_terms(term):
            if node.get("kind") == "variable":
                name, typ = node.get("name"), node.get("type")
                if typ is None and node is term and index < len(expected):
                    typ = expected[index]
                if not isinstance(name, str) or not isinstance(typ, str) or not typ:
                    issues.append(_issue("dsl.property.secrecy_type", path + ".events", "trigger variables need valid names and explicit types"))
                    continue
                if name in scope and scope[name] != typ:
                    issues.append(_issue("dsl.property.secrecy_type", path + ".events", "trigger variable has conflicting types"))
                scope[name] = typ
    local = []
    for index, term in enumerate(args):
        actual = _type_of(term, variables=scope, long_term_keys={}, shared_keys={}, issues=local, path=path + f".events[0].arguments[{index}]")
        if index < len(expected) and actual != expected[index]:
            local.append(_issue("dsl.property.secrecy_type", path + ".events", "trigger type differs from emitted event", expected=expected[index], observed=actual))
    issues.extend({**row, "code": "dsl.property.secrecy_type"} for row in local)
    # Preserve the historical last-argument convention only when an argument
    # actually exists; never synthesize the bare identifier 'secret'.
    secret = prop.get("secret") if "secret" in prop else args[-1] if args else None
    if not isinstance(secret, Mapping):
        issues.append(_issue("dsl.property.secrecy_secret_missing", path + ".secret", "explicit typed secret or a valid last trigger argument is required"))
        return None
    allowed = {"variable", "agent", "public_constant", "tuple", "hash", "signature", "symmetric_encrypt", "asymmetric_encrypt", "mac"}
    for term_path, node in _walk_terms(secret, path + ".secret"):
        if node.get("kind") not in allowed:
            issues.append(_issue("dsl.property.secrecy_term", term_path, "secret uses an unsupported formula term; destructors and implicit key references cannot enter secrecy formulas"))
        if node.get("kind") == "variable" and node.get("name") not in scope:
            issues.append(_issue("dsl.property.secrecy_unbound", term_path, "secret variable is not bound by the trigger", observed=node.get("name")))
    local = []
    _type_of(secret, variables=scope, long_term_keys={}, shared_keys={}, issues=local, path=path + ".secret")
    issues.extend({**row, "code": "dsl.property.secrecy_type"} for row in local)
    return secret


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
    for key in ("term", "base", "signature", "share", "exponent"):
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
    if kind in {"hash","symmetric_key_hash"}:
        _type_of(term.get("term"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.term")
        return "symmetric_key" if kind=='symmetric_key_hash' else "hash"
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
    if kind in {"signature", "revealing_signature", "signature_verify"}:
        _type_of(term.get("message"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.message")
        if kind == "signature_verify":
            signature_type = _type_of(term.get("signature"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.signature")
            if signature_type != "signature":
                issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.signature", "verification requires a signature value", observed=signature_type))
        key_type = _type_of(term.get("key"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.key")
        expected = (
            "private_key"
            if kind in {"signature", "revealing_signature"}
            else "public_key"
        )
        if key_type != expected:
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.key", f"operation requires {expected}", observed=key_type))
        return "signature" if kind in {"signature", "revealing_signature"} else "boolean"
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
    if kind == "dh_shared":
        share_type = _type_of(term.get("share"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.share")
        exponent_type = _type_of(term.get("exponent"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.exponent")
        if share_type != "dh_share":
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.share", "DH shared-key derivation requires a peer DH share", observed=share_type))
        if exponent_type not in {"nonce", "fresh", "exponent"}:
            issues.append(_issue("dsl.invalid_crypto_operand_type", f"{path}.exponent", "DH shared-key derivation requires a local exponent", observed=exponent_type))
        return "session_key"
    if kind == "checked_pair_projection":
        # Only a top-level let binding is supported: this is where the compiler
        # unconditionally inserts the pair-image guard, even for direct DSL callers.
        if re.fullmatch(r"transitions\[\d+\]\.let_bindings\[\d+\]\.term", path) is None:
            issues.append(_issue("dsl.checked_pair.placement", path, "checked pair projection must be a direct let binding"))
        operand_type = _type_of(term.get("term"), variables=variables, long_term_keys=long_term_keys, shared_keys=shared_keys, issues=issues, path=f"{path}.term")
        if operand_type != "tuple":
            issues.append(_issue("dsl.checked_pair.operand", path, "checked pair projection requires a tuple-typed operand"))
        item_types, index = term.get("item_types"), term.get("index")
        if not isinstance(item_types, list) or len(item_types) != 2 or any(not isinstance(t, str) or not t for t in item_types):
            issues.append(_issue("dsl.checked_pair.types", path, "exactly two nonempty field types are required"))
            return None
        if type(index) is not int or index not in (0, 1):
            issues.append(_issue("dsl.checked_pair.index", path, "index must be integer 0 or 1"))
            return None
        return item_types[index]
    if kind == "projection":
        operand = term.get("term")
        item_types: list[str | None] = []
        if not isinstance(operand, Mapping) or operand.get("kind") != "tuple":
            issues.append(
                _issue(
                    "dsl.projection.operand",
                    f"{path}.term",
                    "projection is supported only for an explicit binary tuple",
                    observed=operand.get("kind") if isinstance(operand, Mapping) else None,
                )
            )
        else:
            items = operand.get("items")
            if not isinstance(items, list) or len(items) != 2:
                issues.append(
                    _issue(
                        "dsl.projection.arity",
                        f"{path}.term.items",
                        "projection is supported only for a binary tuple",
                        expected=2,
                        observed=len(items) if isinstance(items, list) else None,
                    )
                )
            if isinstance(items, list):
                item_types = [
                    _type_of(
                        item,
                        variables=variables,
                        long_term_keys=long_term_keys,
                        shared_keys=shared_keys,
                        issues=issues,
                        path=f"{path}.term.items[{item_index}]",
                    )
                    for item_index, item in enumerate(items)
                ]
        index = term.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or index not in {0, 1}:
            issues.append(
                _issue(
                    "dsl.projection.index",
                    f"{path}.index",
                    "binary tuple projection index must be 0 or 1",
                    allowed_values=[0, 1],
                    observed=index,
                )
            )
            return None
        selected_type = item_types[index] if len(item_types) == 2 else None
        claimed_type = term.get("type")
        if (
            selected_type is not None
            and claimed_type is not None
            and claimed_type != selected_type
        ):
            issues.append(
                _issue(
                    "dsl.projection.type",
                    f"{path}.type",
                    "projection result type must equal the selected tuple item type",
                    expected=selected_type,
                    observed=claimed_type,
                )
            )
        return selected_type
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
    # An associated key is available through an actual entry-state argument,
    # not merely because the transition's role is listed as an owner.
    association_key_ids = {row['key_id'] for row in dsl.get('shared_associations', []) if isinstance(row, Mapping) and isinstance(row.get('key_id'), str)}
    shared_keys = {kid: row for kid, row in shared_keys.items() if kid not in association_key_ids}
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
                derived.add(str(binding["name"]))
                definitions[(role, str(binding["name"]))] = {"origin": "derived", "introduced_at": transition_id, "dependencies": dependencies}
                # Let-bindings are ordered SSA definitions.  A later binding
                # may depend on an earlier one in the same transition.
                available.add(str(binding["name"]))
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
        if state.get("initial"):
            state_producers.insert(0, {"transition": "setup", "index": -1, "arguments": [], "role": state.get("owner")})
        for endpoint, operation, field in (
            *((row, "produce", "post_state") for row in state_producers if row.get("index", -1) >= 0),
            *((row, "consume", "pre_state") for row in state_consumers),
        ):
            violations.extend(
                _semantic_issue(diagnostic)
                for diagnostic in validate_state_access(
                    state,
                    role=endpoint.get("role"),
                    path=f"transitions[{endpoint['index']}].{field}",
                    operation=operation,
                )
            )
        if state_consumers and not state_producers:
            violations.append(_issue("lifecycle.missing_producer", f"states.{state_id}", "consumed state has no producer", state=state_id))
        violations.extend(
            _semantic_issue(diagnostic)
            for diagnostic in validate_state_lifecycle_end(
                state,
                producers=state_producers,
                consumers=state_consumers,
                path=f"states.{state_id}",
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
            edges.append({
                "state": state_id,
                "producer": producer["transition"],
                "consumer": consumer["transition"],
                "payload_signature": state_interface_signature(state),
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
    report = {"schema_version": SCHEMA_VERSION, "passed": not violations, "violations": violations, "producer_consumer_edges": edges, "state_signatures": {state_id: state_interface_signature(row) for state_id, row in sorted(states.items())}}
    report["report_sha256"] = canonical_hash(report)
    return report


def _validate_session_key_property(
    prop: Mapping[str, Any],
    action_signatures: Mapping[str, Sequence[str]],
    *,
    path: str,
    issues: list[dict[str, Any]],
) -> None:
    """Admit only explicit, fully paired key-agreement event patterns.

    These variables bind the property, NOT the protocol rules. Sharing their
    names expresses equality in the canonical correspondence FormulaAST.
    Do not infer correspondence by position or intersect local variable names:
    either would silently turn an unmatched key into an existential witness.
    """
    events = prop.get("events")
    if not isinstance(events, list) or len(events) != 2:
        issues.append(_issue("dsl.property.session_key_consistency_events", path,
                             "key consistency requires exactly two ordered event patterns"))
        return
    if prop.get("compromise_exceptions"):
        issues.append(_issue("dsl.property.session_key_consistency_compromise", path,
                             "key-consistency compromise exceptions are not implemented"))
    patterns = []
    variable_types: dict[str, str] = {}
    for event in events:
        if not isinstance(event, Mapping):
            issues.append(_issue("dsl.property.session_key_consistency_events", path,
                                 "key consistency requires two declared events"))
            return
        args = event.get("arguments")
        signature = action_signatures.get(str(event.get("action")), ())
        if not isinstance(args, list) or not signature or len(args) != len(signature):
            issues.append(_issue("dsl.property.session_key_consistency_events", path,
                                 "key-consistency patterns must cover the complete event signature"))
            return
        pattern = []
        has_key = False
        for term, actual_type in zip(args, signature):
            if not isinstance(term, Mapping):
                issues.append(_issue("dsl.property.session_key_consistency_pattern", path,
                                     "key-consistency arguments must be typed event patterns"))
                return
            kind = term.get("kind")
            if kind == "variable":
                identity = term.get("name")
                valid = isinstance(identity, str) and IDENTIFIER.fullmatch(identity) is not None
                if valid:
                    valid = variable_types.setdefault(identity, actual_type) == actual_type
                has_key = has_key or actual_type == "session_key"
            elif kind in {"public_constant", "agent"}:
                identity = term.get("value" if kind == "public_constant" else "role")
                valid = isinstance(identity, str) and actual_type != "session_key"
            else:
                identity, valid = None, False
            if not valid or term.get("type", actual_type) != actual_type:
                issues.append(_issue("dsl.property.session_key_consistency_pattern", path,
                                     "use flat patterns with types matching their emitted event slots"))
                return
            pattern.append((kind, identity, actual_type))
        if not has_key:
            issues.append(_issue("dsl.property.session_key_consistency_key", path,
                                 "each event must expose a SessionKey-typed variable"))
        patterns.append(Counter(pattern))
    if patterns[0] != patterns[1]:
        issues.append(_issue("dsl.property.session_key_consistency_correspondence", path,
                             "every key and context observation needs the same logical binder on both sides"))


def validate_protocol_dsl(raw: Any) -> dict[str, Any]:
    issues: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        return {"schema_version": SCHEMA_VERSION, "passed": False, "violations": [_issue("dsl.object", "protocol_dsl", "DSL must be an object")], "protocol_dsl": {}, "protocol_dsl_sha256": canonical_hash({}), "knowledge_flow": {}, "state_lifecycle": {}}
    dsl = json.loads(_canonical(dict(raw)))
    normalizations: list[dict[str, Any]] = []
    for field in sorted(set(dsl) - _PROTOCOL_DSL_FIELDS - {'shared_associations', 'task_mode'}):
        issues.append(
            _issue(
                "dsl.unknown_top_level_field",
                field,
                "top-level field is not part of the executable Typed DSL contract",
                observed=field,
            )
        )

    if 'task_mode' in dsl and dsl['task_mode'] not in ('model_existing', 'synthesize_new'):
        issues.append(_issue('dsl.task_mode', 'task_mode', 'explicit supported task mode required'))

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
            and not any(t.get('id') == value.get('name') and t.get('source') == 'association' for t in dsl.get('terms', []) if isinstance(t, dict))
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
        if row.get("initialization", "repeatable") not in ("repeatable", "at_most_once"):
            issues.append(_issue("dsl.key.initialization", f"long_term_keys[{index}].initialization", "unsupported key registration policy"))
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
        if 'initialization' in row and row['initialization'] not in {'repeatable', 'at_most_once'}:
            issues.append(_issue('dsl.key.initialization', f'shared_keys[{index}].initialization', 'unknown registration policy'))
        key_owners = row.get("owners")
        if not isinstance(key_owners, list) or len(set(key_owners)) < 2 or any(owner not in roles for owner in key_owners):
            issues.append(_issue("dsl.shared_key.owners", f"shared_keys[{index}].owners", "shared key requires at least two declared owners"))
        if key_id:
            shared_keys[key_id] = row
    public_key_aliases = {
        str(row.get("public") or f"pk_{key_id}")
        for key_id, row in long_term_keys.items()
    }
    compromise_ids: list[str] = []
    compromise_keys: set[str] = set()
    for index, row in enumerate(dsl.get("compromise_capabilities", [])):
        if not isinstance(row, Mapping):
            issues.append(_issue("dsl.compromise.object", f"compromise_capabilities[{index}]", "compromise capability must be an object"))
            continue
        capability_id = _validate_identifier(row.get("id"), f"compromise_capabilities[{index}].id", issues)
        if set(row) - {"id", "kind", "key_id", "after_event"}:
            issues.append(_issue("dsl.compromise.fields", f"compromise_capabilities[{index}]", "unsupported compromise conditions cannot be ignored"))
        if "after_event" in row:
            gate = row["after_event"]
            emitted_names = {action.get("name") for transition in dsl.get("transitions", []) if isinstance(transition, Mapping)
                             for action in transition.get("emitted_actions", []) if isinstance(action, Mapping)}
            if not isinstance(gate, str) or gate not in emitted_names:
                issues.append(_issue("dsl.compromise.completion_event", f"compromise_capabilities[{index}].after_event", "completion gate must name an emitted action"))
        if capability_id:
            compromise_ids.append(capability_id)
        kind = row.get("kind")
        key_id = row.get("key_id")
        if isinstance(key_id, str):
            if key_id in compromise_keys:
                issues.append(_issue("dsl.compromise.duplicate_key_policy", f"compromise_capabilities[{index}].key_id", "one reveal policy per key is required; timing restrictions must not constrain a different capability"))
            compromise_keys.add(key_id)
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
        issues.extend(
            _semantic_issue(diagnostic)
            for diagnostic in validate_state_declaration(
                row,
                declared_roles=roles,
                path=f"states[{index}]",
            )
        )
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
            # A receive is one pattern, not a left-to-right program. Plaintext
            # tuple siblings can supply the preimage used in a hash comparison.
            # This early check grants no decryption keys; scoped IR separately
            # validates actual rule-local key capabilities and every use.
            from sylph_tr.compiler.scoped_protocol_ir import _receive_bindings
            readable, _ = _receive_bindings(receive, path=f"transitions[{index}].receive",
                already_bound=pre_receive_origins, available_keys=set())
            pre_receive_origins.update(row[0] for row in readable)
            for term_path, term in _walk_terms(receive, f"transitions[{index}].receive"):
                if term.get("kind") in {"hash","symmetric_key_hash"}:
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
                    "checked_pair_projection",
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
                and key_id not in public_key_aliases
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
        actions = transition.get("emitted_actions")
        if not isinstance(actions, list):
            issues.append(_issue("dsl.actions", f"transitions[{index}].emitted_actions", "emitted_actions must be a list"))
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
                if name == "Eq":
                    if (
                        len(types) != 2
                        or "unknown" in types
                        or types[0] != types[1]
                    ):
                        issues.append(
                            _issue(
                                "dsl.action.equality_type_mismatch",
                                f"transitions[{index}].emitted_actions[{aindex}]",
                                "equality requires two operands of the same known type",
                                action=name,
                                observed=types,
                            )
                        )
                    # Eq is a built-in polymorphic message equality guarded by
                    # the global Equality restriction.  Its arity is stable,
                    # while each occurrence may compare a different semantic
                    # subtype (agent, nonce, tuple, DH share, ...).
                    action_signatures[name] = ("message", "message")
                elif name and name in action_signatures and action_signatures[name] != types:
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
    transition_action_names = {
        str(transition.get("id")): {
            str(action.get("name"))
            for action in transition.get("emitted_actions", [])
            if isinstance(action, Mapping) and isinstance(action.get("name"), str)
        }
        for transition in transitions
        if isinstance(transition, Mapping) and isinstance(transition.get("id"), str)
    }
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
        if prop.get("kind") == "authentication_evidence":
            from sylph_tr.compiler.authentication_evidence import validate_evidence
            try:
                if set(prop) != {"id", "kind", "evidence"}:
                    raise ValueError("authentication evidence property has missing or unknown fields")
                validate_evidence(prop["evidence"], action_signatures)
            except (ValueError, TypeError, KeyError) as exc:
                issues.append(_issue("dsl.property.authentication_evidence", f"security_properties[{index}]", str(exc)))
            continue
        if prop.get("kind") not in PROPERTY_KINDS:
            issues.append(_issue("dsl.property.kind", f"security_properties[{index}].kind", "unsupported property kind", observed=prop.get("kind")))
        events = prop.get("events")
        if 'authentication_exceptions' in prop:
            def exception_issue(message):
                issues.append(_issue('dsl.property.authentication_exceptions', f'security_properties[{index}]', message))
            rows = prop['authentication_exceptions']
            if (prop.get('kind') not in {'injective_agreement', 'noninjective_agreement'}
                    or prop.get('compromise_exceptions') or 'authentication_compromise_timing' in prop):
                exception_issue('explicit shared-key authentication alternatives cannot be mixed with other exception contracts')
            producers = {t['id']: t for t in transitions if isinstance(t, Mapping) and isinstance(t.get('id'), str)}
            owners = []
            if isinstance(events, list) and len(events) == 2 and all(isinstance(e, Mapping) for e in events):
                for event in events:
                    producer_id = event.get('producer_transition')
                    producer = producers.get(producer_id, {}) if isinstance(producer_id, str) else {}
                    if not isinstance(producer_id, str) or event.get('action') not in transition_action_names.get(producer_id, set()):
                        exception_issue('each goal event must bind its actual producing transition')
                    owners.append(producer.get('role'))
            if len(owners) != 2 or any(not isinstance(r, str) for r in owners) or owners[0] == owners[1]:
                exception_issue('two distinct actual event-producing roles are required')
            if not isinstance(rows, list) or not rows:
                exception_issue('nonempty closed shared-key alternatives required')
                rows = []
            seen = set()
            for row in rows:
                if (not isinstance(row, Mapping) or set(row) != {'key_id', 'timing'}
                        or not isinstance(row.get('key_id'), str) or row.get('timing') not in ('any_time', 'before_commit')):
                    exception_issue('each alternative needs exactly key_id and explicit any_time or before_commit timing')
                    continue
                kid = row['key_id']; key = shared_keys.get(kid, {})
                if kid in seen:
                    exception_issue('one unambiguous alternative per shared key required')
                seen.add(kid)
                if (not key or key.get('initialization') != 'at_most_once'
                        or sorted(key.get('owners', [])) != sorted(r for r in owners if isinstance(r, str))):
                    exception_issue('shared key must be the fixed global association of both event-producing roles')
                reveals = [r for r in dsl.get('compromise_capabilities', []) if isinstance(r, Mapping) and r.get('key_id') == kid]
                if len(reveals) != 1 or reveals[0].get('kind') != 'reveal_shared_key' or 'after_event' in reveals[0]:
                    exception_issue('a matching unrestricted shared-key disclosure capability is required')
        if prop.get("kind") == "secrecy":
            _secrecy_secret(prop, action_signatures, path=f"security_properties[{index}]", issues=issues)
        if prop.get("kind") in {"noninjective_agreement", "injective_agreement"} and (not isinstance(events, list) or len(events) != 2):
            issues.append(_issue("dsl.property.agreement_arity", f"security_properties[{index}]",
                "binary agreement requires exactly two events; migrate multi-event requirements explicitly"))
        if prop.get("kind") == "session_key_consistency":
            _validate_session_key_property(
                prop, action_signatures, path=f"security_properties[{index}]", issues=issues,
            )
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
        if exceptions and prop.get("kind") != "secrecy":
            if prop.get("kind") not in {"injective_agreement", "noninjective_agreement"} or prop.get("authentication_compromise_timing") != "before_commit":
                issues.append(_issue("dsl.property.authentication_compromise_timing", f"security_properties[{index}]",
                    "only explicit before_commit exceptions for injective/noninjective agreement are supported"))
            capabilities = {row["id"]: row for row in dsl.get("compromise_capabilities", []) if isinstance(row, Mapping) and "id" in row}
            participants = [{term.get("role") for term in event.get("arguments", [])
                if isinstance(term, Mapping) and term.get("kind") == "agent"} for event in events if isinstance(event, Mapping)]
            for exception in exceptions if isinstance(exceptions, list) else []:
                capability = capabilities.get(exception) if isinstance(exception, str) else None
                key = long_term_keys.get(str(capability.get("key_id"))) if capability else None
                if not key or not participants or any(key.get("owner") not in roles for roles in participants):
                    issues.append(_issue("dsl.property.authentication_compromise_participant", f"security_properties[{index}]",
                        "exception must name a long-term key whose fixed owner occurs explicitly in both event patterns"))
        if "authentication_compromise_timing" in prop and (not exceptions or prop.get("kind") not in {"injective_agreement", "noninjective_agreement"}):
            issues.append(_issue("dsl.property.authentication_compromise_timing", f"security_properties[{index}]", "timing requires supported authentication exceptions"))
        explicit_occurrences = any("occurrence" in event for event in events if isinstance(event, Mapping))
        repeated_trace = isinstance(honest_trace, list) and len(honest_trace) != len(set(str(x) for x in honest_trace))
        previous_occurrence = -1
        for event in events:
            if not isinstance(event, Mapping):
                continue
            occurrence = event.get("occurrence")
            if prop.get("kind") != "exists_trace":
                if "occurrence" in event:
                    issues.append(_issue("dsl.property.occurrence", f"security_properties[{index}]", "occurrences are only supported in execution witnesses"))
                continue
            if not explicit_occurrences and not repeated_trace:
                continue
            if (type(occurrence) is not int or not isinstance(honest_trace, list) or not 0 <= occurrence < len(honest_trace)
                    or occurrence < previous_occurrence or event.get("action") not in transition_action_names.get(str(honest_trace[occurrence]), set())
                    or event.get("producer_transition", honest_trace[occurrence]) != honest_trace[occurrence]):
                issues.append(_issue("dsl.property.occurrence", f"security_properties[{index}]", "repeated witnesses require explicit ordered honest_trace occurrence indices matching their producer"))
            else:
                previous_occurrence = occurrence
        for eindex, event in enumerate(events):
            if not isinstance(event, Mapping) or event.get("action") not in action_signatures:
                issues.append(_issue("dsl.property.action_missing", f"security_properties[{index}].events[{eindex}].action", "property action must be emitted by a transition", observed=event.get("action") if isinstance(event, Mapping) else None))
                continue
            args = event.get("arguments")
            if not isinstance(args, list) or len(args) != len(action_signatures[str(event["action"])]):
                issues.append(_issue("dsl.property.action_arity", f"security_properties[{index}].events[{eindex}].arguments", "property action arity must match emission", expected=len(action_signatures[str(event["action"])]), observed=len(args) if isinstance(args, list) else None))
            producer_transition = event.get("producer_transition")
            if producer_transition is not None:
                producer_id = _validate_identifier(
                    producer_transition,
                    f"security_properties[{index}].events[{eindex}].producer_transition",
                    issues,
                )
                if producer_id is not None and producer_id not in transition_action_names:
                    issues.append(
                        _issue(
                            "dsl.property.producer_transition_unknown",
                            f"security_properties[{index}].events[{eindex}].producer_transition",
                            "property producer transition must reference a declared transition",
                            observed=producer_id,
                        )
                    )
                elif (
                    producer_id is not None
                    and str(event.get("action"))
                    not in transition_action_names.get(producer_id, set())
                ):
                    issues.append(
                        _issue(
                            "dsl.property.producer_action_mismatch",
                            f"security_properties[{index}].events[{eindex}]",
                            "the selected transition does not emit the property action",
                            transition=producer_id,
                            action=event.get("action"),
                        )
                    )
    if isinstance(honest_trace, list) and honest_trace and all(item in transition_ids for item in honest_trace):
        by_id = {
            str(row.get("id")): row
            for row in transitions
            if isinstance(row, Mapping) and isinstance(row.get("id"), str)
        }
        marker_actions_by_transition = {
            transition_id: [
                action
                for action in by_id[transition_id].get("emitted_actions", [])
                if isinstance(action, Mapping)
                and action.get("witness_marker") is True
            ]
            for transition_id in honest_trace
        }
        has_explicit_markers = any(marker_actions_by_transition.values())
        if has_explicit_markers:
            def marker_interface_variables(
                transition: Mapping[str, Any],
            ) -> set[str]:
                names: set[str] = set()
                pre = transition.get("pre_state")
                post = transition.get("post_state")
                if isinstance(pre, Mapping):
                    names |= set().union(
                        *(
                            _term_variables(term)
                            for term in pre.get("arguments", [])
                            if isinstance(term, Mapping)
                        ),
                        set(),
                    )
                if isinstance(post, Mapping):
                    names |= set().union(
                        *(
                            _term_variables(term)
                            for term in post.get("arguments", [])
                            if isinstance(term, Mapping)
                        ),
                        set(),
                    )
                names |= _term_variables(transition.get("receive"))
                names |= _term_variables(transition.get("send"))
                return names

            marker_interfaces = {
                transition_id: marker_interface_variables(by_id[transition_id])
                for transition_id in honest_trace
            }
            marker_interface_occurrences = Counter(
                name
                for names in marker_interfaces.values()
                for name in names
            )
            expected_witness_actions: list[str] = []
            observed_marker_names: list[str] = []
            for trace_index, transition_id in enumerate(honest_trace):
                markers = marker_actions_by_transition[transition_id]
                expected_name = f"HostStepReached_{transition_id}"
                if len(markers) != 1:
                    issues.append(
                        _issue(
                            "dsl.honest_trace.marker_cardinality",
                            f"transitions[{transition_ids.index(transition_id)}].emitted_actions",
                            "explicit host executability encoding requires exactly one marker per honest transition",
                            transition=transition_id,
                            expected_action=expected_name,
                            observed=[str(row.get("name")) for row in markers],
                            trace_index=trace_index,
                        )
                    )
                    continue
                marker_name = str(markers[0].get("name"))
                observed_marker_names.append(marker_name)
                if marker_name != expected_name:
                    issues.append(
                        _issue(
                            "dsl.honest_trace.marker_name",
                            f"transitions[{transition_ids.index(transition_id)}].emitted_actions",
                            "host executability marker name must be derived from its producer transition",
                            transition=transition_id,
                            expected=expected_name,
                            observed=marker_name,
                        )
                    )
                expected_arguments = sorted(
                    name
                    for name in marker_interfaces[transition_id]
                    if marker_interface_occurrences[name] > 1
                )
                observed_arguments = [
                    str(argument.get("name"))
                    for argument in markers[0].get("arguments", [])
                    if isinstance(argument, Mapping)
                    and argument.get("kind") == "variable"
                    and isinstance(argument.get("name"), str)
                ]
                if (
                    observed_arguments != expected_arguments
                    or len(observed_arguments)
                    != len(markers[0].get("arguments", []))
                ):
                    issues.append(
                        _issue(
                            "dsl.honest_trace.marker_arguments",
                            f"transitions[{transition_ids.index(transition_id)}].emitted_actions",
                            "host executability marker must carry the deterministic shared rule-interface variables",
                            transition=transition_id,
                            expected=expected_arguments,
                            observed=observed_arguments,
                        )
                    )
                expected_witness_actions.append(expected_name)
            if len(observed_marker_names) != len(set(observed_marker_names)):
                issues.append(
                    _issue(
                        "dsl.honest_trace.marker_duplicate",
                        "transitions",
                        "host executability marker actions must be unique across the honest trace",
                        observed=observed_marker_names,
                    )
                )
        else:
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
            if dsl.get('task_mode') != 'model_existing' and first_positions and last_positions and not any(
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
        witnesses = [row for row in properties if isinstance(row, Mapping) and row.get("kind") == "exists_trace"]
        if not witnesses:
            issues.append(
                _issue(
                    "dsl.honest_trace.witness_missing",
                    "security_properties",
                    "honest_trace requires an exists_trace witness property",
                    expected_actions=expected_witness_actions,
                )
            )
        canonical_witnesses: list[str] = []
        # The canonical witness may use host markers, but focused reachability
        # concerns real emitted events as well. Keep full marker coverage
        # mandatory; do not require a Commit event to be a host marker.
        focused_witness_actions = [
            str(action["name"])
            for transition_id in honest_trace
            for action in by_id[transition_id].get("emitted_actions", [])
            if isinstance(action, Mapping) and isinstance(action.get("name"), str)
        ]
        for witness_index, witness in enumerate(witnesses):
            observed_actions = [
                str(event.get("action"))
                for event in witness.get("events", [])
                if isinstance(event, Mapping) and isinstance(event.get("action"), str)
            ]
            if observed_actions == expected_witness_actions:
                expected_occurrences = [position for position, transition_id in enumerate(honest_trace)
                    for action in by_id[transition_id].get("emitted_actions", [])
                    if isinstance(action, Mapping) and isinstance(action.get("name"), str)
                    and (not has_explicit_markers or action.get("witness_marker") is True)]
                observed_occurrences = [event.get("occurrence") for event in witness.get("events", [])]
                if any(value is not None for value in observed_occurrences) and observed_occurrences != expected_occurrences:
                    issues.append(_issue("dsl.honest_trace.occurrence_coverage", f"security_properties[{properties.index(witness)}]",
                        "canonical witness must cover each honest rule occurrence, not repeat the same occurrence index"))
                else:
                    canonical_witnesses.append(str(witness.get("id")))
            elif not is_ordered_subsequence(observed_actions, focused_witness_actions):
                issues.append(
                    _issue(
                        "dsl.honest_trace.witness_order",
                        f"security_properties[{properties.index(witness)}].events",
                        "focused exists_trace events must be an ordered subsequence of honest_trace actions",
                        expected=focused_witness_actions,
                        observed=observed_actions,
                        witness_index=witness_index,
                    )
                )
        if witnesses and not canonical_witnesses:
            issues.append(
                _issue(
                    "dsl.honest_trace.witness_coverage",
                    "security_properties",
                    "at least one canonical exists_trace witness must cover every observable honest_trace action in order",
                    expected=expected_witness_actions,
                    observed=[str(witness.get("id")) for witness in witnesses],
                    impact="a canonical witness is required to check reachability of the complete declared honest execution",
                )
            )
    if len(property_ids) != len(set(property_ids)):
        issues.append(_issue("dsl.property.duplicate", "security_properties", "property ids must be unique"))
    signature_modes = {
        str(term.get("kind"))
        for transition in transitions
        if isinstance(transition, Mapping)
        for value in (
            transition.get("receive"),
            transition.get("send"),
            *(binding.get("term") for binding in transition.get("let_bindings", []) if isinstance(binding, Mapping)),
        )
        for _, term in _walk_terms(value)
        if term.get("kind") in {"signature", "revealing_signature"}
    }
    if signature_modes == {"signature", "revealing_signature"}:
        issues.append(
            _issue(
                "dsl.signature.mode_conflict",
                "transitions",
                "ordinary signing and revealing-signing cannot be mixed in one Tamarin theory",
                observed=sorted(signature_modes),
            )
        )
    if not issues:
        from sylph_tr.compiler.shared_association_actions import validate_association_dsl
        try:
            validate_association_dsl(dsl)
        except ValueError as error:
            issues.append(_issue('dsl.association_instance', 'shared_associations', str(error)))
    knowledge = analyze_knowledge_flow(dsl)
    lifecycle = analyze_state_lifecycle(dsl)
    issues.extend(deepcopy(knowledge.get("violations", [])))
    issues.extend(deepcopy(lifecycle.get("violations", [])))
    return {"schema_version": SCHEMA_VERSION, "passed": not issues, "checked_constraints": ["typed_terms", "key_ownership", "crypto_operand_types", "explicit_key_requirements", "network_constructor_receive", "receive_fresh_disjointness", "network_secrets", "knowledge_constructability", "state_producer_consumer", "explicit_state_access", "explicit_terminal_state", "unconsumed_linear_state", "backward_liveness", "action_property_binding", "property_event_order", "honest_trace_witness_order", "honest_trace_witness_coverage", "typed_compromise_mapping"], "violations": issues, "normalizations": normalizations, "protocol_dsl": dsl, "protocol_dsl_sha256": canonical_hash(dsl), "knowledge_flow": knowledge, "state_lifecycle": lifecycle, "action_signatures": {name: list(types) for name, types in sorted(action_signatures.items())}}


def _safe_name(prefix: str, value: str) -> str:
    return prefix + "_" + re.sub(r"[^A-Za-z0-9_]", "_", value)


def _tamarin_action_name(semantic_id: str) -> str:
    """Map a semantic event identifier to a backend-owned Tamarin fact.

    ``Eq`` is the one public kernel action used by the global equality
    restriction.  Every protocol-specific identifier receives an explicit
    uppercase backend namespace, so model/Requirement IDs never directly
    control Tamarin fact syntax.
    """

    if semantic_id == "Eq":
        return "Eq"
    return _safe_name("Event", semantic_id)


def _allocate_internal_name(stem: str, used: set[str]) -> str:
    """Keep backend binders disjoint from source values and other binders."""
    name, index = stem, 1
    while name in used:
        name = f'{stem}__host_{index}'
        index += 1
    used.add(name)
    return name


def render_typed_term(
    term: Mapping[str, Any],
    *,
    role_constants: Mapping[str, str],
    fresh_names: frozenset[str] = frozenset(),
    private_key_ids: frozenset[str] = frozenset(),
    key_names: Mapping[str, str] | None = None,
    value_names: Mapping[str, str] | None = None,
    variable_sorts: Mapping[str, str] | None = None,
) -> str:
    def render(child):
        return render_typed_term(child, role_constants=role_constants, fresh_names=fresh_names,
                                 private_key_ids=private_key_ids, key_names=key_names,value_names=value_names,variable_sorts=variable_sorts)
    def key_name(prefix, key_id):
        stem = prefix + str(key_id)
        return (key_names or {}).get(stem, stem)
    kind = term["kind"]
    if kind == "variable":
        name = str(term["name"])
        target = (value_names or {}).get(name,name)
        sort = (variable_sorts or {}).get(name)
        return ('$' if sort == 'pub' else '~' if sort == 'fresh' or name in fresh_names else '') + target
    if kind == "agent":
        return role_constants[str(term["role"])]
    if kind == "public_constant":
        return "'" + str(term["value"]).replace("'", "") + "'"
    if kind == "tuple":
        return "<" + ", ".join(render(item) for item in term["items"]) + ">"
    if kind in {"hash","symmetric_key_hash"}:
        return "h(" + render(term['term']) + ")"
    if kind == "symmetric_encrypt":
        return "senc(" + render(term['message']) + ", " + render(term['key']) + ")"
    if kind == "symmetric_decrypt":
        return "sdec(" + render(term['message']) + ", " + render(term['key']) + ")"
    if kind == "asymmetric_encrypt":
        return "aenc(" + render(term['message']) + ", " + render(term['key']) + ")"
    if kind == "asymmetric_decrypt":
        return "adec(" + render(term['message']) + ", " + render(term['key']) + ")"
    if kind in {"signature", "revealing_signature"}:
        return "sign(" + render(term['message']) + ", " + render(term['key']) + ")"
    if kind == "signature_verify":
        return "verify(" + render(term['signature']) + ", " + render(term['message']) + ", " + render(term['key']) + ")"
    if kind == "mac":
        return "mac(" + render(term['message']) + ", " + render(term['key']) + ")"
    if kind == "public_key":
        key_id = str(term["key_id"])
        return 'pk(' + key_name('ltk_', key_id) + ')' if key_id in private_key_ids else key_name('pk_', key_id)
    if kind == "long_term_private_key":
        return key_name('ltk_', term['key_id'])
    if kind == "shared_key":
        return key_name('key_', term['key_id'])
    if kind == "dh_exponent":
        return render(term['term'])
    if kind == "dh_share":
        return "'g' ^ " + render(term['term'])
    if kind == "dh_shared":
        return "(" + render(term['share']) + ") ^ " + render(term['exponent'])
    if kind in {"projection", "checked_pair_projection"}:
        projection = "fst" if term["index"] == 0 else "snd"
        return projection + "(" + render(term['term']) + ")"
    if kind == "attacker_knowledge":
        return render(term['term'])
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
    # FormulaAST deliberately caps one conjunction/disjunction node at 32
    # operands.  Long honest executions can contain more than 16 events once
    # their ordering constraints are included, so build a deterministic
    # associative tree instead of weakening that validation bound.
    if len(rows) <= 32:
        return {"kind": kind, "operands": [dict(row) for row in rows]}
    children = [
        _combine(kind, rows[offset : offset + 32])
        for offset in range(0, len(rows), 32)
    ]
    return _combine(kind, children)


def _formula_variables(terms: Sequence[Mapping[str, Any]], timepoints: Sequence[str]) -> list[dict[str, str]]:
    names: list[str] = []
    for term in terms:
        names.extend(sorted(_term_variables(term)))
    rows = [{"name": name, "sort": "message"} for name in dict.fromkeys(names)]
    rows.extend(
        {"name": name, "sort": "time"} for name in dict.fromkeys(timepoints)
    )
    return rows


def _indexed_timepoint(*, start: str, index: int) -> str:
    """Return an unbounded deterministic Tamarin time-variable identifier.

    Retain the compact historical ``i``..``z`` spelling while it is available,
    then switch to an explicit numeric suffix.  Raw ``chr`` arithmetic is not
    safe past ``z``: it previously emitted punctuation such as ``{`` and ``|``
    for long executability witnesses, which made an otherwise valid protocol
    fail only inside the deterministic property compiler.
    """

    if len(start) != 1 or not ("a" <= start <= "z"):
        raise ValueError("timepoint start must be one lowercase ASCII letter")
    if index < 0:
        raise ValueError("timepoint index must be non-negative")
    ordinal = ord(start) + index
    if ordinal <= ord("z"):
        return chr(ordinal)
    return f"{start}{index + 1}"


def _rename_term_variables(
    term: Mapping[str, Any],
    *,
    preserve: frozenset[str],
    renaming: Mapping[str, str],
) -> dict[str, Any]:
    """Rename non-agreement variables in a typed term for injectivity checks."""

    renamed = deepcopy(dict(term))
    if renamed.get("kind") == "variable":
        name = str(renamed.get("name"))
        if name not in preserve:
            renamed["name"] = renaming[name]
        return renamed
    for key in ("term", "message", "key", "signature", "share", "exponent"):
        child = renamed.get(key)
        if isinstance(child, Mapping):
            renamed[key] = _rename_term_variables(child, preserve=preserve, renaming=renaming)
    items = renamed.get("items")
    if isinstance(items, list):
        renamed["items"] = [
            _rename_term_variables(item, preserve=preserve, renaming=renaming)
            if isinstance(item, Mapping)
            else item
            for item in items
        ]
    return renamed


def _compile_protocol_properties(dsl: Mapping[str, Any], action_signatures: Mapping[str, Sequence[str]], value_names=None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    def rename(value):
        if isinstance(value,list): return [rename(v) for v in value]
        if not isinstance(value,dict): return value
        result = {k:rename(v) for k,v in value.items()}
        if result.get('kind')=='variable': result['name'] = (value_names or {}).get(result['name'],result['name'])
        return result
    dsl = {**dsl,'security_properties':rename(dsl.get('security_properties',[]))}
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
        if prop.get("kind") == "authentication_evidence":
            from sylph_tr.compiler.authentication_evidence import compile_evidence
            from sylph_tr.compiler.authentication_evidence import evidence_events
            from sylph_tr.compiler.authentication_evidence import validate_evidence
            if set(prop) != {"id", "kind", "evidence"}:
                raise ValueError("authentication evidence property has missing or unknown fields")
            evidence = validate_evidence(prop["evidence"], action_signatures)
            formula = compile_evidence(evidence, action_signatures,
                action_names={name: _tamarin_action_name(name) for name in action_signatures})
            property_rows.append({"id": prop["id"], "kind": prop["kind"], "evidence": evidence,
                "events": [{"action": e["action"], "arguments": deepcopy(e["arguments"])} for e in evidence_events(evidence)],
                "formula_ast": formula, "trace_quantifier": "all-traces"})
            lemma_units.append({"kind": "lemma", "name": prop["id"], "trace_quantifier": "all-traces", "attributes": [], "formula": formula})
            continue
        if prop.get("kind") in {"noninjective_agreement", "injective_agreement"} and (not isinstance(prop.get("events"), list) or len(prop["events"]) != 2):
            raise ValueError("binary agreement requires exactly two events; no implicit event truncation")
        if prop.get("kind") == "secrecy":
            secrecy_issues = []
            secret_term = _secrecy_secret(prop, action_signatures, path=f"security_properties.{prop.get('id')}", issues=secrecy_issues)
            if secrecy_issues or secret_term is None:
                raise ValueError("invalid secrecy formula: " + str(secrecy_issues))
        events = [row for row in prop.get("events", []) if isinstance(row, Mapping)]
        compiled_events: list[tuple[dict[str, Any], list[Mapping[str, Any]], str]] = []
        timepoint_by_producer: dict[tuple[str, str | int], str] = {}
        for index, event in enumerate(events):
            action_name = str(event["action"])
            producers = action_producers.get(action_name, set())
            producer_hint = event.get("producer_transition")
            producer_key: tuple[str, str | int] = (
                ("transition", str(producer_hint))
                if isinstance(producer_hint, str)
                else ("transition", next(iter(producers)))
                if len(producers) == 1
                else ("event", index)
            )
            if prop["kind"] == "exists_trace" and "occurrence" in event:
                producer_key = ("occurrence", event["occurrence"])
            if producer_key not in timepoint_by_producer:
                timepoint_by_producer[producer_key] = _indexed_timepoint(
                    start="i", index=len(timepoint_by_producer)
                )
            timepoint = timepoint_by_producer[producer_key]
            raw_terms = [term for term in event.get("arguments", []) if isinstance(term, Mapping)]
            args = [render_typed_term(term, role_constants=role_constants) for term in raw_terms]
            compiled_events.append(
                (
                    _formula_event(
                        _tamarin_action_name(action_name), args, timepoint
                    ),
                    raw_terms,
                    timepoint,
                )
            )
        kind = str(prop["kind"])
        trace_quantifier = "exists-trace" if kind == "exists_trace" else "all-traces"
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
            secret_text = render_typed_term(secret_term, role_constants=role_constants)
            know = _formula_event("K", [secret_text], "j")
            right: dict[str, Any] = {"kind": "not", "operand": {"kind": "quantifier", "quantifier": "exists", "variables": [{"name": "j", "sort": "time"}], "body": know}}
            exceptions = [row for row in prop.get("compromise_exceptions", []) if isinstance(row, str)]
            compromise_map = {str(row.get("id")): row for row in dsl.get("compromise_capabilities", []) if isinstance(row, Mapping)}
            exception_events = []
            for eindex, exception in enumerate(exceptions):
                capability = compromise_map.get(exception)
                if capability:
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
                    timepoint = _indexed_timepoint(start="r", index=eindex)
                    exception_events.append(
                        {
                            "kind": "quantifier",
                            "quantifier": "exists",
                            "variables": [{"name": timepoint, "sort": "time"}],
                            "body": _formula_event(action, args, timepoint),
                        }
                    )
            if exception_events:
                right = _combine("or", [right, *exception_events])
            implication = {"kind": "implies", "left": trigger, "right": right}
            formula = {"kind": "quantifier", "quantifier": "all", "variables": _formula_variables(trigger_terms, [trigger_time]), "body": implication}
        else:
            trigger, trigger_terms, trigger_time = compiled_events[-1]
            peer, peer_terms, peer_time = compiled_events[0]
            duplicate_trigger: dict[str, Any] | None = None
            duplicate_variables: list[dict[str, str]] = []
            duplicate_time = "i2"
            if kind == "injective_agreement":
                trigger_names = set().union(
                    *(_term_variables(term) for term in trigger_terms)
                ) if trigger_terms else set()
                peer_names = set().union(
                    *(_term_variables(term) for term in peer_terms)
                ) if peer_terms else set()
                agreement_names = frozenset(trigger_names & peer_names)
                from sylph_tr.compiler.property_ast import _FreshVariableNames
                names = _FreshVariableNames(sorted(trigger_names | peer_names | {trigger_time, peer_time}))
                renaming = {name: names.allocate(name + "2") for name in sorted(trigger_names - agreement_names)}
                duplicate_time = names.allocate("i2")
                duplicate_terms = [
                    _rename_term_variables(term, preserve=agreement_names, renaming=renaming)
                    for term in trigger_terms
                ]
                duplicate_trigger = _formula_event(
                    _tamarin_action_name(str(events[-1]["action"])),
                    [
                        render_typed_term(term, role_constants=role_constants)
                        for term in duplicate_terms
                    ],
                    duplicate_time,
                )
                duplicate_names = sorted(
                    {
                        renaming[name]
                        for name in trigger_names
                        if name not in agreement_names
                    }
                )
                duplicate_variables = [
                    {"name": name, "sort": "message"} for name in duplicate_names
                ]
            # For session_key_consistency, validation requires fully paired
            # patterns (including an actual session_key slot). The common
            # constructor therefore quantifies the key at the trigger and
            # reuses it in the witness: it cannot existentially invent a
            # different key. Rule arguments and knowledge remain unchanged.
            formula = compile_event_relation_formula(
                trigger=trigger,
                witness=peer,
                trigger_variables=_formula_variables(trigger_terms, [trigger_time]),
                witness_variables=_formula_variables(peer_terms, [peer_time]),
                trigger_time=trigger_time,
                witness_time=peer_time,
                strictly_before=(peer_time != trigger_time),
                duplicate_trigger=duplicate_trigger,
                duplicate_variables=duplicate_variables,
                duplicate_time=duplicate_time,
            )
            if prop.get("compromise_exceptions"):
                # Validation admits only fixed participant long-term keys and
                # explicit before_commit timing. Secrecy has its own unchanged branch.
                capabilities = {row["id"]: row for row in dsl["compromise_capabilities"]}
                keys = {row["id"]: row for row in dsl["long_term_keys"]}
                occupied = {row["name"] for row in _formula_variables(trigger_terms + peer_terms, [trigger_time, peer_time, "i2"])}
                alternatives = [formula["body"]["right"]]
                for number, exception in enumerate(prop["compromise_exceptions"], 1):
                    name = f"auth_reveal_{number}"
                    while name in occupied:
                        name += "_fresh"
                    occupied.add(name)
                    key_id = capabilities[exception]["key_id"]
                    alternatives.append({"kind": "quantifier", "quantifier": "exists",
                        "variables": [{"name": name, "sort": "time"}], "body": _combine("and", [
                            _formula_event(_safe_name("Reveal", key_id), [role_constants[keys[key_id]["owner"]]], name),
                            {"kind": "order", "left": "#" + name, "right": "#" + trigger_time, "operator": "<"}])})
                formula["body"]["right"] = _combine("or", alternatives)
            if prop.get('authentication_exceptions'):
                shared = {row['id']: row for row in dsl['shared_keys']}
                occupied = {row['name'] for row in _formula_variables(trigger_terms + peer_terms, [trigger_time, peer_time, 'i2'])}
                alternatives = [formula['body']['right']]
                for number, exception in enumerate(prop['authentication_exceptions'], 1):
                    name = f'auth_shared_reveal_{number}'
                    while name in occupied:
                        name += '_fresh'
                    occupied.add(name)
                    kid = exception['key_id']
                    terms = [role_constants[owner] for owner in shared[kid]['owners']]
                    observed = [_formula_event(_safe_name('Reveal', kid), terms, name)]
                    if exception['timing'] == 'before_commit':
                        observed.append({'kind': 'order', 'left': '#' + name, 'right': '#' + trigger_time, 'operator': '<'})
                    alternatives.append({'kind': 'quantifier', 'quantifier': 'exists',
                        'variables': [{'name': name, 'sort': 'time'}], 'body': _combine('and', observed)})
                formula['body']['right'] = _combine('or', alternatives)
        unit = {"kind": "lemma", "name": str(prop["id"]), "trace_quantifier": trace_quantifier, "attributes": [], "formula": formula}
        property_rows.append({"id": prop["id"], "kind": kind, "events": deepcopy(events), "formula_ast": formula, "trace_quantifier": trace_quantifier})
        lemma_units.append(unit)
    ast = {
        "schema_version": SCHEMA_VERSION,
        "source": "deterministic_protocol_dsl_compiler",
        "properties": property_rows,
        "action_signatures": {
            name: list(types) for name, types in sorted(action_signatures.items())
        },
        "tamarin_action_fact_map": {
            name: _tamarin_action_name(name) for name in sorted(action_signatures)
        },
    }
    ast["property_ast_sha256"] = canonical_hash(ast)
    return ast, lemma_units


def compile_protocol_dsl(raw: Mapping[str, Any], *, allow_experimental_pair_fields: bool = False, allow_experimental_key_initialization: bool = False,
                         allow_experimental_shared_associations: bool = False,
                         allow_experimental_derived_mac_keys: bool = False,
                         allow_experimental_derived_aead_keys: bool = False,
                         reserved_symbols: Iterable[str] = ()) -> dict[str, Any]:
    validation = validate_protocol_dsl(raw)
    if not validation["passed"]:
        codes = ", ".join(row["code"] for row in validation["violations"][:8])
        raise ValueError(f"protocol DSL validation failed: {codes}")
    dsl = validation["protocol_dsl"]
    from sylph_tr.compiler.shared_association_actions import validate_association_dsl
    from sylph_tr.compiler.shared_association_initialization import _compile_association_units, _name as association_name
    association = validate_association_dsl(dsl)
    def contains_key_hash(node):
        if isinstance(node,Mapping):return node.get('kind')=='symmetric_key_hash' or any(contains_key_hash(v) for v in node.values())
        return isinstance(node,list) and any(contains_key_hash(v) for v in node)
    experimental_derived_mac_keys=contains_key_hash(dsl)
    if experimental_derived_mac_keys and not allow_experimental_derived_mac_keys:
        raise ValueError('experimental_derived_mac_keys requires explicit opt-in and retains its refinement blocker')
    derived_key_values={binding['name'] for transition in dsl['transitions']
        for binding in transition.get('let_bindings',[])
        if isinstance(binding.get('term'),Mapping) and binding['term'].get('kind')=='symmetric_key_hash'}
    def uses_derived_aead(node):
        if isinstance(node,Mapping):
            key=node.get('key',{})
            if (node.get('kind') in {'symmetric_encrypt','symmetric_decrypt'} and isinstance(key,Mapping)
                    and (key.get('kind')=='symmetric_key_hash' or key.get('kind')=='variable' and key.get('name') in derived_key_values)):
                return True
            return any(uses_derived_aead(value) for value in node.values())
        return isinstance(node,list) and any(uses_derived_aead(value) for value in node)
    experimental_derived_aead_keys=uses_derived_aead(dsl)
    if experimental_derived_aead_keys and not allow_experimental_derived_aead_keys:
        raise ValueError('experimental_derived_aead_keys requires explicit opt-in and retains its refinement blocker')
    if association['declarations'] and not allow_experimental_shared_associations:
        raise ValueError('experimental_shared_associations requires an explicit opt-in and retains its refinement blocker')
    experimental_pair_fields = any(
        isinstance(binding, Mapping) and isinstance(binding.get("term"), Mapping)
        and binding["term"].get("kind") == "checked_pair_projection"
        for transition in dsl["transitions"] for binding in transition.get("let_bindings", [])
    )
    if experimental_pair_fields and not allow_experimental_pair_fields:
        raise ValueError("experimental_pair_fields requires the typed semantic-action path with its refinement certification blocker")
    experimental_key_initialization = any(row.get('initialization') == 'at_most_once'
        for group in ('long_term_keys', 'shared_keys', 'states') for row in dsl.get(group, []))
    if experimental_key_initialization and not allow_experimental_key_initialization:
        raise ValueError("experimental_key_initialization requires the typed semantic-action path with its refinement certification blocker")
    role_constants = {str(row["id"]): "'" + str(row["id"]) + "'" for row in dsl["roles"]}
    declared_terms = {
        str(row["id"]): row
        for row in dsl.get("terms", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    long_term_keys = {str(row["id"]): row for row in dsl.get("long_term_keys", [])}
    shared_keys = {str(row["id"]): row for row in dsl.get("shared_keys", [])}
    states = {str(row["id"]): row for row in dsl.get("states", [])}
    used_symbols = set(declared_terms) | set(reserved_symbols)
    from sylph_tr.compiler.symbols import source_variable_symbols
    value_names = source_variable_symbols(used_symbols)
    used_symbols.update(value_names.values())
    for transition in dsl['transitions']:
        used_symbols.update(str(row['name']) for row in transition.get('let_bindings', []))
        used_symbols.update(str(row['name']) for row in transition.get('fresh', []))
        used_symbols.update(str(term['name']) for _, term in _walk_terms(transition) if term.get('kind') == 'variable')
    for row in association['declarations']:
        for ref in [b['value_ref'] for b in row['identity_bindings']] + [row['key_value_ref']]:
            value_names[ref] = _allocate_internal_name(association_name('assoc', row['association_id'], ref), used_symbols)
    association_units, association_bindings = _compile_association_units(association['declarations'], value_names)
    association_state_names = {sid: association_name('AssocState', aid, sid)
                               for sid, aid in association['state_bindings'].items()}
    key_stems = sorted([prefix + kid for kid in long_term_keys for prefix in ('ltk_', 'pk_')]
                       + ['key_' + kid for kid in shared_keys])
    # Reserve every preferred key name first, so an escape cannot capture a
    # different key's ordinary name. Noncolliding output remains byte-identical.
    collisions = used_symbols & set(key_stems)
    used_symbols.update(key_stems)
    key_names = {stem: _allocate_internal_name(stem, used_symbols) if stem in collisions else stem for stem in key_stems}
    initial_roles_by_term: dict[str, list[str]] = defaultdict(list)
    for role_row in dsl.get("roles", []):
        if not isinstance(role_row, Mapping):
            continue
        role_id = str(role_row["id"])
        for item in role_row.get("initial_knowledge", []):
            term_id = str(item)
            if term_id in declared_terms and role_id not in initial_roles_by_term[term_id]:
                initial_roles_by_term[term_id].append(role_id)
    builtins: set[str] = set()
    functions: set[tuple[str, int]] = set()
    signature_term_kinds = {
        str(term.get("kind"))
        for transition in dsl["transitions"]
        for value in (
            transition.get("receive"),
            transition.get("send"),
            *(binding.get("term") for binding in transition.get("let_bindings", []) if isinstance(binding, Mapping)),
        )
        for _, term in _walk_terms(value)
        if term.get("kind") in {"signature", "revealing_signature"}
    }
    signing_builtin = (
        "revealing-signing"
        if "revealing_signature" in signature_term_kinds
        else "signing"
    )
    for transition in dsl["transitions"]:
        term_roots = [transition.get("receive"), transition.get("send")]
        term_roots.extend(
            binding.get("term")
            for binding in transition.get("let_bindings", [])
            if isinstance(binding, Mapping)
        )
        for root in term_roots:
            for _, term in _walk_terms(root):
                kind = term.get("kind")
                builtins |= {
                    "hash": {"hashing"},
                    "symmetric_key_hash": {"hashing"},
                    "symmetric_encrypt": {"symmetric-encryption"},
                    "symmetric_decrypt": {"symmetric-encryption"},
                    "asymmetric_encrypt": {"asymmetric-encryption"},
                    "asymmetric_decrypt": {"asymmetric-encryption"},
                    "signature": {signing_builtin},
                    "revealing_signature": {signing_builtin},
                    "signature_verify": {signing_builtin},
                    "dh_exponent": {"diffie-hellman"},
                    "dh_share": {"diffie-hellman"},
                    "dh_shared": {"diffie-hellman"},
                }.get(str(kind), set())
                if kind == "mac":
                    functions.add(("mac", 2))
    units: list[dict[str, Any]] = []
    plan_rules: list[dict[str, Any]] = []
    units.extend(association_units)
    plan_rules.extend(dict(name=u['name'], kind='association_setup') for u in association_units)
    def unique_source_initialization(name, action, arity):
        # Only invoked for an explicit source at_most_once policy. It is a
        # trace restriction, not existence or a newly proved invariant.
        args = ['owner' + str(i) for i in range(arity)]
        return {'kind': 'restriction', 'name': name, 'formula': {
            'kind': 'quantifier', 'quantifier': 'all',
            'variables': [*({'name': arg, 'sort': 'message'} for arg in args),
                          {'name': 'i', 'sort': 'time'}, {'name': 'j', 'sort': 'time'}],
            'body': {'kind': 'implies', 'left': {'kind': 'and', 'operands': [
                _formula_event(action, args, 'i'), _formula_event(action, args, 'j')]},
                'right': {'kind': 'equality', 'left': '#i', 'right': '#j', 'operator': '='}}}}
    # Non-key private initial knowledge needs a real Tamarin source.  The
    # abstract interpreter has always treated role.initial_knowledge as bound,
    # but the old renderer emitted no premise for it, allowing local checks to
    # pass while Rule Seal reported an unbound variable.  Generate one fresh
    # backend-owned value and persistent role capabilities deterministically.
    for term_id, knowing_roles in sorted(initial_roles_by_term.items()):
        fresh_name = _allocate_internal_name("initial_" + term_id, used_symbols)
        policy = declared_terms[term_id].get('initialization')
        fact_name = _safe_name("Initial", term_id)
        rule = {
            "kind": "rule",
            "name": _safe_name("SetupInitial", term_id),
            "let_bindings": [],
            "premises": [_fact("Fr", ["~" + fresh_name])],
            "actions": [_fact(_safe_name('Provisioned',term_id),[role_constants[r] for r in knowing_roles])] if policy else [],
            "conclusions": [
                _fact(
                    fact_name,
                    [role_constants[role_id], "~" + fresh_name],
                    persistent=True,
                )
                for role_id in knowing_roles
            ],
        }
        units.append(rule)
        if policy and policy['policy'] == 'at_most_once':
            units.append(unique_source_initialization(_safe_name('UniqueProvisioning',term_id),
                _safe_name('Provisioned',term_id),len(knowing_roles)))
        plan_rules.append(
            {
                "name": rule["name"],
                "kind": "initial_knowledge_setup",
                "term_id": term_id,
                "roles": list(knowing_roles),
            }
        )
    for key_id, row in sorted(long_term_keys.items()):
        owner = str(row["owner"])
        action = _safe_name("Registered", key_id)
        private = '~' + key_names['ltk_' + key_id]
        rule = {"kind": "rule", "name": _safe_name("SetupLtk", key_id), "let_bindings": [], "premises": [_fact("Fr", [private])], "actions": [_fact(action, [role_constants[owner]])], "conclusions": [_fact(_safe_name("Ltk", key_id), [role_constants[owner], private], persistent=True), _fact(_safe_name("Pk", key_id), [role_constants[owner], "pk(" + private + ")"], persistent=True), _fact("Out", ["pk(" + private + ")"])]}
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "setup", "key_id": key_id})
        if row.get("initialization") == "at_most_once":
            # A declared trace restriction, not a proof of key uniqueness or
            # an assertion that registration necessarily occurs.
            units.append({"kind": "restriction", "name": _safe_name("UniqueRegistration", key_id),
                "formula": {"kind": "quantifier", "quantifier": "all",
                    "variables": [{"name": "owner", "sort": "message"}, {"name": "i", "sort": "time"}, {"name": "j", "sort": "time"}],
                    "body": {"kind": "implies", "left": {"kind": "and", "operands": [_formula_event(action, ["owner"], "i"), _formula_event(action, ["owner"], "j")]},
                        "right": {"kind": "equality", "left": "#i", "right": "#j", "operator": "="}}}})
    for key_id, row in sorted(shared_keys.items()):
        if key_id in association['key_ids']:
            continue
        owners_list = [str(owner) for owner in row["owners"]]
        private = '~' + key_names['key_' + key_id]
        rule = {"kind": "rule", "name": _safe_name("SetupShared", key_id), "let_bindings": [], "premises": [_fact("Fr", [private])], "actions": [_fact(_safe_name("Registered", key_id), [role_constants[owner] for owner in owners_list])], "conclusions": [_fact(_safe_name("Shared", key_id), [*(role_constants[owner] for owner in owners_list), private], persistent=True)]}
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "setup", "key_id": key_id})
        if row.get('initialization') == 'at_most_once':
            units.append(unique_source_initialization(_safe_name('UniqueRegistration', key_id),
                _safe_name('Registered', key_id), len(owners_list)))
    for state_id, state in sorted(states.items()):
        if not state.get("initial") or state_id in association['initial_states']:
            continue
        owner = str(state["owner"])
        args = [role_constants[owner]]
        premises: list[dict[str, Any]] = []
        for field in state.get("fields", []):
            name = str(field["name"])
            if 'initial_value' in field:
                expression = field['initial_value']
                for ref in sorted(_term_variables(expression)):
                    if ref not in initial_roles_by_term or owner not in initial_roles_by_term[ref]:
                        raise ValueError('initializer references an unavailable provisioned input: '+ref)
                    premise = _fact(_safe_name('Initial',ref),[role_constants[owner],ref],persistent=True)
                    if premise not in premises: premises.append(premise)
                args.append(render_typed_term(expression,role_constants=role_constants,value_names=value_names))
                continue
            knowing_roles = initial_roles_by_term.get(name, [])
            if knowing_roles:
                # An initial state that carries a role-initial value must refer
                # to the same backend-created value, not allocate a second
                # unrelated fresh name.  Otherwise a later rule can require a
                # public/initial binding that no SetupState fact can satisfy,
                # even though both the semantic-action checker and Rule Seal
                # accept the individual rules.
                source_role = sorted(knowing_roles)[0]
                premises.append(
                    _fact(
                        _safe_name("Initial", name),
                        [role_constants[source_role], name],
                        persistent=True,
                    )
                )
                args.append(name)
            elif name not in declared_terms:
                # The semantic-action projection omits public constants from
                # `terms`; preserve that source classification at the final
                # Tamarin boundary instead of silently turning the constant
                # into a fresh private value.
                args.append("'" + name + "'")
            else:
                premises.append(_fact("Fr", ["~" + name]))
                args.append("~" + name)
        fact_name = _safe_name("State", state_id)
        rule = {"kind": "rule", "name": _safe_name("SetupState", state_id), "let_bindings": [], "premises": premises, "actions": [_fact(_safe_name("Initialized", state_id), [role_constants[owner]])], "conclusions": [_fact(fact_name, args, persistent=bool(state.get("persistent")))]}
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "state_setup", "state": state_id})
        if state.get('initialization') == 'at_most_once':
            units.append(unique_source_initialization(_safe_name('UniqueInitialization', state_id),
                _safe_name('Initialized', state_id), 1))
    for index, transition in enumerate(dsl["transitions"]):
        role = str(transition["role"])
        fresh_names = frozenset(
            str(row["name"])
            for row in transition.get("fresh", [])
            if isinstance(row, Mapping) and isinstance(row.get("name"), str)
        )
        private_key_ids = frozenset(
            str(item)
            for item in transition.get("requires_knowledge", [])
            if str(item) in long_term_keys
        )
        def render(term):
            return render_typed_term(term, role_constants=role_constants, fresh_names=fresh_names,
                                     private_key_ids=private_key_ids, key_names=key_names,value_names=value_names,variable_sorts=association['value_sorts'])
        premises: list[dict[str, Any]] = []
        conclusions: list[dict[str, Any]] = []
        for term_id in sorted(
            str(item)
            for item in next(
                row.get("initial_knowledge", [])
                for row in dsl["roles"]
                if str(row["id"]) == role
            )
            if str(item) in initial_roles_by_term
        ):
            premises.append(
                _fact(
                    _safe_name("Initial", term_id),
                    [role_constants[role], value_names.get(term_id,term_id)],
                    persistent=True,
                )
            )
        for fresh in transition.get("fresh", []):
            premises.append(_fact("Fr", ["~" + value_names.get(str(fresh['name']),str(fresh['name']))]))
        for key_id in sorted(set(str(item) for item in transition.get("requires_knowledge", []))):
            if key_id in long_term_keys:
                owner = str(long_term_keys[key_id]["owner"])
                premises.append(_fact(_safe_name("Ltk", key_id), [role_constants[owner], key_names['ltk_' + key_id]], persistent=True))
            elif key_id in shared_keys:
                owners_list = [str(owner) for owner in shared_keys[key_id]["owners"]]
                premises.append(_fact(_safe_name("Shared", key_id), [*(role_constants[owner] for owner in owners_list), key_names['key_' + key_id]], persistent=True))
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
            premises.append(_fact(_safe_name("Pk", key_id), [role_constants[owner], key_names['pk_' + key_id]], persistent=True))
        pre = transition.get("pre_state")
        if isinstance(pre, Mapping):
            state = states[str(pre["state"])]
            state_owner = str(state["owner"])
            prefix = [] if pre['state'] in association_state_names else [role_constants[state_owner]]
            args = [*prefix, *(render(term) for term in pre.get("arguments", []))]
            premises.append(_fact(association_state_names.get(pre['state'], _safe_name("State", str(pre["state"]))), args, persistent=bool(state.get("persistent"))))
        receive = transition.get("receive")
        if isinstance(receive, Mapping):
            premises.append(_fact("In", [render(receive)]))
        actions = [
            _fact(
                _tamarin_action_name(str(action["name"])),
                [
                    render(term)
                    for term in action.get("arguments", [])
                ],
            )
            for action in transition.get("emitted_actions", [])
        ]
        send = transition.get("send")
        if isinstance(send, Mapping):
            conclusions.append(_fact("Out", [render(send)]))
        post = transition.get("post_state")
        if isinstance(post, Mapping):
            state = states[str(post["state"])]
            state_owner = str(state["owner"])
            prefix = [] if post['state'] in association_state_names else [role_constants[state_owner]]
            args = [*prefix, *(render(term) for term in post.get("arguments", []))]
            conclusions.append(_fact(association_state_names.get(post['state'], _safe_name("State", str(post["state"]))), args, persistent=bool(state.get("persistent"))))
        let_bindings = [{"name": value_names.get(str(binding['name']),str(binding['name'])), "term": render(binding['term'])} for binding in transition.get("let_bindings", []) if isinstance(binding, Mapping)]
        for binding in transition.get("let_bindings", []):
            if isinstance(binding, Mapping) and isinstance(binding.get("term"), Mapping) and binding["term"].get("kind") == "checked_pair_projection":
                operand = render(binding['term']['term'])
                # Tamarin destructors are total terms. This image test excludes
                # non-pairs; neither a type annotation nor fst/snd alone suffices.
                actions.append(_fact("Eq", [operand, f"<fst({operand}), snd({operand})>"]))
            if isinstance(binding, Mapping) and isinstance(binding.get("term"), Mapping) and binding["term"].get("kind") == "signature_verify":
                # `true` is the nullary constructor provided by Tamarin's
                # signing builtin. Quoting it creates an unrelated constant.
                actions.append(_fact("Eq", [value_names.get(str(binding['name']),str(binding['name'])), "true"]))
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
            variable = key_names['ltk_' + key_id]
            rule = {"kind": "rule", "name": _safe_name("Compromise", str(capability["id"])), "let_bindings": [], "premises": [_fact(_safe_name("Ltk", key_id), [role_constants[owner], variable], persistent=True)], "actions": [_fact(action, [role_constants[owner]])], "conclusions": [_fact("Out", [variable])]}
        elif key_id in shared_keys:
            owners_list = [str(owner) for owner in shared_keys[key_id]["owners"]]
            variable = key_names['key_' + key_id]
            rule = {"kind": "rule", "name": _safe_name("Compromise", str(capability["id"])), "let_bindings": [], "premises": [_fact(_safe_name("Shared", key_id), [*(role_constants[owner] for owner in owners_list), variable], persistent=True)], "actions": [_fact(action, [role_constants[owner] for owner in owners_list])], "conclusions": [_fact("Out", [variable])]}
        else:
            continue
        units.append(rule)
        plan_rules.append({"name": rule["name"], "kind": "compromise", "capability_id": capability["id"]})
        if capability.get("after_event"):
            # A global, explicitly selected completion event permits a later
            # reveal. No per-session/per-key-instance guarantee is inferred.
            gate = str(capability["after_event"])
            argument_count = len(validation["action_signatures"][gate])
            gate_arguments = [f"completion_arg_{i}" for i in range(argument_count)]
            owner_arguments = [role_constants[str(long_term_keys[key_id]["owner"])]] if key_id in long_term_keys else [role_constants[str(owner)] for owner in shared_keys[key_id]["owners"]]
            units.append({"kind": "restriction", "name": _safe_name("RevealAfter", str(capability["id"])),
                "formula": {"kind": "quantifier", "quantifier": "all", "variables": [{"name": "reveal_time", "sort": "time"}],
                    "body": {"kind": "implies", "left": _formula_event(action, owner_arguments, "reveal_time"),
                        "right": {"kind": "quantifier", "quantifier": "exists",
                            "variables": [{"name": arg, "sort": "message"} for arg in gate_arguments] + [{"name": "completion_time", "sort": "time"}],
                            "body": _combine("and", [_formula_event(_tamarin_action_name(gate), gate_arguments, "completion_time"),
                                {"kind": "order", "left": "#completion_time", "right": "#reveal_time", "operator": "<"}])}}}})
    property_ast, lemma_units = _compile_protocol_properties(dsl, validation["action_signatures"],value_names)
    # Eq actions can also originate from decryption, MAC verification or a
    # source-level comparison. Inspect actual emitted rules, not a whitelist
    # of let-binding kinds: an unconstrained Eq event enforces nothing.
    if any(action.get("name") == "Eq"
           for unit in units if unit.get("kind") == "rule"
           for action in unit.get("actions", [])):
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
    scoped_ir = elaborate_scoped_protocol_ir(
        dsl,
        rule_ast=rule_ast,
        tamarin_plan=plan,
        protocol_dsl_sha256=dsl_hash,
        model_sha256=model_hash,
    )
    local_derivability = scoped_ir["derivability"]
    if not local_derivability["passed"]:
        raise ScopedDerivabilityError(local_derivability)
    scoped_hash = scoped_ir["scoped_ir_sha256"]
    experimental_features = (["typed_pair_fields"] if experimental_pair_fields else []) + (["key_initialization"] if experimental_key_initialization else []) + (["shared_association_instances"] if association['declarations'] else []) + (["derived_mac_keys"] if experimental_derived_mac_keys else []) + (["derived_aead_keys"] if experimental_derived_aead_keys else [])
    compiler_report = {
        **({"experimental_features": experimental_features, "certification_blockers": [f"{feature}.concrete_refinement_unproved" for feature in experimental_features]} if experimental_features else {}),
        "schema_version": SCHEMA_VERSION,
        "passed": True,
        "compiler": "typed-protocol-dsl-v1",
        "elaborator": "scoped-protocol-ir-v1",
        "deterministic": True,
        "llm_codegen": False,
        "dsl_sha256": dsl_hash,
        "plan_sha256": plan_hash,
        "rule_ast_sha256": rule_hash,
        "scoped_ir_sha256": scoped_hash,
        "property_ast_sha256": property_hash,
        "model_sha256": model_hash,
        "builtins": sorted(builtins),
        "rule_count": len(rule_ast["units"]),
        "lemma_count": len(lemma_units),
        "artifact_binding": canonical_hash(
            {
                "dsl": dsl_hash,
                "plan": plan_hash,
                "rules": rule_hash,
                "scoped_ir": scoped_hash,
                "properties": property_hash,
                "model": model_hash,
            }
        ),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "protocol_dsl": dsl,
        "dsl_validation": validation,
        "knowledge_flow": validation["knowledge_flow"],
        "state_lifecycle": validation["state_lifecycle"],
        "tamarin_plan": plan,
        "rule_ast": rule_ast,
        "scoped_ir": scoped_ir,
        "local_derivability": local_derivability,
        "property_ast": property_ast,
        "model_spthy": source,
        "compiler_report": compiler_report,
        "source_variable_symbols": value_names,
        "protocol_dsl_sha256": dsl_hash,
        "model_sha256": model_hash,
        "codegen_units": units,
    }


def protocol_ir_projection(dsl: Mapping[str, Any], compiled: Mapping[str, Any]) -> dict[str, Any]:
    """Compatibility projection; it is never an independent semantic truth."""

    action_fact_map = {
        str(name): str(fact_name)
        for name, fact_name in compiled.get("property_ast", {})
        .get("tamarin_action_fact_map", {})
        .items()
    }
    actions: dict[str, int] = {}
    for transition in dsl.get("transitions", []):
        if not isinstance(transition, Mapping):
            continue
        for action in transition.get("emitted_actions", []):
            if isinstance(action, Mapping):
                semantic_name = str(action["name"])
                actions[action_fact_map.get(semantic_name, _tamarin_action_name(semantic_name))] = len(
                    action.get("arguments", [])
                )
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
                "trigger_action": (
                    action_fact_map.get(
                        str(events[-1]["action"]),
                        _tamarin_action_name(str(events[-1]["action"])),
                    )
                    if events
                    else None
                ),
                "peer_action": (
                    action_fact_map.get(
                        str(events[0]["action"]),
                        _tamarin_action_name(str(events[0]["action"])),
                    )
                    if events
                    else None
                ),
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
    declared_term_ids = {
        str(row["id"])
        for row in dsl.get("terms", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    initial_term_ids = {
        str(item)
        for role_row in dsl.get("roles", [])
        if isinstance(role_row, Mapping)
        for item in role_row.get("initial_knowledge", [])
        if str(item) in declared_term_ids
    }
    state_facts.extend(
        {
            "name": _safe_name("Initial", term_id),
            "arity": 2,
            "parameters": ["role", "value"],
            "persistent": True,
            "initially_available": True,
        }
        for term_id in sorted(initial_term_ids)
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
                "action": (
                    action_fact_map.get(
                        str(actions_for_transition[0]["name"]),
                        _tamarin_action_name(str(actions_for_transition[0]["name"])),
                    )
                    if actions_for_transition
                    else None
                ),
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
        "semantic_action_fact_map": dict(sorted(action_fact_map.items())),
        "action_facts": [
            {"name": name, "arity": arity, "parameters": [f"arg_{index + 1}" for index in range(arity)]}
            for name, arity in sorted(actions.items())
        ],
        "state_facts": state_facts,
        "messages": messages,
        "honest_trace_actions": [
            action_fact_map.get(
                str(action["name"]), _tamarin_action_name(str(action["name"]))
            )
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
    "ScopedDerivabilityError",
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
