from __future__ import annotations

import copy
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256

from sylph_tr.generation.repair.dsl_repair import apply_dsl_repair
from sylph_tr.generation.repair.dsl_repair import enumerate_dsl_repairs
from .online_state import (
    OnlineStateError,
    OnlineStateStore,
    make_obligation,
    online_state_sha256,
    validate_online_state,
)
from sylph_tr.compiler.protocol_dsl import PROPERTY_KINDS
from sylph_tr.compiler.protocol_dsl import TERM_KINDS
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl
from sylph_tr.compiler.semantic_core import validate_state_access
from sylph_tr.compiler.semantic_core import validate_state_declaration


ONLINE_OPERATION_SCHEMA_VERSION = "sylph-tr.online-operation/1.0"
ONLINE_AUTHORIZATION_SCHEMA_VERSION = "sylph-tr.generation-authorization/1.0"
ONLINE_OPERATION_DEFINITION_SCHEMA_VERSION = "sylph-tr.operation-definition/1.0"
ONLINE_OPERATION_REGISTRY_SCHEMA_VERSION = "sylph-tr.operation-registry/1.0"
AUTHORIZATION_POLICY = "online-obligation-legal-action-v1"

FORBIDDEN_OPERATION_KINDS = frozenset(
    {
        "ReplaceWholeDSL",
        "ReplaceWholeSource",
        "DeleteSecurityGoal",
        "WeakenLemma",
        "FreeFormPatch",
        "DirectTamarinCode",
    }
)

REQUIRED_OPERATION_KINDS = (
    "AddRole",
    "AddState",
    "AddTransition",
    "BindFresh",
    "BindInput",
    "AddReceiveTerm",
    "AddSendTerm",
    "EmitAction",
    "AddSecurityProperty",
    "FillStatePayload",
    "SelectPrimitive",
    "SelectEquationalTheory",
    "ApplyVerifiedTemplate",
    "ApplyRepairTemplate",
    "Finish",
    "Backtrack",
)

PRIMITIVES = frozenset(
    {
        "symmetric_encryption",
        "public_key_encryption",
        "signature",
        "hash",
        "mac",
        "dh",
    }
)
EQUATIONAL_THEORIES = frozenset(
    {
        "asymmetric-encryption",
        "diffie-hellman",
        "hashing",
        "message-authentication-codes",
        "signing",
        "symmetric-encryption",
    }
)
_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class OnlineOperationError(OnlineStateError):
    """Raised when an operation is malformed, stale, or unauthorized."""


class OperationAuthorizationError(OnlineOperationError):
    """Raised when an operation is outside the current obligation frontier."""


class OperationPreconditionError(OnlineOperationError):
    """Raised when backend application would violate a typed precondition."""


@dataclass(frozen=True)
class OperationDefinition:
    operation_kind: str
    parameter_schema: Mapping[str, Any]
    preconditions: tuple[str, ...]
    postconditions: tuple[str, ...]
    affected_obligations: tuple[str, ...]
    preserves_closed_obligations: tuple[str, ...]
    may_reopen_obligations: tuple[str, ...]
    gamma_transform: str
    sigma_transform: str
    provenance_policy: str = "backend-verified structured provenance"
    generation_authorization: str = AUTHORIZATION_POLICY
    schema_version: str = ONLINE_OPERATION_DEFINITION_SCHEMA_VERSION

    def contract(self) -> dict[str, Any]:
        body = {
            "schema_version": self.schema_version,
            "operation_kind": self.operation_kind,
            "parameter_schema": copy.deepcopy(dict(self.parameter_schema)),
            "preconditions": list(self.preconditions),
            "postconditions": list(self.postconditions),
            "affected_obligations": list(self.affected_obligations),
            "preserves_closed_obligations": list(self.preserves_closed_obligations),
            "may_reopen_obligations": list(self.may_reopen_obligations),
            "gamma_transform": self.gamma_transform,
            "sigma_transform": self.sigma_transform,
            "provenance_policy": self.provenance_policy,
            "generation_authorization": self.generation_authorization,
        }
        return {**body, "definition_signature": canonical_sha256(body)}

    @property
    def definition_signature(self) -> str:
        return str(self.contract()["definition_signature"])


def _object_schema(
    properties: Mapping[str, Any],
    required: Sequence[str],
    *,
    additional: bool = False,
) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": copy.deepcopy(dict(properties)),
        "required": list(required),
        "additionalProperties": additional,
    }


ID = {"type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9_]*$"}
TEMPLATE_ID = {"type": "string", "pattern": r"^[A-Za-z][A-Za-z0-9_.-]{0,127}$"}
TEXT = {"type": "string", "minLength": 1, "maxLength": 2048}
HASH = {"type": "string", "pattern": r"^[0-9a-f]{64}$"}
STRING_ARRAY = {"type": "array", "items": ID, "uniqueItems": True, "maxItems": 128}
TERM = _object_schema(
    {
        "kind": {"type": "string", "enum": sorted(TERM_KINDS)},
        "name": ID,
        "type": TEXT,
        "role": ID,
        "value": TEXT,
        "key_id": ID,
        "term": {"type": "object", "additionalProperties": True},
        "message": {"type": "object", "additionalProperties": True},
        "key": {"type": "object", "additionalProperties": True},
        "signature": {"type": "object", "additionalProperties": True},
        "items": {"type": "array", "items": {"type": "object", "additionalProperties": True}, "maxItems": 128},
        "index": {"type": "integer"},
    },
    ["kind"],
)
TERM_ARRAY = {"type": "array", "items": TERM, "maxItems": 128}
FIELD = _object_schema({"name": ID, "type": TEXT}, ["name", "type"])
REQUIRED_VARIABLE = _object_schema(
    {
        "name": ID,
        "type": TEXT,
        "allowed_origins": {
            "type": "array",
            "items": {"type": "string", "enum": ["fresh", "input"]},
            "minItems": 1,
            "uniqueItems": True,
        },
    },
    ["name", "type", "allowed_origins"],
)
EVENT = _object_schema({"action": ID, "arguments": TERM_ARRAY}, ["action", "arguments"])


def _definition(
    kind: str,
    schema: Mapping[str, Any],
    *,
    pre: Sequence[str],
    post: Sequence[str],
    affects: Sequence[str],
    reopens: Sequence[str] = (),
    gamma: str = "identity",
    sigma: str = "identity",
) -> OperationDefinition:
    if kind == "AddSecurityProperty":
        other = copy.deepcopy(dict(schema))
        secrecy = copy.deepcopy(dict(schema))
        binary = copy.deepcopy(dict(schema))
        other["properties"]["kind"]["enum"].remove("secrecy")
        for property_kind in ("aliveness", "weak_agreement"):
            other["properties"]["kind"]["enum"].remove(property_kind)
        binary["properties"]["kind"]["enum"] = ["aliveness", "weak_agreement"]
        binary["properties"]["events"].update(minItems=2, maxItems=2)
        binary["properties"]["events"]["description"] = "Exactly two entries, witness then trigger; no implicit multi-event semantics."
        secrecy["properties"]["kind"]["enum"] = ["secrecy"]
        secrecy["properties"]["events"]["maxItems"] = 1
        secrecy["properties"]["events"]["description"] = "Exactly one trigger; independent claims require explicitly separate properties."
        schema = {**schema, "oneOf": [other, secrecy, binary]}
    return OperationDefinition(
        operation_kind=kind,
        parameter_schema=schema,
        preconditions=tuple(pre),
        postconditions=tuple(post),
        affected_obligations=tuple(affects),
        preserves_closed_obligations=("all_except_declared_may_reopen",),
        may_reopen_obligations=tuple(reopens),
        gamma_transform=gamma,
        sigma_transform=sigma,
    )


OPERATION_REGISTRY: dict[str, OperationDefinition] = {
    "AddRole": _definition(
        "AddRole",
        _object_schema({"role_id": ID, "initial_knowledge": STRING_ARRAY}, ["role_id", "initial_knowledge"]),
        pre=["role_id is new", "initial knowledge identifiers are unique"],
        post=["A.roles contains the role", "Gamma.role_knowledge contains the role"],
        affects=["protocol.roles"],
        gamma="Gamma.role_knowledge[role_id] := sorted(initial_knowledge)",
    ),
    "AddState": _definition(
        "AddState",
        _object_schema(
            {
                "state_id": ID,
                "owner": ID,
                "access_roles": STRING_ARRAY,
                "persistent": {"type": "boolean"},
                "initial": {"type": "boolean"},
                "terminal": {"type": "boolean"},
                "fields": {"type": "array", "items": FIELD, "maxItems": 128},
            },
            ["state_id", "owner", "access_roles", "persistent", "initial", "terminal", "fields"],
        ),
        pre=["state_id is new", "owner and access roles exist", "field names are unique", "lifecycle flags are explicit"],
        post=["A.states contains the typed state", "Sigma contains its fact and lifecycle"],
        affects=["protocol.states", "state.payload"],
        sigma="insert declared state fact into persistent_facts or linear_facts and initialize lifecycle",
    ),
    "AddTransition": _definition(
        "AddTransition",
        _object_schema(
            {
                "transition_id": ID,
                "role": ID,
                "pre_state_id": ID,
                "post_state_id": ID,
                "requires_receive": {"type": "boolean"},
                "requires_send": {"type": "boolean"},
                "requires_action": {"type": "boolean"},
                "required_variables": {"type": "array", "items": REQUIRED_VARIABLE, "maxItems": 128},
                "honest_path": {"type": "boolean"},
            },
            [
                "transition_id",
                "role",
                "requires_receive",
                "requires_send",
                "requires_action",
                "required_variables",
                "honest_path",
            ],
        ),
        pre=["transition_id is new", "role and any referenced states exist", "required variables are new or type-consistent"],
        post=["A.transitions contains an incomplete typed node", "missing components become explicit open obligations"],
        affects=["protocol.transitions", "message.receive", "message.send", "state.payload", "action.emission", "variable.origin", "honest_trace.structure"],
        reopens=["honest_trace.structure", "state.payload"],
        gamma="declare required variables with origin=unbound and role scope",
        sigma="register pre-state consumer and post-state producer placeholders",
    ),
    "BindFresh": _definition(
        "BindFresh",
        _object_schema({"transition_id": ID, "variable": ID, "type": TEXT, "owner": ID}, ["transition_id", "variable", "type", "owner"]),
        pre=["transition exists", "owner equals transition role", "variable origin is unbound and permits fresh"],
        post=["transition fresh binder and Gamma origin agree"],
        affects=["variable.origin"],
        gamma="Gamma.variables[variable].origin := fresh with transition binding",
    ),
    "BindInput": _definition(
        "BindInput",
        _object_schema({"transition_id": ID, "variable": ID, "type": TEXT, "role": ID}, ["transition_id", "variable", "type", "role"]),
        pre=["transition exists", "role equals transition role", "variable origin is unbound and permits input"],
        post=["transition input binder and Gamma origin agree"],
        affects=["variable.origin", "message.receive"],
        gamma="Gamma.variables[variable].origin := input with transition binding; add variable to role knowledge",
    ),
    "AddReceiveTerm": _definition(
        "AddReceiveTerm",
        _object_schema({"transition_id": ID, "term": TERM}, ["transition_id", "term"]),
        pre=["transition exists", "receive slot is empty", "term variables are bound or explicitly input-bound"],
        post=["transition receive slot contains one typed term"],
        affects=["message.receive", "variable.origin"],
        gamma="derive role knowledge only from already input-authorized variable leaves",
    ),
    "AddSendTerm": _definition(
        "AddSendTerm",
        _object_schema({"transition_id": ID, "term": TERM}, ["transition_id", "term"]),
        pre=["transition exists", "send slot is empty", "term is derivable from Gamma"],
        post=["transition send slot contains one typed term"],
        affects=["message.send", "honest_trace.structure"],
    ),
    "EmitAction": _definition(
        "EmitAction",
        _object_schema({"transition_id": ID, "name": ID, "arguments": TERM_ARRAY}, ["transition_id", "name", "arguments"]),
        pre=["transition exists", "action name is not duplicated in the transition", "arguments are in role knowledge"],
        post=["transition emits one typed action fact"],
        affects=["action.emission", "property.coverage", "honest_trace.structure"],
    ),
    "AddSecurityProperty": _definition(
        "AddSecurityProperty",
        _object_schema(
            {
                "property_id": ID,
                "kind": {"type": "string", "enum": sorted(PROPERTY_KINDS)},
                "goal": TEXT,
                "events": {"type": "array", "items": EVENT, "minItems": 1, "maxItems": 32},
                "secret": TERM,
                "compromise_exceptions": STRING_ARRAY,
            },
            ["property_id", "kind", "goal", "events", "compromise_exceptions"],
        ),
        pre=["property_id is new", "goal exactly equals a semantic anchor", "every event matches an emitted action", "secrecy requires exactly one trigger and a typed secret bound by it", "aliveness and weak_agreement require exactly two entries: witness then trigger"],
        post=["A.security_properties gains an anchored property without changing any goal"],
        affects=["property.coverage"],
    ),
    "FillStatePayload": _definition(
        "FillStatePayload",
        _object_schema(
            {
                "transition_id": ID,
                "direction": {"type": "string", "enum": ["pre", "post"]},
                "state_id": ID,
                "arguments": TERM_ARRAY,
            },
            ["transition_id", "direction", "state_id", "arguments"],
        ),
        pre=["transition and state exist", "payload slot is empty", "argument arity/types match declared state"],
        post=["transition state payload is complete", "Sigma lifecycle edge is materialized"],
        affects=["state.payload", "honest_trace.structure"],
        sigma="add transition to the state lifecycle consumer or producer set",
    ),
    "SelectPrimitive": _definition(
        "SelectPrimitive",
        _object_schema({"primitive": {"type": "string", "enum": sorted(PRIMITIVES)}}, ["primitive"]),
        pre=["primitive belongs to the finite protocol primitive registry", "primitive is not already selected"],
        post=["A.selected_primitives contains the primitive"],
        affects=["protocol.primitives"],
    ),
    "SelectEquationalTheory": _definition(
        "SelectEquationalTheory",
        _object_schema({"theory": {"type": "string", "enum": sorted(EQUATIONAL_THEORIES)}}, ["theory"]),
        pre=["theory belongs to the finite compiler-owned registry", "theory is not already selected"],
        post=["A.selected_equational_theories contains the theory"],
        affects=["protocol.equational_theory"],
    ),
    "ApplyVerifiedTemplate": _definition(
        "ApplyVerifiedTemplate",
        _object_schema({"template_id": TEMPLATE_ID, "template_sha256": HASH, "bindings": {"type": "object", "additionalProperties": {"type": "string"}}}, ["template_id", "template_sha256", "bindings"]),
        pre=["template is backend-registered", "template hash matches", "expanded program contains only primitive typed operations"],
        post=["backend deterministically applies the registered operation program and records its hash"],
        affects=["honest_trace.structure", "security.secrecy", "security.authentication", "protocol.roles", "protocol.states", "protocol.transitions"],
        reopens=["honest_trace.structure", "security.secrecy", "security.authentication", "state.payload"],
        gamma="composition of the registered primitive Gamma transforms",
        sigma="composition of the registered primitive Sigma transforms",
    ),
    "ApplyRepairTemplate": _definition(
        "ApplyRepairTemplate",
        _object_schema({"template_id": TEMPLATE_ID, "option_id": TEXT, "base_dsl_sha256": HASH}, ["template_id", "option_id", "base_dsl_sha256"]),
        pre=["option is re-enumerated from current failures", "option is a unique level-1 backend repair", "security property freeze holds"],
        post=["only the enumerated deterministic repair is applied and its patch signature is recorded"],
        affects=["state.payload", "message.receive", "action.emission", "honest_trace.structure", "security.secrecy", "security.authentication"],
        reopens=["honest_trace.structure", "security.secrecy", "security.authentication", "state.payload"],
        gamma="recompute Gamma from repaired A and reject inconsistent origin changes",
        sigma="recompute Sigma from repaired A and reject lifecycle regression",
    ),
    "Finish": _definition(
        "Finish",
        _object_schema({}, []),
        pre=["all static generation obligations are closed", "batch Protocol DSL validation passes"],
        post=["A.completion is hash-bound to the validated complete Protocol DSL"],
        affects=["protocol.completion"],
        gamma="identity",
        sigma="identity",
    ),
    "Backtrack": _definition(
        "Backtrack",
        _object_schema({"target_state_sha256": HASH, "failed_action_signature": HASH, "reason_codes": {"type": "array", "items": TEXT, "minItems": 1, "uniqueItems": True}}, ["target_state_sha256", "failed_action_signature", "reason_codes"]),
        pre=["target is an ancestor snapshot in the same verified ledger", "failed action belongs to the abandoned suffix"],
        post=["new head copies the ancestor semantic state and carries forward no-good constraints"],
        affects=["*"],
        reopens=["*"],
        gamma="restore ancestor Gamma",
        sigma="restore ancestor Sigma",
    ),
}

if tuple(OPERATION_REGISTRY) != REQUIRED_OPERATION_KINDS:
    raise RuntimeError("online operation registry is incomplete or out of canonical order")
if FORBIDDEN_OPERATION_KINDS & set(OPERATION_REGISTRY):
    raise RuntimeError("forbidden operation exposed by online operation registry")


OBLIGATION_LEGAL_OPERATIONS: dict[str, tuple[str, ...]] = {
    "semantic.anchor": (),
    "semantic.goal": (),
    "protocol.roles": ("AddRole", "ApplyVerifiedTemplate"),
    "protocol.primitives": ("SelectPrimitive", "ApplyVerifiedTemplate"),
    "protocol.equational_theory": ("SelectEquationalTheory", "ApplyVerifiedTemplate"),
    "protocol.states": ("AddState", "ApplyVerifiedTemplate"),
    "protocol.transitions": ("AddTransition", "ApplyVerifiedTemplate"),
    "variable.origin": ("BindFresh", "BindInput", "ApplyVerifiedTemplate", "ApplyRepairTemplate"),
    "message.missing": ("AddReceiveTerm", "AddSendTerm", "ApplyVerifiedTemplate", "ApplyRepairTemplate"),
    "message.receive": ("AddReceiveTerm", "BindInput", "ApplyVerifiedTemplate", "ApplyRepairTemplate"),
    "message.send": ("AddSendTerm", "ApplyVerifiedTemplate", "ApplyRepairTemplate"),
    "state.payload": ("FillStatePayload", "ApplyVerifiedTemplate", "ApplyRepairTemplate"),
    "action.emission": ("EmitAction", "ApplyVerifiedTemplate", "ApplyRepairTemplate"),
    "property.coverage": ("AddSecurityProperty", "EmitAction", "ApplyVerifiedTemplate"),
    "honest_trace.structure": (
        "AddRole",
        "AddState",
        "AddTransition",
        "BindFresh",
        "BindInput",
        "AddReceiveTerm",
        "AddSendTerm",
        "EmitAction",
        "FillStatePayload",
        "SelectPrimitive",
        "SelectEquationalTheory",
        "ApplyVerifiedTemplate",
        "ApplyRepairTemplate",
    ),
    "security.secrecy": (
        "AddRole",
        "AddState",
        "AddTransition",
        "BindFresh",
        "BindInput",
        "AddReceiveTerm",
        "AddSendTerm",
        "EmitAction",
        "FillStatePayload",
        "SelectPrimitive",
        "SelectEquationalTheory",
        "ApplyVerifiedTemplate",
        "ApplyRepairTemplate",
    ),
    "security.authentication": (
        "AddRole",
        "AddState",
        "AddTransition",
        "BindFresh",
        "BindInput",
        "AddReceiveTerm",
        "AddSendTerm",
        "EmitAction",
        "FillStatePayload",
        "SelectPrimitive",
        "SelectEquationalTheory",
        "ApplyVerifiedTemplate",
        "ApplyRepairTemplate",
    ),
    "search.no_good": ("Backtrack",),
}


def _matches(pattern: str, obligation_id: str) -> bool:
    return pattern == "*" or obligation_id == pattern or obligation_id.startswith(pattern + ":")


def _legal_for_obligation(obligation_id: str) -> tuple[str, ...]:
    candidates: list[tuple[int, tuple[str, ...]]] = []
    for pattern, operations in OBLIGATION_LEGAL_OPERATIONS.items():
        if _matches(pattern, obligation_id):
            candidates.append((len(pattern), operations))
    return max(candidates, default=(0, ()))[1]


def active_obligation_ids(state: Mapping[str, Any]) -> list[str]:
    validate_online_state(state)
    return sorted(
        obligation_id
        for obligation_id, item in state["O"]["items"].items()
        if item["status"] in {"open", "failed", "reopened"}
    )


def allowed_operation_kinds(state: Mapping[str, Any]) -> tuple[str, ...]:
    validate_online_state(state)
    if state["A"]["completion"] is not None:
        return ()
    active = active_obligation_ids(state)
    allowed = {
        kind
        for obligation_id in active
        for kind in _legal_for_obligation(obligation_id)
    }
    no_good = {
        str(row.get("operation_kind"))
        for row in state["F"]["no_good_constraints"]
        if isinstance(row, Mapping) and row.get("scope") == "operation_kind"
    }
    if can_finish(state)["can_finish"]:
        allowed.add("Finish")
    return tuple(kind for kind in REQUIRED_OPERATION_KINDS if kind in allowed and kind not in no_good)


def operation_registry_contract() -> dict[str, Any]:
    operations = [OPERATION_REGISTRY[kind].contract() for kind in REQUIRED_OPERATION_KINDS]
    body = {
        "schema_version": ONLINE_OPERATION_REGISTRY_SCHEMA_VERSION,
        "operations": operations,
        "forbidden_operations": sorted(FORBIDDEN_OPERATION_KINDS),
        "obligation_legal_operations": {
            key: list(value) for key, value in sorted(OBLIGATION_LEGAL_OPERATIONS.items())
        },
    }
    return {**body, "registry_sha256": canonical_sha256(body)}


def _validate_schema(value: Any, schema: Mapping[str, Any], *, path: str) -> None:
    if "oneOf" in schema:
        matches = 0
        for branch in schema["oneOf"]:
            try:
                _validate_schema(value, branch, path=path)
                matches += 1
            except OnlineOperationError:
                pass
        if matches != 1:
            raise OnlineOperationError(f"{path} must match exactly one schema branch; secrecy requires one event; aliveness/weak_agreement require exactly two entries")
    expected = schema.get("type")
    if expected == "object":
        if not isinstance(value, Mapping):
            raise OnlineOperationError(f"{path} must be an object")
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        for key in required:
            if key not in value:
                raise OnlineOperationError(f"{path} missing required field {key}")
        additional = schema.get("additionalProperties", True)
        for key, child in value.items():
            child_schema = properties.get(key)
            if child_schema is None:
                if additional is False:
                    raise OnlineOperationError(f"{path} has unknown field {key}")
                if isinstance(additional, Mapping):
                    _validate_schema(child, additional, path=f"{path}.{key}")
            else:
                _validate_schema(child, child_schema, path=f"{path}.{key}")
    elif expected == "array":
        if not isinstance(value, list):
            raise OnlineOperationError(f"{path} must be an array")
        if len(value) < int(schema.get("minItems", 0)) or len(value) > int(schema.get("maxItems", 1_000_000)):
            raise OnlineOperationError(f"{path} array length is outside the schema bounds")
        if schema.get("uniqueItems") and len({canonical_sha256(item) for item in value}) != len(value):
            raise OnlineOperationError(f"{path} must contain unique items")
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for index, child in enumerate(value):
                _validate_schema(child, item_schema, path=f"{path}[{index}]")
    elif expected == "string":
        if not isinstance(value, str):
            raise OnlineOperationError(f"{path} must be a string")
        if len(value) < int(schema.get("minLength", 0)) or len(value) > int(schema.get("maxLength", 1_000_000)):
            raise OnlineOperationError(f"{path} string length is outside the schema bounds")
        if "pattern" in schema and not re.fullmatch(str(schema["pattern"]), value):
            raise OnlineOperationError(f"{path} does not match its schema pattern")
        if "enum" in schema and value not in schema["enum"]:
            raise OnlineOperationError(f"{path} is not in the finite schema enum")
    elif expected == "boolean":
        if not isinstance(value, bool):
            raise OnlineOperationError(f"{path} must be a boolean")
    elif expected == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            raise OnlineOperationError(f"{path} must be an integer")
    elif expected is not None:
        raise OnlineOperationError(f"unsupported internal schema type at {path}: {expected}")


def _normalize_provenance(provenance: Mapping[str, Any] | None) -> dict[str, Any]:
    raw = dict(provenance or {"actor_kind": "backend", "actor_id": "online-kernel"})
    allowed = {"actor_kind", "actor_id", "model_name", "model_call_hash", "evidence_ids"}
    extra = sorted(set(raw) - allowed)
    if extra:
        raise OnlineOperationError(f"provenance has unknown fields: {', '.join(extra)}")
    actor_kind = raw.get("actor_kind")
    if actor_kind not in {"llm", "backend", "retrieval", "verified_template", "repair_template"}:
        raise OnlineOperationError("provenance.actor_kind is unsupported")
    if not isinstance(raw.get("actor_id"), str) or not raw["actor_id"]:
        raise OnlineOperationError("provenance.actor_id must be a non-empty string")
    evidence_ids = raw.get("evidence_ids", [])
    if not isinstance(evidence_ids, list) or any(not isinstance(item, str) or not item for item in evidence_ids):
        raise OnlineOperationError("provenance.evidence_ids must be non-empty strings")
    if actor_kind == "llm":
        if not isinstance(raw.get("model_name"), str) or not raw["model_name"]:
            raise OnlineOperationError("LLM provenance requires model_name")
        if not isinstance(raw.get("model_call_hash"), str) or not _SHA256.fullmatch(raw["model_call_hash"]):
            raise OnlineOperationError("LLM provenance requires model_call_hash")
    return {
        "actor_kind": actor_kind,
        "actor_id": raw["actor_id"],
        "model_name": raw.get("model_name"),
        "model_call_hash": raw.get("model_call_hash"),
        "evidence_ids": sorted(set(evidence_ids)),
    }


def _authorization_body(state: Mapping[str, Any], operation_kind: str) -> dict[str, Any]:
    allowed = allowed_operation_kinds(state)
    matched = (
        ["protocol.completion"]
        if operation_kind == "Finish" and can_finish(state)["can_finish"]
        else [
            obligation_id
            for obligation_id in active_obligation_ids(state)
            if operation_kind in _legal_for_obligation(obligation_id)
        ]
    )
    return {
        "schema_version": ONLINE_AUTHORIZATION_SCHEMA_VERSION,
        "policy": AUTHORIZATION_POLICY,
        "state_sha256": online_state_sha256(state),
        "obligation_frontier_sha256": canonical_sha256(
            {key: state["O"]["items"][key] for key in active_obligation_ids(state)}
        ),
        "operation_kind": operation_kind,
        "definition_signature": OPERATION_REGISTRY[operation_kind].definition_signature,
        "allowed_operation_kinds": list(allowed),
        "matched_obligation_ids": matched,
        "allowed": operation_kind in allowed and bool(matched),
    }


def generation_authorization(state: Mapping[str, Any], operation_kind: str) -> dict[str, Any]:
    if operation_kind in FORBIDDEN_OPERATION_KINDS:
        raise OperationAuthorizationError(f"operation is categorically forbidden: {operation_kind}")
    if operation_kind not in OPERATION_REGISTRY:
        raise OperationAuthorizationError(f"operation is not in the finite registry: {operation_kind}")
    body = _authorization_body(state, operation_kind)
    return {**body, "authorization_sha256": canonical_sha256(body)}


def action_signature(action: Mapping[str, Any]) -> str:
    body = {
        "schema_version": action.get("schema_version"),
        "operation_kind": action.get("operation_kind"),
        "base_state_sha256": action.get("base_state_sha256"),
        "parameters": action.get("parameters"),
        "definition_signature": action.get("definition_signature"),
        "provenance": action.get("provenance"),
        "generation_authorization": action.get("generation_authorization"),
    }
    return canonical_sha256(body)


def build_authorized_operation(
    state: Mapping[str, Any],
    operation_kind: str,
    parameters: Mapping[str, Any],
    *,
    operation_id: str,
    provenance: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if not isinstance(operation_id, str) or not operation_id or len(operation_id) > 256:
        raise OnlineOperationError("operation_id must be a non-empty bounded string")
    authorization = generation_authorization(state, operation_kind)
    if authorization["allowed"] is not True:
        raise OperationAuthorizationError(
            f"{operation_kind} is not legal for the current obligation frontier"
        )
    definition = OPERATION_REGISTRY[operation_kind]
    normalized_parameters = copy.deepcopy(dict(parameters))
    _validate_schema(normalized_parameters, definition.parameter_schema, path="parameters")
    normalized_provenance = _normalize_provenance(provenance)
    evidence_ids = {str(item.get("evidence_id")) for item in state["E"]["items"] if isinstance(item, Mapping)}
    missing_evidence = sorted(set(normalized_provenance["evidence_ids"]) - evidence_ids)
    if missing_evidence:
        raise OperationAuthorizationError(
            "operation provenance references unbound evidence: " + ", ".join(missing_evidence)
        )
    action: dict[str, Any] = {
        "schema_version": ONLINE_OPERATION_SCHEMA_VERSION,
        "operation_id": operation_id,
        "operation_kind": operation_kind,
        "base_state_sha256": online_state_sha256(state),
        "parameters": normalized_parameters,
        "definition_signature": definition.definition_signature,
        "provenance": normalized_provenance,
        "generation_authorization": authorization,
    }
    action["action_signature"] = action_signature(action)
    no_good_signatures = {
        str(row.get("action_signature"))
        for row in state["F"]["no_good_constraints"]
        if isinstance(row, Mapping)
    }
    if action["action_signature"] in no_good_signatures:
        raise OperationAuthorizationError("action matches a persisted no-good constraint")
    return action


def _verify_action(state: Mapping[str, Any], action: Mapping[str, Any]) -> OperationDefinition:
    expected_fields = {
        "schema_version",
        "operation_id",
        "operation_kind",
        "base_state_sha256",
        "parameters",
        "definition_signature",
        "provenance",
        "generation_authorization",
        "action_signature",
    }
    if set(action) != expected_fields:
        raise OnlineOperationError("operation envelope fields are incomplete or unknown")
    if action["schema_version"] != ONLINE_OPERATION_SCHEMA_VERSION:
        raise OnlineOperationError("unsupported operation schema_version")
    kind = action["operation_kind"]
    if kind in FORBIDDEN_OPERATION_KINDS or kind not in OPERATION_REGISTRY:
        raise OperationAuthorizationError("operation is not in the allowed finite registry")
    definition = OPERATION_REGISTRY[kind]
    if action["definition_signature"] != definition.definition_signature:
        raise OnlineOperationError("operation definition signature drifted")
    if action["base_state_sha256"] != online_state_sha256(state):
        raise OnlineOperationError("operation was authorized for a different state")
    if not isinstance(action["parameters"], Mapping):
        raise OnlineOperationError("operation parameters must be an object")
    _validate_schema(action["parameters"], definition.parameter_schema, path="parameters")
    _normalize_provenance(action["provenance"])
    expected_authorization = generation_authorization(state, kind)
    if action["generation_authorization"] != expected_authorization or expected_authorization["allowed"] is not True:
        raise OperationAuthorizationError("generation authorization is stale or invalid")
    if action["action_signature"] != action_signature(action):
        raise OnlineOperationError("action signature mismatch")
    no_good_signatures = {
        str(row.get("action_signature"))
        for row in state["F"]["no_good_constraints"]
        if isinstance(row, Mapping)
    }
    if action["action_signature"] in no_good_signatures:
        raise OperationAuthorizationError("action matches a persisted no-good constraint")
    return definition


def _find_unique(rows: Sequence[Any], field: str, value: Any, *, label: str) -> dict[str, Any]:
    matches = [row for row in rows if isinstance(row, dict) and row.get(field) == value]
    if len(matches) != 1:
        raise OperationPreconditionError(f"{label} must resolve uniquely: {value}")
    return matches[0]


def _identifier(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise OperationPreconditionError(f"{label} is not a bounded identifier")
    return value


def _walk_variables(term: Any) -> list[tuple[str, str | None]]:
    found: list[tuple[str, str | None]] = []
    if isinstance(term, list):
        for child in term:
            found.extend(_walk_variables(child))
    elif isinstance(term, Mapping):
        if term.get("kind") == "variable" and isinstance(term.get("name"), str):
            found.append((str(term["name"]), str(term.get("type")) if term.get("type") is not None else None))
        for child in term.values():
            if isinstance(child, (Mapping, list)):
                found.extend(_walk_variables(child))
    return found


def _validate_term_shape(term: Any, state: Mapping[str, Any], *, path: str = "term") -> None:
    if not isinstance(term, Mapping):
        raise OperationPreconditionError(f"{path} must be a typed term object")
    kind = term.get("kind")
    if kind not in TERM_KINDS:
        raise OperationPreconditionError(f"{path}.kind is not registered")
    allowed_by_kind = {
        "variable": {"kind", "name", "type"},
        "agent": {"kind", "role"},
        "public_constant": {"kind", "value", "type"},
        "tuple": {"kind", "items"},
        "hash": {"kind", "term"},
        "symmetric_encrypt": {"kind", "message", "key"},
        "symmetric_decrypt": {"kind", "message", "key"},
        "asymmetric_encrypt": {"kind", "message", "key"},
        "asymmetric_decrypt": {"kind", "message", "key"},
        "signature": {"kind", "message", "key"},
        "revealing_signature": {"kind", "message", "key"},
        "signature_verify": {"kind", "signature", "message", "key"},
        "mac": {"kind", "message", "key"},
        "public_key": {"kind", "key_id"},
        "long_term_private_key": {"kind", "key_id"},
        "shared_key": {"kind", "key_id"},
        "dh_exponent": {"kind", "term"},
        "dh_share": {"kind", "term"},
        "projection": {"kind", "term", "index", "type"},
        "attacker_knowledge": {"kind", "term"},
    }
    extra = sorted(set(term) - allowed_by_kind[str(kind)])
    if extra:
        raise OperationPreconditionError(
            f"{path} has fields outside the {kind} term schema: {', '.join(extra)}"
        )
    if kind == "variable":
        _identifier(term.get("name"), label=f"{path}.name")
        if not isinstance(term.get("type"), str) or not term["type"]:
            raise OperationPreconditionError(f"{path}.type must be a non-empty semantic type")
    elif kind == "agent":
        role = _identifier(term.get("role"), label=f"{path}.role")
        if not any(row.get("id") == role for row in state["A"]["roles"]):
            raise OperationPreconditionError(f"{path}.role is not declared")
    elif kind == "public_constant":
        if not isinstance(term.get("value"), str) or not term["value"]:
            raise OperationPreconditionError(f"{path}.value must be non-empty")
    elif kind == "tuple":
        items = term.get("items")
        if not isinstance(items, list) or len(items) < 2:
            raise OperationPreconditionError(f"{path}.items must contain at least two terms")
        for index, child in enumerate(items):
            _validate_term_shape(child, state, path=f"{path}.items[{index}]")
    elif kind in {"hash", "dh_exponent", "dh_share", "attacker_knowledge"}:
        _validate_term_shape(term.get("term"), state, path=f"{path}.term")
    elif kind == "projection":
        operand = term.get("term")
        _validate_term_shape(operand, state, path=f"{path}.term")
        if not isinstance(operand, Mapping) or operand.get("kind") != "tuple":
            raise OperationPreconditionError(
                f"{path}.term must be an explicit binary tuple"
            )
        items = operand.get("items")
        if not isinstance(items, list) or len(items) != 2:
            raise OperationPreconditionError(
                f"{path}.term.items must contain exactly two terms"
            )
        index = term.get("index")
        if not isinstance(index, int) or isinstance(index, bool) or index not in {0, 1}:
            raise OperationPreconditionError(f"{path}.index must be 0 or 1")
    elif kind in {
        "symmetric_encrypt",
        "symmetric_decrypt",
        "asymmetric_encrypt",
        "asymmetric_decrypt",
        "signature",
        "revealing_signature",
        "mac",
    }:
        _validate_term_shape(term.get("message"), state, path=f"{path}.message")
        _validate_term_shape(term.get("key"), state, path=f"{path}.key")
    elif kind == "signature_verify":
        _validate_term_shape(term.get("signature"), state, path=f"{path}.signature")
        _validate_term_shape(term.get("message"), state, path=f"{path}.message")
        _validate_term_shape(term.get("key"), state, path=f"{path}.key")
    elif kind in {"public_key", "long_term_private_key", "shared_key"}:
        key_id = _identifier(term.get("key_id"), label=f"{path}.key_id")
        collection = "shared_keys" if kind == "shared_key" else "long_term_keys"
        if not any(row.get("id") == key_id for row in state["A"][collection]):
            raise OperationPreconditionError(f"{path}.key_id is not declared")


def _validate_typed_term(term: Any, state: Mapping[str, Any], *, role: str, allow_input: bool) -> None:
    _validate_term_shape(term, state)
    for name, claimed_type in _walk_variables(term):
        variable = state["Gamma"]["variables"].get(name)
        if not isinstance(variable, Mapping):
            raise OperationPreconditionError(f"term variable has no Gamma declaration: {name}")
        if variable.get("origin") == "unbound" or (variable.get("origin") == "input" and not allow_input):
            raise OperationPreconditionError(f"term variable is not available for this operation: {name}")
        if claimed_type is not None and variable.get("type") != claimed_type:
            raise OperationPreconditionError(f"term variable type drift: {name}")
        knowledge = state["Gamma"]["role_knowledge"].get(role, [])
        if name not in knowledge and not (allow_input and variable.get("origin") == "input"):
            raise OperationPreconditionError(f"role cannot derive variable: {role}.{name}")


def _add_obligation(
    state: dict[str, Any],
    obligation_id: str,
    *,
    binding: Mapping[str, Any],
    reason_code: str,
) -> None:
    existing = state["O"]["items"].get(obligation_id)
    if existing is not None:
        if existing.get("status") == "closed":
            existing["status"] = "reopened"
        existing["binding"] = copy.deepcopy(dict(binding))
        existing["reason_codes"] = sorted(set([*existing.get("reason_codes", []), reason_code]))
        return
    state["O"]["items"][obligation_id] = make_obligation(
        obligation_id,
        status="open",
        reason_codes=[reason_code],
        binding=binding,
    )


def _protocol_dsl_projection(state: Mapping[str, Any]) -> dict[str, Any]:
    ast = state["A"]
    return {
        "schema_version": "1.0",
        "protocol_id": ast["protocol_id"],
        "roles": copy.deepcopy(ast["roles"]),
        "terms": copy.deepcopy(ast["terms"]),
        "long_term_keys": copy.deepcopy(ast["long_term_keys"]),
        "shared_keys": copy.deepcopy(ast["shared_keys"]),
        "states": copy.deepcopy(ast["states"]),
        "transitions": [
            {
                key: copy.deepcopy(value)
                for key, value in transition.items()
                if key not in {"required_variables", "requires_receive", "requires_send", "requires_action", "input_bindings"}
            }
            for transition in ast["transitions"]
        ],
        "compromise_capabilities": copy.deepcopy(ast["compromise_capabilities"]),
        "honest_trace": copy.deepcopy(ast["honest_trace"]),
        "security_properties": copy.deepcopy(ast["security_properties"]),
        "ambiguities": [],
    }


_DEFERRED_VERIFIER_OBLIGATION_PREFIXES = (
    "security.secrecy:",
    "security.authentication:",
)


def can_finish(state: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deterministic completion judgment for the partial protocol."""

    validate_online_state(state)
    dsl = _protocol_dsl_projection(state)
    batch_validation = validate_protocol_dsl(dsl)
    active = active_obligation_ids(state)
    blocking_obligations = [
        obligation_id
        for obligation_id in active
        if not obligation_id.startswith(_DEFERRED_VERIFIER_OBLIGATION_PREFIXES)
    ]
    already_finished = state["A"]["completion"] is not None
    body = {
        "schema_version": "sylph-tr.online-finish-judgment/1.0",
        "state_sha256": online_state_sha256(state),
        "protocol_dsl_sha256": batch_validation["protocol_dsl_sha256"],
        "batch_validation_sha256": canonical_sha256(batch_validation),
        "batch_validation_passed": batch_validation.get("passed") is True,
        "batch_violation_codes": sorted(
            str(row.get("code"))
            for row in batch_validation.get("violations", [])
            if isinstance(row, Mapping) and row.get("code")
        ),
        "blocking_obligations": blocking_obligations,
        "deferred_verifier_obligations": [
            obligation_id
            for obligation_id in active
            if obligation_id.startswith(_DEFERRED_VERIFIER_OBLIGATION_PREFIXES)
        ],
        "already_finished": already_finished,
        "can_finish": (
            not already_finished
            and not blocking_obligations
            and batch_validation.get("passed") is True
        ),
    }
    return {**body, "judgment_sha256": canonical_sha256(body)}


def diagnose_stuck(state: Mapping[str, Any]) -> dict[str, Any]:
    """Explain why a prefix cannot currently finish or take another action."""

    finish_judgment = can_finish(state)
    allowed = list(allowed_operation_kinds(state))
    already_finished = state["A"]["completion"] is not None
    stuck = not already_finished and not finish_judgment["can_finish"] and not allowed
    body = {
        "schema_version": "sylph-tr.online-stuck-diagnosis/1.0",
        "state_sha256": online_state_sha256(state),
        "stuck": stuck,
        "already_finished": already_finished,
        "allowed_operation_kinds": allowed,
        "blocking_obligations": finish_judgment["blocking_obligations"],
        "batch_violation_codes": finish_judgment["batch_violation_codes"],
        "semantic_impact": (
            "no authorized action or sound Finish step remains for this prefix"
            if stuck
            else "the prefix can still advance, finish, or is already finished"
        ),
    }
    return {**body, "diagnosis_sha256": canonical_sha256(body)}


def _replace_from_protocol_dsl(state: dict[str, Any], dsl: Mapping[str, Any]) -> None:
    ast = state["A"]
    for field in (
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
    ):
        ast[field] = copy.deepcopy(dsl[field])


def _sync_gamma_sigma(state: dict[str, Any]) -> None:
    gamma = state["Gamma"]
    sigma = state["Sigma"]
    gamma["role_knowledge"] = {
        role["id"]: sorted(set(role.get("initial_knowledge", [])))
        for role in state["A"]["roles"]
    }
    gamma["variables"] = {}
    for declaration in state["A"]["terms"]:
        name = declaration.get("id")
        if not isinstance(name, str):
            continue
        gamma["variables"][name] = {
            "type": declaration.get("type"),
            "owner": declaration.get("owner"),
            "origin": "unbound",
            "transition_id": None,
            "allowed_origins": ["fresh", "input"],
        }
    for transition in state["A"]["transitions"]:
        role = transition.get("role")
        if not isinstance(role, str):
            continue
        for required in transition.get("required_variables", []):
            if not isinstance(required, Mapping) or not isinstance(required.get("name"), str):
                continue
            name = str(required["name"])
            gamma["variables"].setdefault(name, {})
            gamma["variables"][name].update({
                "type": required.get("type"),
                "owner": role,
                "origin": "unbound",
                "transition_id": transition.get("id"),
                "allowed_origins": sorted(required.get("allowed_origins", ["fresh", "input"])),
            })
        for fresh in transition.get("fresh", []):
            if not isinstance(fresh, Mapping) or not isinstance(fresh.get("name"), str):
                continue
            name = str(fresh["name"])
            gamma["variables"].setdefault(name, {})
            gamma["variables"][name].update({"type": fresh.get("type"), "owner": role, "origin": "fresh", "transition_id": transition.get("id"), "allowed_origins": ["fresh"]})
            gamma["role_knowledge"].setdefault(role, []).append(name)
        for binding in transition.get("input_bindings", []):
            if not isinstance(binding, Mapping) or not isinstance(binding.get("name"), str):
                continue
            name = str(binding["name"])
            gamma["variables"].setdefault(name, {})
            gamma["variables"][name].update({"type": binding.get("type"), "owner": role, "origin": "input", "transition_id": transition.get("id"), "allowed_origins": ["input"]})
            gamma["role_knowledge"].setdefault(role, []).append(name)
    for role, knowledge in gamma["role_knowledge"].items():
        gamma["role_knowledge"][role] = sorted(set(knowledge))

    sigma["linear_facts"] = {}
    sigma["persistent_facts"] = {}
    sigma["state_lifecycle"] = {}
    for declared in state["A"]["states"]:
        state_id = declared.get("id")
        if not isinstance(state_id, str):
            continue
        record = {
            "owner": declared.get("owner"),
            "access_roles": sorted(declared.get("access_roles", [])),
            "fields": copy.deepcopy(declared.get("fields", [])),
            "initial": bool(declared.get("initial")),
            "terminal": bool(declared.get("terminal")),
        }
        target = sigma["persistent_facts"] if declared.get("persistent") else sigma["linear_facts"]
        target[state_id] = record
        sigma["state_lifecycle"][state_id] = {
            "producers": [],
            "consumers": [],
            "persistent": bool(declared.get("persistent")),
            "terminal": bool(declared.get("terminal")),
        }
    for transition in state["A"]["transitions"]:
        transition_id = transition.get("id")
        pre = transition.get("pre_state")
        post = transition.get("post_state")
        if isinstance(pre, Mapping) and pre.get("state") in sigma["state_lifecycle"]:
            sigma["state_lifecycle"][pre["state"]]["consumers"].append(transition_id)
        if isinstance(post, Mapping) and post.get("state") in sigma["state_lifecycle"]:
            sigma["state_lifecycle"][post["state"]]["producers"].append(transition_id)
    for lifecycle in sigma["state_lifecycle"].values():
        lifecycle["producers"] = sorted(set(lifecycle["producers"]))
        lifecycle["consumers"] = sorted(set(lifecycle["consumers"]))


def recompute_online_bindings(state: Mapping[str, Any]) -> dict[str, Any]:
    """Independently derive Gamma and Sigma from A and hash the result."""

    validate_online_state(state)
    candidate = copy.deepcopy(dict(state))
    _sync_gamma_sigma(candidate)
    body = {
        "schema_version": "sylph-tr.online-binding-recomputation/1.0",
        "source_A_sha256": canonical_sha256(candidate["A"]),
        "Gamma": candidate["Gamma"],
        "Sigma": candidate["Sigma"],
    }
    return {**body, "recomputation_sha256": canonical_sha256(body)}


def verify_online_bindings(state: Mapping[str, Any]) -> dict[str, Any]:
    recomputed = recompute_online_bindings(state)
    gamma_matches = recomputed["Gamma"] == state["Gamma"]
    sigma_matches = recomputed["Sigma"] == state["Sigma"]
    obligation_evaluations = {
        obligation_id: _obligation_satisfied(state, obligation_id)
        for obligation_id in sorted(state["O"]["items"])
    }
    invalid_closed = sorted(
        obligation_id
        for obligation_id, item in state["O"]["items"].items()
        if item["status"] == "closed" and obligation_evaluations[obligation_id] is False
    )
    body = {
        "schema_version": "sylph-tr.online-binding-verification/1.0",
        "state_sha256": online_state_sha256(state),
        "recomputation_sha256": recomputed["recomputation_sha256"],
        "gamma_matches": gamma_matches,
        "sigma_matches": sigma_matches,
        "obligation_evaluations": obligation_evaluations,
        "invalid_closed_obligations": invalid_closed,
        "passed": gamma_matches and sigma_matches and not invalid_closed,
    }
    return {**body, "verification_sha256": canonical_sha256(body)}


def _apply_primitive(state: dict[str, Any], kind: str, params: Mapping[str, Any]) -> None:
    ast = state["A"]
    if kind == "AddRole":
        role_id = _identifier(params["role_id"], label="role_id")
        if any(role.get("id") == role_id for role in ast["roles"]):
            raise OperationPreconditionError("role already exists")
        knowledge = list(params["initial_knowledge"])
        ast["roles"].append({"id": role_id, "initial_knowledge": sorted(knowledge)})
        state["Gamma"]["role_knowledge"][role_id] = sorted(knowledge)
    elif kind == "AddState":
        state_id = _identifier(params["state_id"], label="state_id")
        _find_unique(ast["roles"], "id", params["owner"], label="state owner")
        if any(row.get("id") == state_id for row in ast["states"]):
            raise OperationPreconditionError("state already exists")
        fields = copy.deepcopy(params["fields"])
        if len({field["name"] for field in fields}) != len(fields):
            raise OperationPreconditionError("state field names must be unique")
        declared_state = {
            "id": state_id,
            "owner": params["owner"],
            "access_roles": sorted(params["access_roles"]),
            "persistent": params["persistent"],
            "initial": params["initial"],
            "terminal": params["terminal"],
            "fields": fields,
        }
        diagnostics = validate_state_declaration(
            declared_state,
            declared_roles=[str(role.get("id")) for role in ast["roles"]],
            path=f"A.states.{state_id}",
        )
        if diagnostics:
            diagnostic = diagnostics[0]
            raise OperationPreconditionError(
                f"{diagnostic.code} at {diagnostic.path}: {diagnostic.message}"
            )
        ast["states"].append(declared_state)
        _sync_gamma_sigma(state)
    elif kind == "AddTransition":
        transition_id = _identifier(params["transition_id"], label="transition_id")
        role = _identifier(params["role"], label="role")
        _find_unique(ast["roles"], "id", role, label="transition role")
        if any(row.get("id") == transition_id for row in ast["transitions"]):
            raise OperationPreconditionError("transition already exists")
        pre_state_id = params.get("pre_state_id")
        post_state_id = params.get("post_state_id")
        if pre_state_id is not None:
            declared_pre = _find_unique(ast["states"], "id", pre_state_id, label="pre-state")
            if declared_pre.get("terminal"):
                raise OperationPreconditionError(
                    "lifecycle.terminal_state_consumed: terminal state cannot be a transition pre-state"
                )
            diagnostics = validate_state_access(
                declared_pre,
                role=role,
                path=f"A.transitions.{transition_id}.pre_state",
                operation="consume",
            )
            if diagnostics:
                diagnostic = diagnostics[0]
                raise OperationPreconditionError(
                    f"{diagnostic.code} at {diagnostic.path}: {diagnostic.message}"
                )
        if post_state_id is not None:
            declared_post = _find_unique(ast["states"], "id", post_state_id, label="post-state")
            diagnostics = validate_state_access(
                declared_post,
                role=role,
                path=f"A.transitions.{transition_id}.post_state",
                operation="produce",
            )
            if diagnostics:
                diagnostic = diagnostics[0]
                raise OperationPreconditionError(
                    f"{diagnostic.code} at {diagnostic.path}: {diagnostic.message}"
                )
        required_variables = copy.deepcopy(params["required_variables"])
        if len({row["name"] for row in required_variables}) != len(required_variables):
            raise OperationPreconditionError("required variable names must be unique")
        for variable in required_variables:
            name = variable["name"]
            current = state["Gamma"]["variables"].get(name)
            if isinstance(current, Mapping) and current.get("type") != variable["type"]:
                raise OperationPreconditionError(f"variable type conflicts with Gamma: {name}")
            if current is None:
                ast["terms"].append({"id": name, "type": variable["type"], "owner": role})
            state["Gamma"]["variables"][name] = {
                "type": variable["type"],
                "owner": role,
                "origin": "unbound",
                "transition_id": transition_id,
                "allowed_origins": sorted(variable["allowed_origins"]),
            }
            _add_obligation(state, f"variable.origin:{name}", binding={"variable": name, "transition_id": transition_id}, reason_code="variable_without_origin")
        transition = {
            "id": transition_id,
            "role": role,
            "pre_state": None,
            "receive": None,
            "fresh": [],
            "input_bindings": [],
            "requires_knowledge": [],
            "let_bindings": [],
            "send": None,
            "post_state": None,
            "knowledge_effects": [],
            "emitted_actions": [],
            "required_variables": required_variables,
            "requires_receive": params["requires_receive"],
            "requires_send": params["requires_send"],
            "requires_action": params["requires_action"],
        }
        ast["transitions"].append(transition)
        if params["honest_path"]:
            ast["honest_trace"].append(transition_id)
        if params["requires_receive"]:
            _add_obligation(state, f"message.receive:{transition_id}", binding={"transition_id": transition_id}, reason_code="missing_receive_term")
        if params["requires_send"]:
            _add_obligation(state, f"message.send:{transition_id}", binding={"transition_id": transition_id}, reason_code="missing_send_term")
        if params["requires_action"]:
            _add_obligation(state, f"action.emission:{transition_id}", binding={"transition_id": transition_id}, reason_code="missing_action_fact")
        if pre_state_id is not None:
            _add_obligation(state, f"state.payload:{transition_id}:pre", binding={"transition_id": transition_id, "direction": "pre", "state_id": pre_state_id}, reason_code="missing_state_payload")
        if post_state_id is not None:
            _add_obligation(state, f"state.payload:{transition_id}:post", binding={"transition_id": transition_id, "direction": "post", "state_id": post_state_id}, reason_code="missing_state_payload")
        _sync_gamma_sigma(state)
    elif kind in {"BindFresh", "BindInput"}:
        transition = _find_unique(ast["transitions"], "id", params["transition_id"], label="transition")
        role_key = "owner" if kind == "BindFresh" else "role"
        if params[role_key] != transition["role"]:
            raise OperationPreconditionError("binding role does not equal transition role")
        variable = params["variable"]
        declaration = state["Gamma"]["variables"].get(variable)
        if not isinstance(declaration, Mapping) or declaration.get("origin") != "unbound":
            raise OperationPreconditionError("variable is not an unbound Gamma declaration")
        if declaration.get("type") != params["type"]:
            raise OperationPreconditionError("binding type does not match Gamma")
        origin = "fresh" if kind == "BindFresh" else "input"
        if origin not in declaration.get("allowed_origins", []):
            raise OperationPreconditionError(f"variable does not permit {origin} origin")
        target = transition["fresh"] if kind == "BindFresh" else transition["input_bindings"]
        target.append({"name": variable, "type": params["type"], "owner": transition["role"]})
        declaration["origin"] = origin
        state["Gamma"]["role_knowledge"].setdefault(transition["role"], []).append(variable)
        state["Gamma"]["role_knowledge"][transition["role"]] = sorted(set(state["Gamma"]["role_knowledge"][transition["role"]]))
        transition["knowledge_effects"].append({"term": variable, "origin": "fresh" if kind == "BindFresh" else "received"})
    elif kind in {"AddReceiveTerm", "AddSendTerm"}:
        transition = _find_unique(ast["transitions"], "id", params["transition_id"], label="transition")
        field = "receive" if kind == "AddReceiveTerm" else "send"
        if transition[field] is not None:
            raise OperationPreconditionError(f"transition {field} slot is not empty")
        _validate_typed_term(params["term"], state, role=transition["role"], allow_input=kind == "AddReceiveTerm")
        transition[field] = copy.deepcopy(params["term"])
    elif kind == "EmitAction":
        transition = _find_unique(ast["transitions"], "id", params["transition_id"], label="transition")
        if any(row.get("name") == params["name"] for row in transition["emitted_actions"]):
            raise OperationPreconditionError("action name already emitted by transition")
        for term in params["arguments"]:
            _validate_typed_term(term, state, role=transition["role"], allow_input=False)
        transition["emitted_actions"].append({"name": params["name"], "arguments": copy.deepcopy(params["arguments"])})
    elif kind == "AddSecurityProperty":
        if params["kind"] == "secrecy" and len(params["events"]) != 1:
            raise OperationPreconditionError("dsl.property.secrecy_event_count at parameters.events: exactly one trigger required; declare independent properties explicitly")
        if params["kind"] in {"aliveness", "weak_agreement"} and len(params["events"]) != 2:
            raise OperationPreconditionError("dsl.property.binary_auth_event_count at parameters.events: exactly two entries required; no implicit multi-event interpretation")
        if any(row.get("id") == params["property_id"] for row in ast["security_properties"]):
            raise OperationPreconditionError("security property id already exists")
        anchored_goals = {str(goal.get("goal")) for goal in ast["semantic_goals"] if isinstance(goal, Mapping) and isinstance(goal.get("goal"), str)}
        if params["goal"] not in anchored_goals:
            raise OperationPreconditionError("security property goal is not an exact semantic anchor")
        emissions = {
            (action.get("name"), len(action.get("arguments", [])))
            for transition in ast["transitions"]
            for action in transition.get("emitted_actions", [])
            if isinstance(action, Mapping)
        }
        for event in params["events"]:
            if (event["action"], len(event["arguments"])) not in emissions:
                raise OperationPreconditionError("property event does not match a declared action emission")
            for term in event["arguments"]:
                _validate_term_shape(term, state, path="property.event.argument")
        if params["kind"] == "secrecy" and "secret" not in params:
            raise OperationPreconditionError("secrecy property requires a typed secret")
        if "secret" in params:
            _validate_term_shape(params["secret"], state, path="property.secret")
        property_row = {
            "id": params["property_id"],
            "kind": params["kind"],
            "goal": params["goal"],
            "events": copy.deepcopy(params["events"]),
            "compromise_exceptions": copy.deepcopy(params["compromise_exceptions"]),
        }
        if "secret" in params:
            property_row["secret"] = copy.deepcopy(params["secret"])
        ast["security_properties"].append(property_row)
    elif kind == "FillStatePayload":
        transition = _find_unique(ast["transitions"], "id", params["transition_id"], label="transition")
        declared = _find_unique(ast["states"], "id", params["state_id"], label="state")
        field = "pre_state" if params["direction"] == "pre" else "post_state"
        operation = "consume" if params["direction"] == "pre" else "produce"
        if operation == "consume" and declared.get("terminal"):
            raise OperationPreconditionError(
                "lifecycle.terminal_state_consumed: terminal state cannot be consumed"
            )
        diagnostics = validate_state_access(
            declared,
            role=transition["role"],
            path=f"A.transitions.{params['transition_id']}.{field}",
            operation=operation,
        )
        if diagnostics:
            diagnostic = diagnostics[0]
            raise OperationPreconditionError(
                f"{diagnostic.code} at {diagnostic.path}: {diagnostic.message}"
            )
        if transition[field] is not None:
            raise OperationPreconditionError("state payload slot is not empty")
        if len(params["arguments"]) != len(declared["fields"]):
            raise OperationPreconditionError("state payload arity does not match declaration")
        for term, declared_field in zip(params["arguments"], declared["fields"]):
            _validate_typed_term(term, state, role=transition["role"], allow_input=params["direction"] == "pre")
            if term.get("kind") == "variable" and term.get("type") != declared_field.get("type"):
                raise OperationPreconditionError("state payload variable type does not match field")
        transition[field] = {"state": params["state_id"], "arguments": copy.deepcopy(params["arguments"])}
        _sync_gamma_sigma(state)
    elif kind == "SelectPrimitive":
        if params["primitive"] in ast["selected_primitives"]:
            raise OperationPreconditionError("primitive already selected")
        ast["selected_primitives"].append(params["primitive"])
        ast["selected_primitives"].sort()
    elif kind == "SelectEquationalTheory":
        if params["theory"] in ast["selected_equational_theories"]:
            raise OperationPreconditionError("equational theory already selected")
        ast["selected_equational_theories"].append(params["theory"])
        ast["selected_equational_theories"].sort()
    else:
        raise OperationPreconditionError(f"operation is not a primitive backend transform: {kind}")


def _obligation_satisfied(state: Mapping[str, Any], obligation_id: str) -> bool | None:
    ast = state["A"]
    if obligation_id == "semantic.anchor":
        return bool(ast["semantic_goals"])
    if obligation_id == "semantic.goal":
        return bool(ast["semantic_goals"])
    if obligation_id == "protocol.roles":
        return len(ast["roles"]) >= 2
    if obligation_id == "protocol.primitives":
        return bool(ast["selected_primitives"])
    if obligation_id == "protocol.equational_theory":
        return bool(ast["selected_equational_theories"])
    if obligation_id == "protocol.states":
        return bool(ast["states"])
    if obligation_id == "protocol.transitions":
        return bool(ast["transitions"])
    if _matches("variable.origin", obligation_id):
        name = obligation_id.split(":", 1)[1] if ":" in obligation_id else None
        if name is None:
            return all(row.get("origin") != "unbound" for row in state["Gamma"]["variables"].values()) and bool(state["Gamma"]["variables"])
        return isinstance(state["Gamma"]["variables"].get(name), Mapping) and state["Gamma"]["variables"][name].get("origin") in {"fresh", "input", "pre_state", "initial", "persistent"}
    if _matches("message.receive", obligation_id):
        transition_id = obligation_id.split(":", 1)[1] if ":" in obligation_id else None
        return any(row.get("id") == transition_id and row.get("receive") is not None for row in ast["transitions"])
    if _matches("message.send", obligation_id):
        transition_id = obligation_id.split(":", 1)[1] if ":" in obligation_id else None
        return any(row.get("id") == transition_id and row.get("send") is not None for row in ast["transitions"])
    if _matches("message.missing", obligation_id):
        return False
    if _matches("action.emission", obligation_id):
        transition_id = obligation_id.split(":", 1)[1] if ":" in obligation_id else None
        return any(row.get("id") == transition_id and bool(row.get("emitted_actions")) for row in ast["transitions"])
    if _matches("state.payload", obligation_id):
        parts = obligation_id.split(":")
        if len(parts) < 3:
            return bool(ast["states"])
        transition = next((row for row in ast["transitions"] if row.get("id") == parts[1]), None)
        field = "pre_state" if parts[2] == "pre" else "post_state"
        return isinstance(transition, Mapping) and isinstance(transition.get(field), Mapping)
    if obligation_id == "property.coverage":
        goals = {str(goal.get("goal")) for goal in ast["semantic_goals"] if isinstance(goal, Mapping) and isinstance(goal.get("goal"), str)}
        covered = {str(prop.get("goal")) for prop in ast["security_properties"] if isinstance(prop, Mapping) and isinstance(prop.get("goal"), str)}
        return bool(goals) and goals <= covered
    if obligation_id == "honest_trace.structure":
        transitions = {row.get("id"): row for row in ast["transitions"] if isinstance(row, Mapping)}
        return bool(ast["honest_trace"]) and all(
            transition_id in transitions
            and bool(
                transitions[transition_id].get("send") is not None
                or transitions[transition_id].get("receive") is not None
                or transitions[transition_id].get("emitted_actions")
            )
            for transition_id in ast["honest_trace"]
        )
    if _matches("security.secrecy", obligation_id) or _matches("security.authentication", obligation_id):
        return None
    return None


def _update_obligations(
    state: dict[str, Any],
    *,
    before: Mapping[str, Any],
    definition: OperationDefinition,
    action_signature_value: str,
) -> None:
    changes: list[dict[str, Any]] = []
    security_structure_change = definition.operation_kind in {
        "AddRole", "AddState", "AddTransition", "BindFresh", "BindInput",
        "AddReceiveTerm", "AddSendTerm", "EmitAction", "FillStatePayload",
        "SelectPrimitive", "SelectEquationalTheory", "ApplyVerifiedTemplate", "ApplyRepairTemplate",
    }
    for obligation_id, item in sorted(state["O"]["items"].items()):
        previous = before["O"]["items"].get(obligation_id, {})
        previous_status = previous.get("status", item["status"])
        satisfied = _obligation_satisfied(state, obligation_id)
        new_status = item["status"]
        if (_matches("security.secrecy", obligation_id) or _matches("security.authentication", obligation_id)) and security_structure_change:
            if previous_status in {"failed", "closed"}:
                new_status = "reopened"
        elif satisfied is True:
            new_status = "closed"
        elif satisfied is False and previous_status == "closed":
            new_status = "reopened"
        elif previous_status == "failed":
            new_status = "failed"
        item["status"] = new_status
        if new_status != previous_status:
            item["last_action_signature"] = action_signature_value
            changes.append({
                "obligation_id": obligation_id,
                "from": previous_status,
                "to": new_status,
                "action_signature": action_signature_value,
            })

    for change in changes:
        if change["from"] == "closed" and change["to"] == "reopened":
            if not any(_matches(pattern, change["obligation_id"]) for pattern in definition.may_reopen_obligations):
                raise OperationPreconditionError(
                    f"operation would silently reopen closed obligation {change['obligation_id']}"
                )
    state["O"]["history"].extend(changes)


def _expand_template_value(value: Any, bindings: Mapping[str, str]) -> Any:
    if isinstance(value, str) and value.startswith("$"):
        name = value[1:]
        if name not in bindings:
            raise OperationPreconditionError(f"template binding is missing: {name}")
        return bindings[name]
    if isinstance(value, list):
        return [_expand_template_value(item, bindings) for item in value]
    if isinstance(value, Mapping):
        return {key: _expand_template_value(item, bindings) for key, item in value.items()}
    return copy.deepcopy(value)


def apply_online_operation(
    state: Mapping[str, Any],
    action: Mapping[str, Any],
    *,
    verified_templates: Mapping[str, Mapping[str, Any]] | None = None,
    repair_failures: Sequence[Mapping[str, Any]] = (),
    store: OnlineStateStore | None = None,
) -> dict[str, Any]:
    validate_online_state(state)
    definition = _verify_action(state, action)
    kind = definition.operation_kind
    params = action["parameters"]

    if kind == "Finish":
        judgment = can_finish(state)
        if judgment["can_finish"] is not True:
            reasons = [
                *judgment["blocking_obligations"],
                *judgment["batch_violation_codes"],
            ]
            raise OperationPreconditionError(
                "Finish precondition failed: " + ", ".join(reasons or ["already_finished"])
            )
        next_state = copy.deepcopy(dict(state))
        next_state["A"]["completion"] = {
            "status": "finished",
            "protocol_dsl_sha256": judgment["protocol_dsl_sha256"],
            "batch_validation_sha256": judgment["batch_validation_sha256"],
            "finish_action_signature": action["action_signature"],
        }
    elif kind == "Backtrack":
        if store is None:
            raise OperationPreconditionError("Backtrack requires a verified persistent state store")
        ledger = store.ledger(str(state["workflow_id"]))
        target_hash = params["target_state_sha256"]
        seen_hashes = {entry["before_state_sha256"] for entry in ledger} | {entry["after_state_sha256"] for entry in ledger}
        if target_hash not in seen_hashes or target_hash == online_state_sha256(state):
            raise OperationPreconditionError("backtrack target is not a strict ancestor")
        abandoned = False
        for entry in ledger:
            if entry["before_state_sha256"] == target_hash:
                abandoned = True
            if abandoned and entry["action"].get("action_signature") == params["failed_action_signature"]:
                break
        else:
            raise OperationPreconditionError("failed action is not in the abandoned ledger suffix")
        next_state = store.load_snapshot(str(state["workflow_id"]), target_hash)
        next_state["F"]["failed_actions"] = copy.deepcopy(state["F"]["failed_actions"])
        next_state["F"]["no_good_constraints"] = copy.deepcopy(state["F"]["no_good_constraints"])
        next_state["F"]["patch_signatures"] = copy.deepcopy(state["F"]["patch_signatures"])
        no_good = {
            "scope": "action_signature",
            "action_signature": params["failed_action_signature"],
            "reason_codes": sorted(params["reason_codes"]),
            "introduced_by": action["action_signature"],
        }
        if no_good not in next_state["F"]["no_good_constraints"]:
            next_state["F"]["no_good_constraints"].append(no_good)
    else:
        next_state = copy.deepcopy(dict(state))
        if kind == "ApplyVerifiedTemplate":
            registry = verified_templates or {}
            template = registry.get(params["template_id"])
            if not isinstance(template, Mapping):
                raise OperationPreconditionError("verified template is not registered")
            template_body = {
                "template_id": template.get("template_id"),
                "operations": template.get("operations"),
            }
            if template.get("template_sha256") != canonical_sha256(template_body):
                raise OperationPreconditionError("registered template self-hash is invalid")
            if params["template_sha256"] != template["template_sha256"]:
                raise OperationPreconditionError("verified template hash mismatch")
            operations = template.get("operations")
            if not isinstance(operations, list) or not operations:
                raise OperationPreconditionError("verified template has no operation program")
            for blueprint in operations:
                if not isinstance(blueprint, Mapping) or set(blueprint) != {"operation_kind", "parameters"}:
                    raise OperationPreconditionError("verified template blueprint is malformed")
                child_kind = blueprint["operation_kind"]
                if child_kind not in OPERATION_REGISTRY or child_kind in {"ApplyVerifiedTemplate", "ApplyRepairTemplate", "Finish", "Backtrack"}:
                    raise OperationPreconditionError("verified template contains a non-primitive operation")
                child_params = _expand_template_value(blueprint["parameters"], params["bindings"])
                _validate_schema(child_params, OPERATION_REGISTRY[child_kind].parameter_schema, path="template.parameters")
                _apply_primitive(next_state, child_kind, child_params)
            next_state["A"]["template_history"].append({
                "kind": "verified",
                "template_id": params["template_id"],
                "template_sha256": params["template_sha256"],
                "bindings_sha256": canonical_sha256(params["bindings"]),
                "action_signature": action["action_signature"],
            })
        elif kind == "ApplyRepairTemplate":
            current_dsl = _protocol_dsl_projection(next_state)
            bound_failures = copy.deepcopy(next_state["F"]["failed_actions"])
            if repair_failures and canonical_sha256(list(repair_failures)) != canonical_sha256(bound_failures):
                raise OperationPreconditionError("repair failure evidence is not bound to F")
            enumeration = enumerate_dsl_repairs(current_dsl, bound_failures)
            option = next((row for row in enumeration["options"] if row.get("option_id") == params["option_id"] and row.get("template_id") == params["template_id"]), None)
            if not isinstance(option, Mapping):
                raise OperationPreconditionError("repair option is not currently enumerable")
            if option.get("base_dsl_sha256") != params["base_dsl_sha256"]:
                raise OperationPreconditionError("repair option base hash drifted")
            result = apply_dsl_repair(current_dsl, option)
            if result.get("property_freeze_preserved") is not True:
                raise OperationPreconditionError("repair did not preserve the security property freeze")
            _replace_from_protocol_dsl(next_state, result["protocol_dsl"])
            _sync_gamma_sigma(next_state)
            next_state["F"]["patch_signatures"].append(result["repair_sha256"])
            next_state["A"]["template_history"].append({
                "kind": "repair",
                "template_id": params["template_id"],
                "option_id": params["option_id"],
                "repair_sha256": result["repair_sha256"],
                "action_signature": action["action_signature"],
            })
        else:
            _apply_primitive(next_state, kind, params)

    before = copy.deepcopy(dict(state))
    next_state["revision"] = int(state["revision"]) + 1
    next_state["parent_state_sha256"] = online_state_sha256(state)
    _update_obligations(
        next_state,
        before=before,
        definition=definition,
        action_signature_value=str(action["action_signature"]),
    )
    validate_online_state(next_state)
    return next_state


def apply_and_persist_online_operation(
    store: OnlineStateStore,
    state: Mapping[str, Any],
    action: Mapping[str, Any],
    **kwargs: Any,
) -> dict[str, Any]:
    next_state = apply_online_operation(state, action, store=store, **kwargs)
    store.append(before_state=state, action=action, after_state=next_state)
    return next_state


def verify_persisted_online_workflow(
    store: OnlineStateStore,
    workflow_id: str,
    *,
    verified_templates: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Replay every persisted action from its bound parent and compare snapshots."""

    storage_report = store.verify(workflow_id)
    ledger = store.ledger(workflow_id)
    if not ledger:
        state = store.recover(workflow_id)
        binding_report = verify_online_bindings(state)
        body = {
            "schema_version": "sylph-tr.online-workflow-replay/1.0",
            "workflow_id": workflow_id,
            "transition_count": 0,
            "head_state_sha256": online_state_sha256(state),
            "storage_verification": storage_report,
            "binding_verification": binding_report,
            "passed": binding_report["passed"] is True,
        }
        return {**body, "replay_sha256": canonical_sha256(body)}

    current = store.load_snapshot(workflow_id, ledger[0]["before_state_sha256"])
    replayed_signatures: list[str] = []
    for entry in ledger:
        if online_state_sha256(current) != entry["before_state_sha256"]:
            raise OnlineOperationError("replay current state does not match ledger parent")
        expected = apply_online_operation(
            current,
            entry["action"],
            verified_templates=verified_templates,
            store=store,
        )
        persisted = store.load_snapshot(workflow_id, entry["after_state_sha256"])
        if expected != persisted:
            raise OnlineOperationError(
                f"deterministic replay differs at transition {entry['sequence']}"
            )
        replayed_signatures.append(str(entry["action"]["action_signature"]))
        current = persisted
    binding_report = verify_online_bindings(current)
    body = {
        "schema_version": "sylph-tr.online-workflow-replay/1.0",
        "workflow_id": workflow_id,
        "transition_count": len(ledger),
        "head_state_sha256": online_state_sha256(current),
        "action_signatures_sha256": canonical_sha256(replayed_signatures),
        "storage_verification": storage_report,
        "binding_verification": binding_report,
        "passed": (
            binding_report["passed"] is True
            and online_state_sha256(current) == storage_report["head_state_sha256"]
        ),
    }
    return {**body, "replay_sha256": canonical_sha256(body)}


__all__ = [
    "AUTHORIZATION_POLICY",
    "EQUATIONAL_THEORIES",
    "FORBIDDEN_OPERATION_KINDS",
    "OBLIGATION_LEGAL_OPERATIONS",
    "ONLINE_AUTHORIZATION_SCHEMA_VERSION",
    "ONLINE_OPERATION_DEFINITION_SCHEMA_VERSION",
    "ONLINE_OPERATION_REGISTRY_SCHEMA_VERSION",
    "ONLINE_OPERATION_SCHEMA_VERSION",
    "OPERATION_REGISTRY",
    "PRIMITIVES",
    "REQUIRED_OPERATION_KINDS",
    "OnlineOperationError",
    "OperationAuthorizationError",
    "OperationDefinition",
    "OperationPreconditionError",
    "action_signature",
    "active_obligation_ids",
    "allowed_operation_kinds",
    "apply_and_persist_online_operation",
    "apply_online_operation",
    "build_authorized_operation",
    "can_finish",
    "diagnose_stuck",
    "generation_authorization",
    "operation_registry_contract",
    "recompute_online_bindings",
    "verify_online_bindings",
    "verify_persisted_online_workflow",
]
