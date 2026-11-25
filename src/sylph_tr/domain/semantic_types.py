"""Shared semantic types, versions and low-level validation helpers.

Implementation extracted from semantic_action_plan; the legacy module reexports
these definitions. No additional protocol semantics or proof authority.
"""
from __future__ import annotations

from dataclasses import dataclass
from copy import deepcopy
import re
from typing import Any, Mapping



REQUIREMENT_ENVIRONMENT_VERSION = "sylph-tr.requirement-environment/1.0"


SEMANTIC_ACTION_PLAN_VERSION = "sylph-tr.semantic-action-plan/1.0"


SEMANTIC_ACTION_PLAN_PATCH_VERSION = "sylph-tr.semantic-action-plan-patch/1.0"


TYPED_ACTION_IR_VERSION = "sylph-tr.typed-action-ir/1.0"


IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


ATOMIC_TYPES = frozenset(
    {
        "Agent",
        "SessionId",
        "Nonce",
        "Challenge",
        "Request",
        "Transcript",
        "Payload",
    }
)


PARAMETRIC_TYPES = frozenset(
    {
        "SigningPrivateKey",
        "VerificationKey",
        "SharedKey",
        "DhExponent",
        "DhShare",
        "SessionKey",
        "Signature",
        "Mac",
        "Verified",
        "Hash",
        "Ciphertext",
        "AeadCiphertext",
        "Pair",
    }
)


EVENT_KINDS = frozenset({"running", "commit", "secret", "key_confirmed"})


GOAL_KINDS = frozenset(
    {"exists_trace", "secrecy", "injective_agreement", "noninjective_agreement", "session_key_consistency", "authentication_evidence"}
)


KEY_KINDS = frozenset({"signing_private", "verification_public", "shared", "encryption_public", "decryption_private"})


TRUST_SOURCES = frozenset({"registered", "certificate", "initial", "network", "derived"})


TRANSCRIPT_CONSTRUCTION_KINDS = frozenset({"build_transcript", "bind_identity", "bind_context"})


def _transcript_input_refs(operation: Mapping[str, Any]) -> list[Any]:
    """Read dependencies without granting scope or validating an operation."""
    if operation.get("kind") == "build_transcript":
        components = operation.get("components")
        return list(components) if isinstance(components, list) else []
    field = "identity_ref" if operation.get("kind") == "bind_identity" else "context_ref"
    return [operation.get("transcript_ref"), operation.get(field)]


class SemanticActionError(ValueError):
    """A fail-closed diagnostic at the model/host semantic boundary."""

    def __init__(self, code: str, path: str, message: str, *, evidence: Mapping[str, Any] | None = None) -> None:
        super().__init__(f"{code} at {path}: {message}")
        self.code = code
        self.path = path
        self.message = message
        self.evidence = deepcopy(dict(evidence)) if evidence is not None else None

    def to_data(self) -> dict[str, Any]:
        result = {"code": self.code, "path": self.path, "message": self.message}
        if self.evidence is not None:
            result['evidence'] = deepcopy(self.evidence)
        return result


def _identifier(value: Any, *, path: str) -> str:
    if not isinstance(value, str) or IDENTIFIER.fullmatch(value) is None:
        raise SemanticActionError("semantic.identifier", path, "expected an ASCII identifier")
    return value


def _object(value: Any, *, path: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise SemanticActionError("semantic.object", path, "expected an object")
    return value


def _list(value: Any, *, path: str) -> list[Any]:
    if not isinstance(value, list):
        raise SemanticActionError("semantic.array", path, "expected an array")
    return value


def _exact_keys(value: Mapping[str, Any], required: set[str], optional: set[str], *, path: str) -> None:
    actual = set(value)
    missing = required - actual
    extra = actual - required - optional
    if missing or extra:
        raise SemanticActionError(
            "semantic.fields",
            path,
            f"invalid fields; missing={sorted(missing)}, extra={sorted(extra)}",
        )


@dataclass(frozen=True, slots=True)
class SemanticType:
    kind: str
    owner: str | None = None
    owners: tuple[str, ...] = ()
    signer: str | None = None
    message_type: "SemanticType | None" = None
    key_ref: str | None = None
    items: tuple["SemanticType", ...] = ()

    def to_data(self) -> dict[str, Any]:
        body: dict[str, Any] = {"kind": self.kind}
        if self.owner is not None:
            body["owner"] = self.owner
        if self.owners:
            body["owners"] = list(self.owners)
        if self.signer is not None:
            body["signer"] = self.signer
        if self.message_type is not None:
            body["message_type"] = self.message_type.to_data()
        if self.key_ref is not None:
            body["key_ref"] = self.key_ref
        if self.items:
            body["items"] = [item.to_data() for item in self.items]
        return body


def parse_semantic_type(raw: Any, *, path: str = "type") -> SemanticType:
    value = _object(raw, path=path)
    kind = value.get("kind")
    if kind == "Pair":
        _exact_keys(value, {"kind", "items"}, set(), path=path)
        items = _list(value["items"], path=f"{path}.items")
        if len(items) != 2:
            raise SemanticActionError("type.pair_arity", path, "a Pair has exactly two ordered field types")
        return SemanticType("Pair", items=tuple(parse_semantic_type(item, path=f"{path}.items[{i}]") for i, item in enumerate(items)))
    if kind in ATOMIC_TYPES:
        _exact_keys(value, {"kind"}, set(), path=path)
        return SemanticType(str(kind))
    if kind in {"SigningPrivateKey", "VerificationKey", "DhExponent", "DhShare"}:
        _exact_keys(value, {"kind", "owner"}, {"key_ref"} if kind == "VerificationKey" else set(), path=path)
        return SemanticType(str(kind), owner=_identifier(value["owner"], path=f"{path}.owner"),
                            key_ref=_identifier(value["key_ref"], path=f"{path}.key_ref") if "key_ref" in value else None)
    if kind in {"SharedKey", "SessionKey"}:
        _exact_keys(value, {"kind", "owners"}, {"key_ref"} if kind == "SharedKey" else set(), path=path)
        owners = tuple(_identifier(row, path=f"{path}.owners") for row in _list(value["owners"], path=f"{path}.owners"))
        if len(owners) != 2 or len(set(owners)) != 2:
            raise SemanticActionError("type.owners", f"{path}.owners", "exactly two distinct owners are required")
        return SemanticType(str(kind), owners=tuple(sorted(owners)),
                            key_ref=_identifier(value["key_ref"], path=f"{path}.key_ref") if "key_ref" in value else None)
    if kind == "Signature":
        _exact_keys(value, {"kind", "signer", "message_type"}, {"key_ref"}, path=path)
        return SemanticType(
            "Signature",
            signer=_identifier(value["signer"], path=f"{path}.signer"),
            message_type=parse_semantic_type(value["message_type"], path=f"{path}.message_type"),
            key_ref=_identifier(value["key_ref"], path=f"{path}.key_ref") if "key_ref" in value else None,
        )
    if kind in {"Mac", "AeadCiphertext"}:
        required = {"kind", "owners", "message_type"} | ({'key_ref'} if kind == 'AeadCiphertext' else set())
        _exact_keys(value, required, {'key_ref'} if kind == 'Mac' else set(), path=path)
        owners = tuple(_identifier(row, path=f"{path}.owners") for row in _list(value["owners"], path=f"{path}.owners"))
        if len(owners) != 2 or len(set(owners)) != 2:
            raise SemanticActionError("type.owners", f"{path}.owners", "exactly two distinct owners are required")
        return SemanticType(
            str(kind),
            owners=tuple(sorted(owners)),
            message_type=parse_semantic_type(value["message_type"], path=f"{path}.message_type"),
            key_ref=_identifier(value['key_ref'], path=f'{path}.key_ref') if 'key_ref' in value else None,
        )
    if kind in {"Verified", "Hash"}:
        _exact_keys(value, {"kind", "message_type"}, set(), path=path)
        return SemanticType(
            str(kind),
            message_type=parse_semantic_type(value["message_type"], path=f"{path}.message_type"),
        )
    if kind == "Ciphertext":
        _exact_keys(value, {"kind", "owner", "key_ref", "message_type"}, set(), path=path)
        return SemanticType(
            "Ciphertext",
            owner=_identifier(value["owner"], path=f"{path}.owner"),
            key_ref=_identifier(value["key_ref"], path=f"{path}.key_ref"),
            message_type=parse_semantic_type(value["message_type"], path=f"{path}.message_type"),
        )
    raise SemanticActionError("type.unsupported", f"{path}.kind", f"unsupported semantic type {kind!r}")


def _require_scope(ref: str, scope: set[str], *, path: str) -> None:
    if ref not in scope:
        raise SemanticActionError("scope.unbound_value", path, f"{ref} is not derivable in this transition",
                                  evidence={'missing_value_refs': [ref]})


def _verification_private_pair(keys: Mapping[str, Mapping[str, Any]], public_id: str) -> str:
    """Resolve an explicit pair, or the sole legacy candidate; never use order."""
    public = keys[public_id]
    candidates = [key_id for key_id, key in keys.items()
                  if key["kind"] == "signing_private" and key["owner"] == public["owner"]]
    selected = public.get("paired_with")
    if selected is None and len(candidates) == 1:
        return candidates[0]
    if selected not in candidates:
        raise SemanticActionError("requirement.key_pair", f"keys.{public_id}", "verification key needs an unambiguous same-owner signing private pair")
    return str(selected)


def _require_signature_key(semantic_type: SemanticType, private_id: str, *, path: str) -> None:
    if semantic_type.key_ref is not None and semantic_type.key_ref != private_id:
        raise SemanticActionError("type.signature_key_identity", path, "same owner does not imply the same signing key")


def _require_type(actual: SemanticType, expected: SemanticType, *, path: str) -> None:
    if actual != expected:
        raise SemanticActionError("type.mismatch", path, f"expected {expected.to_data()}, got {actual.to_data()}")


def _dsl_type(value: SemanticType) -> str:
    return {
        "Agent": "agent",
        "SessionId": "nonce",
        "Nonce": "nonce",
        "Challenge": "nonce",
        "Request": "message",
        "Payload": "message",
        "Transcript": "tuple",
        "Pair": "tuple",
        "DhExponent": "exponent",
        "DhShare": "dh_share",
        "SessionKey": "session_key",
        "SharedKey": "symmetric_key",
        "Signature": "signature",
        "VerificationKey": "public_key",
        "Mac": "mac",
        "Verified": "boolean",
        "Hash": "hash",
        "Ciphertext": "ciphertext",
        "AeadCiphertext": "ciphertext",
    }.get(value.kind, "message")
