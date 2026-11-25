"""Closed, structured syntax for the proved direct-Tamarin fragment.

The model-facing boundary accepts mappings only. Scalar Tamarin terms are
deliberately rejected so punctuation and binding cannot bypass the semantic
kernel. The constructors mirror ``TamarinConstruction.lean``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re
from typing import Any, Mapping, TypeAlias


IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]*\Z")
MAX_IDENTIFIER = 128
MAX_TERM_DEPTH = 32


class DirectTamarinError(ValueError):
    """An input is outside the supported direct-Tamarin fragment."""


class TamSort(str, Enum):
    MESSAGE = "message"
    FRESH = "fresh"
    PUBLIC = "public"
    NAT = "nat"
    TIME = "time"


class FactKind(str, Enum):
    ORDINARY = "ordinary"
    FRESH = "fresh"
    INPUT = "input"
    OUTPUT = "output"


class RulePosition(str, Enum):
    PREMISE = "premise"
    ACTION = "action"
    CONCLUSION = "conclusion"


def require_identifier(value: Any, *, path: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > MAX_IDENTIFIER
        or IDENTIFIER.fullmatch(value) is None
    ):
        raise DirectTamarinError(f"{path} must be an ASCII Tamarin identifier")
    return value


def require_nat(value: Any, *, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise DirectTamarinError(f"{path} must be a natural number")
    return value


def require_exact_keys(raw: Mapping[str, Any], keys: set[str], *, path: str) -> None:
    actual = set(raw)
    if actual != keys:
        missing = sorted(keys - actual)
        extra = sorted(actual - keys)
        raise DirectTamarinError(
            f"{path} has invalid fields; missing={missing}, extra={extra}"
        )


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class VariableTerm:
    binder_id: int
    sort: TamSort

    def to_data(self) -> dict[str, Any]:
        return {"kind": "variable", "binder_id": self.binder_id, "sort": self.sort.value}


@dataclass(frozen=True, slots=True)
class PublicConstantTerm:
    constant_id: int

    def to_data(self) -> dict[str, Any]:
        return {"kind": "public_constant", "constant_id": self.constant_id}


@dataclass(frozen=True, slots=True)
class PairTerm:
    left: "TamTerm"
    right: "TamTerm"

    def to_data(self) -> dict[str, Any]:
        return {"kind": "pair", "left": term_to_data(self.left), "right": term_to_data(self.right)}


@dataclass(frozen=True, slots=True)
class App1Term:
    function_id: int
    argument: "TamTerm"

    def to_data(self) -> dict[str, Any]:
        return {
            "kind": "app1",
            "function_id": self.function_id,
            "argument": term_to_data(self.argument),
        }


@dataclass(frozen=True, slots=True)
class App2Term:
    function_id: int
    left: "TamTerm"
    right: "TamTerm"

    def to_data(self) -> dict[str, Any]:
        return {
            "kind": "app2",
            "function_id": self.function_id,
            "left": term_to_data(self.left),
            "right": term_to_data(self.right),
        }


TamTerm: TypeAlias = VariableTerm | PublicConstantTerm | PairTerm | App1Term | App2Term


def term_from_data(raw: Any, *, path: str = "term", depth: int = 0) -> TamTerm:
    if isinstance(raw, str):
        raise DirectTamarinError(f"{path} rejects scalar/raw Tamarin terms")
    if not isinstance(raw, Mapping):
        raise DirectTamarinError(f"{path} must be a structured term object")
    if depth > MAX_TERM_DEPTH:
        raise DirectTamarinError(f"{path} exceeds maximum term depth")
    kind = raw.get("kind")
    if kind == "variable":
        require_exact_keys(raw, {"kind", "binder_id", "sort"}, path=path)
        try:
            sort = TamSort(raw["sort"])
        except (TypeError, ValueError) as exc:
            raise DirectTamarinError(f"{path}.sort is unsupported") from exc
        if sort is TamSort.TIME:
            raise DirectTamarinError(
                f"{path}.sort time is formula-only and unsupported in direct rules"
            )
        return VariableTerm(require_nat(raw["binder_id"], path=f"{path}.binder_id"), sort)
    if kind == "public_constant":
        require_exact_keys(raw, {"kind", "constant_id"}, path=path)
        return PublicConstantTerm(require_nat(raw["constant_id"], path=f"{path}.constant_id"))
    if kind == "pair":
        require_exact_keys(raw, {"kind", "left", "right"}, path=path)
        return PairTerm(
            term_from_data(raw["left"], path=f"{path}.left", depth=depth + 1),
            term_from_data(raw["right"], path=f"{path}.right", depth=depth + 1),
        )
    if kind == "app1":
        require_exact_keys(raw, {"kind", "function_id", "argument"}, path=path)
        return App1Term(
            require_nat(raw["function_id"], path=f"{path}.function_id"),
            term_from_data(raw["argument"], path=f"{path}.argument", depth=depth + 1),
        )
    if kind == "app2":
        require_exact_keys(raw, {"kind", "function_id", "left", "right"}, path=path)
        return App2Term(
            require_nat(raw["function_id"], path=f"{path}.function_id"),
            term_from_data(raw["left"], path=f"{path}.left", depth=depth + 1),
            term_from_data(raw["right"], path=f"{path}.right", depth=depth + 1),
        )
    raise DirectTamarinError(f"{path}.kind is unsupported")


def term_to_data(term: TamTerm) -> dict[str, Any]:
    return term.to_data()


def term_sorted_variables(term: TamTerm) -> tuple[tuple[int, TamSort], ...]:
    if isinstance(term, VariableTerm):
        return ((term.binder_id, term.sort),)
    if isinstance(term, PublicConstantTerm):
        return ()
    if isinstance(term, PairTerm):
        return term_sorted_variables(term.left) + term_sorted_variables(term.right)
    if isinstance(term, App1Term):
        return term_sorted_variables(term.argument)
    if isinstance(term, App2Term):
        return term_sorted_variables(term.left) + term_sorted_variables(term.right)
    raise TypeError(f"unsupported term object: {type(term)!r}")


@dataclass(frozen=True, slots=True)
class FunctionSignature:
    function_id: int
    name: str
    arity: int

    def __post_init__(self) -> None:
        require_nat(self.function_id, path="function.function_id")
        require_identifier(self.name, path="function.name")
        if self.arity not in {1, 2}:
            raise DirectTamarinError("function.arity must be 1 or 2 in the proved fragment")

    def to_data(self) -> dict[str, Any]:
        return {"function_id": self.function_id, "name": self.name, "arity": self.arity}

    @classmethod
    def from_data(cls, raw: Any, *, path: str = "function") -> "FunctionSignature":
        if not isinstance(raw, Mapping):
            raise DirectTamarinError(f"{path} must be an object")
        require_exact_keys(raw, {"function_id", "name", "arity"}, path=path)
        return cls(
            require_nat(raw["function_id"], path=f"{path}.function_id"),
            require_identifier(raw["name"], path=f"{path}.name"),
            require_nat(raw["arity"], path=f"{path}.arity"),
        )


@dataclass(frozen=True, slots=True)
class FactSignature:
    fact_id: int
    name: str
    arity: int
    persistent: bool
    kind: FactKind = FactKind.ORDINARY

    def __post_init__(self) -> None:
        require_nat(self.fact_id, path="fact_signature.fact_id")
        require_identifier(self.name, path="fact_signature.name")
        require_nat(self.arity, path="fact_signature.arity")
        if not isinstance(self.persistent, bool):
            raise DirectTamarinError("fact_signature.persistent must be boolean")

    def to_data(self) -> dict[str, Any]:
        return {
            "fact_id": self.fact_id,
            "name": self.name,
            "arity": self.arity,
            "persistent": self.persistent,
            "kind": self.kind.value,
        }

    @classmethod
    def from_data(cls, raw: Any, *, path: str = "fact_signature") -> "FactSignature":
        if not isinstance(raw, Mapping):
            raise DirectTamarinError(f"{path} must be an object")
        require_exact_keys(raw, {"fact_id", "name", "arity", "persistent", "kind"}, path=path)
        try:
            kind = FactKind(raw["kind"])
        except (TypeError, ValueError) as exc:
            raise DirectTamarinError(f"{path}.kind is unsupported") from exc
        persistent = raw["persistent"]
        if not isinstance(persistent, bool):
            raise DirectTamarinError(f"{path}.persistent must be boolean")
        return cls(
            require_nat(raw["fact_id"], path=f"{path}.fact_id"),
            require_identifier(raw["name"], path=f"{path}.name"),
            require_nat(raw["arity"], path=f"{path}.arity"),
            persistent,
            kind,
        )


@dataclass(frozen=True, slots=True)
class BinderDecl:
    binder_id: int
    name: str
    sort: TamSort

    def __post_init__(self) -> None:
        require_nat(self.binder_id, path="binder.binder_id")
        require_identifier(self.name, path="binder.name")

    def to_data(self) -> dict[str, Any]:
        return {"binder_id": self.binder_id, "name": self.name, "sort": self.sort.value}

    @classmethod
    def from_data(cls, raw: Any, *, path: str = "binder") -> "BinderDecl":
        if not isinstance(raw, Mapping):
            raise DirectTamarinError(f"{path} must be an object")
        require_exact_keys(raw, {"binder_id", "name", "sort"}, path=path)
        try:
            sort = TamSort(raw["sort"])
        except (TypeError, ValueError) as exc:
            raise DirectTamarinError(f"{path}.sort is unsupported") from exc
        return cls(
            require_nat(raw["binder_id"], path=f"{path}.binder_id"),
            require_identifier(raw["name"], path=f"{path}.name"),
            sort,
        )


@dataclass(frozen=True, slots=True)
class FactOccurrence:
    rule_id: int
    position: RulePosition
    signature: FactSignature
    arguments: tuple[TamTerm, ...]

    def sorted_variables(self) -> tuple[tuple[int, TamSort], ...]:
        return tuple(pair for term in self.arguments for pair in term_sorted_variables(term))

    def to_data(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "position": self.position.value,
            "signature": self.signature.to_data(),
            "arguments": [term_to_data(term) for term in self.arguments],
        }

    @classmethod
    def from_data(cls, raw: Any, *, path: str = "occurrence") -> "FactOccurrence":
        if not isinstance(raw, Mapping):
            raise DirectTamarinError(f"{path} must be an object")
        require_exact_keys(raw, {"rule_id", "position", "signature", "arguments"}, path=path)
        try:
            position = RulePosition(raw["position"])
        except (TypeError, ValueError) as exc:
            raise DirectTamarinError(f"{path}.position is unsupported") from exc
        arguments = raw["arguments"]
        if not isinstance(arguments, list) or len(arguments) > 64:
            raise DirectTamarinError(f"{path}.arguments must be a list of at most 64 terms")
        return cls(
            require_nat(raw["rule_id"], path=f"{path}.rule_id"),
            position,
            FactSignature.from_data(raw["signature"], path=f"{path}.signature"),
            tuple(term_from_data(term, path=f"{path}.arguments[{index}]") for index, term in enumerate(arguments)),
        )


@dataclass(frozen=True, slots=True)
class RuleFragment:
    rule_id: int
    name: str
    binders: tuple[BinderDecl, ...] = ()
    facts: tuple[FactOccurrence, ...] = ()

    def __post_init__(self) -> None:
        require_nat(self.rule_id, path="rule.rule_id")
        require_identifier(self.name, path="rule.name")

    def to_data(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "binders": [binder.to_data() for binder in self.binders],
            "facts": [occurrence.to_data() for occurrence in self.facts],
        }

    @classmethod
    def from_data(cls, raw: Any, *, path: str = "rule") -> "RuleFragment":
        if not isinstance(raw, Mapping):
            raise DirectTamarinError(f"{path} must be an object")
        require_exact_keys(raw, {"rule_id", "name", "binders", "facts"}, path=path)
        binders = raw["binders"]
        facts = raw["facts"]
        if not isinstance(binders, list) or not isinstance(facts, list):
            raise DirectTamarinError(f"{path}.binders and {path}.facts must be lists")
        return cls(
            require_nat(raw["rule_id"], path=f"{path}.rule_id"),
            require_identifier(raw["name"], path=f"{path}.name"),
            tuple(BinderDecl.from_data(item, path=f"{path}.binders[{index}]") for index, item in enumerate(binders)),
            tuple(FactOccurrence.from_data(item, path=f"{path}.facts[{index}]") for index, item in enumerate(facts)),
        )


@dataclass(frozen=True, slots=True)
class ActionRequirement:
    fact_id: int
    arity: int

    def to_data(self) -> dict[str, int]:
        return {"fact_id": self.fact_id, "arity": self.arity}

    @classmethod
    def from_data(cls, raw: Any, *, path: str = "requirement") -> "ActionRequirement":
        if not isinstance(raw, Mapping):
            raise DirectTamarinError(f"{path} must be an object")
        require_exact_keys(raw, {"fact_id", "arity"}, path=path)
        return cls(
            require_nat(raw["fact_id"], path=f"{path}.fact_id"),
            require_nat(raw["arity"], path=f"{path}.arity"),
        )


__all__ = [
    "ActionRequirement",
    "App1Term",
    "App2Term",
    "BinderDecl",
    "DirectTamarinError",
    "FactKind",
    "FactOccurrence",
    "FactSignature",
    "FunctionSignature",
    "PairTerm",
    "PublicConstantTerm",
    "RuleFragment",
    "RulePosition",
    "TamSort",
    "TamTerm",
    "VariableTerm",
    "canonical_json",
    "canonical_sha256",
    "require_exact_keys",
    "require_identifier",
    "require_nat",
    "term_from_data",
    "term_sorted_variables",
    "term_to_data",
]
