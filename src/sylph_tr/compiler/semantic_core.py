"""Pure semantic primitives shared by batch and incremental generation.

This module deliberately has no dependency on JSON Schema, an LLM SDK, the
online state store, or the Tamarin renderer.  It defines small judgments over
already parsed protocol objects so complete-program validation and prefix
validation cannot silently drift apart.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence


@dataclass(frozen=True)
class SemanticDiagnostic:
    """A transport-independent semantic failure."""

    code: str
    path: str
    message: str
    expected: Any
    actual: Any
    impact: str
    facts: Mapping[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
            "expected": self.expected,
            "actual": self.actual,
            "impact": self.impact,
            "facts": dict(self.facts),
        }


def state_access_roles(state: Mapping[str, Any]) -> frozenset[str]:
    """Return the owner plus explicitly authorized state-access roles."""

    roles = {
        str(role)
        for role in state.get("access_roles", [])
        if isinstance(role, str)
    }
    owner = state.get("owner")
    if isinstance(owner, str):
        roles.add(owner)
    return frozenset(roles)


def state_interface_signature(state: Mapping[str, Any]) -> dict[str, Any]:
    """Return the alpha-insensitive interface of a declared protocol state."""

    fields = [field for field in state.get("fields", []) if isinstance(field, Mapping)]
    return {
        "arity": len(fields),
        "field_order": [field.get("name") for field in fields],
        "field_types": [field.get("type") for field in fields],
        "persistent": bool(state.get("persistent")),
        "terminal": bool(state.get("terminal")),
        "owner": state.get("owner"),
        "access_roles": sorted(state_access_roles(state)),
    }


def validate_state_declaration(
    state: Mapping[str, Any],
    *,
    declared_roles: Sequence[str],
    path: str,
) -> tuple[SemanticDiagnostic, ...]:
    """Check state capability and lifecycle metadata independent of syntax."""

    diagnostics: list[SemanticDiagnostic] = []
    roles = frozenset(str(role) for role in declared_roles)
    owner = state.get("owner")
    if owner not in roles:
        diagnostics.append(
            SemanticDiagnostic(
                code="dsl.state.owner",
                path=f"{path}.owner",
                message="state owner must be a declared role",
                expected=sorted(roles),
                actual=owner,
                impact="an undeclared owner makes state capability checks undefined",
            )
        )

    access_roles = state.get("access_roles", [])
    if not isinstance(access_roles, list):
        diagnostics.append(
            SemanticDiagnostic(
                code="dsl.state.access_roles",
                path=f"{path}.access_roles",
                message="state access_roles must be a list of declared role identifiers",
                expected="unique declared role identifiers",
                actual=access_roles,
                impact="invalid access metadata makes cross-role state ownership ambiguous",
            )
        )
    else:
        invalid = [role for role in access_roles if not isinstance(role, str) or role not in roles]
        if invalid or len(access_roles) != len(set(map(str, access_roles))):
            diagnostics.append(
                SemanticDiagnostic(
                    code="dsl.state.access_roles",
                    path=f"{path}.access_roles",
                    message="state access_roles must contain unique declared roles",
                    expected=sorted(roles),
                    actual=access_roles,
                    impact="invalid access metadata makes cross-role state ownership ambiguous",
                    facts={"invalid": invalid},
                )
            )

    flags = {
        key: state.get(key, False)
        for key in ("persistent", "initial", "terminal")
    }
    if any(not isinstance(value, bool) for value in flags.values()):
        diagnostics.append(
            SemanticDiagnostic(
                code="dsl.state.flags",
                path=path,
                message="persistent, initial, and terminal must be booleans",
                expected={key: "boolean" for key in flags},
                actual=flags,
                impact="non-boolean lifecycle flags make resource semantics ambiguous",
            )
        )
    return tuple(diagnostics)


def validate_state_access(
    state: Mapping[str, Any],
    *,
    role: Any,
    path: str,
    operation: str,
) -> tuple[SemanticDiagnostic, ...]:
    """Check whether a role may produce or consume a declared state."""

    authorized = state_access_roles(state)
    if role in authorized:
        return ()
    return (
        SemanticDiagnostic(
            code="dsl.state.access_denied",
            path=path,
            message=f"transition role is not authorized to {operation} this state",
            expected=sorted(authorized),
            actual=role,
            impact=f"unauthorized {operation} changes the declared state ownership semantics",
            facts={"state": state.get("id"), "operation": operation},
        ),
    )


def validate_state_lifecycle_end(
    state: Mapping[str, Any],
    *,
    producers: Sequence[Mapping[str, Any]],
    consumers: Sequence[Mapping[str, Any]],
    path: str,
) -> tuple[SemanticDiagnostic, ...]:
    """Check irreversible terminal and dangling-linear-state conditions."""

    diagnostics: list[SemanticDiagnostic] = []
    state_id = state.get("id")
    if state.get("terminal") and consumers:
        diagnostics.append(
            SemanticDiagnostic(
                code="lifecycle.terminal_state_consumed",
                path=f"{path}.terminal",
                message="terminal state must not be consumed by a later transition",
                expected="no consumers when terminal is true",
                actual=[row.get("transition") for row in consumers],
                impact="consuming a terminal state contradicts its declared lifecycle semantics",
                facts={"state": state_id},
            )
        )
    if producers and not consumers and not state.get("persistent") and not state.get("terminal"):
        diagnostics.append(
            SemanticDiagnostic(
                code="lifecycle.unconsumed_state",
                path=path,
                message="non-persistent state is produced but never consumed",
                expected="a consumer, persistent=true, or terminal=true",
                actual=[row.get("transition") for row in producers],
                impact="a dangling linear resource prevents a well-formed completion",
                facts={"state": state_id},
            )
        )
    return tuple(diagnostics)


def is_ordered_subsequence(observed: Sequence[str], expected: Sequence[str]) -> bool:
    """Return whether observed events occur in expected order, including duplicates."""

    cursor = 0
    for action in observed:
        while cursor < len(expected) and expected[cursor] != action:
            cursor += 1
        if cursor >= len(expected):
            return False
        cursor += 1
    return True


__all__ = [
    "SemanticDiagnostic",
    "is_ordered_subsequence",
    "state_access_roles",
    "state_interface_signature",
    "validate_state_access",
    "validate_state_declaration",
    "validate_state_lifecycle_end",
]
