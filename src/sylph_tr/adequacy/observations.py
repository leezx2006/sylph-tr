"""Versioned endogenous observation abstractions for gate-limit claims.

The abstraction is intentionally explicit and lossy.  Results derived from it
apply only to this declared projection, never to every possible internal gate.
"""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.generation.protocol_dsl import canonical_hash, validate_protocol_dsl


OBSERVATION_SCHEMA_VERSION = "sylph-tr.paper-a.endogenous-observation/1.0"


def _argument_type(term: Any) -> str:
    if not isinstance(term, Mapping):
        return "invalid"
    kind = str(term.get("kind", "unknown"))
    if kind == "variable":
        return f"variable:{term.get('type', 'unknown')}"
    return kind


def endogenous_observation(
    protocol_dsl: Mapping[str, Any], verifier_summary: Mapping[str, Any]
) -> dict[str, Any]:
    """Project an artifact to the exact observation basis used by Theorem E1.

    Variable identities and requirement-relative bindings are deliberately not
    observed.  The verifier summary is supplied by a separately hash-bound run.
    """

    validation = validate_protocol_dsl(protocol_dsl)
    transitions = [
        row for row in protocol_dsl.get("transitions", []) if isinstance(row, Mapping)
    ]
    properties = [
        row
        for row in protocol_dsl.get("security_properties", [])
        if isinstance(row, Mapping)
    ]
    model_actions = [
        action
        for transition in transitions
        for action in transition.get("emitted_actions", [])
        if isinstance(action, Mapping)
    ]
    property_events = [
        event
        for prop in properties
        for event in prop.get("events", [])
        if isinstance(event, Mapping)
    ]
    term_types = Counter(
        str(row.get("type", "unknown"))
        for row in protocol_dsl.get("terms", [])
        if isinstance(row, Mapping)
    )
    observation = {
        "schema_version": OBSERVATION_SCHEMA_VERSION,
        "schema": {
            "protocol_schema_version": protocol_dsl.get("schema_version"),
            "role_count": len(protocol_dsl.get("roles", [])),
            "term_count": len(protocol_dsl.get("terms", [])),
            "state_count": len(protocol_dsl.get("states", [])),
            "transition_count": len(transitions),
            "property_count": len(properties),
            "transition_shapes": sorted(
                (
                    str(row.get("role")),
                    isinstance(row.get("receive"), Mapping),
                    isinstance(row.get("send"), Mapping),
                    len(row.get("emitted_actions", [])),
                )
                for row in transitions
            ),
        },
        "types": {
            "declared_term_type_counts": dict(sorted(term_types.items())),
            "model_action_argument_types": sorted(
                (
                    str(action.get("name")),
                    tuple(_argument_type(arg) for arg in action.get("arguments", [])),
                )
                for action in model_actions
            ),
            "property_event_argument_types": sorted(
                (
                    str(event.get("action")),
                    tuple(_argument_type(arg) for arg in event.get("arguments", [])),
                )
                for event in property_events
            ),
        },
        "interface": {
            "model_actions": sorted(
                (str(action.get("name")), len(action.get("arguments", [])))
                for action in model_actions
            ),
            "property_actions": sorted(
                (str(event.get("action")), len(event.get("arguments", [])))
                for event in property_events
            ),
            "property_kinds": sorted(str(prop.get("kind")) for prop in properties),
        },
        "verify": deepcopy(dict(verifier_summary)),
        "well_formed": bool(validation.get("passed")),
    }
    observation["observation_sha256"] = canonical_hash(observation)
    return observation


def e_equivalent(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    """Return equality under the declared endogenous observation projection."""

    return canonical_hash(left) == canonical_hash(right)


__all__ = [
    "OBSERVATION_SCHEMA_VERSION",
    "e_equivalent",
    "endogenous_observation",
]
