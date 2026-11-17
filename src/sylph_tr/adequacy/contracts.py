"""Independent requirement-contract schema used by adequacy certificates.

The contract deliberately does not reuse the generated property AST.  It is a
small observation basis authored from the protocol requirement and evaluated
against the generated DSL only after generation.
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from typing import Any, Mapping


CONTRACT_SCHEMA_VERSION = "1.0"
OBLIGATION_KINDS = frozenset(
    {
        "action_binding",
        "action_signature",
        "property_present",
        "property_strength",
        "transition_operator",
        "compromise_scope",
        "honest_trace_contains",
        "io_trace_conformance",
        "secret_binding",
        "goal_property",
        "semantic_slot",
        "state_linearity",
        "tamarin_action_producer_coverage",
        "tamarin_positive_trace",
        "tamarin_reference_action_coverage",
    }
)
INDEPENDENCE_LEVELS = frozenset(
    {"structural_only", "single_annotator", "dual_annotator_adjudicated"}
)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def contract_sha256(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(dict(value)).encode("utf-8")).hexdigest()


def requirement_contract(
    *,
    contract_id: str,
    protocol_id: str,
    requirement_text: str,
    obligations: list[dict[str, Any]],
    independence_level: str = "structural_only",
    candidate_model_access: bool = False,
) -> dict[str, Any]:
    """Build a normalized contract without inferring obligations from a DSL."""

    return {
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "contract_id": contract_id,
        "protocol_id": protocol_id,
        "requirement_text": requirement_text,
        "requirement_sha256": hashlib.sha256(requirement_text.encode("utf-8")).hexdigest(),
        "oracle_provenance": {
            "independence_level": independence_level,
            "candidate_model_access": bool(candidate_model_access),
        },
        "obligations": deepcopy(obligations),
    }


def validate_requirement_contract(raw: Any) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        return {
            "schema_version": CONTRACT_SCHEMA_VERSION,
            "passed": False,
            "violations": [
                {"code": "contract.not_object", "path": "$", "message": "contract must be an object"}
            ],
            "contract": None,
        }

    contract = deepcopy(dict(raw))

    def require_text(field: str) -> None:
        if not isinstance(contract.get(field), str) or not contract[field].strip():
            violations.append(
                {"code": "contract.required_text", "path": field, "message": f"{field} must be non-empty text"}
            )

    if contract.get("schema_version") != CONTRACT_SCHEMA_VERSION:
        violations.append(
            {
                "code": "contract.schema_version",
                "path": "schema_version",
                "message": f"schema_version must be {CONTRACT_SCHEMA_VERSION}",
            }
        )
    for field in ("contract_id", "protocol_id", "requirement_text", "requirement_sha256"):
        require_text(field)

    requirement = contract.get("requirement_text")
    if isinstance(requirement, str):
        expected = hashlib.sha256(requirement.encode("utf-8")).hexdigest()
        if contract.get("requirement_sha256") != expected:
            violations.append(
                {
                    "code": "contract.requirement_hash",
                    "path": "requirement_sha256",
                    "message": "requirement_sha256 does not bind requirement_text",
                }
            )

    provenance = contract.get("oracle_provenance")
    if not isinstance(provenance, Mapping):
        violations.append(
            {"code": "contract.provenance", "path": "oracle_provenance", "message": "oracle provenance is required"}
        )
    else:
        if provenance.get("independence_level") not in INDEPENDENCE_LEVELS:
            violations.append(
                {
                    "code": "contract.independence_level",
                    "path": "oracle_provenance.independence_level",
                    "message": "unsupported independence level",
                }
            )
        if not isinstance(provenance.get("candidate_model_access"), bool):
            violations.append(
                {
                    "code": "contract.candidate_access",
                    "path": "oracle_provenance.candidate_model_access",
                    "message": "candidate_model_access must be boolean",
                }
            )

    obligations = contract.get("obligations")
    if not isinstance(obligations, list) or not obligations:
        violations.append(
            {"code": "contract.obligations", "path": "obligations", "message": "at least one obligation is required"}
        )
    else:
        seen: set[str] = set()
        for index, row in enumerate(obligations):
            path = f"obligations[{index}]"
            if not isinstance(row, Mapping):
                violations.append({"code": "contract.obligation_object", "path": path, "message": "obligation must be an object"})
                continue
            obligation_id = row.get("id")
            if not isinstance(obligation_id, str) or not obligation_id:
                violations.append({"code": "contract.obligation_id", "path": f"{path}.id", "message": "id is required"})
            elif obligation_id in seen:
                violations.append({"code": "contract.obligation_duplicate", "path": f"{path}.id", "message": "duplicate id"})
            else:
                seen.add(obligation_id)
            if row.get("kind") not in OBLIGATION_KINDS:
                violations.append(
                    {"code": "contract.obligation_kind", "path": f"{path}.kind", "message": "unsupported obligation kind"}
                )
            if row.get("kind") == "io_trace_conformance":
                slots = row.get("slots")
                steps = row.get("steps")
                slot_ids: set[str] = set()
                if not isinstance(slots, list) or not slots:
                    violations.append(
                        {
                            "code": "contract.io_slots",
                            "path": f"{path}.slots",
                            "message": "I/O conformance requires at least one semantic slot",
                        }
                    )
                    slots = []
                for sindex, slot in enumerate(slots):
                    slot_path = f"{path}.slots[{sindex}]"
                    if not isinstance(slot, Mapping):
                        violations.append(
                            {"code": "contract.io_slot_object", "path": slot_path, "message": "I/O slot must be an object"}
                        )
                        continue
                    slot_id = slot.get("id")
                    selector = slot.get("selector")
                    if not isinstance(slot_id, str) or not slot_id or slot_id in slot_ids:
                        violations.append(
                            {"code": "contract.io_slot_id", "path": f"{slot_path}.id", "message": "I/O slot id must be unique non-empty text"}
                        )
                    else:
                        slot_ids.add(slot_id)
                    if not isinstance(selector, Mapping) or not selector or set(selector) - {
                        "type", "owner", "fresh_at_role"
                    }:
                        violations.append(
                            {
                                "code": "contract.io_slot_selector",
                                "path": f"{slot_path}.selector",
                                "message": "I/O slot selector must use only type, owner, and fresh_at_role",
                            }
                        )
                    cardinality = slot.get("cardinality", 1)
                    if isinstance(cardinality, bool) or not isinstance(cardinality, int) or cardinality < 1:
                        violations.append(
                            {"code": "contract.io_slot_cardinality", "path": f"{slot_path}.cardinality", "message": "I/O slot cardinality must be positive"}
                        )
                if not isinstance(steps, list) or not steps:
                    violations.append(
                        {"code": "contract.io_steps", "path": f"{path}.steps", "message": "I/O conformance requires an ordered step list"}
                    )
                    steps = []
                for step_index, step in enumerate(steps):
                    step_path = f"{path}.steps[{step_index}]"
                    if not isinstance(step, Mapping):
                        violations.append(
                            {"code": "contract.io_step_object", "path": step_path, "message": "I/O step must be an object"}
                        )
                        continue
                    if not isinstance(step.get("role"), str) or not step["role"]:
                        violations.append(
                            {"code": "contract.io_step_role", "path": f"{step_path}.role", "message": "I/O step role is required"}
                        )
                    if step.get("direction") not in {"send", "receive"}:
                        violations.append(
                            {"code": "contract.io_step_direction", "path": f"{step_path}.direction", "message": "I/O direction must be send or receive"}
                        )
                    if not isinstance(step.get("root_kind"), str) or not step["root_kind"]:
                        violations.append(
                            {"code": "contract.io_step_root", "path": f"{step_path}.root_kind", "message": "I/O step root_kind is required"}
                        )
                    referenced = step.get("contains_slots", [])
                    operators = step.get("contains_operators", [])
                    if not isinstance(referenced, list) or any(
                        not isinstance(item, str) or item not in slot_ids for item in referenced
                    ):
                        violations.append(
                            {"code": "contract.io_step_slots", "path": f"{step_path}.contains_slots", "message": "I/O step must reference declared semantic slots"}
                        )
                    if not isinstance(operators, list) or any(
                        not isinstance(item, str) or not item for item in operators
                    ):
                        violations.append(
                            {"code": "contract.io_step_operators", "path": f"{step_path}.contains_operators", "message": "I/O operators must be non-empty strings"}
                        )
                if not isinstance(row.get("exact", True), bool):
                    violations.append(
                        {"code": "contract.io_exact", "path": f"{path}.exact", "message": "I/O exact must be boolean"}
                    )
            if row.get("kind") == "semantic_slot":
                selector = row.get("selector")
                if not isinstance(selector, Mapping) or set(selector) - {
                    "type", "owner", "fresh_at_role"
                }:
                    violations.append(
                        {
                            "code": "contract.semantic_slot_selector",
                            "path": f"{path}.selector",
                            "message": "semantic slot selector must use only type, owner, and fresh_at_role",
                        }
                    )
                cardinality = row.get("cardinality", 1)
                if (
                    isinstance(cardinality, bool)
                    or not isinstance(cardinality, int)
                    or cardinality < 1
                ):
                    violations.append(
                        {
                            "code": "contract.semantic_slot_cardinality",
                            "path": f"{path}.cardinality",
                            "message": "semantic slot cardinality must be a positive integer",
                        }
                    )
                for field in (
                    "transition_bindings",
                    "action_bindings",
                    "property_bindings",
                ):
                    bindings = row.get(field, [])
                    if not isinstance(bindings, list) or any(
                        not isinstance(binding, Mapping) for binding in bindings
                    ):
                        violations.append(
                            {
                                "code": "contract.semantic_slot_bindings",
                                "path": f"{path}.{field}",
                                "message": f"{field} must be a list of objects",
                            }
                        )

    return {
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "passed": not violations,
        "violations": violations,
        "contract": contract,
        "contract_sha256": contract_sha256(contract),
    }
