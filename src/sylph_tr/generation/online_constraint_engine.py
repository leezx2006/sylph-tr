"""Dynamic next-action constraints for direct Tamarin construction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .direct_tamarin_actions import (
    DecisionStatus,
    DirectDecision,
    apply_direct_action,
    contract_covered,
    draft_diagnostics,
    ready_to_finish,
)
from .direct_tamarin_state import DirectTamarinState
from .direct_tamarin_types import FactKind, RulePosition, canonical_sha256
from .stable_certificates import find_stable_certificates, legal_position, static_good
from sylph_tr.verification.lean_kernel_client import LeanKernelClient
from sylph_tr.verification.lean_kernel_client import LeanKernelError
from sylph_tr.compiler.producer_consumer_graph import analyze_producer_consumer
from sylph_tr.compiler.producer_consumer_graph import linear_premises_produced


@dataclass(frozen=True, slots=True)
class DynamicConstraints:
    state_sha256: str
    allowed_operations: tuple[str, ...]
    forbidden_operations: tuple[str, ...]
    allowed_fact_ids: dict[str, tuple[int, ...]]
    available_binders: tuple[dict[str, Any], ...]
    blocking_obligations: tuple[str, ...]
    provisional_diagnostics: tuple[dict[str, Any], ...]
    finish_ready: bool

    def to_data(self) -> dict[str, Any]:
        body = {
            "schema_version": "sylph-tr.dynamic-direct-constraints/1.0",
            "state_sha256": self.state_sha256,
            "allowed_operations": list(self.allowed_operations),
            "forbidden_operations": list(self.forbidden_operations),
            "allowed_fact_ids": {key: list(value) for key, value in sorted(self.allowed_fact_ids.items())},
            "available_binders": list(self.available_binders),
            "blocking_obligations": list(self.blocking_obligations),
            "provisional_diagnostics": list(self.provisional_diagnostics),
            "finish_ready": self.finish_ready,
        }
        return {**body, "constraints_sha256": canonical_sha256(body)}


def generate_dynamic_constraints(state: DirectTamarinState) -> DynamicConstraints:
    all_operations = (
        "DeclareFunction",
        "DeclareFact",
        "RequireAction",
        "OpenRule",
        "DeclareBinder",
        "AddPremise",
        "AddAction",
        "AddConclusion",
        "CloseObligation",
        "SealRule",
        "Finish",
    )
    certificates = find_stable_certificates(state)
    if state.completed or certificates:
        allowed: tuple[str, ...] = ()
    elif state.draft_rule is None:
        items = ["DeclareFunction", "DeclareFact", "RequireAction", "OpenRule"]
        if state.open_obligations:
            items.append("CloseObligation")
        if ready_to_finish(state):
            items.append("Finish")
        allowed = tuple(items)
    else:
        allowed = (
            "DeclareBinder",
            "AddPremise",
            "AddAction",
            "AddConclusion",
            "SealRule",
        )
    allowed_set = set(allowed)
    fact_ids: dict[str, tuple[int, ...]] = {}
    for operation, position in (
        ("AddPremise", RulePosition.PREMISE),
        ("AddAction", RulePosition.ACTION),
        ("AddConclusion", RulePosition.CONCLUSION),
    ):
        fact_ids[operation] = tuple(
            row.fact_id
            for row in state.fact_signatures
            if legal_position(row.kind, position)
            and not (
                position is RulePosition.ACTION
                and (row.kind is not FactKind.ORDINARY or row.persistent)
            )
        )
    binders = () if state.draft_rule is None else tuple(
        {"binder_id": row.binder_id, "name": row.name, "sort": row.sort.value}
        for row in state.draft_rule.binders
    )
    diagnostics = draft_diagnostics(state)
    missing_contract = () if contract_covered(state) else ("contract.required_actions",)
    resource_graph = analyze_producer_consumer(state)
    missing_producers = tuple(
        f"producer:fact:{fact_id}"
        for fact_id in resource_graph.missing_producer_fact_ids
    )
    blocking = tuple(sorted({
        *state.open_obligations,
        *missing_contract,
        *missing_producers,
        *(row.code for row in diagnostics),
        *(("stable-error",) if certificates else ()),
    }))
    return DynamicConstraints(
        state.state_sha256,
        allowed,
        tuple(operation for operation in all_operations if operation not in allowed_set),
        fact_ids,
        binders,
        blocking,
        tuple(row.to_data() for row in diagnostics),
        ready_to_finish(state),
    )


def check_with_constraints(
    state: DirectTamarinState, action: Any
) -> dict[str, Any]:
    decision: DirectDecision = apply_direct_action(state, action)
    constraints = generate_dynamic_constraints(decision.state)
    body = decision.to_data()
    body["constraints"] = constraints.to_data()
    body["branch_prunable"] = decision.status is DecisionStatus.BRANCH_REJECTED
    return body


def direct_action_schema(state: DirectTamarinState) -> dict[str, Any]:
    """Compile current dynamic constraints into a closed JSON Schema.

    Dependent semantic checks such as occurrence arity remain authoritative in
    ``apply_direct_action``; this schema narrows the model output surface.
    """

    constraints = generate_dynamic_constraints(state)
    term_ref = {"$ref": "#/$defs/term"}
    parameter_schemas: dict[str, dict[str, Any]] = {
        "DeclareFunction": {
            "function_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
            "arity": {"enum": [1, 2]},
        },
        "DeclareFact": {
            "fact_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
            "arity": {"type": "integer", "minimum": 0, "maximum": 64},
            "persistent": {"type": "boolean"},
            "kind": {"enum": ["ordinary", "fresh", "input", "output"]},
        },
        "RequireAction": {
            "fact_id": {"enum": [row.fact_id for row in state.fact_signatures]},
            "arity": {"type": "integer", "minimum": 0, "maximum": 64},
        },
        "OpenRule": {
            "rule_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
        },
        "DeclareBinder": {
            "binder_id": {"type": "integer", "minimum": 0},
            "name": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"},
            "sort": {"enum": ["message", "fresh", "public", "nat"]},
        },
        "CloseObligation": {
            "obligation_id": {"enum": list(state.open_obligations)},
        },
        "SealRule": {},
        "Finish": {},
    }
    for operation in ("AddPremise", "AddAction", "AddConclusion"):
        parameter_schemas[operation] = {
            "fact_id": {"enum": list(constraints.allowed_fact_ids[operation])},
            "arguments": {"type": "array", "items": term_ref, "maxItems": 64},
        }
    variants: list[dict[str, Any]] = []
    for operation in constraints.allowed_operations:
        properties = parameter_schemas[operation]
        variants.append({
            "type": "object",
            "additionalProperties": False,
            "required": ["schema_version", "kind", "parameters"],
            "properties": {
                "schema_version": {"const": "sylph-tr.direct-tamarin-action/1.0"},
                "kind": {"const": operation},
                "parameters": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": list(properties),
                    "properties": properties,
                },
            },
        })
    schema: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "urn:sylph-tr:direct-tamarin-action:dynamic",
        "oneOf": variants,
        "$defs": {
            "term": {
                "oneOf": [
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "binder_id", "sort"],
                        "properties": {
                            "kind": {"const": "variable"},
                            "binder_id": {"type": "integer", "minimum": 0},
                            "sort": {"enum": ["message", "fresh", "public", "nat", "time"]},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "constant_id"],
                        "properties": {
                            "kind": {"const": "public_constant"},
                            "constant_id": {"type": "integer", "minimum": 0},
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "left", "right"],
                        "properties": {"kind": {"const": "pair"}, "left": term_ref, "right": term_ref},
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "function_id", "argument"],
                        "properties": {
                            "kind": {"const": "app1"},
                            "function_id": {"type": "integer", "minimum": 0},
                            "argument": term_ref,
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["kind", "function_id", "left", "right"],
                        "properties": {
                            "kind": {"const": "app2"},
                            "function_id": {"type": "integer", "minimum": 0},
                            "left": term_ref,
                            "right": term_ref,
                        },
                    },
                ]
            }
        },
        "x-sylph-tr-state-sha256": state.state_sha256,
        "x-sylph-tr-constraints-sha256": constraints.to_data()["constraints_sha256"],
    }
    return {**schema, "x-sylph-tr-schema-sha256": canonical_sha256(schema)}


@dataclass(frozen=True, slots=True)
class ProofBackedConstraintEngine:
    """Fail-closed hard-boundary adapter backed by the Lean artifact."""

    kernel: LeanKernelClient

    def check(self, state: DirectTamarinState, action: Any) -> dict[str, Any]:
        decision = apply_direct_action(state, action)
        kind = action.get("kind") if isinstance(action, dict) else None
        if kind == "SealRule" and state.draft_rule is not None:
            lean_allowed = self.kernel.commit_allowed(state, state.draft_rule)
            python_allowed = decision.status is DecisionStatus.ACCEPT
            if lean_allowed != python_allowed:
                raise LeanKernelError(
                    "Python SealRule result diverged from Lean commitAllowedB"
                )
        if kind == "Finish":
            lean_ready = self.kernel.ready_to_finish(state)
            python_static_ready = (
                state.draft_rule is None
                and state.holes == 0
                and not state.open_obligations
                and static_good(state)
                and linear_premises_produced(state)
            )
            if lean_ready != python_static_ready:
                raise LeanKernelError(
                    "Python Finish result diverged from Lean readyToFinishB"
                )
            lean_contract = self.kernel.contract_covered(state)
            if lean_contract != contract_covered(state):
                raise LeanKernelError(
                    "Python contract coverage diverged from Lean contractCoveredB"
                )
            if decision.status is DecisionStatus.FINISH_READY and not (
                lean_ready and lean_contract
            ):
                raise LeanKernelError(
                    "Python accepted Finish without both Lean boundaries"
                )
        if decision.status is DecisionStatus.BRANCH_REJECTED:
            for certificate in decision.certificates:
                if not self.kernel.verify_certificate(state, certificate):
                    raise LeanKernelError(
                        "Python branch rejection lacks a Lean-verified certificate"
                    )
        constraints = generate_dynamic_constraints(decision.state)
        body = decision.to_data()
        body["constraints"] = constraints.to_data()
        body["branch_prunable"] = decision.status is DecisionStatus.BRANCH_REJECTED
        body["proof_boundary"] = {
            "lean_checked": kind in {"SealRule", "Finish"}
            or decision.status is DecisionStatus.BRANCH_REJECTED,
            "formal_theorems": {
                "SealRule": "commitAllowedB_iff / commitRuleChecked_preserves_invariant",
                "Finish": "readyToFinishB_iff / finishChecked_sound",
                "branch_rejected": "stable_error_certificate_sound / rejection_sound",
            },
        }
        return body


__all__ = [
    "DynamicConstraints",
    "ProofBackedConstraintEngine",
    "check_with_constraints",
    "direct_action_schema",
    "generate_dynamic_constraints",
]
