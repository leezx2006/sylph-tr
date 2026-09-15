"""Executable mirrors of the eight Lean-proved static error certificates."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from .direct_tamarin_state import DirectTamarinState
from .direct_tamarin_types import (
    FactKind,
    FactOccurrence,
    RulePosition,
    TamSort,
    VariableTerm,
)


class StableCertificateKind(str, Enum):
    ARITY_CONFLICT = "arity_conflict"
    PERSISTENCE_CONFLICT = "persistence_conflict"
    ARGUMENT_ARITY_MISMATCH = "argument_arity_mismatch"
    ILLEGAL_SPECIAL_POSITION = "illegal_special_position"
    ILLEGAL_ACTION_SHAPE = "illegal_action_shape"
    ILLEGAL_SPECIAL_SHAPE = "illegal_special_shape"
    UNBOUND_VARIABLE = "unbound_variable"
    MISSING_FRESH_ORIGIN = "missing_fresh_origin"
    UNCONSTRUCTIBLE_VARIABLE = "unconstructible_variable"


@dataclass(frozen=True, slots=True)
class StaticDiagnostic:
    code: str
    message: str
    rule_id: int | None = None
    occurrence_index: int | None = None
    binder_id: int | None = None
    stable: bool = False

    def to_data(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "rule_id": self.rule_id,
            "occurrence_index": self.occurrence_index,
            "binder_id": self.binder_id,
            "stable": self.stable,
        }


@dataclass(frozen=True, slots=True)
class StableCertificate:
    kind: StableCertificateKind
    left_index: int | None = None
    right_index: int | None = None
    occurrence_index: int | None = None
    binder_id: int | None = None

    def to_data(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "left_index": self.left_index,
            "right_index": self.right_index,
            "occurrence_index": self.occurrence_index,
            "binder_id": self.binder_id,
        }


def legal_position(kind: FactKind, position: RulePosition) -> bool:
    if kind is FactKind.ORDINARY:
        return True
    if kind in {FactKind.FRESH, FactKind.INPUT}:
        return position is RulePosition.PREMISE
    if kind is FactKind.OUTPUT:
        return position is RulePosition.CONCLUSION
    return False


def special_fact_shape(occurrence: FactOccurrence) -> bool:
    signature = occurrence.signature
    if signature.kind is FactKind.ORDINARY:
        return True
    if signature.arity != 1 or signature.persistent:
        return False
    if signature.kind is FactKind.FRESH:
        return (
            len(occurrence.arguments) == 1
            and isinstance(occurrence.arguments[0], VariableTerm)
            and occurrence.arguments[0].sort is TamSort.FRESH
        )
    return signature.kind in {FactKind.INPUT, FactKind.OUTPUT}


def has_fresh_origin(
    facts: tuple[FactOccurrence, ...], rule_id: int, binder_id: int
) -> bool:
    return any(
        occurrence.rule_id == rule_id
        and occurrence.position is RulePosition.PREMISE
        and occurrence.signature.kind is FactKind.FRESH
        and (binder_id, TamSort.FRESH) in occurrence.sorted_variables()
        for occurrence in facts
    )


def premise_provides_binder(
    facts: tuple[FactOccurrence, ...], rule_id: int, binder_id: int
) -> bool:
    return any(
        occurrence.rule_id == rule_id
        and occurrence.position is RulePosition.PREMISE
        and any(pair[0] == binder_id for pair in occurrence.sorted_variables())
        for occurrence in facts
    )


def static_diagnostics(state: DirectTamarinState) -> tuple[StaticDiagnostic, ...]:
    facts = state.committed_facts
    binders = state.committed_binders
    sealed = state.sealed_rule_ids
    diagnostics: list[StaticDiagnostic] = []
    for left_index, left in enumerate(facts):
        for right_index in range(left_index + 1, len(facts)):
            right = facts[right_index]
            if left.signature.name != right.signature.name:
                continue
            if left.signature.arity != right.signature.arity:
                diagnostics.append(StaticDiagnostic(
                    "direct.fact.arity_conflict",
                    "equal fact names have different arities",
                    left.rule_id,
                    left_index,
                    stable=True,
                ))
            if left.signature.persistent != right.signature.persistent:
                diagnostics.append(StaticDiagnostic(
                    "direct.fact.persistence_conflict",
                    "equal fact names disagree on persistence",
                    left.rule_id,
                    left_index,
                    stable=True,
                ))
    for index, occurrence in enumerate(facts):
        if len(occurrence.arguments) != occurrence.signature.arity:
            diagnostics.append(StaticDiagnostic(
                "direct.fact.argument_arity",
                "fact occurrence argument length differs from its signature",
                occurrence.rule_id,
                index,
                stable=True,
            ))
        if not legal_position(occurrence.signature.kind, occurrence.position):
            diagnostics.append(StaticDiagnostic(
                "direct.fact.illegal_position",
                "special fact occurs at an illegal rule position",
                occurrence.rule_id,
                index,
                stable=True,
            ))
        if occurrence.position is RulePosition.ACTION and (
            occurrence.signature.kind is not FactKind.ORDINARY
            or occurrence.signature.persistent
        ):
            diagnostics.append(StaticDiagnostic(
                "direct.action.illegal_shape",
                "action facts must be ordinary and non-persistent",
                occurrence.rule_id,
                index,
                stable=True,
            ))
        if not special_fact_shape(occurrence):
            diagnostics.append(StaticDiagnostic(
                "direct.fact.illegal_special_shape",
                "Fr/In/Out facts must have their fixed Tamarin shape",
                occurrence.rule_id,
                index,
                stable=True,
            ))
        for binder_id, sort in occurrence.sorted_variables():
            if (occurrence.rule_id, binder_id) not in binders:
                diagnostics.append(StaticDiagnostic(
                    "direct.variable.unbound",
                    "sealed rule uses a variable without a local binder",
                    occurrence.rule_id,
                    index,
                    binder_id,
                    occurrence.rule_id in sealed,
                ))
            if sort is TamSort.FRESH and not has_fresh_origin(
                facts, occurrence.rule_id, binder_id
            ):
                diagnostics.append(StaticDiagnostic(
                    "direct.variable.missing_fresh_origin",
                    "fresh-sort variable has no same-rule Fr premise",
                    occurrence.rule_id,
                    index,
                    binder_id,
                    occurrence.rule_id in sealed,
                ))
            if occurrence.position in {RulePosition.ACTION, RulePosition.CONCLUSION} and not premise_provides_binder(
                facts, occurrence.rule_id, binder_id
            ):
                diagnostics.append(StaticDiagnostic(
                    "direct.variable.unconstructible",
                    "action/conclusion variable is not provided by a same-rule premise",
                    occurrence.rule_id,
                    index,
                    binder_id,
                    occurrence.rule_id in sealed,
                ))
    return tuple(diagnostics)


def static_good(state: DirectTamarinState) -> bool:
    return not static_diagnostics(state)


def find_stable_certificates(
    state: DirectTamarinState,
) -> tuple[StableCertificate, ...]:
    facts = state.committed_facts
    certificates: list[StableCertificate] = []
    for left_index, left in enumerate(facts):
        for right_index in range(left_index + 1, len(facts)):
            right = facts[right_index]
            if left.signature.name == right.signature.name:
                if left.signature.arity != right.signature.arity:
                    certificates.append(StableCertificate(
                        StableCertificateKind.ARITY_CONFLICT,
                        left_index=left_index,
                        right_index=right_index,
                    ))
                if left.signature.persistent != right.signature.persistent:
                    certificates.append(StableCertificate(
                        StableCertificateKind.PERSISTENCE_CONFLICT,
                        left_index=left_index,
                        right_index=right_index,
                    ))
    for index, occurrence in enumerate(facts):
        if len(occurrence.arguments) != occurrence.signature.arity:
            certificates.append(StableCertificate(
                StableCertificateKind.ARGUMENT_ARITY_MISMATCH,
                occurrence_index=index,
            ))
        if not legal_position(occurrence.signature.kind, occurrence.position):
            certificates.append(StableCertificate(
                StableCertificateKind.ILLEGAL_SPECIAL_POSITION,
                occurrence_index=index,
            ))
        if occurrence.position is RulePosition.ACTION and (
            occurrence.signature.kind is not FactKind.ORDINARY
            or occurrence.signature.persistent
        ):
            certificates.append(StableCertificate(
                StableCertificateKind.ILLEGAL_ACTION_SHAPE,
                occurrence_index=index,
            ))
        if not special_fact_shape(occurrence):
            certificates.append(StableCertificate(
                StableCertificateKind.ILLEGAL_SPECIAL_SHAPE,
                occurrence_index=index,
            ))
        for binder_id, sort in occurrence.sorted_variables():
            if occurrence.rule_id not in state.sealed_rule_ids:
                continue
            if (occurrence.rule_id, binder_id) not in state.committed_binders:
                certificates.append(StableCertificate(
                    StableCertificateKind.UNBOUND_VARIABLE,
                    occurrence_index=index,
                    binder_id=binder_id,
                ))
            if sort is TamSort.FRESH and not has_fresh_origin(
                facts, occurrence.rule_id, binder_id
            ):
                certificates.append(StableCertificate(
                    StableCertificateKind.MISSING_FRESH_ORIGIN,
                    occurrence_index=index,
                    binder_id=binder_id,
                ))
            if occurrence.position in {RulePosition.ACTION, RulePosition.CONCLUSION} and not premise_provides_binder(
                facts, occurrence.rule_id, binder_id
            ):
                certificates.append(StableCertificate(
                    StableCertificateKind.UNCONSTRUCTIBLE_VARIABLE,
                    occurrence_index=index,
                    binder_id=binder_id,
                ))
    unique: list[StableCertificate] = []
    for certificate in certificates:
        if certificate not in unique and verify_stable_certificate(state, certificate):
            unique.append(certificate)
    return tuple(unique)


def verify_stable_certificate(
    state: DirectTamarinState, certificate: StableCertificate
) -> bool:
    facts = state.committed_facts

    def occurrence(index: int | None) -> FactOccurrence | None:
        if index is None or index < 0 or index >= len(facts):
            return None
        return facts[index]

    if certificate.kind in {
        StableCertificateKind.ARITY_CONFLICT,
        StableCertificateKind.PERSISTENCE_CONFLICT,
    }:
        left = occurrence(certificate.left_index)
        right = occurrence(certificate.right_index)
        if left is None or right is None or left.signature.name != right.signature.name:
            return False
        if certificate.kind is StableCertificateKind.ARITY_CONFLICT:
            return left.signature.arity != right.signature.arity
        return left.signature.persistent != right.signature.persistent

    item = occurrence(certificate.occurrence_index)
    if item is None:
        return False
    if certificate.kind is StableCertificateKind.ARGUMENT_ARITY_MISMATCH:
        return len(item.arguments) != item.signature.arity
    if certificate.kind is StableCertificateKind.ILLEGAL_SPECIAL_POSITION:
        return not legal_position(item.signature.kind, item.position)
    if certificate.kind is StableCertificateKind.ILLEGAL_ACTION_SHAPE:
        return item.position is RulePosition.ACTION and (
            item.signature.kind is not FactKind.ORDINARY
            or item.signature.persistent
        )
    if certificate.kind is StableCertificateKind.ILLEGAL_SPECIAL_SHAPE:
        return not special_fact_shape(item)
    binder_id = certificate.binder_id
    if binder_id is None or item.rule_id not in state.sealed_rule_ids:
        return False
    if certificate.kind is StableCertificateKind.UNBOUND_VARIABLE:
        return (
            any(pair[0] == binder_id for pair in item.sorted_variables())
            and (item.rule_id, binder_id) not in state.committed_binders
        )
    if certificate.kind is StableCertificateKind.MISSING_FRESH_ORIGIN:
        return (
            (binder_id, TamSort.FRESH) in item.sorted_variables()
            and not has_fresh_origin(facts, item.rule_id, binder_id)
        )
    if certificate.kind is StableCertificateKind.UNCONSTRUCTIBLE_VARIABLE:
        return (
            item.position in {RulePosition.ACTION, RulePosition.CONCLUSION}
            and any(pair[0] == binder_id for pair in item.sorted_variables())
            and not premise_provides_binder(facts, item.rule_id, binder_id)
        )
    return False


__all__ = [
    "StableCertificate",
    "StableCertificateKind",
    "StaticDiagnostic",
    "find_stable_certificates",
    "has_fresh_origin",
    "legal_position",
    "premise_provides_binder",
    "special_fact_shape",
    "static_diagnostics",
    "static_good",
    "verify_stable_certificate",
]
