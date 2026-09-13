"""Proof-aligned online actions for the direct-Tamarin state."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Mapping

from .direct_tamarin_state import DirectTamarinState, validate_state_integrity
from .direct_tamarin_types import (
    ActionRequirement,
    BinderDecl,
    DirectTamarinError,
    FactKind,
    FactOccurrence,
    FactSignature,
    FunctionSignature,
    RuleFragment,
    RulePosition,
    TamSort,
    VariableTerm,
    require_exact_keys,
    require_identifier,
    require_nat,
    term_from_data,
    term_sorted_variables,
)
from .stable_certificates import (
    StableCertificate,
    StaticDiagnostic,
    find_stable_certificates,
    legal_position,
    static_diagnostics,
    static_good,
)
from sylph_tr.compiler.producer_consumer_graph import linear_premises_produced


DIRECT_ACTION_SCHEMA = "sylph-tr.direct-tamarin-action/1.0"


class DecisionStatus(str, Enum):
    ACCEPT = "accept"
    PROPOSAL_REJECTED = "proposal_rejected"
    BRANCH_REJECTED = "branch_rejected"
    FINISH_READY = "finish_ready"


@dataclass(frozen=True, slots=True)
class DirectDecision:
    status: DecisionStatus
    state: DirectTamarinState
    diagnostics: tuple[StaticDiagnostic, ...] = ()
    certificates: tuple[StableCertificate, ...] = ()
    reason: str = ""

    def to_data(self) -> dict[str, Any]:
        return {
            "schema_version": "sylph-tr.direct-decision/1.0",
            "status": self.status.value,
            "state": self.state.to_data(),
            "diagnostics": [row.to_data() for row in self.diagnostics],
            "certificates": [row.to_data() for row in self.certificates],
            "reason": self.reason,
        }


def contract_covered(state: DirectTamarinState) -> bool:
    actions = {
        (occurrence.signature.fact_id, occurrence.signature.arity)
        for occurrence in state.committed_facts
        if occurrence.position is RulePosition.ACTION
        and occurrence.signature.kind is FactKind.ORDINARY
    }
    return all((row.fact_id, row.arity) in actions for row in state.required_actions)


def ready_to_finish(state: DirectTamarinState) -> bool:
    return (
        not state.completed
        and state.draft_rule is None
        and state.holes == 0
        and not state.open_obligations
        and static_good(state)
        and contract_covered(state)
        and linear_premises_produced(state)
    )


def draft_diagnostics(state: DirectTamarinState) -> tuple[StaticDiagnostic, ...]:
    if state.draft_rule is None:
        return ()
    candidate = replace(
        state,
        sealed_rules=state.sealed_rules + (state.draft_rule,),
        draft_rule=None,
        holes=0,
    )
    return tuple(replace(row, stable=False) for row in static_diagnostics(candidate))


def _proposal_rejected(
    state: DirectTamarinState, reason: str, diagnostics: tuple[StaticDiagnostic, ...] = ()
) -> DirectDecision:
    return DirectDecision(DecisionStatus.PROPOSAL_REJECTED, state, diagnostics, reason=reason)


def _action_parts(action: Any) -> tuple[str, Mapping[str, Any]]:
    if not isinstance(action, Mapping):
        raise DirectTamarinError("action must be an object")
    require_exact_keys(action, {"schema_version", "kind", "parameters"}, path="action")
    if action["schema_version"] != DIRECT_ACTION_SCHEMA:
        raise DirectTamarinError("action.schema_version is unsupported")
    kind = action["kind"]
    parameters = action["parameters"]
    if not isinstance(kind, str) or not isinstance(parameters, Mapping):
        raise DirectTamarinError("action.kind and action.parameters have invalid types")
    return kind, parameters


def _resolve_occurrence(
    state: DirectTamarinState,
    parameters: Mapping[str, Any],
    position: RulePosition,
) -> FactOccurrence:
    if state.draft_rule is None:
        raise DirectTamarinError("no draft rule is open")
    require_exact_keys(parameters, {"fact_id", "arguments"}, path="action.parameters")
    fact_id = require_nat(parameters["fact_id"], path="action.parameters.fact_id")
    signature = state.fact_by_id(fact_id)
    if signature is None:
        raise DirectTamarinError("fact_id is not declared")
    arguments = parameters["arguments"]
    if not isinstance(arguments, list) or len(arguments) > 64:
        raise DirectTamarinError("action.parameters.arguments must be a list of at most 64 terms")
    terms = tuple(
        term_from_data(term, path=f"action.parameters.arguments[{index}]")
        for index, term in enumerate(arguments)
    )
    if len(terms) != signature.arity:
        raise DirectTamarinError("fact argument count does not match its declared arity")
    if not legal_position(signature.kind, position):
        raise DirectTamarinError("special fact is illegal at the requested rule position")
    if position is RulePosition.ACTION and (
        signature.kind is not FactKind.ORDINARY or signature.persistent
    ):
        raise DirectTamarinError("action facts must be ordinary and non-persistent")
    binders = {row.binder_id: row for row in state.draft_rule.binders}
    for term in terms:
        for binder_id, sort in term_sorted_variables(term):
            declared = binders.get(binder_id)
            if declared is not None and declared.sort is not sort:
                raise DirectTamarinError("term variable sort differs from its declared binder sort")
    return FactOccurrence(state.draft_rule.rule_id, position, signature, terms)


def apply_direct_action(state: DirectTamarinState, action: Any) -> DirectDecision:
    """Apply one structured action.

    Proposal rejection is candidate-local. Branch rejection is emitted only
    when an independently verified stable certificate already exists.
    """

    certificates = find_stable_certificates(state)
    if certificates:
        return DirectDecision(
            DecisionStatus.BRANCH_REJECTED,
            state,
            static_diagnostics(state),
            certificates,
            "the committed sealed state has a verified stable error",
        )
    if state.completed:
        return _proposal_rejected(state, "completed state is immutable")
    try:
        kind, parameters = _action_parts(action)
        if kind == "DeclareFunction":
            require_exact_keys(parameters, {"function_id", "name", "arity"}, path="action.parameters")
            signature = FunctionSignature(
                require_nat(parameters["function_id"], path="action.parameters.function_id"),
                require_identifier(parameters["name"], path="action.parameters.name"),
                require_nat(parameters["arity"], path="action.parameters.arity"),
            )
            if any(row.function_id == signature.function_id or row.name == signature.name for row in state.functions):
                raise DirectTamarinError("function ID and name must be new")
            next_state = state.advance(functions=state.functions + (signature,))
        elif kind == "DeclareFact":
            require_exact_keys(parameters, {"fact_id", "name", "arity", "persistent", "kind"}, path="action.parameters")
            try:
                fact_kind = FactKind(parameters["kind"])
            except (TypeError, ValueError) as exc:
                raise DirectTamarinError("action.parameters.kind is unsupported") from exc
            persistent = parameters["persistent"]
            if not isinstance(persistent, bool):
                raise DirectTamarinError("action.parameters.persistent must be boolean")
            signature = FactSignature(
                require_nat(parameters["fact_id"], path="action.parameters.fact_id"),
                require_identifier(parameters["name"], path="action.parameters.name"),
                require_nat(parameters["arity"], path="action.parameters.arity"),
                persistent,
                fact_kind,
            )
            special_names = {
                FactKind.FRESH: "Fr",
                FactKind.INPUT: "In",
                FactKind.OUTPUT: "Out",
            }
            if fact_kind is FactKind.ORDINARY and signature.name in special_names.values():
                raise DirectTamarinError("ordinary facts cannot use reserved Fr/In/Out names")
            if fact_kind is not FactKind.ORDINARY and (
                signature.name != special_names[fact_kind]
                or signature.arity != 1
                or signature.persistent
            ):
                raise DirectTamarinError(
                    "special facts require canonical Fr/In/Out name, arity 1, and linear persistence"
                )
            if any(row.fact_id == signature.fact_id or row.name == signature.name for row in state.fact_signatures):
                raise DirectTamarinError("fact ID and name must be new")
            next_state = state.advance(fact_signatures=state.fact_signatures + (signature,))
        elif kind == "RequireAction":
            require_exact_keys(parameters, {"fact_id", "arity"}, path="action.parameters")
            requirement = ActionRequirement(
                require_nat(parameters["fact_id"], path="action.parameters.fact_id"),
                require_nat(parameters["arity"], path="action.parameters.arity"),
            )
            signature = state.fact_by_id(requirement.fact_id)
            if signature is None or signature.arity != requirement.arity:
                raise DirectTamarinError("required action must match a declared fact signature")
            if signature.kind is not FactKind.ORDINARY or signature.persistent:
                raise DirectTamarinError("required actions must be ordinary and non-persistent")
            if requirement in state.required_actions:
                raise DirectTamarinError("required action is already registered")
            next_state = state.advance(required_actions=state.required_actions + (requirement,))
        elif kind == "OpenRule":
            require_exact_keys(parameters, {"rule_id", "name"}, path="action.parameters")
            if state.draft_rule is not None:
                raise DirectTamarinError("another draft rule is already open")
            draft = RuleFragment(
                require_nat(parameters["rule_id"], path="action.parameters.rule_id"),
                require_identifier(parameters["name"], path="action.parameters.name"),
            )
            if state.rule_by_id(draft.rule_id) is not None or any(row.name == draft.name for row in state.sealed_rules):
                raise DirectTamarinError("rule ID and name must be new")
            next_state = state.advance(draft_rule=draft, holes=1)
        elif kind == "DeclareBinder":
            if state.draft_rule is None:
                raise DirectTamarinError("no draft rule is open")
            require_exact_keys(parameters, {"binder_id", "name", "sort"}, path="action.parameters")
            try:
                sort = TamSort(parameters["sort"])
            except (TypeError, ValueError) as exc:
                raise DirectTamarinError("action.parameters.sort is unsupported") from exc
            if sort is TamSort.TIME:
                raise DirectTamarinError("time sort is formula-only and unsupported in direct rules")
            binder = BinderDecl(
                require_nat(parameters["binder_id"], path="action.parameters.binder_id"),
                require_identifier(parameters["name"], path="action.parameters.name"),
                sort,
            )
            if any(row.binder_id == binder.binder_id or row.name == binder.name for row in state.draft_rule.binders):
                raise DirectTamarinError("binder ID and name must be new within the rule")
            draft = replace(state.draft_rule, binders=state.draft_rule.binders + (binder,))
            next_state = state.advance(draft_rule=draft)
        elif kind in {"AddPremise", "AddAction", "AddConclusion"}:
            position = {
                "AddPremise": RulePosition.PREMISE,
                "AddAction": RulePosition.ACTION,
                "AddConclusion": RulePosition.CONCLUSION,
            }[kind]
            occurrence = _resolve_occurrence(state, parameters, position)
            assert state.draft_rule is not None
            draft = replace(state.draft_rule, facts=state.draft_rule.facts + (occurrence,))
            next_state = state.advance(draft_rule=draft)
        elif kind == "CloseObligation":
            require_exact_keys(parameters, {"obligation_id"}, path="action.parameters")
            obligation = parameters["obligation_id"]
            if not isinstance(obligation, str) or obligation not in state.open_obligations:
                raise DirectTamarinError("obligation_id is not open")
            next_state = state.advance(open_obligations=tuple(row for row in state.open_obligations if row != obligation))
        elif kind == "SealRule":
            require_exact_keys(parameters, set(), path="action.parameters")
            if state.draft_rule is None:
                raise DirectTamarinError("no draft rule is open")
            candidate = state.advance(
                sealed_rules=state.sealed_rules + (state.draft_rule,),
                draft_rule=None,
                holes=0,
            )
            diagnostics = static_diagnostics(candidate)
            if diagnostics:
                return _proposal_rejected(
                    state,
                    "SealRule failed the proved commitAllowedB boundary",
                    tuple(replace(row, stable=False) for row in diagnostics),
                )
            next_state = candidate
        elif kind == "Finish":
            require_exact_keys(parameters, set(), path="action.parameters")
            if not ready_to_finish(state):
                return _proposal_rejected(
                    state,
                    "Finish failed readyToFinishB or contractCoveredB",
                    draft_diagnostics(state),
                )
            next_state = state.advance(completed=True)
            validate_state_integrity(next_state)
            return DirectDecision(
                DecisionStatus.FINISH_READY,
                next_state,
                reason="proved Finish and contract preconditions hold",
            )
        else:
            raise DirectTamarinError(f"unsupported direct action kind: {kind}")
        validate_state_integrity(next_state)
        return DirectDecision(DecisionStatus.ACCEPT, next_state, draft_diagnostics(next_state))
    except DirectTamarinError as exc:
        return _proposal_rejected(state, str(exc), draft_diagnostics(state))


__all__ = [
    "DIRECT_ACTION_SCHEMA",
    "DecisionStatus",
    "DirectDecision",
    "apply_direct_action",
    "contract_covered",
    "draft_diagnostics",
    "ready_to_finish",
]
