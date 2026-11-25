"""Immutable state for direct, structured Tamarin generation."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any, Mapping

from .msr_types import (
    ActionRequirement,
    DirectTamarinError,
    FactOccurrence,
    FactSignature,
    FunctionSignature,
    RuleFragment,
    canonical_sha256,
    require_exact_keys,
    require_identifier,
    require_nat,
)


DIRECT_STATE_SCHEMA = "sylph-tr.direct-tamarin-state/1.0"


@dataclass(frozen=True, slots=True)
class DirectTamarinState:
    theory_name: str
    functions: tuple[FunctionSignature, ...] = ()
    fact_signatures: tuple[FactSignature, ...] = ()
    sealed_rules: tuple[RuleFragment, ...] = ()
    draft_rule: RuleFragment | None = None
    holes: int = 0
    open_obligations: tuple[str, ...] = ()
    required_actions: tuple[ActionRequirement, ...] = ()
    revision: int = 0
    parent_sha256: str | None = None
    completed: bool = False

    def __post_init__(self) -> None:
        require_identifier(self.theory_name, path="state.theory_name")
        require_nat(self.holes, path="state.holes")
        require_nat(self.revision, path="state.revision")
        if self.draft_rule is None and self.holes != 0:
            raise DirectTamarinError("state.holes must be zero without a draft rule")
        if self.draft_rule is not None and self.holes != 1:
            raise DirectTamarinError("state.holes must be one while a draft rule is open")
        if self.completed and self.draft_rule is not None:
            raise DirectTamarinError("a completed state cannot contain a draft rule")
        if len(set(self.open_obligations)) != len(self.open_obligations):
            raise DirectTamarinError("state.open_obligations must be unique")
        for obligation in self.open_obligations:
            if not isinstance(obligation, str) or not obligation:
                raise DirectTamarinError("state.open_obligations must contain non-empty strings")

    @property
    def committed_facts(self) -> tuple[FactOccurrence, ...]:
        return tuple(fact for rule in self.sealed_rules for fact in rule.facts)

    @property
    def committed_binders(self) -> frozenset[tuple[int, int]]:
        return frozenset(
            (rule.rule_id, binder.binder_id)
            for rule in self.sealed_rules
            for binder in rule.binders
        )

    @property
    def sealed_rule_ids(self) -> frozenset[int]:
        return frozenset(rule.rule_id for rule in self.sealed_rules)

    def function_by_id(self, function_id: int) -> FunctionSignature | None:
        return next((row for row in self.functions if row.function_id == function_id), None)

    def fact_by_id(self, fact_id: int) -> FactSignature | None:
        return next((row for row in self.fact_signatures if row.fact_id == fact_id), None)

    def rule_by_id(self, rule_id: int) -> RuleFragment | None:
        if self.draft_rule is not None and self.draft_rule.rule_id == rule_id:
            return self.draft_rule
        return next((row for row in self.sealed_rules if row.rule_id == rule_id), None)

    def to_data(self, *, include_hash: bool = True) -> dict[str, Any]:
        body: dict[str, Any] = {
            "schema_version": DIRECT_STATE_SCHEMA,
            "theory_name": self.theory_name,
            "functions": [row.to_data() for row in self.functions],
            "fact_signatures": [row.to_data() for row in self.fact_signatures],
            "sealed_rules": [row.to_data() for row in self.sealed_rules],
            "draft_rule": self.draft_rule.to_data() if self.draft_rule is not None else None,
            "holes": self.holes,
            "open_obligations": list(self.open_obligations),
            "required_actions": [row.to_data() for row in self.required_actions],
            "revision": self.revision,
            "parent_sha256": self.parent_sha256,
            "completed": self.completed,
        }
        if include_hash:
            body["state_sha256"] = canonical_sha256(body)
        return body

    @property
    def state_sha256(self) -> str:
        return canonical_sha256(self.to_data(include_hash=False))

    def advance(self, **changes: Any) -> "DirectTamarinState":
        if self.completed:
            raise DirectTamarinError("completed state is immutable")
        return replace(
            self,
            revision=self.revision + 1,
            parent_sha256=self.state_sha256,
            **changes,
        )

    @classmethod
    def from_data(cls, raw: Any, *, verify_hash: bool = True) -> "DirectTamarinState":
        if not isinstance(raw, Mapping):
            raise DirectTamarinError("state must be an object")
        keys = {
            "schema_version",
            "theory_name",
            "functions",
            "fact_signatures",
            "sealed_rules",
            "draft_rule",
            "holes",
            "open_obligations",
            "required_actions",
            "revision",
            "parent_sha256",
            "completed",
        }
        if "state_sha256" in raw:
            keys.add("state_sha256")
        require_exact_keys(raw, keys, path="state")
        if raw["schema_version"] != DIRECT_STATE_SCHEMA:
            raise DirectTamarinError("state.schema_version is unsupported")
        list_fields = ("functions", "fact_signatures", "sealed_rules", "open_obligations", "required_actions")
        if any(not isinstance(raw[field], list) for field in list_fields):
            raise DirectTamarinError("state collection fields must be lists")
        parent = raw["parent_sha256"]
        if parent is not None and (
            not isinstance(parent, str)
            or len(parent) != 64
            or any(ch not in "0123456789abcdef" for ch in parent)
        ):
            raise DirectTamarinError("state.parent_sha256 must be null or lowercase SHA-256")
        completed = raw["completed"]
        if not isinstance(completed, bool):
            raise DirectTamarinError("state.completed must be boolean")
        draft = raw["draft_rule"]
        state = cls(
            theory_name=require_identifier(raw["theory_name"], path="state.theory_name"),
            functions=tuple(FunctionSignature.from_data(item, path=f"state.functions[{index}]") for index, item in enumerate(raw["functions"])),
            fact_signatures=tuple(FactSignature.from_data(item, path=f"state.fact_signatures[{index}]") for index, item in enumerate(raw["fact_signatures"])),
            sealed_rules=tuple(RuleFragment.from_data(item, path=f"state.sealed_rules[{index}]") for index, item in enumerate(raw["sealed_rules"])),
            draft_rule=None if draft is None else RuleFragment.from_data(draft, path="state.draft_rule"),
            holes=require_nat(raw["holes"], path="state.holes"),
            open_obligations=tuple(raw["open_obligations"]),
            required_actions=tuple(ActionRequirement.from_data(item, path=f"state.required_actions[{index}]") for index, item in enumerate(raw["required_actions"])),
            revision=require_nat(raw["revision"], path="state.revision"),
            parent_sha256=parent,
            completed=completed,
        )
        if verify_hash and "state_sha256" in raw and raw["state_sha256"] != state.state_sha256:
            raise DirectTamarinError("state.state_sha256 does not match canonical state")
        validate_state_integrity(state)
        return state


def new_direct_tamarin_state(
    theory_name: str,
    *,
    obligations: tuple[str, ...] = (),
    required_actions: tuple[ActionRequirement, ...] = (),
) -> DirectTamarinState:
    return DirectTamarinState(
        theory_name=require_identifier(theory_name, path="theory_name"),
        open_obligations=tuple(sorted(obligations)),
        required_actions=required_actions,
    )


def validate_state_integrity(state: DirectTamarinState) -> None:
    function_ids = [row.function_id for row in state.functions]
    function_names = [row.name for row in state.functions]
    fact_ids = [row.fact_id for row in state.fact_signatures]
    fact_names = [row.name for row in state.fact_signatures]
    rule_ids = [row.rule_id for row in state.sealed_rules]
    rule_names = [row.name for row in state.sealed_rules]
    if state.draft_rule is not None:
        rule_ids.append(state.draft_rule.rule_id)
        rule_names.append(state.draft_rule.name)
    for label, values in (
        ("function IDs", function_ids),
        ("function names", function_names),
        ("fact IDs", fact_ids),
        ("fact names", fact_names),
        ("rule IDs", rule_ids),
        ("rule names", rule_names),
    ):
        if len(values) != len(set(values)):
            raise DirectTamarinError(f"state contains duplicate {label}")
    declared_functions = {row.function_id: row for row in state.functions}
    declared_facts = {row.fact_id: row for row in state.fact_signatures}
    for rule in (*state.sealed_rules, *((state.draft_rule,) if state.draft_rule else ())):
        binder_ids = [row.binder_id for row in rule.binders]
        binder_names = [row.name for row in rule.binders]
        if len(binder_ids) != len(set(binder_ids)) or len(binder_names) != len(set(binder_names)):
            raise DirectTamarinError(f"rule {rule.name} contains duplicate binders")
        for occurrence in rule.facts:
            if occurrence.rule_id != rule.rule_id:
                raise DirectTamarinError(f"rule {rule.name} contains a foreign fact occurrence")
            declared = declared_facts.get(occurrence.signature.fact_id)
            if declared is None or declared != occurrence.signature:
                raise DirectTamarinError(f"rule {rule.name} references an undeclared or drifted fact signature")
            for term in occurrence.arguments:
                _validate_term_functions(term, declared_functions)
    for requirement in state.required_actions:
        declared = declared_facts.get(requirement.fact_id)
        if declared is None or declared.arity != requirement.arity:
            raise DirectTamarinError("required action references an undeclared or mismatched fact signature")


def _validate_term_functions(term: Any, functions: Mapping[int, FunctionSignature]) -> None:
    from .msr_types import App1Term, App2Term, PairTerm, TamSort, VariableTerm

    if isinstance(term, VariableTerm) and term.sort is TamSort.TIME:
        raise DirectTamarinError("time sort is formula-only and unsupported in direct rules")
    if isinstance(term, PairTerm):
        _validate_term_functions(term.left, functions)
        _validate_term_functions(term.right, functions)
    elif isinstance(term, App1Term):
        signature = functions.get(term.function_id)
        if signature is None or signature.arity != 1:
            raise DirectTamarinError("term references an undeclared unary function")
        _validate_term_functions(term.argument, functions)
    elif isinstance(term, App2Term):
        signature = functions.get(term.function_id)
        if signature is None or signature.arity != 2:
            raise DirectTamarinError("term references an undeclared binary function")
        _validate_term_functions(term.left, functions)
        _validate_term_functions(term.right, functions)


__all__ = [
    "DIRECT_STATE_SCHEMA",
    "DirectTamarinState",
    "new_direct_tamarin_state",
    "validate_state_integrity",
]


from .msr_types import FactKind, RulePosition

def contract_covered(state: DirectTamarinState) -> bool:
    actions = {
        (occurrence.signature.fact_id, occurrence.signature.arity)
        for occurrence in state.committed_facts
        if occurrence.position is RulePosition.ACTION
        and occurrence.signature.kind is FactKind.ORDINARY
    }
    return all((row.fact_id, row.arity) in actions for row in state.required_actions)
