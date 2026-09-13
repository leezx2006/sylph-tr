"""Canonical renderer for the closed direct-Tamarin fragment.

Rendering is backend-owned and accepts only typed constructors. It is gated by
the same static/Finish predicates checked at the Lean boundary. Arbitrary
Tamarin formulas and source fragments are intentionally outside this module.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Any

from sylph_tr.generation.direct_tamarin_actions import contract_covered
from sylph_tr.generation.direct_tamarin_state import DirectTamarinState
from sylph_tr.generation.direct_tamarin_types import App1Term
from sylph_tr.generation.direct_tamarin_types import App2Term
from sylph_tr.generation.direct_tamarin_types import DirectTamarinError
from sylph_tr.generation.direct_tamarin_types import FactKind
from sylph_tr.generation.direct_tamarin_types import FactOccurrence
from sylph_tr.generation.direct_tamarin_types import PairTerm
from sylph_tr.generation.direct_tamarin_types import PublicConstantTerm
from sylph_tr.generation.direct_tamarin_types import RuleFragment
from sylph_tr.generation.direct_tamarin_types import RulePosition
from sylph_tr.generation.direct_tamarin_types import TamSort
from sylph_tr.generation.direct_tamarin_types import TamTerm
from sylph_tr.generation.direct_tamarin_types import VariableTerm
from sylph_tr.generation.direct_tamarin_types import term_sorted_variables
from sylph_tr.generation.stable_certificates import static_good


@dataclass(frozen=True, slots=True)
class RenderedTheory:
    source: str
    source_sha256: str
    state_sha256: str
    contract_sha256: str

    def to_data(self) -> dict[str, str]:
        return {
            "schema_version": "sylph-tr.rendered-direct-theory/1.0",
            "source": self.source,
            "source_sha256": self.source_sha256,
            "state_sha256": self.state_sha256,
            "contract_sha256": self.contract_sha256,
        }


def contract_sha256(state: DirectTamarinState) -> str:
    from sylph_tr.generation.direct_tamarin_types import canonical_sha256

    return canonical_sha256([row.to_data() for row in state.required_actions])


def _binder_name(rule: RuleFragment, binder_id: int, sort: TamSort) -> str:
    binder = next((row for row in rule.binders if row.binder_id == binder_id), None)
    if binder is None:
        raise DirectTamarinError("renderer encountered an unbound variable")
    if binder.sort is not sort:
        raise DirectTamarinError("renderer encountered binder sort drift")
    prefix = {
        TamSort.MESSAGE: "",
        TamSort.FRESH: "~",
        TamSort.PUBLIC: "$",
        TamSort.NAT: "%",
        TamSort.TIME: "#",
    }[sort]
    return prefix + binder.name


def _render_term(state: DirectTamarinState, rule: RuleFragment, term: TamTerm) -> str:
    if isinstance(term, VariableTerm):
        if term.sort is TamSort.TIME:
            raise DirectTamarinError("temporal variables are formula-only in Tamarin")
        return _binder_name(rule, term.binder_id, term.sort)
    if isinstance(term, PublicConstantTerm):
        return f"'c{term.constant_id}'"
    if isinstance(term, PairTerm):
        return f"<{_render_term(state, rule, term.left)}, {_render_term(state, rule, term.right)}>"
    if isinstance(term, App1Term):
        function = state.function_by_id(term.function_id)
        if function is None or function.arity != 1:
            raise DirectTamarinError("renderer encountered an undeclared unary function")
        return f"{function.name}({_render_term(state, rule, term.argument)})"
    if isinstance(term, App2Term):
        function = state.function_by_id(term.function_id)
        if function is None or function.arity != 2:
            raise DirectTamarinError("renderer encountered an undeclared binary function")
        return (
            f"{function.name}({_render_term(state, rule, term.left)}, "
            f"{_render_term(state, rule, term.right)})"
        )
    raise DirectTamarinError(f"renderer encountered unsupported term: {type(term)!r}")


def _fact_name(occurrence: FactOccurrence) -> str:
    return {
        FactKind.FRESH: "Fr",
        FactKind.INPUT: "In",
        FactKind.OUTPUT: "Out",
    }.get(occurrence.signature.kind, occurrence.signature.name)


def _render_fact(
    state: DirectTamarinState, rule: RuleFragment, occurrence: FactOccurrence
) -> str:
    arguments = ", ".join(_render_term(state, rule, term) for term in occurrence.arguments)
    prefix = "!" if occurrence.signature.persistent else ""
    return f"{prefix}{_fact_name(occurrence)}({arguments})"


def _render_rule(state: DirectTamarinState, rule: RuleFragment) -> str:
    premises = [row for row in rule.facts if row.position is RulePosition.PREMISE]
    actions = [row for row in rule.facts if row.position is RulePosition.ACTION]
    conclusions = [row for row in rule.facts if row.position is RulePosition.CONCLUSION]
    render = lambda rows: ", ".join(_render_fact(state, rule, row) for row in rows)
    return "\n".join(
        [
            f"rule {rule.name}:",
            f"  [ {render(premises)} ]",
            f"  --[ {render(actions)} ]->",
            f"  [ {render(conclusions)} ]",
        ]
    )


def render_canonical_spthy(
    state: DirectTamarinState,
    *,
    require_completed: bool = True,
) -> RenderedTheory:
    if require_completed and not state.completed:
        raise DirectTamarinError("canonical final rendering requires a completed state")
    if state.draft_rule is not None or state.holes != 0:
        raise DirectTamarinError("canonical rendering rejects open draft rules")
    if not static_good(state):
        raise DirectTamarinError("canonical rendering requires StaticGood")
    if require_completed and state.open_obligations:
        raise DirectTamarinError("canonical final rendering rejects open obligations")
    if require_completed and not contract_covered(state):
        raise DirectTamarinError("canonical final rendering requires contract coverage")
    lines = [f"theory {state.theory_name}", "begin", ""]
    uses_naturals = any(
        sort is TamSort.NAT
        for rule in state.sealed_rules
        for occurrence in rule.facts
        for term in occurrence.arguments
        for _, sort in term_sorted_variables(term)
    )
    if uses_naturals:
        lines.extend(["builtins: natural-numbers", ""])
    if state.functions:
        functions = ", ".join(f"{row.name}/{row.arity}" for row in state.functions)
        lines.extend([f"functions: {functions}", ""])
    for index, rule in enumerate(state.sealed_rules):
        if index:
            lines.append("")
        lines.extend(_render_rule(state, rule).splitlines())
    lines.extend(["", "end", ""])
    source = "\n".join(lines)
    return RenderedTheory(
        source,
        hashlib.sha256(source.encode("utf-8")).hexdigest(),
        state.state_sha256,
        contract_sha256(state),
    )


__all__ = [
    "RenderedTheory",
    "contract_sha256",
    "render_canonical_spthy",
]
