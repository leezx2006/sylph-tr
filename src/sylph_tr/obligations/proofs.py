"""Executable finite audits of the closure algebra.

These functions are not substitutes for the symbolic proofs in
``docs/obligation-hypergraph.md``.  They exhaustively check every subset for a
bounded graph and therefore provide a strong regression oracle for the code.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from typing import Any, Iterable, Iterator

from .core import HypergraphValidationError, ObligationHypergraph


def _powerset(items: tuple[str, ...]) -> Iterator[frozenset[str]]:
    for size in range(len(items) + 1):
        for selected in combinations(items, size):
            yield frozenset(selected)


@dataclass(frozen=True, slots=True)
class ClosureLawAudit:
    node_count: int
    subset_count: int
    comparable_pair_count: int
    extensive: bool
    monotone: bool
    idempotent: bool
    termination_bound: bool
    counterexamples: tuple[dict[str, Any], ...]

    @property
    def passed(self) -> bool:
        return (
            self.extensive
            and self.monotone
            and self.idempotent
            and self.termination_bound
            and not self.counterexamples
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_count": self.node_count,
            "subset_count": self.subset_count,
            "comparable_pair_count": self.comparable_pair_count,
            "extensive": self.extensive,
            "monotone": self.monotone,
            "idempotent": self.idempotent,
            "termination_bound": self.termination_bound,
            "passed": self.passed,
            "counterexamples": list(self.counterexamples),
        }


def audit_closure_laws(
    graph: ObligationHypergraph,
    *,
    max_nodes: int = 10,
) -> ClosureLawAudit:
    """Exhaustively verify the three closure laws and the finite bound."""

    nodes = tuple(sorted(graph.node_ids))
    if len(nodes) > max_nodes:
        raise HypergraphValidationError(
            f"exhaustive audit limited to {max_nodes} nodes; graph has {len(nodes)}"
        )
    subsets = tuple(_powerset(nodes))
    closures = {
        subset: (
            frozenset()
            if not subset
            else frozenset(graph.reverse_closure(subset).required)
        )
        for subset in subsets
    }
    extensive = True
    monotone = True
    idempotent = True
    termination_bound = True
    comparable_pairs = 0
    counterexamples: list[dict[str, Any]] = []

    for subset in subsets:
        closure = closures[subset]
        if not subset <= closure:
            extensive = False
            counterexamples.append(
                {"law": "extensive", "subset": sorted(subset)}
            )
        second = closure if not closure else frozenset(
            graph.reverse_closure(closure).required
        )
        if second != closure:
            idempotent = False
            counterexamples.append(
                {"law": "idempotent", "subset": sorted(subset)}
            )
        if subset:
            result = graph.reverse_closure(subset)
            if result.iterations > len(nodes) - len(subset):
                termination_bound = False
                counterexamples.append(
                    {
                        "law": "termination_bound",
                        "subset": sorted(subset),
                        "iterations": result.iterations,
                    }
                )

    for left in subsets:
        for right in subsets:
            if not left <= right:
                continue
            comparable_pairs += 1
            if not closures[left] <= closures[right]:
                monotone = False
                counterexamples.append(
                    {
                        "law": "monotone",
                        "left": sorted(left),
                        "right": sorted(right),
                    }
                )

    return ClosureLawAudit(
        node_count=len(nodes),
        subset_count=len(subsets),
        comparable_pair_count=comparable_pairs,
        extensive=extensive,
        monotone=monotone,
        idempotent=idempotent,
        termination_bound=termination_bound,
        counterexamples=tuple(counterexamples),
    )


def audit_least_closed_superset(
    graph: ObligationHypergraph,
    seeds: Iterable[str],
    *,
    max_nodes: int = 12,
) -> dict[str, Any]:
    """Exhaustively check that the algorithm returns the least closed superset."""

    nodes = tuple(sorted(graph.node_ids))
    if len(nodes) > max_nodes:
        raise HypergraphValidationError(
            f"least-superset audit limited to {max_nodes} nodes; graph has {len(nodes)}"
        )
    seed_set = frozenset(seeds)
    closure = frozenset(graph.reverse_closure(seed_set).required)
    closed_supersets = tuple(
        subset
        for subset in _powerset(nodes)
        if seed_set <= subset and graph.is_dependency_closed(subset)
    )
    counterexamples = tuple(
        sorted(subset) for subset in closed_supersets if not closure <= subset
    )
    return {
        "seeds": sorted(seed_set),
        "closure": sorted(closure),
        "closed_superset_count": len(closed_supersets),
        "closure_is_closed": graph.is_dependency_closed(closure),
        "least": not counterexamples,
        "counterexamples": list(counterexamples),
    }
