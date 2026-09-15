"""Finite conjunctive obligation hypergraphs and their two closure operators.

The module deliberately contains no LLM, LangGraph, HTTP, or Tamarin calls.
It is the deterministic mathematical kernel used by the backend.

Dependency semantics
====================

An edge ``(T, h)`` means that *every* obligation in the finite tail ``T`` is
required before ``h`` can be certified.  To keep this interpretation
unambiguous, the normal form implemented here permits at most one incoming
hyperedge per head.  A head with several conjunctive groups must first merge
them into one tail.

Two different monotone operators are used:

* reverse dependency closure expands a requested conclusion into everything
  required to justify it;
* forward certification closure derives composite conclusions from directly
  discharged leaf obligations.

Keeping these operators separate prevents the common error "required means
proved".
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable, Mapping, Sequence


IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")


class HypergraphValidationError(ValueError):
    """Raised when a graph is outside the conjunctive dependency normal form."""


class ObligationKind(str, Enum):
    CERTIFICATE = "certificate"
    SEMANTIC = "semantic"
    PROPERTY = "property"
    TOOL = "tool"
    LIVENESS = "liveness"
    RUNTIME = "runtime"
    PROVENANCE = "provenance"
    HEURISTIC = "heuristic"


def _validate_identifier(value: str, *, label: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_RE.fullmatch(value):
        raise HypergraphValidationError(
            f"{label} must match {IDENTIFIER_RE.pattern!r}: {value!r}"
        )
    return value


@dataclass(frozen=True, slots=True)
class Obligation:
    obligation_id: str
    kind: ObligationKind
    claim: str
    description: str = ""
    tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_identifier(self.obligation_id, label="obligation_id")
        if not isinstance(self.kind, ObligationKind):
            try:
                object.__setattr__(self, "kind", ObligationKind(self.kind))
            except (TypeError, ValueError) as exc:
                raise HypergraphValidationError(
                    f"unknown obligation kind: {self.kind!r}"
                ) from exc
        if not isinstance(self.claim, str) or not self.claim.strip():
            raise HypergraphValidationError(
                f"{self.obligation_id}: claim must be a non-empty string"
            )
        if not isinstance(self.description, str):
            raise HypergraphValidationError(
                f"{self.obligation_id}: description must be a string"
            )
        normalized_tags = tuple(sorted(dict.fromkeys(self.tags)))
        if any(not isinstance(tag, str) or not tag for tag in normalized_tags):
            raise HypergraphValidationError(
                f"{self.obligation_id}: tags must be non-empty strings"
            )
        object.__setattr__(self, "tags", normalized_tags)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.obligation_id,
            "kind": self.kind.value,
            "claim": self.claim,
            "description": self.description,
            "tags": list(self.tags),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "Obligation":
        tags = raw.get("tags", [])
        if not isinstance(tags, list) or any(not isinstance(x, str) for x in tags):
            raise HypergraphValidationError("obligation tags must be a string list")
        return cls(
            obligation_id=raw.get("id"),
            kind=raw.get("kind"),
            claim=raw.get("claim"),
            description=raw.get("description", ""),
            tags=tuple(tags),
        )


@dataclass(frozen=True, slots=True)
class Hyperedge:
    edge_id: str
    tail: frozenset[str]
    head: str

    def __post_init__(self) -> None:
        _validate_identifier(self.edge_id, label="edge_id")
        _validate_identifier(self.head, label="edge head")
        normalized_tail = frozenset(self.tail)
        if not normalized_tail:
            raise HypergraphValidationError(f"{self.edge_id}: tail must not be empty")
        for item in normalized_tail:
            _validate_identifier(item, label=f"{self.edge_id} tail node")
        object.__setattr__(self, "tail", normalized_tail)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.edge_id,
            "tail": sorted(self.tail),
            "head": self.head,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "Hyperedge":
        tail = raw.get("tail")
        if not isinstance(tail, list) or any(not isinstance(x, str) for x in tail):
            raise HypergraphValidationError("hyperedge tail must be a string list")
        return cls(
            edge_id=raw.get("id"),
            tail=frozenset(tail),
            head=raw.get("head"),
        )


@dataclass(frozen=True, slots=True)
class ClosureResult:
    seeds: tuple[str, ...]
    required: tuple[str, ...]
    rounds: tuple[tuple[str, ...], ...]

    @property
    def iterations(self) -> int:
        """Number of strict expansion rounds (the seed round is not counted)."""

        return max(0, len(self.rounds) - 1)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seeds": list(self.seeds),
            "required": list(self.required),
            "rounds": [list(round_) for round_ in self.rounds],
            "iterations": self.iterations,
        }


@dataclass(frozen=True, slots=True)
class CertificationStep:
    head: str
    tail: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"head": self.head, "tail": list(self.tail)}


@dataclass(frozen=True, slots=True)
class CertificationResult:
    required: tuple[str, ...]
    directly_discharged: tuple[str, ...]
    certified: tuple[str, ...]
    unresolved: tuple[str, ...]
    steps: tuple[CertificationStep, ...]
    accepted: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "required": list(self.required),
            "directly_discharged": list(self.directly_discharged),
            "certified": list(self.certified),
            "unresolved": list(self.unresolved),
            "steps": [step.to_dict() for step in self.steps],
            "accepted": self.accepted,
        }


@dataclass(frozen=True, slots=True)
class ObligationHypergraph:
    nodes: tuple[Obligation, ...]
    edges: tuple[Hyperedge, ...]
    schema_version: str = "1.0"

    def __post_init__(self) -> None:
        if self.schema_version != "1.0":
            raise HypergraphValidationError(
                f"unsupported graph schema_version: {self.schema_version!r}"
            )
        node_ids = [node.obligation_id for node in self.nodes]
        duplicate_nodes = sorted(
            node_id for node_id in set(node_ids) if node_ids.count(node_id) > 1
        )
        if duplicate_nodes:
            raise HypergraphValidationError(
                f"duplicate obligation ids: {', '.join(duplicate_nodes)}"
            )
        edge_ids = [edge.edge_id for edge in self.edges]
        duplicate_edges = sorted(
            edge_id for edge_id in set(edge_ids) if edge_ids.count(edge_id) > 1
        )
        if duplicate_edges:
            raise HypergraphValidationError(
                f"duplicate hyperedge ids: {', '.join(duplicate_edges)}"
            )
        known = set(node_ids)
        heads: dict[str, str] = {}
        for edge in self.edges:
            missing = sorted(({edge.head} | set(edge.tail)) - known)
            if missing:
                raise HypergraphValidationError(
                    f"{edge.edge_id}: unknown nodes: {', '.join(missing)}"
                )
            previous = heads.get(edge.head)
            if previous is not None:
                raise HypergraphValidationError(
                    f"head {edge.head!r} has multiple incoming hyperedges "
                    f"({previous!r}, {edge.edge_id!r}); merge their tails to preserve "
                    "conjunctive dependency semantics"
                )
            heads[edge.head] = edge.edge_id
        object.__setattr__(
            self,
            "nodes",
            tuple(sorted(self.nodes, key=lambda node: node.obligation_id)),
        )
        object.__setattr__(
            self,
            "edges",
            tuple(sorted(self.edges, key=lambda edge: edge.edge_id)),
        )

    @property
    def node_ids(self) -> frozenset[str]:
        return frozenset(node.obligation_id for node in self.nodes)

    @property
    def node_index(self) -> dict[str, Obligation]:
        return {node.obligation_id: node for node in self.nodes}

    def node(self, obligation_id: str) -> Obligation:
        try:
            return self.node_index[obligation_id]
        except KeyError as exc:
            raise HypergraphValidationError(
                f"unknown obligation: {obligation_id!r}"
            ) from exc

    def dependencies(self, head: str) -> frozenset[str]:
        self.node(head)
        for edge in self.edges:
            if edge.head == head:
                return edge.tail
        return frozenset()

    def is_leaf(self, obligation_id: str) -> bool:
        return not self.dependencies(obligation_id)

    def leaves_for(self, seeds: Iterable[str]) -> tuple[str, ...]:
        closure = self.reverse_closure(seeds)
        return tuple(
            item for item in closure.required if not self.dependencies(item)
        )

    def reverse_closure(self, seeds: Iterable[str]) -> ClosureResult:
        normalized = tuple(sorted(set(seeds)))
        if not normalized:
            raise HypergraphValidationError("closure seeds must not be empty")
        unknown = sorted(set(normalized) - self.node_ids)
        if unknown:
            raise HypergraphValidationError(
                f"unknown closure seeds: {', '.join(unknown)}"
            )

        required = set(normalized)
        rounds: list[tuple[str, ...]] = [normalized]
        while True:
            added: set[str] = set()
            for head in sorted(required):
                added.update(self.dependencies(head) - required)
            if not added:
                break
            round_ = tuple(sorted(added))
            rounds.append(round_)
            required.update(added)
        return ClosureResult(
            seeds=normalized,
            required=tuple(sorted(required)),
            rounds=tuple(rounds),
        )

    def is_dependency_closed(self, items: Iterable[str]) -> bool:
        selected = set(items)
        if not selected <= self.node_ids:
            return False
        return all(self.dependencies(head) <= selected for head in selected)

    def forward_certify(
        self,
        *,
        root: str,
        directly_discharged: Iterable[str],
    ) -> CertificationResult:
        required = set(self.reverse_closure([root]).required)
        direct = set(directly_discharged)
        unknown = sorted(direct - self.node_ids)
        if unknown:
            raise HypergraphValidationError(
                f"unknown directly discharged nodes: {', '.join(unknown)}"
            )
        non_leaves = sorted(item for item in direct if self.dependencies(item))
        if non_leaves:
            raise HypergraphValidationError(
                "composite obligations cannot be directly discharged: "
                + ", ".join(non_leaves)
            )
        certified = direct & required
        steps: list[CertificationStep] = []
        while True:
            added: list[str] = []
            for head in sorted(required - certified):
                tail = self.dependencies(head)
                if tail and tail <= certified:
                    added.append(head)
                    steps.append(
                        CertificationStep(head=head, tail=tuple(sorted(tail)))
                    )
            if not added:
                break
            certified.update(added)
        unresolved = required - certified
        return CertificationResult(
            required=tuple(sorted(required)),
            directly_discharged=tuple(sorted(direct & required)),
            certified=tuple(sorted(certified)),
            unresolved=tuple(sorted(unresolved)),
            steps=tuple(steps),
            accepted=root in certified,
        )

    def dependency_cycles(self) -> tuple[tuple[str, ...], ...]:
        """Return strongly connected dependency components that contain a cycle."""

        index = 0
        stack: list[str] = []
        on_stack: set[str] = set()
        indices: dict[str, int] = {}
        lowlinks: dict[str, int] = {}
        components: list[tuple[str, ...]] = []

        def strong_connect(node: str) -> None:
            nonlocal index
            indices[node] = index
            lowlinks[node] = index
            index += 1
            stack.append(node)
            on_stack.add(node)
            for dependency in sorted(self.dependencies(node)):
                if dependency not in indices:
                    strong_connect(dependency)
                    lowlinks[node] = min(lowlinks[node], lowlinks[dependency])
                elif dependency in on_stack:
                    lowlinks[node] = min(lowlinks[node], indices[dependency])
            if lowlinks[node] != indices[node]:
                return
            component: list[str] = []
            while True:
                item = stack.pop()
                on_stack.remove(item)
                component.append(item)
                if item == node:
                    break
            component.sort()
            if len(component) > 1 or node in self.dependencies(node):
                components.append(tuple(component))

        for node in sorted(self.node_ids):
            if node not in indices:
                strong_connect(node)
        return tuple(sorted(components))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "normal_form": "single-incoming-conjunctive-hyperedge",
            "nodes": [node.to_dict() for node in self.nodes],
            "edges": [edge.to_dict() for edge in self.edges],
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ObligationHypergraph":
        nodes = raw.get("nodes")
        edges = raw.get("edges")
        if not isinstance(nodes, list) or not all(isinstance(x, dict) for x in nodes):
            raise HypergraphValidationError("graph nodes must be an object list")
        if not isinstance(edges, list) or not all(isinstance(x, dict) for x in edges):
            raise HypergraphValidationError("graph edges must be an object list")
        return cls(
            schema_version=raw.get("schema_version", ""),
            nodes=tuple(Obligation.from_dict(item) for item in nodes),
            edges=tuple(Hyperedge.from_dict(item) for item in edges),
        )

    @property
    def graph_hash(self) -> str:
        encoded = json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


def build_tamarin_certificate_graph() -> ObligationHypergraph:
    """Return the revised two-layer certificate graph from the research report."""

    nodes: Sequence[Obligation] = (
        Obligation(
            "C_sys",
            ObligationKind.CERTIFICATE,
            "The end-to-end Tamarin generation attempt is certifiable.",
            "System root; derived only from anchoring, semantic core, runtime, and provenance.",
            ("root", "composite"),
        ),
        Obligation(
            "C_sem",
            ObligationKind.CERTIFICATE,
            "The generated Tamarin model has a sound, proved, non-vacuous semantic certificate.",
            "Model-semantic composite certificate.",
            ("composite",),
        ),
        Obligation(
            "O_anchor",
            ObligationKind.SEMANTIC,
            "The confirmed protocol IR is anchored to the stated requirements and threat model.",
            "For unrestricted natural language this remains an explicit TCB/evidence obligation.",
            ("direct", "tcb"),
        ),
        Obligation(
            "O_sim",
            ObligationKind.SEMANTIC,
            "Every reference-IR trace is represented by a Tamarin trace under alpha.",
            "Forward trace simulation / conservative behavioral over-approximation.",
            ("direct",),
        ),
        Obligation(
            "O_pres_snd",
            ObligationKind.PROPERTY,
            "The proved Tamarin formula soundly reflects the reference security property.",
            "For every reference trace tau: phi_g(alpha(tau)) implies P_g(tau).",
            ("direct", "soundness"),
        ),
        Obligation(
            "O_pres_cmp",
            ObligationKind.PROPERTY,
            "The Tamarin formula is not unnecessarily stronger than the reference property.",
            "Optional adequacy diagnostic; deliberately outside the safety root closure.",
            ("direct", "optional", "adequacy"),
        ),
        Obligation(
            "O_proof",
            ObligationKind.TOOL,
            "Tamarin proves the target lemma on the bound model artifact.",
            "Must include tool version, command, output digest, and model hash.",
            ("direct",),
        ),
        Obligation(
            "O_live_rob",
            ObligationKind.LIVENESS,
            "The model is robustly non-vacuous over the declared parameter domain.",
            "Composite of parameterized paired traces and declared honest coverage.",
            ("composite",),
        ),
        Obligation(
            "O_live_theta",
            ObligationKind.LIVENESS,
            "Every admissible parameter class has a paired complete P/M execution witness.",
            "A single exceptional exists-trace witness is insufficient.",
            ("direct",),
        ),
        Obligation(
            "O_cov",
            ObligationKind.LIVENESS,
            "Every required honest rule or critical state occurs in a paired witness.",
            "Coverage guards against dead branches and pathological one-path models.",
            ("direct",),
        ),
        Obligation(
            "O_runtime",
            ObligationKind.RUNTIME,
            "The workflow enforces fixed artifacts, authority separation, fail-closed errors, and atomic updates.",
            "LLM output is candidate-only; timeout and parse error remain unknown.",
            ("direct",),
        ),
        Obligation(
            "O_provenance",
            ObligationKind.PROVENANCE,
            "All evidence is bound to the same graph, source, IR, model, checker, and command versions.",
            "Prevents evidence reuse after artifact drift.",
            ("direct",),
        ),
    )
    edges: Sequence[Hyperedge] = (
        Hyperedge(
            "E_system_certificate",
            frozenset({"O_anchor", "C_sem", "O_runtime", "O_provenance"}),
            "C_sys",
        ),
        Hyperedge(
            "E_semantic_core",
            frozenset({"O_sim", "O_pres_snd", "O_proof", "O_live_rob"}),
            "C_sem",
        ),
        Hyperedge(
            "E_robust_liveness",
            frozenset({"O_live_theta", "O_cov"}),
            "O_live_rob",
        ),
    )
    return ObligationHypergraph(nodes=tuple(nodes), edges=tuple(edges))
