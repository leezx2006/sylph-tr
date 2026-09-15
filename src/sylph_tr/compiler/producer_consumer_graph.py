"""Incremental producer/consumer obligations that remain repairable by future rules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sylph_tr.generation.direct_tamarin_state import DirectTamarinState
from sylph_tr.generation.direct_tamarin_types import FactKind
from sylph_tr.generation.direct_tamarin_types import RulePosition
from sylph_tr.generation.direct_tamarin_types import canonical_sha256


@dataclass(frozen=True, slots=True)
class FactEndpoint:
    fact_id: int
    rule_id: int
    occurrence_index: int

    def to_data(self) -> dict[str, int]:
        return {
            "fact_id": self.fact_id,
            "rule_id": self.rule_id,
            "occurrence_index": self.occurrence_index,
        }


@dataclass(frozen=True, slots=True)
class ProducerConsumerGraph:
    producers: tuple[FactEndpoint, ...]
    consumers: tuple[FactEndpoint, ...]
    missing_producer_fact_ids: tuple[int, ...]

    @property
    def complete(self) -> bool:
        return not self.missing_producer_fact_ids

    def to_data(self) -> dict[str, Any]:
        body = {
            "schema_version": "sylph-tr.direct-producer-consumer/1.0",
            "producers": [row.to_data() for row in self.producers],
            "consumers": [row.to_data() for row in self.consumers],
            "missing_producer_fact_ids": list(self.missing_producer_fact_ids),
            "complete": self.complete,
        }
        return {**body, "graph_sha256": canonical_sha256(body)}


def analyze_producer_consumer(
    state: DirectTamarinState,
) -> ProducerConsumerGraph:
    producers: list[FactEndpoint] = []
    consumers: list[FactEndpoint] = []
    for index, occurrence in enumerate(state.committed_facts):
        signature = occurrence.signature
        if signature.kind is not FactKind.ORDINARY or signature.persistent:
            continue
        endpoint = FactEndpoint(signature.fact_id, occurrence.rule_id, index)
        if occurrence.position is RulePosition.CONCLUSION:
            producers.append(endpoint)
        elif occurrence.position is RulePosition.PREMISE:
            consumers.append(endpoint)
    produced_ids = {row.fact_id for row in producers}
    missing = tuple(sorted({row.fact_id for row in consumers if row.fact_id not in produced_ids}))
    return ProducerConsumerGraph(tuple(producers), tuple(consumers), missing)


def linear_premises_produced(state: DirectTamarinState) -> bool:
    return analyze_producer_consumer(state).complete


__all__ = [
    "FactEndpoint",
    "ProducerConsumerGraph",
    "analyze_producer_consumer",
    "linear_premises_produced",
]
