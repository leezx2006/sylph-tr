"""Conservative producer/consumer graph for native Tamarin state facts."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping

from .native_ir import canonical_hash, diagnostic, fact_fingerprint


STATE_GRAPH_SCHEMA_VERSION = "sylph-tr.native-state-graph/1.0"
RESERVED_FACTS = frozenset({"Fr", "In", "Out", "K", "KU", "KD", "MDIn", "MDOut", "_restrict"})


def _fact_row(rule: Mapping[str, Any], side: str, index: int, fact: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "rule": rule.get("name"),
        "side": side,
        "index": index,
        "name": fact.get("name"),
        "arity": fact.get("arity", len(fact.get("arguments", []))),
        "persistent": bool(fact.get("persistent")),
        "arguments": fact.get("arguments", []),
        "fingerprint": fact_fingerprint(fact),
        "rule_witness": rule.get("witness"),
    }


def build_state_graph(theory: Mapping[str, Any]) -> dict[str, Any]:
    producers: dict[tuple[str, int, bool], list[dict[str, Any]]] = defaultdict(list)
    consumers: dict[tuple[str, int, bool], list[dict[str, Any]]] = defaultdict(list)
    diagnostics: list[dict[str, Any]] = []
    for rule in theory.get("rules", []):
        for side, target in (("premises", consumers), ("conclusions", producers)):
            for index, fact in enumerate(rule.get(side, [])):
                if fact.get("name") in RESERVED_FACTS:
                    continue
                key = (str(fact.get("name")), int(fact.get("arity", len(fact.get("arguments", [])))), bool(fact.get("persistent")))
                target[key].append(_fact_row(rule, side, index, fact))
        linear_outputs = [
            fact for fact in rule.get("conclusions", [])
            if fact.get("name") not in RESERVED_FACTS and not fact.get("persistent")
        ]
        keys = [(fact.get("name"), fact.get("arity", len(fact.get("arguments", [])))) for fact in linear_outputs]
        duplicates = sorted({key for key in keys if keys.count(key) > 1})
        if duplicates:
            diagnostics.append(
                diagnostic(
                    "native.state_duplicate_linear_output",
                    f"rules.{rule.get('name')}.conclusions",
                    duplicates,
                    "at most one output per linear state signature",
                    "Duplicated linear state can create an unintended state fork.",
                    category="finding",
                )
            )
    signatures = sorted(set(producers) | set(consumers))
    nodes = []
    edges = []
    for name, arity, persistent in signatures:
        key = (name, arity, persistent)
        p_rows, c_rows = producers[key], consumers[key]
        node = {
            "name": name,
            "arity": arity,
            "persistent": persistent,
            "producers": p_rows,
            "consumers": c_rows,
        }
        nodes.append(node)
        for producer in p_rows:
            for consumer in c_rows:
                edges.append(
                    {
                        "fact": name,
                        "arity": arity,
                        "persistent": persistent,
                        "producer_rule": producer["rule"],
                        "consumer_rule": consumer["rule"],
                        "producer_arguments": producer["arguments"],
                        "consumer_arguments": consumer["arguments"],
                    }
                )
    result = {
        "schema_version": STATE_GRAPH_SCHEMA_VERSION,
        "status": "supported",
        "nodes": nodes,
        "edges": edges,
        "diagnostics": diagnostics,
        "limitations": [
            "syntactic fact-name/arity flow, not reachability",
            "persistent and linear state are kept distinct",
            "argument equality is structural unless a registered equation profile is supplied",
        ],
    }
    result["state_graph_sha256"] = canonical_hash(result)
    return result


__all__ = ["RESERVED_FACTS", "STATE_GRAPH_SCHEMA_VERSION", "build_state_graph"]
