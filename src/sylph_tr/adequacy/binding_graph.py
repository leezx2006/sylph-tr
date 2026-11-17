"""All-producer, source-witnessed dataflow graph for native Tamarin rules."""

from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
from typing import Any, Mapping

from .native_ir import canonical_hash, term_identity_fingerprint


BINDING_GRAPH_SCHEMA_VERSION = "sylph-tr.native-binding-graph/1.0"


def _walk_term(value: Mapping[str, Any], path: str = ""):
    yield path or "$", value
    for index, child in enumerate(value.get("arguments", [])):
        yield from _walk_term(child, f"{path}.arguments[{index}]" if path else f"arguments[{index}]")


def _resolve(value: Mapping[str, Any], lets: Mapping[str, Mapping[str, Any]], seen: set[str] | None = None) -> dict[str, Any]:
    seen = set() if seen is None else set(seen)
    if value.get("kind") == "variable" and value.get("name") in lets and value.get("name") not in seen:
        name = str(value["name"])
        seen.add(name)
        return _resolve(lets[name], lets, seen)
    result = deepcopy(dict(value))
    result["arguments"] = [_resolve(child, lets, seen) for child in value.get("arguments", [])]
    return result


def _origins(rule: Mapping[str, Any]) -> dict[Any, list[dict[str, Any]]]:
    result: dict[Any, list[dict[str, Any]]] = defaultdict(list)
    for side in ("premises", "conclusions"):
        for fact_index, fact in enumerate(rule.get(side, [])):
            if side == "conclusions" and fact.get("name") != "Out":
                continue
            source_kind = {
                "Fr": "fresh",
                "In": "network_input",
                "Out": "network_output",
            }.get(str(fact.get("name")), "state")
            for arg_index, argument in enumerate(fact.get("arguments", [])):
                for term_path, node in _walk_term(argument):
                    result[term_identity_fingerprint(node)].append(
                        {
                            "kind": source_kind,
                            "rule": rule.get("name"),
                            "path": f"rules.{rule.get('name')}.{side}[{fact_index}].arguments[{arg_index}].{term_path}",
                            "term": node,
                            "witness": rule.get("witness"),
                        }
                    )
    return result


def build_binding_graph(theory: Mapping[str, Any]) -> dict[str, Any]:
    action_producers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    term_occurrences: list[dict[str, Any]] = []
    for rule in theory.get("rules", []):
        lets = rule.get("lets", {})
        origin_index = _origins(rule)
        for action_index, action in enumerate(rule.get("actions", [])):
            producer = {
                "rule": rule.get("name"),
                "action": action.get("name"),
                "arity": action.get("arity", len(action.get("arguments", []))),
                "persistent": action.get("persistent", False),
                "arguments": [],
                "witness": rule.get("witness"),
            }
            for argument_index, argument in enumerate(action.get("arguments", [])):
                resolved = _resolve(argument, lets)
                argument_row = {
                    "index": argument_index,
                    "surface_term": argument,
                    "resolved_term": resolved,
                    "fingerprint": term_identity_fingerprint(resolved),
                    "origins": origin_index.get(term_identity_fingerprint(resolved), []),
                    "path": f"rules.{rule.get('name')}.actions[{action_index}].arguments[{argument_index}]",
                }
                producer["arguments"].append(argument_row)
                for inner_path, node in _walk_term(resolved):
                    term_occurrences.append(
                        {
                            "rule": rule.get("name"),
                            "context": "action",
                            "action": action.get("name"),
                            "argument": argument_index,
                            "path": f"{argument_row['path']}.{inner_path}",
                            "term": node,
                            "fingerprint": term_identity_fingerprint(node),
                        }
                    )
            action_producers[str(action.get("name"))].append(producer)
        for side in ("premises", "conclusions"):
            for fact_index, fact in enumerate(rule.get(side, [])):
                for arg_index, argument in enumerate(fact.get("arguments", [])):
                    resolved = _resolve(argument, lets)
                    for inner_path, node in _walk_term(resolved):
                        term_occurrences.append(
                            {
                                "rule": rule.get("name"),
                                "context": side,
                                "fact": fact.get("name"),
                                "argument": arg_index,
                                "path": f"rules.{rule.get('name')}.{side}[{fact_index}].arguments[{arg_index}].{inner_path}",
                                "term": node,
                                "fingerprint": term_identity_fingerprint(node),
                            }
                        )
    formula_actions: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for lemma in theory.get("lemmas", []):
        for action in lemma.get("action_references", []):
            formula_actions[str(action.get("name"))].append(
                {
                    "lemma": lemma.get("name"),
                    "trace_quantifier": lemma.get("trace_quantifier"),
                    "time": action.get("time"),
                    "arguments": action.get("arguments", []),
                    "witness": lemma.get("witness"),
                }
            )
    result = {
        "schema_version": BINDING_GRAPH_SCHEMA_VERSION,
        "status": "supported",
        "action_producers": dict(sorted(action_producers.items())),
        "formula_actions": dict(sorted(formula_actions.items())),
        "term_occurrences": term_occurrences,
        "coverage": {
            "producer_count": sum(len(rows) for rows in action_producers.values()),
            "distinct_actions": len(action_producers),
            "all_producers_retained": True,
        },
        "limitations": [
            "syntactic within-rule origin links; reachability remains in Tamarin",
            "let aliases are expanded without custom-equation rewriting",
            "cross-rule state joins are represented by the separate state graph",
        ],
    }
    result["binding_graph_sha256"] = canonical_hash(result)
    return result


def action_producer_coverage(graph: Mapping[str, Any], action: str, expected_arity: int | None = None) -> dict[str, Any]:
    producers = list(graph.get("action_producers", {}).get(action, []))
    matching = [row for row in producers if expected_arity is None or row.get("arity") == expected_arity]
    return {
        "action": action,
        "expected_arity": expected_arity,
        "all_producers": producers,
        "matching_producers": matching,
        "passed": bool(producers) and len(matching) == len(producers),
        "producer_count": len(producers),
    }


__all__ = ["BINDING_GRAPH_SCHEMA_VERSION", "action_producer_coverage", "build_binding_graph"]
