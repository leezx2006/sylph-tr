"""Auditable attack dependency graphs and conservative rollback selection.

Tamarin's textual proof output is not a versioned execution-trace API.  This
module therefore makes a deliberately narrower claim: it combines the rule
cases extracted from a falsified lemma with the typed protocol AST to build a
static dependency over-approximation.  A backwards slice is safe for selecting
an earlier regeneration boundary, but is not presented as a unique causal
explanation of the attack.

Rollback is emitted only when the slice can be mapped to an accepted generation
action carrying a content-addressed pre-state.  The complete evidence bundle is
canonically hashed so the decision can be replayed and audited.
"""

from __future__ import annotations

from collections import deque
import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from sylph_tr.compiler.tamarin_ast import TamarinAstError
from sylph_tr.compiler.tamarin_ast import render_formula


ATTACK_DEPENDENCY_GRAPH_VERSION = "sylph-tr.attack-dependency-graph/1.0"
ATTACK_BACKWARD_SLICE_VERSION = "sylph-tr.attack-backward-slice/1.0"
GENERATION_PROVENANCE_VERSION = "sylph-tr.generation-provenance/1.0"
ROLLBACK_DECISION_VERSION = "sylph-tr.auditable-rollback-decision/1.0"
ATTACK_CAUSAL_ANALYSIS_VERSION = "sylph-tr.attack-causal-analysis/1.0"

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TOKEN = re.compile(r"(?<![A-Za-z0-9_])~?[A-Za-z][A-Za-z0-9_]*")
_FUNCTION_WORDS = {
    "All",
    "Ex",
    "F",
    "K",
    "KU",
    "not",
    "true",
    "false",
}


class AttackCausalityError(ValueError):
    """Raised when attack or provenance evidence is malformed."""


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _legacy_direct_hash(value: Any) -> str:
    """Match the existing DirectTamarinStore canonical encoding."""

    payload = json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _copy_json(value: Any) -> Any:
    return json.loads(json.dumps(value, ensure_ascii=False))


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256.fullmatch(value))


def _term_tokens(value: Any) -> set[str]:
    if isinstance(value, str):
        return {
            token
            for token in _TOKEN.findall(value)
            if token not in _FUNCTION_WORDS
        }
    if isinstance(value, Mapping):
        tokens: set[str] = set()
        for item in value.values():
            tokens.update(_term_tokens(item))
        return tokens
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        tokens: set[str] = set()
        for item in value:
            tokens.update(_term_tokens(item))
        return tokens
    return set()


def _property_actions(property_ast: Mapping[str, Any], lemma: str) -> set[str]:
    actions: set[str] = set()

    rows = property_ast.get("properties", [])
    compiled = property_ast.get("source") == "deterministic_protocol_dsl_compiler" or (
        isinstance(rows, list)
        and any(isinstance(row, Mapping) and ("formula_ast" in row or "id" in row) for row in rows)
    )
    if compiled:
        if not isinstance(rows, list) or any(not isinstance(row, Mapping) for row in rows):
            raise AttackCausalityError("compiled properties must be a list of objects")
        targets = [row for row in rows if row.get("id") == lemma]
        if len(targets) != 1:
            raise AttackCausalityError("compiled attack target must occur exactly once")
        if "lemma_name" in targets[0] and targets[0]["lemma_name"] != lemma:
            raise AttackCausalityError("compiled target has a conflicting legacy lemma alias")
        formula = targets[0].get("formula_ast")
        try:
            # Use the compiler's syntax validator; metadata event names are
            # not necessarily the action fact names emitted into Tamarin.
            render_formula(formula)
        except (TamarinAstError, RecursionError) as exc:
            raise AttackCausalityError(f"invalid compiled target formula: {exc}") from exc

        def walk_formula(value: Any) -> None:
            if isinstance(value, Mapping):
                if value.get("kind") == "action":
                    actions.add(value["fact"]["name"])
                    return
                for item in value.values():
                    walk_formula(item)
            elif isinstance(value, list):
                for item in value:
                    walk_formula(item)

        walk_formula(formula)
        return actions

    def walk(value: Any) -> None:
        if isinstance(value, Mapping):
            action = value.get("action")
            if isinstance(action, str):
                actions.add(action)
            for item in value.values():
                walk(item)
        elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
            for item in value:
                walk(item)

    for row in property_ast.get("properties", []):
        if isinstance(row, Mapping) and row.get("lemma_name") == lemma:
            walk(row)
    return actions


def _fact_node_id(position: str, rule_name: str, index: int) -> str:
    return f"fact:{rule_name}:{position}:{index}"


def _rule_node_id(rule_name: str) -> str:
    return f"rule:{rule_name}"


def _edge(source: str, target: str, kind: str, **evidence: Any) -> dict[str, Any]:
    body = {
        "source": source,
        "target": target,
        "kind": kind,
        "evidence": evidence,
    }
    return {"edge_id": _canonical_hash(body), **body}


def _attack_rule_cases(attack_trace: Mapping[str, Any]) -> list[str]:
    raw = attack_trace.get("rule_case_sequence", attack_trace.get("rule_sequence", []))
    if not isinstance(raw, list):
        raise AttackCausalityError("attack rule sequence must be a list")
    return [str(item) for item in raw if isinstance(item, str) and item]


def resolve_declared_rule_name(raw_name: Any, declared_rule_names: set[str]) -> str | None:
    """Resolve one textual case against the current compiler's declarations.

    A literal declared ``*_case_N`` name wins. Only one trailing case suffix
    may be removed, and only when the resulting base is itself declared.
    Unknown labels provide no source-rule authority.
    """
    if not isinstance(raw_name, str) or not raw_name:
        return None
    if raw_name in declared_rule_names:
        return raw_name
    base = re.sub(r"_case_[0-9]+$", "", raw_name)
    return base if base in declared_rule_names else None


def build_attack_dependency_graph(
    protocol_ast: Mapping[str, Any],
    property_ast: Mapping[str, Any],
    attack_trace: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a deterministic, conservative dependency graph for one attack.

    Edges point from potential causes to effects.  Cross-rule state edges use
    declared fact signatures; network edges use Tamarin's Out/In attacker
    interface.  These are conservative may-dependencies, not reconstructed rule
    instances.
    """

    if not isinstance(attack_trace, Mapping) or attack_trace.get("verdict") != "falsified":
        raise AttackCausalityError("causal analysis requires a falsified lemma")
    lemma = attack_trace.get("lemma")
    if not isinstance(lemma, str) or not lemma:
        raise AttackCausalityError("attack evidence is missing its lemma")
    rules = protocol_ast.get("rules")
    if not isinstance(rules, list) or not rules:
        raise AttackCausalityError("protocol AST must contain rules")

    raw_cases = _attack_rule_cases(attack_trace)
    declared_rule_names = {
        str(row.get("name"))
        for row in rules
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    }
    # Keep unrecognized labels in the audit sequence without mapping them to
    # a declared node. The same resolver is used by editable-scope selection.
    cases = [resolve_declared_rule_name(case, declared_rule_names) or case for case in raw_cases]
    active_rule_names = set(cases)
    property_actions = _property_actions(property_ast, lemma)
    formula = str(attack_trace.get("counterexample_formula") or "")
    formula_tokens = _term_tokens(formula)
    knowledge_violation = "K" in property_actions or bool(re.search(r"\bK\s*\(", formula))

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    occurrences: list[dict[str, Any]] = []

    for rule_index, raw_rule in enumerate(rules):
        if not isinstance(raw_rule, Mapping):
            continue
        rule_name = raw_rule.get("name")
        if not isinstance(rule_name, str) or not rule_name:
            continue
        rule_id = _rule_node_id(rule_name)
        nodes[rule_id] = {
            "node_id": rule_id,
            "kind": "rule",
            "rule_name": rule_name,
            "rule_index": rule_index,
            "in_tamarin_rule_cases": rule_name in active_rule_names,
        }
        for position in ("premises", "actions", "conclusions"):
            raw_facts = raw_rule.get(position, [])
            if not isinstance(raw_facts, list):
                continue
            for fact_index, raw_fact in enumerate(raw_facts):
                if not isinstance(raw_fact, Mapping):
                    continue
                fact_name = raw_fact.get("name")
                arguments = raw_fact.get("arguments", [])
                if not isinstance(fact_name, str) or not isinstance(arguments, list):
                    continue
                node_id = _fact_node_id(position, rule_name, fact_index)
                tokens = sorted(_term_tokens(arguments))
                protected = position == "actions" and fact_name in property_actions
                node = {
                    "node_id": node_id,
                    "kind": "fact_occurrence",
                    "rule_name": rule_name,
                    "rule_index": rule_index,
                    "position": position,
                    "fact_index": fact_index,
                    "fact_name": fact_name,
                    "arity": len(arguments),
                    "arguments_sha256": _canonical_hash(arguments),
                    "term_tokens": tokens,
                    "property_event_protected": protected,
                }
                nodes[node_id] = node
                occurrences.append(node)
                if position == "premises":
                    edges.append(
                        _edge(
                            node_id,
                            rule_id,
                            "premise_enables_rule",
                            rule_name=rule_name,
                            matching="typed_rule_membership",
                        )
                    )
                else:
                    edges.append(
                        _edge(
                            rule_id,
                            node_id,
                            "rule_emits_fact",
                            rule_name=rule_name,
                            matching="typed_rule_membership",
                        )
                    )

    premises = [row for row in occurrences if row["position"] == "premises"]
    conclusions = [row for row in occurrences if row["position"] == "conclusions"]
    for producer in conclusions:
        for consumer in premises:
            same_signature = (
                producer["fact_name"] == consumer["fact_name"]
                and producer["arity"] == consumer["arity"]
                and producer["fact_name"] not in {"Out", "In", "Fr"}
            )
            network_flow = producer["fact_name"] == "Out" and consumer["fact_name"] == "In"
            if not same_signature and not network_flow:
                continue
            overlap = sorted(set(producer["term_tokens"]) & set(consumer["term_tokens"]))
            edges.append(
                _edge(
                    producer["node_id"],
                    consumer["node_id"],
                    "attacker_network_flow" if network_flow else "state_fact_flow",
                    signature=[producer["fact_name"], producer["arity"]],
                    term_token_overlap=overlap,
                    matching=(
                        "signature_and_token_overlap" if overlap else "signature_only_overapproximation"
                    ),
                )
            )

    sink_id = f"violation:{lemma}"
    nodes[sink_id] = {
        "node_id": sink_id,
        "kind": "security_violation",
        "lemma": lemma,
        "counterexample_formula_sha256": _canonical_hash(formula),
        "formula_tokens": sorted(formula_tokens),
    }

    sink_sources: set[str] = set()
    for case in cases:
        rule_id = _rule_node_id(case)
        if rule_id in nodes:
            edges.append(
                _edge(
                    rule_id,
                    sink_id,
                    "tamarin_rule_case_support",
                    occurrence="case sequence",
                    trace_fidelity="rule-name only",
                )
            )
            sink_sources.add(rule_id)

    bound_active_rule_names = {
        str(row.get("rule_name"))
        for row in nodes.values()
        if row.get("kind") == "rule" and row.get("rule_name") in active_rule_names
    }
    for occurrence in occurrences:
        fact_name = occurrence["fact_name"]
        tokens = set(occurrence["term_tokens"])
        # A counterexample formula explicitly naming an action is direct
        # evidence that the action-producing rule participates in the
        # violation, even when Tamarin's textual proof script omits the
        # corresponding rule case.  Text proof scripts commonly show only the
        # remaining solved constraints rather than every instantiated rule.
        if occurrence["position"] == "actions" and fact_name in property_actions:
            edges.append(
                _edge(
                    occurrence["node_id"],
                    sink_id,
                    "violated_property_witness",
                    property_action=fact_name,
                    protected=True,
                )
            )
            sink_sources.add(occurrence["node_id"])
        if bound_active_rule_names and occurrence["rule_name"] not in bound_active_rule_names:
            continue
        if occurrence["position"] == "conclusions" and fact_name == "Out" and knowledge_violation:
            overlap = sorted(tokens & formula_tokens)
            edges.append(
                _edge(
                    occurrence["node_id"],
                    sink_id,
                    "attacker_knowledge_exposure",
                    term_token_overlap=overlap,
                    matching=(
                        "formula_token_overlap" if overlap else "Out-plus-K conservative match"
                    ),
                )
            )
            sink_sources.add(occurrence["node_id"])

    if not sink_sources:
        raise AttackCausalityError(
            "attack evidence cannot be bound to any typed protocol rule or property event"
        )

    edge_by_id = {row["edge_id"]: row for row in edges}
    body = {
        "schema_version": ATTACK_DEPENDENCY_GRAPH_VERSION,
        "analysis_kind": "static_typed_dependency_overapproximation",
        "protocol_ast_sha256": _canonical_hash(protocol_ast),
        "property_ast_sha256": _canonical_hash(property_ast),
        "attack_trace_sha256": _canonical_hash(attack_trace),
        "lemma": lemma,
        "sink_node_ids": [sink_id],
        "tamarin_raw_rule_case_sequence": raw_cases,
        "tamarin_rule_case_sequence": cases,
        "nodes": sorted(nodes.values(), key=lambda row: row["node_id"]),
        "edges": sorted(edge_by_id.values(), key=lambda row: row["edge_id"]),
        "interpretation_boundary": (
            "Conservative may-dependency graph derived from typed rules and textual "
            "Tamarin rule cases; not a reconstructed timestamped multiset-rewriting trace."
        ),
    }
    body["graph_sha256"] = _canonical_hash(body)
    return body


def backward_slice_attack_graph(graph: Mapping[str, Any]) -> dict[str, Any]:
    """Return all graph nodes that may influence a violation sink."""

    if graph.get("schema_version") != ATTACK_DEPENDENCY_GRAPH_VERSION:
        raise AttackCausalityError("unsupported attack dependency graph")
    nodes = {
        str(row["node_id"]): dict(row)
        for row in graph.get("nodes", [])
        if isinstance(row, Mapping) and isinstance(row.get("node_id"), str)
    }
    edges = [
        dict(row)
        for row in graph.get("edges", [])
        if isinstance(row, Mapping)
        and row.get("source") in nodes
        and row.get("target") in nodes
    ]
    sinks = [str(item) for item in graph.get("sink_node_ids", []) if item in nodes]
    if not sinks:
        raise AttackCausalityError("attack graph has no valid violation sink")

    incoming: dict[str, list[dict[str, Any]]] = {}
    for edge in edges:
        incoming.setdefault(str(edge["target"]), []).append(edge)
    visited = set(sinks)
    selected_edge_ids: set[str] = set()
    queue = deque(sinks)
    while queue:
        target = queue.popleft()
        for edge in incoming.get(target, []):
            selected_edge_ids.add(str(edge["edge_id"]))
            source = str(edge["source"])
            if source not in visited:
                visited.add(source)
                queue.append(source)

    selected_nodes = [nodes[node_id] for node_id in sorted(visited)]
    selected_edges = [
        edge for edge in edges if str(edge["edge_id"]) in selected_edge_ids
    ]
    implicated_rules = sorted(
        {
            str(row["rule_name"])
            for row in selected_nodes
            if isinstance(row.get("rule_name"), str)
        }
    )
    editable_nodes = sorted(
        row["node_id"]
        for row in selected_nodes
        if row.get("kind") in {"rule", "fact_occurrence"}
        and not row.get("property_event_protected", False)
    )
    body = {
        "schema_version": ATTACK_BACKWARD_SLICE_VERSION,
        "graph_sha256": graph.get("graph_sha256"),
        "sink_node_ids": sinks,
        "node_ids": sorted(visited),
        "edge_ids": sorted(selected_edge_ids),
        "implicated_rule_names": implicated_rules,
        "editable_node_ids": editable_nodes,
        "nodes": selected_nodes,
        "edges": sorted(selected_edges, key=lambda row: str(row["edge_id"])),
        "minimality_claim": "none; this is a conservative backwards may-slice",
    }
    body["slice_sha256"] = _canonical_hash(body)
    return body


def _ledger_action(row: Mapping[str, Any]) -> Mapping[str, Any] | None:
    action = row.get("action")
    return action if isinstance(action, Mapping) else None


def _action_kind(action: Mapping[str, Any]) -> str:
    value = action.get("kind", action.get("operation_kind", ""))
    return str(value) if isinstance(value, str) else ""


def _state_hash(row: Mapping[str, Any], before: bool) -> str | None:
    keys = (
        ("state_before_sha256", "before_state_sha256")
        if before
        else ("state_after_sha256", "after_state_sha256")
    )
    return next((str(row[key]) for key in keys if _is_sha256(row.get(key))), None)


def _fact_name_map(
    generation_state: Mapping[str, Any] | None,
    ledger: Sequence[Mapping[str, Any]],
) -> dict[int, str]:
    names: dict[int, str] = {}
    if isinstance(generation_state, Mapping):
        for row in generation_state.get("fact_signatures", []):
            if isinstance(row, Mapping) and isinstance(row.get("fact_id"), int) and isinstance(row.get("name"), str):
                names[int(row["fact_id"])] = str(row["name"])
    for entry in ledger:
        action = _ledger_action(entry)
        if action is None or _action_kind(action) != "DeclareFact":
            continue
        params = action.get("parameters")
        if isinstance(params, Mapping) and isinstance(params.get("fact_id"), int) and isinstance(params.get("name"), str):
            names[int(params["fact_id"])] = str(params["name"])
    return names


def direct_state_to_causal_protocol_ast(
    generation_state: Mapping[str, Any],
) -> dict[str, Any]:
    """Project a serialized ``DirectTamarinState`` into causal graph rules.

    This adapter intentionally projects only the typed information consumed by
    :func:`build_attack_dependency_graph`; it does not pretend that the direct
    construction state is a SecurityProtocolAST.
    """

    raw_rules = generation_state.get("sealed_rules")
    if not isinstance(raw_rules, list):
        raise AttackCausalityError("direct generation state has no sealed_rules list")
    projected_rules: list[dict[str, Any]] = []
    fact_kind_names = {"fresh": "Fr", "input": "In", "output": "Out"}
    position_names = {
        "premise": "premises",
        "action": "actions",
        "conclusion": "conclusions",
    }
    for raw_rule in raw_rules:
        if not isinstance(raw_rule, Mapping) or not isinstance(raw_rule.get("name"), str):
            raise AttackCausalityError("direct generation state contains a malformed rule")
        projected = {
            "kind": "rule",
            "name": str(raw_rule["name"]),
            "premises": [],
            "actions": [],
            "conclusions": [],
        }
        facts = raw_rule.get("facts")
        if not isinstance(facts, list):
            raise AttackCausalityError("direct generation rule has no facts list")
        for raw_fact in facts:
            if not isinstance(raw_fact, Mapping):
                raise AttackCausalityError("direct generation rule contains a malformed fact")
            position = position_names.get(str(raw_fact.get("position")))
            signature = raw_fact.get("signature")
            arguments = raw_fact.get("arguments")
            if position is None or not isinstance(signature, Mapping) or not isinstance(arguments, list):
                raise AttackCausalityError("direct generation fact has an invalid typed shape")
            declared_name = signature.get("name")
            if not isinstance(declared_name, str):
                raise AttackCausalityError("direct generation fact signature has no name")
            fact_name = fact_kind_names.get(str(signature.get("kind")), declared_name)
            projected[position].append(
                {
                    "name": fact_name,
                    "arguments": _copy_json(arguments),
                    "persistent": bool(signature.get("persistent", False)),
                }
            )
        projected_rules.append(projected)
    body = {
        "schema_version": "sylph-tr.direct-causal-projection/1.0",
        "theory_name": generation_state.get("theory_name"),
        "source_state_sha256": generation_state.get("state_sha256"),
        "rules": projected_rules,
    }
    body["projection_sha256"] = _canonical_hash(body)
    return body


def build_generation_provenance(
    generation_ledger: Sequence[Mapping[str, Any]],
    *,
    generation_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Map Direct-Tamarin construction actions to protocol graph node IDs."""

    ledger = [_copy_json(dict(row)) for row in generation_ledger if isinstance(row, Mapping)]
    fact_names = _fact_name_map(generation_state, ledger)
    mappings: list[dict[str, Any]] = []
    integrity_violations: list[str] = []
    current_rule: str | None = None
    position_counts: dict[tuple[str, str], int] = {}
    previous_after: str | None = None
    accepted_statuses = {"accept", "finish_ready", "accepted"}
    chain_fields_present = any(
        row.get("entry_sha256") is not None
        or row.get("previous_entry_sha256") is not None
        for row in ledger
    )
    previous_entry_hash: str | None = None

    for offset, row in enumerate(ledger, start=1):
        action = _ledger_action(row)
        if action is None:
            integrity_violations.append(f"ledger[{offset}] has no action object")
            continue
        before = _state_hash(row, True)
        after = _state_hash(row, False)
        if before is None or after is None:
            integrity_violations.append(f"ledger[{offset}] lacks canonical before/after state hashes")
        if previous_after is not None and before is not None and before != previous_after:
            integrity_violations.append(f"ledger[{offset}] state chain is discontinuous")
        if after is not None:
            previous_after = after
        provided_action_hash = row.get("action_sha256")
        action_hash = _canonical_hash(action)
        legacy_action_hash = _legacy_direct_hash(action)
        if provided_action_hash is not None:
            if provided_action_hash not in {action_hash, legacy_action_hash}:
                integrity_violations.append(f"ledger[{offset}] action hash mismatch")
            else:
                action_hash = str(provided_action_hash)
        if chain_fields_present:
            if row.get("sequence") != offset:
                integrity_violations.append(f"ledger[{offset}] entry sequence mismatch")
            if row.get("previous_entry_sha256") != previous_entry_hash:
                integrity_violations.append(f"ledger[{offset}] previous entry hash mismatch")
            entry_hash = row.get("entry_sha256")
            entry_body = {key: value for key, value in row.items() if key != "entry_sha256"}
            if not _is_sha256(entry_hash) or entry_hash not in {
                _canonical_hash(entry_body),
                _legacy_direct_hash(entry_body),
            }:
                integrity_violations.append(f"ledger[{offset}] entry hash mismatch")
            previous_entry_hash = str(entry_hash) if _is_sha256(entry_hash) else None
        kind = _action_kind(action)
        params = action.get("parameters") if isinstance(action.get("parameters"), Mapping) else {}
        status = str(row.get("status", row.get("decision_status", "accept")))
        if status not in accepted_statuses:
            continue

        targets: list[str] = []
        explicit_targets = row.get("causal_targets")
        if isinstance(explicit_targets, list) and all(isinstance(item, str) for item in explicit_targets):
            targets.extend(explicit_targets)
        if kind == "OpenRule":
            name = params.get("name")
            current_rule = str(name) if isinstance(name, str) else None
            if current_rule:
                targets.append(_rule_node_id(current_rule))
        elif kind in {"AddPremise", "AddAction", "AddConclusion"} and current_rule:
            position = {
                "AddPremise": "premises",
                "AddAction": "actions",
                "AddConclusion": "conclusions",
            }[kind]
            count_key = (current_rule, position)
            index = position_counts.get(count_key, 0)
            position_counts[count_key] = index + 1
            targets.append(_fact_node_id(position, current_rule, index))
        elif kind == "SealRule" and current_rule:
            targets.append(_rule_node_id(current_rule))
            current_rule = None

        if kind == "DeclareFact":
            fact_id = params.get("fact_id")
            fact_name = fact_names.get(fact_id) if isinstance(fact_id, int) else None
            if fact_name:
                targets.append(f"declaration:fact:{fact_name}")

        if targets:
            mappings.append(
                {
                    "sequence": int(row.get("sequence", offset)),
                    "ledger_offset": offset,
                    "action_kind": kind,
                    "action_sha256": action_hash,
                    "state_before_sha256": before,
                    "state_after_sha256": after,
                    "target_node_ids": sorted(set(targets)),
                    "entry_sha256": row.get("entry_sha256"),
                }
            )

    body = {
        "schema_version": GENERATION_PROVENANCE_VERSION,
        "ledger_sha256": _canonical_hash(ledger),
        "ledger_length": len(ledger),
        "fact_id_name_bindings": [
            {"fact_id": fact_id, "name": name}
            for fact_id, name in sorted(fact_names.items())
        ],
        "mappings": mappings,
        "integrity": {
            "passed": not integrity_violations,
            "violations": integrity_violations,
            "binding_level": (
                (
                    "entry_hash_chain_and_content_addressed_states"
                    if chain_fields_present
                    else "report_bound_content_addressed_state_chain"
                )
                if not integrity_violations else "insufficient_for_rollback"
            ),
            "entry_hash_chain_present": chain_fields_present,
        },
    }
    body["provenance_sha256"] = _canonical_hash(body)
    return body


def select_auditable_rollback_point(
    backward_slice: Mapping[str, Any],
    provenance: Mapping[str, Any],
) -> dict[str, Any]:
    """Select the earliest conservative construction boundary in the slice."""

    common = {
        "schema_version": ROLLBACK_DECISION_VERSION,
        "slice_sha256": backward_slice.get("slice_sha256"),
        "provenance_sha256": provenance.get("provenance_sha256"),
        "selection_policy": (
            "earliest accepted OpenRule mapped to any implicated rule; otherwise "
            "earliest accepted action mapped to an editable slice node"
        ),
        "claim_boundary": (
            "Conservative regeneration boundary for a static backwards may-slice; "
            "not a proof of a unique or minimal root cause."
        ),
    }
    integrity = provenance.get("integrity")
    if not isinstance(integrity, Mapping) or integrity.get("passed") is not True:
        body = {
            **common,
            "status": "unavailable",
            "reason_code": "rollback.provenance_integrity_failed",
            "target": None,
            "alternatives": [],
        }
        body["decision_sha256"] = _canonical_hash(body)
        return body

    implicated_rules = set(str(item) for item in backward_slice.get("implicated_rule_names", []))
    editable_nodes = set(str(item) for item in backward_slice.get("editable_node_ids", []))
    mappings = [row for row in provenance.get("mappings", []) if isinstance(row, Mapping)]
    rule_candidates: list[dict[str, Any]] = []
    node_candidates: list[dict[str, Any]] = []
    for mapping in mappings:
        targets = set(str(item) for item in mapping.get("target_node_ids", []))
        before = mapping.get("state_before_sha256")
        if not _is_sha256(before):
            continue
        bound_rules = {
            target.split(":", 1)[1]
            for target in targets
            if target.startswith("rule:") and ":" in target
        }
        item = {
            "sequence": int(mapping.get("sequence", mapping.get("ledger_offset", 0))),
            "action_kind": mapping.get("action_kind"),
            "action_sha256": mapping.get("action_sha256"),
            "target_state_sha256": before,
            "covered_slice_node_ids": sorted(targets & (editable_nodes | {f"rule:{name}" for name in implicated_rules})),
        }
        if mapping.get("action_kind") == "OpenRule" and bound_rules & implicated_rules:
            rule_candidates.append(item)
        elif targets & editable_nodes:
            node_candidates.append(item)
    candidates = rule_candidates or node_candidates
    candidates.sort(key=lambda row: (row["sequence"], str(row["action_sha256"])))
    if not candidates:
        body = {
            **common,
            "status": "unavailable",
            "reason_code": "rollback.no_generation_action_mapping",
            "target": None,
            "alternatives": [],
        }
        body["decision_sha256"] = _canonical_hash(body)
        return body

    target = dict(candidates[0])
    target["reason_codes"] = [
        "rollback.attack_backward_slice",
        "rollback.earliest_implicated_generation_boundary",
        "rollback.pre_state_content_addressed",
    ]
    body = {
        **common,
        "status": "selected",
        "reason_code": "rollback.conservative_boundary_selected",
        "target": target,
        "alternatives": candidates[1:],
    }
    body["decision_sha256"] = _canonical_hash(body)
    return body


def analyze_attack_causality(
    protocol_ast: Mapping[str, Any],
    property_ast: Mapping[str, Any],
    attack_trace: Mapping[str, Any],
    *,
    generation_ledger: Sequence[Mapping[str, Any]] = (),
    generation_state: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run graph construction, slicing, provenance mapping, and rollback selection."""

    graph = build_attack_dependency_graph(protocol_ast, property_ast, attack_trace)
    backward_slice = backward_slice_attack_graph(graph)
    provenance = build_generation_provenance(
        generation_ledger, generation_state=generation_state
    )
    rollback = select_auditable_rollback_point(backward_slice, provenance)
    body = {
        "schema_version": ATTACK_CAUSAL_ANALYSIS_VERSION,
        "status": "rollback_selected" if rollback["status"] == "selected" else "slice_only",
        "attack_dependency_graph": graph,
        "backward_slice": backward_slice,
        "generation_provenance": provenance,
        "rollback_decision": rollback,
    }
    body["analysis_sha256"] = _canonical_hash(body)
    return body


def analyze_direct_attack_causality(
    generation_state: Mapping[str, Any],
    property_ast: Mapping[str, Any],
    attack_trace: Mapping[str, Any],
    *,
    generation_ledger: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Analyze an attack against a completed direct-generation artifact."""

    projection = direct_state_to_causal_protocol_ast(generation_state)
    result = analyze_attack_causality(
        projection,
        property_ast,
        attack_trace,
        generation_ledger=generation_ledger,
        generation_state=generation_state,
    )
    result["direct_state_projection"] = projection
    result.pop("analysis_sha256", None)
    result["analysis_sha256"] = _canonical_hash(result)
    return result


__all__ = [
    "ATTACK_BACKWARD_SLICE_VERSION",
    "ATTACK_CAUSAL_ANALYSIS_VERSION",
    "ATTACK_DEPENDENCY_GRAPH_VERSION",
    "GENERATION_PROVENANCE_VERSION",
    "ROLLBACK_DECISION_VERSION",
    "AttackCausalityError",
    "analyze_direct_attack_causality",
    "analyze_attack_causality",
    "backward_slice_attack_graph",
    "build_attack_dependency_graph",
    "build_generation_provenance",
    "direct_state_to_causal_protocol_ast",
    "resolve_declared_rule_name",
    "select_auditable_rollback_point",
]
