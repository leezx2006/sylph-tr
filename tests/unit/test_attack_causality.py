from __future__ import annotations

from copy import deepcopy

from sylph_tr.generation import (
    analyze_direct_attack_causality,
    analyze_attack_causality,
    backward_slice_attack_graph,
    build_attack_dependency_graph,
    build_generation_provenance,
    select_auditable_rollback_point,
)


def protocol_ast() -> dict:
    return {
        "schema_version": "1.0",
        "theory_name": "CausalDemo",
        "builtins": [],
        "functions": [],
        "action_facts": [
            {"name": "Secret", "arity": 1, "parameters": ["value"]},
        ],
        "state_facts": [
            {"name": "Pending", "arity": 1, "persistent": False},
        ],
        "rules": [
            {
                "kind": "rule",
                "name": "Produce",
                "let_bindings": [],
                "premises": [
                    {"name": "Fr", "arguments": ["~value"], "persistent": False},
                ],
                "actions": [],
                "conclusions": [
                    {"name": "Pending", "arguments": ["~value"], "persistent": False},
                ],
            },
            {
                "kind": "rule",
                "name": "Leak",
                "let_bindings": [],
                "premises": [
                    {"name": "Pending", "arguments": ["value"], "persistent": False},
                ],
                "actions": [
                    {"name": "Secret", "arguments": ["value"], "persistent": False},
                ],
                "conclusions": [
                    {"name": "Out", "arguments": ["value"], "persistent": False},
                ],
            },
        ],
        "required_lemmas": ["message_secrecy"],
        "goal_lemma_map": [
            {"goal": "value remains secret", "lemma": "message_secrecy"},
        ],
        "threat_model": {
            "attacker": "dolev_yao",
            "compromise_actions": [],
            "assumptions": [],
        },
    }


def property_ast() -> dict:
    return {
        "schema_version": "1.0",
        "properties": [
            {
                "kind": "secrecy",
                "lemma_name": "message_secrecy",
                "goal": "value remains secret",
                "secret_event": {"action": "Secret", "arguments": ["value"]},
                "secret_variable": "value",
                "compromise_exceptions": [],
            },
        ],
    }


def attack_trace() -> dict:
    return {
        "schema_version": "sylph-tr.tamarin-attack-evidence/1.0",
        "lemma": "message_secrecy",
        "verdict": "falsified",
        "evidence_kind": "counterexample",
        "steps": 4,
        "counterexample_formula": (
            "Ex value #i. Secret(value) @ #i & Ex #j. K(value) @ #j"
        ),
        "witness_formula": None,
        "rule_sequence": ["Produce", "Leak"],
        "rule_case_sequence": ["Produce", "Leak"],
        "solved_markers": ["SOLVED // trace found"],
        "proof_excerpt": "case Produce\ncase Leak\nSOLVED // trace found",
        "excerpt_truncated": False,
        "interpretation_boundary": "test fixture",
    }


def _h(value: int) -> str:
    return f"{value:064x}"


def generation_ledger() -> list[dict]:
    actions = [
        ("DeclareFact", {"fact_id": 1, "name": "Pending", "arity": 1, "persistent": False, "kind": "ordinary"}),
        ("OpenRule", {"rule_id": 1, "name": "Produce"}),
        ("AddPremise", {"fact_id": 2, "arguments": []}),
        ("AddConclusion", {"fact_id": 1, "arguments": []}),
        ("SealRule", {}),
        ("OpenRule", {"rule_id": 2, "name": "Leak"}),
        ("AddPremise", {"fact_id": 1, "arguments": []}),
        ("AddAction", {"fact_id": 3, "arguments": []}),
        ("AddConclusion", {"fact_id": 4, "arguments": []}),
        ("SealRule", {}),
    ]
    hashes = [_h(value) for value in range(1, 12)]
    return [
        {
            "event": "model_proposal",
            "status": "accept",
            "action": {
                "schema_version": "sylph-tr.direct-tamarin-action/1.0",
                "kind": kind,
                "parameters": parameters,
            },
            "state_before_sha256": hashes[index],
            "state_after_sha256": hashes[index + 1],
        }
        for index, (kind, parameters) in enumerate(actions)
    ]


def direct_generation_state() -> dict:
    def fact(rule_id: int, position: str, fact_id: int, name: str, kind: str) -> dict:
        return {
            "rule_id": rule_id,
            "position": position,
            "signature": {
                "fact_id": fact_id,
                "name": name,
                "arity": 1,
                "persistent": False,
                "kind": kind,
            },
            "arguments": [{"kind": "variable", "binder_id": 1, "sort": "fresh"}],
        }

    signatures = [
        {"fact_id": 1, "name": "Pending", "arity": 1, "persistent": False, "kind": "ordinary"},
        {"fact_id": 2, "name": "Fresh", "arity": 1, "persistent": False, "kind": "fresh"},
        {"fact_id": 3, "name": "Secret", "arity": 1, "persistent": False, "kind": "ordinary"},
        {"fact_id": 4, "name": "Output", "arity": 1, "persistent": False, "kind": "output"},
    ]
    return {
        "schema_version": "sylph-tr.direct-tamarin-state/1.0",
        "theory_name": "CausalDemo",
        "functions": [],
        "fact_signatures": signatures,
        "sealed_rules": [
            {
                "rule_id": 1,
                "name": "Produce",
                "binders": [{"binder_id": 1, "name": "value", "sort": "fresh"}],
                "facts": [
                    fact(1, "premise", 2, "Fresh", "fresh"),
                    fact(1, "conclusion", 1, "Pending", "ordinary"),
                ],
            },
            {
                "rule_id": 2,
                "name": "Leak",
                "binders": [{"binder_id": 1, "name": "value", "sort": "fresh"}],
                "facts": [
                    fact(2, "premise", 1, "Pending", "ordinary"),
                    fact(2, "action", 3, "Secret", "ordinary"),
                    fact(2, "conclusion", 4, "Output", "output"),
                ],
            },
        ],
        "draft_rule": None,
        "holes": 0,
        "open_obligations": [],
        "required_actions": [],
        "revision": 10,
        "parent_sha256": _h(10),
        "completed": True,
        "state_sha256": _h(11),
    }


def test_graph_and_backward_slice_recover_cross_rule_dependency() -> None:
    graph = build_attack_dependency_graph(protocol_ast(), property_ast(), attack_trace())
    state_edges = [row for row in graph["edges"] if row["kind"] == "state_fact_flow"]
    assert len(state_edges) == 1
    assert state_edges[0]["source"] == "fact:Produce:conclusions:0"
    assert state_edges[0]["target"] == "fact:Leak:premises:0"

    sliced = backward_slice_attack_graph(graph)
    assert sliced["implicated_rule_names"] == ["Leak", "Produce"]
    assert "fact:Leak:conclusions:0" in sliced["node_ids"]
    assert "fact:Produce:conclusions:0" in sliced["node_ids"]
    protected = next(
        row for row in sliced["nodes"] if row["node_id"] == "fact:Leak:actions:0"
    )
    assert protected["property_event_protected"] is True
    assert protected["node_id"] not in sliced["editable_node_ids"]


def test_tamarin_case_suffix_is_normalized_to_declared_rule() -> None:
    trace = attack_trace()
    trace["rule_sequence"] = ["Leak_case_2"]
    trace["rule_case_sequence"] = ["Leak_case_2"]
    graph = build_attack_dependency_graph(protocol_ast(), property_ast(), trace)
    assert graph["tamarin_raw_rule_case_sequence"] == ["Leak_case_2"]
    assert graph["tamarin_rule_case_sequence"] == ["Leak"]
    sliced = backward_slice_attack_graph(graph)
    assert "Leak" in sliced["implicated_rule_names"]


def test_formula_named_property_event_recovers_rule_omitted_from_proof_script() -> None:
    trace = attack_trace()
    trace["rule_sequence"] = ["Produce"]
    trace["rule_case_sequence"] = ["Produce"]
    graph = build_attack_dependency_graph(protocol_ast(), property_ast(), trace)
    sliced = backward_slice_attack_graph(graph)
    assert "Leak" in sliced["implicated_rule_names"]
    assert "fact:Leak:actions:0" in sliced["node_ids"]


def test_slice_maps_to_earliest_content_addressed_rule_boundary() -> None:
    analysis = analyze_attack_causality(
        protocol_ast(),
        property_ast(),
        attack_trace(),
        generation_ledger=generation_ledger(),
    )
    assert analysis["status"] == "rollback_selected"
    decision = analysis["rollback_decision"]
    assert decision["status"] == "selected"
    assert decision["target"]["sequence"] == 2
    assert decision["target"]["action_kind"] == "OpenRule"
    assert decision["target"]["target_state_sha256"] == _h(2)
    assert "rule:Produce" in decision["target"]["covered_slice_node_ids"]
    assert len(decision["decision_sha256"]) == 64
    assert len(analysis["analysis_sha256"]) == 64


def test_rollback_fails_closed_when_state_hash_evidence_is_missing() -> None:
    graph = build_attack_dependency_graph(protocol_ast(), property_ast(), attack_trace())
    sliced = backward_slice_attack_graph(graph)
    ledger = deepcopy(generation_ledger())
    ledger[1].pop("state_before_sha256")
    provenance = build_generation_provenance(ledger)
    assert provenance["integrity"]["passed"] is False
    decision = select_auditable_rollback_point(sliced, provenance)
    assert decision["status"] == "unavailable"
    assert decision["reason_code"] == "rollback.provenance_integrity_failed"


def test_direct_generation_state_projects_to_the_same_auditable_rollback() -> None:
    analysis = analyze_direct_attack_causality(
        direct_generation_state(),
        property_ast(),
        attack_trace(),
        generation_ledger=generation_ledger(),
    )
    assert analysis["status"] == "rollback_selected"
    assert analysis["direct_state_projection"]["rules"][1]["conclusions"][0]["name"] == "Out"
    assert analysis["rollback_decision"]["target"]["sequence"] == 2
