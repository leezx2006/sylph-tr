"""Bounded semantic-preservation and counterfactual repair assurance.

The module deliberately separates two claims:

* a backwards attack slice is a conservative relevance range, not a root cause;
* causal evidence is recorded only after a scoped intervention removes the
  falsified lemma while preserving the frozen requirement contract.

All guarantees are relative to the supplied contract, hidden properties, and
the AST-lite Tamarin fragment used by the benchmark.
"""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
import re
from typing import Any, Iterable, Mapping, Sequence

import yaml

from sylph_tr.generation.repair.attack_causality import backward_slice_attack_graph
from sylph_tr.generation.repair.attack_causality import build_attack_dependency_graph

from sylph_tr.evaluation.schema import SemanticConstraint
from sylph_tr.evaluation.semantic import evaluate_semantic_constraints
from sylph_tr.evaluation.semantic import parse_semantic_model
from sylph_tr.evaluation.security_benchmark import canonical_sha256
from sylph_tr.evaluation.security_benchmark import score_causal_localization


SEMANTIC_PRESERVATION_VERSION = "sylph-tr.bounded-semantic-preservation/1.0"
CONSERVATIVE_RELEVANCE_VERSION = "sylph-tr.conservative-attack-relevance/1.0"
COUNTERFACTUAL_EVIDENCE_VERSION = "sylph-tr.counterfactual-repair-evidence/1.1"

_ACTION_TOKEN = re.compile(r"\b([A-Za-z][A-Za-z0-9_]*)\s*\(")


def check_requirement_correction(parent_plan, candidate_plan, environment, *, template_id,
                                 parameters, job, host_contract, proposal=None,
                                 cancel_event=None, deadline=None):
    """Recheck actual semantic correction inputs; old proof/review is not reused.

    This is local correction evidence. Reachability, security, source fidelity
    and concrete refinement remain separate obligations after this check.
    """
    from sylph_tr.generation.repair.semantic_repair_contract import check_semantic_repair
    return check_semantic_repair(parent_plan, candidate_plan, environment,
        template_id=template_id, parameters=parameters, job=job,
        host_contract=host_contract, proposal=proposal,
        cancel_event=cancel_event, deadline=deadline)


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_semantic_constraints(source: str) -> tuple[SemanticConstraint, ...]:
    document = yaml.safe_load(source)
    if not isinstance(document, Mapping) or document.get("schema_version") != "2.0":
        raise ValueError("semantic contract must use schema_version 2.0")
    raw = document.get("constraints")
    if not isinstance(raw, list) or not raw:
        raise ValueError("semantic contract has no constraints")
    rows: list[SemanticConstraint] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise ValueError(f"constraints[{index}] is not an object")
        identifier = item.get("id")
        if not isinstance(identifier, str) or not identifier or identifier in seen:
            raise ValueError(f"constraints[{index}] has an invalid or duplicate id")
        seen.add(identifier)
        check_type = item.get("type")
        description = item.get("description")
        parameters = item.get("parameters", {})
        if not isinstance(check_type, str) or not isinstance(description, str):
            raise ValueError(f"constraints[{index}] has an invalid type or description")
        if not isinstance(parameters, Mapping):
            raise ValueError(f"constraints[{index}].parameters is not an object")
        rows.append(
            SemanticConstraint(
                constraint_id=identifier,
                check_type=check_type,
                description=description,
                expected=bool(item.get("expected", True)),
                mandatory=bool(item.get("mandatory", True)),
                parameters=dict(parameters),
            )
        )
    return tuple(rows)


def _action_interface_report(
    source: str,
    required_actions: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    model = parse_semantic_model([source])
    produced: dict[str, set[int]] = {}
    for rule in model.rules:
        for fact in rule.actions:
            produced.setdefault(fact.name, set()).add(len(fact.arguments))
    obligations = []
    for required in required_actions:
        name, arity = str(required["name"]), int(required["arity"])
        observed = arity in produced.get(name, set())
        obligations.append(
            {
                "name": name,
                "arity": arity,
                "observed_arities": sorted(produced.get(name, set())),
                "passed": observed,
            }
        )
    return {
        "passed": bool(obligations) and all(row["passed"] for row in obligations),
        "obligations": obligations,
        "produced_action_signatures": {
            name: sorted(arities) for name, arities in sorted(produced.items())
        },
    }


def build_semantic_preservation_certificate(
    before_source: str,
    after_source: str,
    *,
    semantic_contract_source: str,
    required_actions: Sequence[Mapping[str, Any]],
    requirement_packet_sha256: str,
    property_oracle_sha256: str,
    threat_model_sha256: str,
    after_proof_results: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Prove a bounded before/after preservation predicate by evaluation.

    A repair must satisfy the complete frozen contract, preserve every
    mandatory observation that held before repair, retain the visible event
    interface, and re-prove every hidden executability/security obligation.
    """

    constraints = load_semantic_constraints(semantic_contract_source)
    before = evaluate_semantic_constraints(before_source, constraints)
    after = evaluate_semantic_constraints(after_source, constraints)
    before_by_id = {row["id"]: row for row in before["obligations"]}
    after_by_id = {row["id"]: row for row in after["obligations"]}
    regressions = [
        identifier
        for identifier, prior in before_by_id.items()
        if prior["mandatory"]
        and prior["matched"]
        and not after_by_id.get(identifier, {}).get("matched", False)
    ]
    before_interface = _action_interface_report(before_source, required_actions)
    after_interface = _action_interface_report(after_source, required_actions)
    proof_rows = [dict(row) for row in after_proof_results]
    executable = [row for row in proof_rows if row.get("category") == "executability"]
    security = [row for row in proof_rows if row.get("category") != "executability"]
    executability_proved = bool(executable) and all(
        row.get("status") == "verified" for row in executable
    )
    security_goal_proved = bool(security) and all(
        row.get("status") == "verified" for row in security
    )
    bindings_valid = all(
        isinstance(value, str) and bool(re.fullmatch(r"[0-9a-f]{64}", value))
        for value in (
            requirement_packet_sha256,
            property_oracle_sha256,
            threat_model_sha256,
        )
    )
    checks = {
        "frozen_artifact_bindings_valid": bindings_valid,
        "before_visible_interface_present": before_interface["passed"],
        "after_visible_interface_present": after_interface["passed"],
        "all_previously_satisfied_contract_observations_preserved": not regressions,
        "complete_frozen_contract_satisfied_after_repair": after["passed"],
        "hidden_executability_reproved": executability_proved,
        "hidden_security_goals_reproved": security_goal_proved,
    }
    body = {
        "schema_version": SEMANTIC_PRESERVATION_VERSION,
        "passed": all(checks.values()),
        "claim": "bounded contract-relative semantic preservation",
        "before_source_sha256": _sha256_text(before_source),
        "after_source_sha256": _sha256_text(after_source),
        "semantic_contract_sha256": _sha256_text(semantic_contract_source),
        "requirement_packet_sha256": requirement_packet_sha256,
        "property_oracle_sha256": property_oracle_sha256,
        "threat_model_sha256": threat_model_sha256,
        "checks": checks,
        "regressed_obligation_ids": regressions,
        "before_contract": before,
        "after_contract": after,
        "before_interface": before_interface,
        "after_interface": after_interface,
        "proof_results": proof_rows,
        "interpretation_boundary": (
            "This certificate proves preservation only for the frozen finite "
            "contract, event interface, and hidden Tamarin obligations. It is not "
            "unrestricted natural-language equivalence."
        ),
    }
    return {**body, "certificate_sha256": canonical_sha256(body)}


def source_to_causal_protocol_ast(source: str) -> dict[str, Any]:
    model = parse_semantic_model([source])

    def fact(row: Any) -> dict[str, Any]:
        return {
            "name": row.name,
            "arguments": list(row.arguments),
            "persistent": row.persistent,
        }

    rules = [
        {
            "kind": "rule",
            "name": rule.name,
            "premises": [fact(row) for row in rule.premises],
            "actions": [fact(row) for row in rule.actions],
            "conclusions": [fact(row) for row in rule.conclusions],
        }
        for rule in model.rules
    ]
    body = {
        "schema_version": "sylph-tr.source-causal-projection/1.0",
        "source_sha256": _sha256_text(source),
        "rules": rules,
        "projection_boundary": "AST-lite rule/fact projection for conservative dependency analysis",
    }
    return {**body, "projection_sha256": canonical_sha256(body)}


def build_conservative_relevance_range(
    defective_source: str,
    attack_trace: Mapping[str, Any],
) -> dict[str, Any]:
    protocol_ast = source_to_causal_protocol_ast(defective_source)
    action_names = {
        fact["name"]
        for rule in protocol_ast["rules"]
        for fact in rule["actions"]
    }
    formula = str(attack_trace.get("counterexample_formula") or "")
    mentioned = sorted(set(_ACTION_TOKEN.findall(formula)) & action_names)
    property_ast = {
        "schema_version": "sylph-tr.attack-property-projection/1.0",
        "properties": [
            {
                "lemma_name": attack_trace.get("lemma"),
                "evidence_events": [{"action": name} for name in mentioned],
            }
        ],
    }
    graph = build_attack_dependency_graph(protocol_ast, property_ast, attack_trace)
    sliced = backward_slice_attack_graph(graph)
    body = {
        "schema_version": CONSERVATIVE_RELEVANCE_VERSION,
        "claim": "conservative attack-relevant range",
        "lemma": attack_trace.get("lemma"),
        "attack_dependency_graph": graph,
        "backward_slice": sliced,
        "implicated_rule_names": list(sliced["implicated_rule_names"]),
        "unique_root_cause_claimed": False,
        "minimal_root_cause_claimed": False,
        "interpretation_boundary": (
            "Rules in the range may influence the violation under a static typed "
            "over-approximation. Membership is not proof of necessity or uniqueness."
        ),
    }
    return {**body, "relevance_sha256": canonical_sha256(body)}


def build_counterfactual_repair_evidence(
    *,
    mutation_ground_truth: Mapping[str, Any],
    relevance_ranges: Sequence[Mapping[str, Any]],
    before_proof_results: Sequence[Mapping[str, Any]],
    after_proof_results: Sequence[Mapping[str, Any]],
    actual_changed_rule_names: Sequence[str],
    preservation_certificate: Mapping[str, Any],
) -> dict[str, Any]:
    truth = sorted(str(row) for row in mutation_ground_truth.get("fault_rule_names", []))
    changed = sorted(set(str(row) for row in actual_changed_rule_names))
    implicated = sorted(
        {
            str(rule)
            for relevance in relevance_ranges
            for rule in relevance.get("implicated_rule_names", [])
        }
    )
    before = {str(row.get("lemma")): str(row.get("status")) for row in before_proof_results}
    after = {str(row.get("lemma")): str(row.get("status")) for row in after_proof_results}
    attacked = sorted(lemma for lemma, status in before.items() if status == "falsified")
    eliminated = sorted(lemma for lemma in attacked if after.get(lemma) == "verified")
    previously_verified = sorted(
        lemma for lemma, status in before.items() if status == "verified"
    )
    preserved_verified = sorted(
        lemma for lemma in previously_verified if after.get(lemma) == "verified"
    )
    complete_recheck = bool(before) and set(before) <= set(after)
    footprint_exact = bool(truth) and changed == truth
    within_range = bool(changed) and set(changed) <= set(implicated)
    attack_eliminated = bool(attacked) and attacked == eliminated
    semantic_preservation = preservation_certificate.get("passed") is True
    checks = {
        "falsified_security_goal_observed_before": bool(attacked),
        "all_observed_attacks_eliminated_after_intervention": attack_eliminated,
        "after_results_cover_every_before_goal": complete_recheck,
        "all_previously_verified_goals_remain_verified": (
            previously_verified == preserved_verified
        ),
        "actual_patch_exactly_matches_hidden_mutation_footprint": footprint_exact,
        "patch_lies_within_conservative_relevance_range": within_range,
        "bounded_semantics_preserved_after_intervention": semantic_preservation,
    }
    score = score_causal_localization(
        mutation_ground_truth,
        {"ranked_rule_names": implicated},
    )
    body = {
        "schema_version": COUNTERFACTUAL_EVIDENCE_VERSION,
        "passed": all(checks.values()),
        "claim": "mutation-relative sufficient causal repair evidence",
        "checks": checks,
        "attacked_lemmas": attacked,
        "eliminated_lemmas": eliminated,
        "previously_verified_lemmas": previously_verified,
        "preserved_verified_lemmas": preserved_verified,
        "ground_truth_fault_rule_names": truth,
        "actual_changed_rule_names": changed,
        "conservative_relevance_rule_names": implicated,
        "localization_score": score,
        "relevance_range_hashes": [row.get("relevance_sha256") for row in relevance_ranges],
        "preservation_certificate_sha256": preservation_certificate.get("certificate_sha256"),
        "necessity_established": False,
        "unique_root_cause_established": False,
        "interpretation_boundary": (
            "The scoped intervention is sufficient for this injected mutation: it "
            "removes every observed counterexample and preserves the frozen bounded "
            "semantics. It does not establish that the edited rules are necessary, "
            "unique, or minimal causes for arbitrary natural vulnerabilities."
        ),
    }
    return {**body, "evidence_sha256": canonical_sha256(body)}


__all__ = [
    "CONSERVATIVE_RELEVANCE_VERSION",
    "COUNTERFACTUAL_EVIDENCE_VERSION",
    "SEMANTIC_PRESERVATION_VERSION",
    "build_conservative_relevance_range",
    "build_counterfactual_repair_evidence",
    "build_semantic_preservation_certificate",
    "load_semantic_constraints",
    "source_to_causal_protocol_ast",
]
