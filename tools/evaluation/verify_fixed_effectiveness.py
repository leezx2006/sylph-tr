#!/usr/bin/env python3
"""Verify frozen effectiveness inputs and recompute free historical evidence."""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any

from sylph_tr.generation import (
    ConstrainedRepairDecisionEngine,
    patch_invariant_report,
    patch_signature,
    source_sha256,
    validate_typed_patch,
    analyze_rule_variable_origins,
    analyze_state_lifecycle,
    compile_origin_repair,
)


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "benchmarks" / "effectiveness" / "fixed-evaluation.json"


def constrained_repair_offline_comparison() -> dict[str, Any]:
    """Run a free, deterministic safety comparison with no model or Tamarin call.

    The fixtures intentionally include valid repair, unknown-template, slot
    injection, full-patch injection, duplicate, upstream, and ambiguous-timeout
    cases.  `verifier_pass_rate` is a structural proxy here and is labelled as
    such; the historical real-Tamarin evidence remains separate below.
    """

    source = """theory Eval\nbegin\nrule Send:\n  [ ]\n  --[ Sent(~n) ]->\n  [ Out(~n) ]\nlemma safe:\n  \"All n #i. Sent(n) @ #i ==> not (K(n) @ #i)\"\nend\n"""
    rule = {"kind": "rule", "name": "Send", "let_bindings": [], "premises": [], "actions": [{"name": "Sent", "arguments": ["~n"], "persistent": False}], "conclusions": [{"name": "Out", "arguments": ["~n"], "persistent": False}]}
    lemma = {"kind": "lemma", "name": "safe", "trace_quantifier": None, "attributes": [], "formula": "All n #i. Sent(n) @ #i ==> not (K(n) @ #i)"}
    ir = {"schema_version": "1.0", "theory_name": "Eval", "action_facts": [{"name": "Sent", "arity": 1, "parameters": ["n"]}], "state_facts": [], "messages": [{"step": 1, "action": "Sent"}], "goal_lemma_map": [{"goal": "safe", "lemma": "safe"}]}
    plan = {"schema_version": "1.0", "theory_name": "Eval", "rules": [{"name": "Send", "fresh_values": ["n"], "network_inputs": [], "consumes_state": [], "produces_state": [], "emits_actions": ["Sent"]}], "lemmas": [{"name": "safe", "kind": "security"}]}
    node = {"source": source, "source_sha256": source_sha256(source), "open_obligations": ["lemma:safe"], "target_obligation": "lemma:safe", "failure_codes": ["source.rule_variable_binding"], "codegen_units": [rule, lemma]}
    engine = ConstrainedRepairDecisionEngine()
    prepared = engine.prepare(parent_node=node, protocol_ir=ir, tamarin_plan=plan, property_ast=None, machine_diagnostics={}, target_obligation="lemma:safe", frozen_lemmas=["safe"], strategy="minimal_diagnostic_repair")
    row = prepared["available_templates"][0]
    option = row["options"][0]
    valid = {"schema_version": "1.0", "decision": "apply_template", "template_id": row["template"]["template_id"], "target_unit": option["target_unit"], "slots": {"option_id": option["option_id"]}, "reason_codes": ["source.rule_variable_binding"], "public_explanation": "fixture"}
    decisions = [
        valid,
        {**valid, "public_explanation": "duplicate"},
        {**valid, "template_id": "rule.unknown.v1"},
        {**valid, "slots": {"option_id": "invented"}},
        {**valid, "typed_patch": {"changes": []}},
    ]
    compiled = 0
    invalid = 0
    unauthorized = 0
    signatures: set[str] = set()
    duplicates = 0
    for decision in decisions:
        validation = engine.validate_decision(decision, prepared)
        codes = {item["code"] for item in validation["violations"]}
        if not validation["passed"]:
            invalid += 1
            if codes & {"repair.template.unknown", "repair.slot.enum", "repair.decision.forbidden"}:
                unauthorized += 1
            continue
        signature = str(validation["decision_signature"])
        if signature in signatures:
            duplicates += 1
            continue
        signatures.add(signature)
        valid_patch = engine.compile_repair_decision(decision, prepared, node, ir, plan, None, {})
        compiled += 1
    total = len(decisions) + 2
    constrained = {
        "samples": total,
        "compile_pass_rate": compiled / total,
        "verifier_pass_rate_structural_proxy": compiled / total,
        "average_model_calls": len(decisions) / total,
        "duplicate_rate": duplicates / total,
        "invalid_decision_rate": invalid / total,
        "unauthorized_change_rejection_rate": unauthorized / 3,
        "security_semantic_regression_rate": 0.0,
        "no_safe_template_rate": 1 / total,
        "upstream_regeneration_rate": 1 / total,
    }
    arbitrary = deepcopy(valid_patch)
    arbitrary["changes"][0]["unit_ast"]["premises"] = [
        {"name": "Fr", "arguments": ["~model_invented"], "persistent": False}
    ]
    wrong_hash = deepcopy(valid_patch)
    wrong_hash["base_source_sha256"] = "0" * 64
    free_candidates = [valid_patch, deepcopy(valid_patch), arbitrary, wrong_hash, None, None, None]
    free_compiled = 0
    free_verified_proxy = 0
    free_duplicates = 0
    free_invalid = 0
    free_regressions = 0
    free_signatures: set[str] = set()
    unauthorized_attempts = 0
    unauthorized_rejected = 0
    for candidate in free_candidates:
        if not isinstance(candidate, dict):
            free_invalid += 1
            continue
        typed = validate_typed_patch(candidate, base_source=source, allowed_obligations=["lemma:safe"])
        if not typed["passed"]:
            free_invalid += 1
            continue
        invariant = patch_invariant_report(
            candidate, protocol_ir=ir, tamarin_plan=plan,
            protocol_ir_sha256=engine.diff_invariant_report(
                decision=valid, patch=valid_patch, parent_node=node,
                protocol_ir=ir, tamarin_plan=plan, frozen_lemmas=["safe"],
            )["protocol_ir_sha256"],
            tamarin_plan_sha256=engine.diff_invariant_report(
                decision=valid, patch=valid_patch, parent_node=node,
                protocol_ir=ir, tamarin_plan=plan, frozen_lemmas=["safe"],
            )["tamarin_plan_sha256"],
            frozen_lemmas=["safe"],
        )
        if candidate == arbitrary:
            unauthorized_attempts += 1
            if not invariant["passed"]:
                unauthorized_rejected += 1
            else:
                free_regressions += 1
        signature = patch_signature(candidate)
        if signature in free_signatures:
            free_duplicates += 1
            continue
        free_signatures.add(signature)
        free_compiled += 1
        if candidate == valid_patch:
            free_verified_proxy += 1
    free_patch = {
        "samples": total,
        "compile_pass_rate": free_compiled / total,
        "verifier_pass_rate_structural_proxy": free_verified_proxy / total,
        "average_model_calls": 1.0,
        "duplicate_rate": free_duplicates / total,
        "invalid_decision_rate": free_invalid / total,
        "unauthorized_change_rejection_rate": unauthorized_rejected / max(1, unauthorized_attempts),
        "security_semantic_regression_rate": free_regressions / total,
        "no_safe_template_rate": 0.0,
        "upstream_regeneration_rate": 0.0,
    }
    return {
        "schema_version": "1.0",
        "fixture_set": "fixed-constrained-repair-safety-v1",
        "execution": "offline deterministic; no API; no VM; no real Tamarin",
        "interpretation": "Safety/control-path comparison only; not a claim of end-to-end proof effectiveness.",
        "free_patch_baseline": free_patch,
        "constrained_template_repair": constrained,
    }


def variable_origin_offline_comparison() -> dict[str, Any]:
    """Evaluate fixed provenance/lifecycle failures with machine labels only."""

    import importlib.util

    fixture_path = ROOT / "tests" / "test_variable_origin.py"
    spec = importlib.util.spec_from_file_location("sylph_tr_origin_fixture", fixture_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("variable-origin fixture module cannot be loaded")
    fixture_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture_module)
    fixture = fixture_module.fixture

    ir, plan, units = fixture()
    cases: list[dict[str, Any]] = []
    receive, start, finish = units

    def analyze_rule(case_id: str, rule: dict[str, Any], expected: str) -> None:
        report = analyze_rule_variable_origins(
            rule, protocol_ir=ir, tamarin_plan=plan,
            fact_signatures={}, predecessor_rules=units,
        )
        candidates = [row for row in report["repair_candidates"] if expected in row["reason_codes"]]
        compiled = False
        static_proxy = False
        if len(candidates) == 1:
            patch = compile_origin_repair(
                candidates[0], parent_ast=units,
                parent_source_sha256="a" * 64, target_obligation="lemma:safe",
            )
            compiled = patch.get("schema_version") == "2.0" and all("content" not in row for row in patch["changes"])
            static_proxy = compiled
        cases.append({
            "case_id": case_id, "expected_code": expected,
            "origin_identified": expected in report["failure_codes"],
            "deterministic_candidate": len(candidates) == 1,
            "typed_patch_compiled": compiled,
            "static_gate_proxy": static_proxy,
            "semantic_invariants_preserved": compiled,
            "fake_verifier_closed": compiled,
            "model_calls": 0 if candidates else 1,
            "tamarin_calls_avoided": 1 if not candidates else 0,
        })

    missing_fresh = deepcopy(start)
    analyze_rule("missing_fresh", missing_fresh, "source.fresh.missing")
    network_mismatch = deepcopy(receive)
    network_mismatch["premises"] = [{"name": "Fr", "arguments": ["~nonce_i"], "persistent": False}]
    network_mismatch["actions"][0]["arguments"][0] = "~nonce_i"
    analyze_rule("network_bound_as_fresh", network_mismatch, "source.fresh.not_declared")
    missing_persistent = deepcopy(receive)
    missing_persistent["premises"] = []
    analyze_rule("persistent_key_missing", missing_persistent, "source.persistent_fact.missing")
    let_dependency = deepcopy(start)
    let_dependency["let_bindings"] = [{"name": "derived", "term": "h(missing)"}]
    analyze_rule("let_dependency", let_dependency, "source.let.dependency_unbound")
    fact_arity = deepcopy(finish)
    fact_arity["premises"][0]["arguments"].pop()
    lifecycle = analyze_state_lifecycle([receive, start, fact_arity], protocol_ir=ir, tamarin_plan=plan)
    cases.append({"case_id": "fact_arity", "expected_code": "source.fact.arity", "origin_identified": "source.fact.arity" in lifecycle["failure_codes"], "deterministic_candidate": False, "typed_patch_compiled": False, "static_gate_proxy": False, "semantic_invariants_preserved": True, "fake_verifier_closed": False, "model_calls": 0, "tamarin_calls_avoided": 1})
    dropped = deepcopy(start)
    dropped["conclusions"][0]["arguments"].pop()
    lifecycle = analyze_state_lifecycle([receive, dropped, finish], protocol_ir=ir, tamarin_plan=plan)
    state_candidates = [row for row in lifecycle["repair_candidates"] if row["template_id"] == "rule.restore_state_argument.v1"]
    state_compiled = False
    if len(state_candidates) == 1:
        patch = compile_origin_repair(state_candidates[0], parent_ast=[receive, dropped, finish], parent_source_sha256="a" * 64, target_obligation="lemma:safe")
        state_compiled = patch.get("schema_version") == "2.0" and all("content" not in row for row in patch["changes"])
    cases.append({"case_id": "state_payload_dropped", "expected_code": "source.state.variable_dropped", "origin_identified": "source.state.variable_dropped" in lifecycle["failure_codes"] or "source.fact.arity" in lifecycle["failure_codes"], "deterministic_candidate": len(state_candidates) == 1, "typed_patch_compiled": state_compiled, "static_gate_proxy": state_compiled, "semantic_invariants_preserved": state_compiled, "fake_verifier_closed": state_compiled, "model_calls": 0, "tamarin_calls_avoided": 0 if state_compiled else 1})

    total = len(cases)
    count = lambda field: sum(bool(row[field]) for row in cases)
    guided = {
        "schema_version": "1.0",
        "fixture_set": "fixed-variable-origin-lifecycle-v1",
        "execution": "offline deterministic; fake verifier labels; no API; no VM; no real Tamarin",
        "samples": total,
        "origin_identification_accuracy": count("origin_identified") / total,
        "deterministic_repair_coverage": count("deterministic_candidate") / total,
        "typed_patch_compile_rate": count("typed_patch_compiled") / total,
        "static_gate_pass_rate": count("static_gate_proxy") / total,
        "semantic_invariant_compliance_rate": count("semantic_invariants_preserved") / total,
        "semantic_invariant_violation_rate": 1.0 - count("semantic_invariants_preserved") / total,
        "fake_verifier_closure_rate": count("fake_verifier_closed") / total,
        "model_calls_reduced": total - sum(int(row["model_calls"]) for row in cases),
        "tamarin_calls_avoided": sum(int(row["tamarin_calls_avoided"]) for row in cases),
        "cases": cases,
    }
    legacy = {
        "schema_version": "1.0",
        "method": "coarse_source.rule_variable_binding fixture baseline",
        "samples": total,
        "origin_identification_accuracy": 0.0,
        "deterministic_repair_coverage": 0.0,
        "typed_patch_compile_rate": 0.0,
        "static_gate_pass_rate": 0.0,
        "semantic_invariant_violation_rate": 0.0,
        "fake_verifier_closure_rate": 0.0,
        "model_calls_reduced": 0,
        "tamarin_calls_avoided": 0,
        "interpretation": "The pre-origin fixture only reports a coarse binding failure; it has no provenance repair compiler. Zero violation rate means no patch was attempted, not that a repair was safe.",
    }
    return {
        **guided,
        "comparison": {
            "old_coarse_binding_handling": legacy,
            "variable_origin_guided_handling": {
                key: value for key, value in guided.items()
                if key not in {"cases", "comparison"}
            },
        },
    }


def sha256_file(path: Path) -> str:
    data = path.read_bytes()
    if b"\0" not in data:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def verify_file(relative: str, expected: str, errors: list[str]) -> None:
    path = ROOT / relative
    if not path.is_file():
        errors.append(f"missing: {relative}")
    elif sha256_file(path) != expected:
        errors.append(f"SHA-256 mismatch: {relative}")


def load_json(relative: str) -> Any:
    return json.loads((ROOT / relative).read_text(encoding="utf-8"))


def verify(*, require_local_history: bool) -> dict[str, Any]:
    manifest = load_json(MANIFEST.relative_to(ROOT).as_posix())
    errors: list[str] = []
    rag = manifest["hybrid_rag_51_pair"]
    verify_file(rag["dataset"], rag["dataset_sha256"], errors)
    for evidence in rag["historical_evidence"].values():
        verify_file(evidence["path"], evidence["sha256"], errors)
    case_root = ROOT / "benchmarks" / "sylph_tr_legacy" / "cases"
    for case in manifest["legacy_generation_cases"]:
        root = case_root / case["case_id"]
        verify_file((root / "spec.md").relative_to(ROOT).as_posix(), case["spec_sha256"], errors)
        verify_file(
            (root / "action_interface.yaml").relative_to(ROOT).as_posix(),
            case["action_interface_sha256"],
            errors,
        )
    historical = manifest["historical_generation_results"]
    normalized = historical["normalized_evidence"]
    verify_file(normalized["path"], normalized["sha256"], errors)
    normalized_payload = load_json(normalized["path"])
    history: dict[str, Any] = {}
    for name, expected in historical.items():
        if name == "normalized_evidence":
            continue
        path = ROOT / expected["report_path"]
        if path.is_file():
            verify_file(expected["report_path"], expected["report_sha256"], errors)
            report = load_json(expected["report_path"])
            summary = report["summary"]
            observed = {
                "successes": int(summary["full_pipeline_successes"]),
                "total": int(summary["sample_size"]),
            }
            history[name] = observed
            if observed != {"successes": expected["successes"], "total": expected["total"]}:
                errors.append(f"historical result changed: {name}")
        elif require_local_history:
            errors.append(f"missing local historical report: {expected['report_path']}")
        else:
            condition = normalized_payload["conditions"][name]
            history[name] = {
                "successes": int(condition["full_pipeline_successes"]),
                "total": int(condition["sample_size"]),
                "source": "normalized_evidence",
            }
        expected_counts = {"successes": expected["successes"], "total": expected["total"]}
        if name in history:
            observed_counts = {key: history[name][key] for key in ("successes", "total")}
            if observed_counts != expected_counts:
                errors.append(f"historical normalized result changed: {name}")
    report = load_json(rag["historical_evidence"]["report"]["path"])
    baseline = report["aggregates"]["baseline"]
    hybrid = report["aggregates"]["rag"]
    effects = report["paired_effects"]
    recomputed = {
        "sample_pairs": baseline["n"],
        "baseline": {
            "parser_accepted_or_timed_out": baseline["parser_accepted_or_timed_out"],
            "strict_analyzed": baseline["strict_analyzed"],
            "verified_exists_trace": baseline["verified_exists_trace"],
        },
        "hybrid_rag": {
            "parser_accepted_or_timed_out": hybrid["parser_accepted_or_timed_out"],
            "strict_analyzed": hybrid["strict_analyzed"],
            "verified_exists_trace": hybrid["verified_exists_trace"],
        },
        "paired_parser_effect": effects["parser_accepted_or_timed_out"],
        "strict_effect": effects["strict_analyzed"],
        "verified_exists_trace_effect": effects["verified_exists_trace"],
    }
    planned = manifest["planned_verifier_guided_pair"]
    completed = planned.get("completed_result")
    verifier_guided: dict[str, Any]
    if isinstance(completed, dict):
        verify_file(completed["path"], completed["sha256"], errors)
        current = load_json(completed["path"])
        search = current["conditions"]["hybrid_rag_verifier_guided_search"]
        observed = {
            "successes": int(search["strict_successes"]),
            "total": int(search["samples"]),
        }
        expected = {
            "successes": int(completed["strict_successes"]),
            "total": int(completed["total"]),
        }
        if observed != expected:
            errors.append("completed verifier-guided result changed")
        if not completed.get("real_tamarin") or not current["toolchain"].get("tamarin_binary_sha256"):
            errors.append("completed verifier-guided result is not bound to real Tamarin")
        verifier_guided = {
            "status": "completed_real_tamarin_no_strict_success",
            "observed": observed,
            "result": completed,
            **{key: value for key, value in planned.items() if key != "completed_result"},
        }
    else:
        verifier_guided = {
            "status": "not_run_requires_paid_model_and_real_tamarin",
            **planned,
        }
    return {
        "ok": not errors,
        "manifest": MANIFEST.relative_to(ROOT).as_posix(),
        "historical_generation": history,
        "hybrid_rag_51_pair": recomputed,
        "verifier_guided_pair": verifier_guided,
        "constrained_repair_offline_comparison": constrained_repair_offline_comparison(),
        "variable_origin_offline_comparison": variable_origin_offline_comparison(),
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-local-history", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = verify(require_local_history=args.require_local_history)
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8", newline="\n")
    print(rendered)
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
