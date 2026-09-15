"""Bind every v3 diagnostic to attack traces, conservative slices, and repairs."""

from __future__ import annotations

import argparse
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.generation.semantic_protocol_sketch import (  # noqa: E402
    SemanticSketchError,
    compile_semantic_protocol_sketch,
    default_semantic_decision,
    get_semantic_protocol_sketch,
    list_semantic_protocol_sketches,
    validate_semantic_decision,
)
from sylph_tr.hashing import canonical_sha256  # noqa: E402


def _status(case: Mapping[str, Any]) -> dict[str, str]:
    return {str(row["lemma"]): str(row["status"]) for row in case.get("proofs", [])}


def _semantic_payload(decision: Mapping[str, Any]) -> dict[str, Any]:
    ignored = {"artifact_id", "intent", "variation_operators", "active_diagnostic_id"}
    return {key: copy.deepcopy(value) for key, value in decision.items() if key not in ignored}


def _case(
    rows: list[Mapping[str, Any]],
    pilot_id: str,
    variant: str,
    diagnostic_id: str | None,
) -> Mapping[str, Any]:
    matches = [
        row for row in rows
        if row.get("pilot_id") == pilot_id
        and row.get("variant") == variant
        and row.get("diagnostic_id") == diagnostic_id
    ]
    if len(matches) != 1:
        raise ValueError(
            f"expected one verifier case: {pilot_id}/{variant}/{diagnostic_id}; found {len(matches)}"
        )
    return matches[0]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--matrix",
        type=Path,
        default=ROOT / "artifacts" / "semantic-sketch-v3-pilots" / "verification-matrix.json",
    )
    args = parser.parse_args()
    matrix = json.loads(args.matrix.read_text(encoding="utf-8"))
    if not isinstance(matrix, dict) or matrix.get("passed") is not True:
        raise ValueError("real-Tamarin verification matrix is absent or not passed")
    results = matrix.get("results")
    if not isinstance(results, list):
        raise ValueError("verification matrix has no results")
    output_dir = args.matrix.parent
    closures: list[dict[str, Any]] = []

    for public in list_semantic_protocol_sketches(public_only=True):
        pilot_id = str(public["pilot_id"])
        pilot = get_semantic_protocol_sketch(pilot_id, public_only=False)
        correct = _case(results, pilot_id, "correct", None)
        for diagnostic in pilot["diagnostic_profiles"]:
            diagnostic_id = str(diagnostic["diagnostic_id"])
            mutant = _case(results, pilot_id, "mutant", diagnostic_id)
            repair = _case(results, pilot_id, "repair", diagnostic_id)

            attack_decision = default_semantic_decision(
                pilot_id,
                intent="attack_evaluation",
                diagnostic_id=diagnostic_id,
            )
            online_rejected = False
            online_diagnostic = ""
            decision_diagnostics: list[dict[str, Any]] = []
            try:
                validate_semantic_decision(attack_decision, benchmark_mode=False)
            except SemanticSketchError as exc:
                online_rejected = True
                online_diagnostic = str(exc)
                admitted = validate_semantic_decision(attack_decision, benchmark_mode=True)
                decision_diagnostics = copy.deepcopy(admitted["decision_diagnostics"])

            falsified = [row for row in mutant["proofs"] if row.get("status") == "falsified"]
            trace_rules = sorted({
                str(rule)
                for proof in falsified
                for rule in (proof.get("attack_trace") or {}).get("rule_sequence", [])
            })
            conservative_slice = {
                "schema_version": "sylph-tr.conservative-attack-relevance/3.1",
                "claim": "conservative_related_range_not_unique_root_cause",
                "diagnostic_id": diagnostic_id,
                "constraint_id": diagnostic["constraint_id"],
                "falsified_lemmas": [str(row["lemma"]) for row in falsified],
                "trace_rule_union": trace_rules,
                "typed_mutation_path": copy.deepcopy(diagnostic["mutation_typed_path"]),
                "online_decision_diagnostics": decision_diagnostics,
                "complete_for_all_possible_causes": False,
                "counterfactual_repair_required_for_causal_evidence": True,
            }
            conservative_slice["slice_sha256"] = canonical_sha256(conservative_slice)

            correct_status = _status(correct)
            mutant_status = _status(mutant)
            repair_status = _status(repair)
            targets_eliminated = all(
                mutant_status.get(str(row["lemma"])) == "falsified"
                and repair_status.get(str(row["lemma"])) == "verified"
                for row in falsified
            )
            full_regression = correct_status == repair_status and all(
                value == "verified" for value in repair_status.values()
            )
            correct_decision = default_semantic_decision(pilot_id)
            repair_decision = default_semantic_decision(
                pilot_id,
                intent="repair",
                diagnostic_id=diagnostic_id,
            )
            correct_compiled = compile_semantic_protocol_sketch(correct_decision)
            repair_compiled = compile_semantic_protocol_sketch(repair_decision)
            property_frozen = canonical_sha256(correct_compiled["property_ast"]) == canonical_sha256(
                repair_compiled["property_ast"]
            )
            unmodified_semantics_preserved = _semantic_payload(correct_decision) == _semantic_payload(
                repair_decision
            )
            construction = repair.get("repair_construction") or {}
            construction_passed = construction.get("passed") is True and construction.get(
                "rule_semantics_equal_to_reviewed_repair_ir_model"
            ) is True
            preservation = {
                "schema_version": "sylph-tr.semantic-preservation/3.1",
                "property_ast_frozen": property_frozen,
                "unmodified_semantic_decisions_preserved": unmodified_semantics_preserved,
                "repair_is_typed_and_local": (
                    repair_compiled["scoped_ir"]["mutation_typed_path"]
                    == conservative_slice["typed_mutation_path"]
                ),
                "repair_replayed_from_mutant": construction_passed,
                "reference_correct_model_used_as_runtime_repair_input": False,
                "original_attack_eliminated": targets_eliminated,
                "full_security_property_regression_passed": full_regression,
                "correct_verdicts": correct_status,
                "mutant_verdicts": mutant_status,
                "repair_verdicts": repair_status,
            }
            preservation["passed"] = all(
                preservation[key] is True
                for key in (
                    "property_ast_frozen",
                    "unmodified_semantic_decisions_preserved",
                    "repair_is_typed_and_local",
                    "repair_replayed_from_mutant",
                    "original_attack_eliminated",
                    "full_security_property_regression_passed",
                )
            )
            preservation["report_sha256"] = canonical_sha256(preservation)
            closure = {
                "schema_version": "sylph-tr.semantic-diagnostic-closure/3.1",
                "pilot_id": pilot_id,
                "diagnostic_id": diagnostic_id,
                "positive_correct_profile": {
                    "rule_seal_passed": correct["rule_seals"]["passed"],
                    "all_properties_verified": all(value == "verified" for value in correct_status.values()),
                },
                "online_negative_profile": {
                    "rejected": online_rejected,
                    "diagnostic": online_diagnostic,
                    "constraint_id": diagnostic["constraint_id"],
                },
                "structurally_legal_attack_profile": {
                    "rule_seal_passed": mutant["rule_seals"]["passed"],
                    "falsified_target_count": len(falsified),
                    "attack_traces_present": all(row.get("attack_trace") for row in falsified),
                },
                "conservative_attack_slice": conservative_slice,
                "typed_repair": {
                    "operator": diagnostic["repair_operator"],
                    "typed_path": copy.deepcopy(diagnostic["mutation_typed_path"]),
                    "deterministic_patch_sha256": diagnostic["repair_patch_sha256"],
                    "construction": construction,
                },
                "semantic_preservation": preservation,
                "proof_evidence_sha256": canonical_sha256({
                    "correct": correct_status,
                    "mutant": mutant_status,
                    "repair": repair_status,
                    "matrix_path": str(args.matrix.resolve()),
                }),
            }
            closure["diagnostic_closed"] = (
                closure["positive_correct_profile"]["rule_seal_passed"] is True
                and closure["positive_correct_profile"]["all_properties_verified"] is True
                and online_rejected
                and closure["structurally_legal_attack_profile"]["rule_seal_passed"] is True
                and len(falsified) > 0
                and closure["structurally_legal_attack_profile"]["attack_traces_present"] is True
                and preservation["passed"] is True
            )
            closure["closure_sha256"] = canonical_sha256(closure)
            stem = (pilot_id + "__" + diagnostic_id).replace("/", "__").replace("-", "_")
            path = output_dir / f"{stem}__assurance.json"
            path.write_text(json.dumps(closure, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            closure["report_path"] = str(path.resolve())
            closures.append(closure)

    family_ids = {row["pilot_id"] for row in closures}
    family_closed = {
        pilot_id: all(row["diagnostic_closed"] for row in closures if row["pilot_id"] == pilot_id)
        for pilot_id in family_ids
    }
    summary = {
        "schema_version": "sylph-tr.semantic-sketch-v3-assurance-summary/2.0",
        "built_at": datetime.now(timezone.utc).isoformat(),
        "verification_matrix": str(args.matrix.resolve()),
        "family_count": len(family_ids),
        "closed_family_count": sum(family_closed.values()),
        "diagnostic_count": len(closures),
        "closed_diagnostic_count": sum(1 for row in closures if row["diagnostic_closed"]),
        "families": family_closed,
        "diagnostics": [
            {
                "pilot_id": row["pilot_id"],
                "diagnostic_id": row["diagnostic_id"],
                "diagnostic_closed": row["diagnostic_closed"],
                "report_path": row["report_path"],
                "closure_sha256": row["closure_sha256"],
            }
            for row in closures
        ],
    }
    summary["all_pilots_closed"] = (
        summary["family_count"] == summary["closed_family_count"] == 15
        and summary["diagnostic_count"] == summary["closed_diagnostic_count"] == 23
    )
    summary["summary_sha256"] = canonical_sha256(summary)
    summary_path = output_dir / "assurance-summary.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary["all_pilots_closed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
