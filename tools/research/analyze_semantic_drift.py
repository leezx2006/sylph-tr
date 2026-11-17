"""Recompute paper-facing semantic-drift tables from a raw experiment report."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]


def _wilson(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    proportion = successes / total
    denominator = 1.0 + z * z / total
    center = (proportion + z * z / (2.0 * total)) / denominator
    margin = z * math.sqrt(
        proportion * (1.0 - proportion) / total
        + z * z / (4.0 * total * total)
    ) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def _terminal(row: dict[str, Any]) -> str:
    if not row["dsl_gate_passed"] or not row["compile_passed"]:
        return "validity_killed"
    if row["tamarin_status"] == "timeout":
        return "verifier_timeout"
    if row["tamarin_status"] == "error":
        return "verifier_error"
    verdicts = set(row.get("tamarin_lemma_results", {}).values())
    if "falsified" in verdicts:
        return "property_falsified"
    if row["tamarin_all_lemmas_verified"] and not row["adequacy_passed"]:
        return "verified_inadequate"
    if row["tamarin_all_lemmas_verified"] and row["adequacy_passed"]:
        return "verified_adequate"
    return "other_incomplete"


def analyze(report: dict[str, Any]) -> dict[str, Any]:
    rows = report["rows"]
    gold = [row for row in rows if row["mutation"] is None]
    mutants = [row for row in rows if row["mutation"] is not None]
    terminal = Counter(_terminal(row) for row in mutants)
    if sum(terminal.values()) != len(mutants):
        raise AssertionError("terminal categories must partition all mutants")

    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in mutants:
        group = row["mutation"].get("correlation_group")
        if group:
            groups[str(group)].append(row)
    factorial = []
    condition_counts: dict[str, Counter[str]] = defaultdict(Counter)
    operator_condition = {
        "drop_model_action_binding": "model_only",
        "drop_property_event_binding": "property_only",
        "joint_drop_action_binding": "joint",
    }
    for group, selected in sorted(groups.items()):
        cells = {}
        for row in selected:
            condition = operator_condition.get(row["mutation"]["operator"])
            if not condition:
                continue
            cell = {
                "case_id": row["case_id"],
                "static_pass": bool(row["dsl_gate_passed"] and row["compile_passed"]),
                "tamarin_verified": bool(row["tamarin_all_lemmas_verified"]),
                "adequacy_pass": bool(row["adequacy_passed"]),
                "terminal": _terminal(row),
            }
            cells[condition] = cell
            condition_counts[condition]["total"] += 1
            condition_counts[condition]["static_pass"] += int(cell["static_pass"])
            condition_counts[condition]["tamarin_verified"] += int(cell["tamarin_verified"])
            condition_counts[condition]["adequacy_pass"] += int(cell["adequacy_pass"])
        factorial.append({"correlation_group": group, "cells": cells})

    family_rows = []
    for family in sorted({str(row["family"]) for row in mutants}):
        selected = [row for row in mutants if row["family"] == family]
        family_rows.append(
            {
                "family": family,
                "mutants": len(selected),
                "static_survivors": sum(row["dsl_gate_passed"] and row["compile_passed"] for row in selected),
                "verified_inadequate": sum(_terminal(row) == "verified_inadequate" for row in selected),
                "certificate_killed": sum(not row["adequacy_passed"] for row in selected),
            }
        )

    # Paired counterfactual intervention: both decisions see the same compiled
    # candidate and Tamarin result; the only changed component is the
    # independent semantic-adequacy gate.
    gold_baseline_accepted = sum(
        bool(row["tamarin_all_lemmas_verified"]) for row in gold
    )
    gold_gated_accepted = sum(
        bool(row["tamarin_all_lemmas_verified"] and row["adequacy_passed"])
        for row in gold
    )
    mutant_baseline_accepted = sum(
        bool(row["tamarin_all_lemmas_verified"]) for row in mutants
    )
    mutant_gated_accepted = sum(
        bool(row["tamarin_all_lemmas_verified"] and row["adequacy_passed"])
        for row in mutants
    )
    baseline_false_acceptance_rate = mutant_baseline_accepted / len(mutants)
    gated_false_acceptance_rate = mutant_gated_accepted / len(mutants)

    analysis = {
        "schema_version": "sylph-tr.semantic-drift-analysis/1.0",
        "source_experiment_id": report["experiment_id"],
        "source_semantic_result_sha256": report["semantic_result_sha256"],
        "gold": {
            "cases": len(gold),
            "all_verified": sum(row["tamarin_all_lemmas_verified"] for row in gold),
            "adequacy_passed": sum(row["adequacy_passed"] for row in gold),
        },
        "mutant_terminal_partition": dict(sorted(terminal.items())),
        "factorial_2x2": {
            "groups": factorial,
            "aggregate_cells": {name: dict(counter) for name, counter in sorted(condition_counts.items())},
            "cluster_level_note": "Three correlation groups are development mechanisms, not an inferential sample; no confirmatory p-value is reported.",
        },
        "by_family": family_rows,
        "paired_gate_intervention": {
            "unit": "same candidate and same Tamarin result under both decisions",
            "baseline_rule": "accept iff all generated Tamarin lemmas verify",
            "intervention_rule": "baseline acceptance AND independent contract passes",
            "gold": {
                "cases": len(gold),
                "baseline_accepted": gold_baseline_accepted,
                "gated_accepted": gold_gated_accepted,
                "retention_rate": gold_gated_accepted / len(gold),
            },
            "mutants": {
                "cases": len(mutants),
                "baseline_false_accepted": mutant_baseline_accepted,
                "gated_false_accepted": mutant_gated_accepted,
                "baseline_false_acceptance_rate": baseline_false_acceptance_rate,
                "baseline_false_acceptance_wilson_95": _wilson(
                    mutant_baseline_accepted, len(mutants)
                ),
                "gated_false_acceptance_rate": gated_false_acceptance_rate,
                "absolute_reduction": (
                    baseline_false_acceptance_rate - gated_false_acceptance_rate
                ),
                "relative_reduction": (
                    1.0 - gated_false_acceptance_rate / baseline_false_acceptance_rate
                    if baseline_false_acceptance_rate
                    else 0.0
                ),
            },
            "scope_note": "Development mutation intervention, not natural-generation accuracy or a frozen confirmatory estimate.",
        },
        "primary_development_estimate": {
            "verified_inadequate_among_static_survivors": report["summary"]["verified_but_inadequate_among_static_survivors"],
            "wilson_95": report["summary"]["verified_but_inadequate_wilson_95"],
        },
    }
    analysis["analysis_sha256"] = hashlib.sha256(
        json.dumps(analysis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return analysis


def render_markdown(analysis: dict[str, Any]) -> str:
    terminal = analysis["mutant_terminal_partition"]
    aggregate = analysis["factorial_2x2"]["aggregate_cells"]
    estimate = analysis["primary_development_estimate"]
    intervention = analysis["paired_gate_intervention"]
    intervention_mutants = intervention["mutants"]
    intervention_gold = intervention["gold"]
    low, high = estimate["wilson_95"]
    lines = [
        "# Semantic-drift development analysis",
        "",
        "> Development-only mechanism study; not a frozen natural-generation result.",
        "",
        "## Mutually exclusive terminal outcomes",
        "",
        "| Outcome | Mutants |",
        "|---|---:|",
    ]
    labels = {
        "validity_killed": "Rejected by Typed DSL / deterministic compilation",
        "property_falsified": "Analyzed by Tamarin; at least one lemma falsified",
        "verified_inadequate": "All generated lemmas verified; independent contract failed",
        "verifier_error": "Tamarin error",
        "verifier_timeout": "Tamarin timeout",
        "verified_adequate": "All lemmas and contract passed",
        "other_incomplete": "Other incomplete",
    }
    for key, count in terminal.items():
        lines.append(f"| {labels.get(key, key)} | {count} |")
    lines.extend(
        [
            "",
            f"Among static survivors, {estimate['verified_inadequate_among_static_survivors']:.1%} were verified but inadequate (Wilson 95% CI {low:.1%}–{high:.1%}).",
            "",
            "## Correlated payload-erasure controls",
            "",
            "| Condition | N | Static pass | Tamarin all-lemma verified | Contract pass |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for condition in ("model_only", "property_only", "joint"):
        row = aggregate[condition]
        lines.append(f"| {condition.replace('_', ' ')} | {row['total']} | {row.get('static_pass', 0)} | {row.get('tamarin_verified', 0)} | {row.get('adequacy_pass', 0)} |")
    lines.extend(
        [
            "",
            "The three correlation groups are development mechanisms, not an inferential sample. The table supports the causal escape pattern but not a population prevalence claim.",
            "",
            "## Paired semantic-gate intervention",
            "",
            "| Population | Candidates | Verified-only accepted | Adequacy-gated accepted |",
            "|---|---:|---:|---:|",
            f"| Gold | {intervention_gold['cases']} | {intervention_gold['baseline_accepted']} | {intervention_gold['gated_accepted']} |",
            f"| Semantic mutants | {intervention_mutants['cases']} | {intervention_mutants['baseline_false_accepted']} | {intervention_mutants['gated_false_accepted']} |",
            "",
            f"On this development mutation suite, the gate reduces false acceptance by {intervention_mutants['absolute_reduction']:.1%} absolute ({intervention_mutants['relative_reduction']:.1%} relative) while retaining {intervention_gold['retention_rate']:.1%} of gold models.",
            "This is a same-candidate counterfactual intervention, not a claim about natural-generation accuracy or a frozen test set.",
            "",
            "## By protocol family",
            "",
            "| Family | Mutants | Static survivors | Verified inadequate | Certificate killed |",
            "|---|---:|---:|---:|---:|",
        ]
    )
    for row in analysis["by_family"]:
        lines.append(f"| {row['family']} | {row['mutants']} | {row['static_survivors']} | {row['verified_inadequate']} | {row['certificate_killed']} |")
    lines.extend(["", f"Analysis hash: `{analysis['analysis_sha256']}`", ""])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, default=ROOT / "artifacts/research/semantic-drift-extended-v2-real-tamarin.json")
    parser.add_argument("--output-json", type=Path, default=ROOT / "artifacts/research/semantic-drift-extended-v2-analysis.json")
    parser.add_argument("--output-markdown", type=Path, default=ROOT / "artifacts/research/semantic-drift-extended-v2-analysis.md")
    args = parser.parse_args()
    analysis = analyze(json.loads(args.input.read_text(encoding="utf-8")))
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(analysis, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.output_markdown.write_text(render_markdown(analysis), encoding="utf-8")
    print(json.dumps({"analysis_sha256": analysis["analysis_sha256"], "terminal": analysis["mutant_terminal_partition"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
