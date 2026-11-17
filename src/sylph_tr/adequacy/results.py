"""Validation and paired analysis for semantic-feedback experiment results."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import math
import random
from typing import Any, Mapping, Sequence

from .experiment import SEMANTIC_FEEDBACK_CONDITIONS


RESULT_SET_SCHEMA_VERSION = "sylph-tr.semantic-feedback-results/1.0"
RESULT_ANALYSIS_SCHEMA_VERSION = "sylph-tr.semantic-feedback-analysis/1.0"
TERMINAL_STATUSES = {"accepted", "rejected", "timeout", "error"}


def _canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def build_semantic_feedback_result_set(
    public_design: Mapping[str, Any], runs: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    result = {
        "schema_version": RESULT_SET_SCHEMA_VERSION,
        "public_design_sha256": public_design.get("public_design_sha256"),
        "runs": [deepcopy(dict(row)) for row in runs],
    }
    result["result_set_sha256"] = _canonical_hash(result)
    validation = validate_semantic_feedback_results(public_design, result)
    if validation["passed"] is not True:
        raise ValueError(
            "semantic feedback results are invalid: "
            + ", ".join(validation["violations"])
        )
    return result


def validate_semantic_feedback_results(
    public_design: Any, raw: Any
) -> dict[str, Any]:
    violations: list[str] = []
    if not isinstance(public_design, Mapping) or not isinstance(raw, Mapping):
        return {"passed": False, "violations": ["results.input_object"]}
    public_without_hash = {
        key: value
        for key, value in public_design.items()
        if key != "public_design_sha256"
    }
    if public_design.get("public_design_sha256") != _canonical_hash(public_without_hash):
        violations.append("public.hash")
    if raw.get("schema_version") != RESULT_SET_SCHEMA_VERSION:
        violations.append("results.schema_version")
    if raw.get("public_design_sha256") != public_design.get("public_design_sha256"):
        violations.append("results.public_binding")
    raw_without_hash = {
        key: value for key, value in raw.items() if key != "result_set_sha256"
    }
    if raw.get("result_set_sha256") != _canonical_hash(raw_without_hash):
        violations.append("results.hash")

    blocks = public_design.get("blocks")
    runs = raw.get("runs")
    budgets = public_design.get("budgets")
    if not isinstance(blocks, list) or not isinstance(runs, list):
        return {
            "passed": False,
            "violations": list(dict.fromkeys([*violations, "results.partitions"])),
        }
    expected = {
        (str(block.get("pair_id")), condition)
        for block in blocks
        if isinstance(block, Mapping)
        for condition in SEMANTIC_FEEDBACK_CONDITIONS
    }
    block_by_pair = {
        str(block.get("pair_id")): block
        for block in blocks
        if isinstance(block, Mapping)
    }
    observed: set[tuple[str, str]] = set()
    initial_by_pair: dict[str, set[str]] = {}
    budget_names = {
        "model_calls": "model_call_budget",
        "tamarin_calls": "tamarin_call_budget",
        "rounds": "max_rounds",
    }
    for row in runs:
        if not isinstance(row, Mapping):
            violations.append("results.run_object")
            continue
        pair_id = row.get("pair_id")
        condition = row.get("condition")
        key = (str(pair_id), str(condition))
        if key in observed:
            violations.append("results.duplicate_run")
        observed.add(key)
        block = block_by_pair.get(str(pair_id))
        if block is None or condition not in SEMANTIC_FEEDBACK_CONDITIONS:
            violations.append("results.unknown_run")
            continue
        for field in ("case_id", "family", "split", "model", "seed"):
            if row.get(field) != block.get(field):
                violations.append(f"results.run_{field}")
        initial_hash = row.get("initial_candidate_sha256")
        final_hash = row.get("final_candidate_sha256")
        if not isinstance(initial_hash, str) or len(initial_hash) != 64:
            violations.append("results.initial_candidate_hash")
        else:
            initial_by_pair.setdefault(str(pair_id), set()).add(initial_hash)
        if not isinstance(final_hash, str) or len(final_hash) != 64:
            violations.append("results.final_candidate_hash")
        if row.get("terminal_status") not in TERMINAL_STATUSES:
            violations.append("results.terminal_status")
        for field in ("posthoc_prover_passed", "posthoc_adequacy_passed"):
            if not isinstance(row.get(field), bool):
                violations.append(f"results.{field}")
        if not isinstance(row.get("accepted_by_condition"), bool):
            violations.append("results.accepted_by_condition")
        prover = row.get("posthoc_prover_passed") is True
        adequate = row.get("posthoc_adequacy_passed") is True
        expected_acceptance = prover if condition == "prover_only" else prover and adequate
        if row.get("accepted_by_condition") is not expected_acceptance:
            violations.append("results.acceptance_replay")
        if (row.get("terminal_status") == "accepted") is not expected_acceptance:
            violations.append("results.terminal_replay")
        for result_name, budget_name in budget_names.items():
            value = row.get(result_name)
            limit = budgets.get(budget_name) if isinstance(budgets, Mapping) else None
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
                or not isinstance(limit, int)
                or value > limit
            ):
                violations.append(f"results.budget_{result_name}")
    if observed != expected:
        violations.append("results.complete_factorial")
    if any(len(hashes) != 1 for hashes in initial_by_pair.values()) or set(
        initial_by_pair
    ) != set(block_by_pair):
        violations.append("results.paired_initial_candidate")
    return {
        "schema_version": RESULT_SET_SCHEMA_VERSION,
        "passed": not violations,
        "violations": list(dict.fromkeys(violations)),
        "expected_runs": len(expected),
        "observed_runs": len(observed),
        "result_set_sha256": raw.get("result_set_sha256"),
    }


def _exact_mcnemar(wins: int, losses: int) -> float:
    discordant = wins + losses
    if discordant == 0:
        return 1.0
    tail = min(wins, losses)
    probability = sum(
        math.comb(discordant, index) for index in range(tail + 1)
    ) / (2**discordant)
    return min(1.0, 2.0 * probability)


def _percentile(values: Sequence[float], probability: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return 0.0
    position = (len(ordered) - 1) * probability
    left = math.floor(position)
    right = math.ceil(position)
    if left == right:
        return ordered[left]
    fraction = position - left
    return ordered[left] * (1 - fraction) + ordered[right] * fraction


def _cluster_bootstrap(
    differences: Mapping[str, Sequence[int]], *, samples: int, seed: int
) -> list[float]:
    cases = sorted(differences)
    rng = random.Random(seed)
    draws: list[float] = []
    for _ in range(samples):
        values: list[int] = []
        for _ in cases:
            values.extend(differences[rng.choice(cases)])
        draws.append(sum(values) / len(values))
    return draws


def analyze_semantic_feedback_results(
    public_design: Mapping[str, Any],
    result_set: Mapping[str, Any],
    *,
    bootstrap_samples: int = 10_000,
    bootstrap_seed: int = 20260821,
) -> dict[str, Any]:
    validation = validate_semantic_feedback_results(public_design, result_set)
    if validation["passed"] is not True:
        raise ValueError("cannot analyze invalid result set: " + ", ".join(validation["violations"]))
    if bootstrap_samples < 100:
        raise ValueError("bootstrap_samples must be at least 100")
    runs = [dict(row) for row in result_set["runs"]]
    by_condition: dict[str, dict[str, Any]] = {}
    for condition in SEMANTIC_FEEDBACK_CONDITIONS:
        rows = [row for row in runs if row["condition"] == condition]
        strict = [
            row["posthoc_prover_passed"] and row["posthoc_adequacy_passed"]
            for row in rows
        ]
        false_accepts = [
            row["accepted_by_condition"] and not is_strict
            for row, is_strict in zip(rows, strict)
        ]
        by_condition[condition] = {
            "runs": len(rows),
            "accepted": sum(row["accepted_by_condition"] for row in rows),
            "strict_success": sum(strict),
            "strict_success_rate": sum(strict) / len(rows),
            "false_accepts": sum(false_accepts),
            "timeouts": sum(row["terminal_status"] == "timeout" for row in rows),
            "mean_model_calls": sum(row["model_calls"] for row in rows) / len(rows),
            "mean_tamarin_calls": sum(row["tamarin_calls"] for row in rows) / len(rows),
        }

    indexed = {
        (row["pair_id"], row["condition"]): row
        for row in runs
    }
    primary_differences: dict[str, list[int]] = {}
    wins = losses = ties = 0
    for block in public_design["blocks"]:
        pair_id = block["pair_id"]
        detect = indexed[(pair_id, "adequacy_detect")]
        feedback = indexed[(pair_id, "adequacy_feedback")]
        detect_strict = bool(
            detect["posthoc_prover_passed"] and detect["posthoc_adequacy_passed"]
        )
        feedback_strict = bool(
            feedback["posthoc_prover_passed"] and feedback["posthoc_adequacy_passed"]
        )
        difference = int(feedback_strict) - int(detect_strict)
        primary_differences.setdefault(str(block["case_id"]), []).append(difference)
        if difference > 0:
            wins += 1
        elif difference < 0:
            losses += 1
        else:
            ties += 1
    all_differences = [
        value for values in primary_differences.values() for value in values
    ]
    bootstrap = _cluster_bootstrap(
        primary_differences, samples=bootstrap_samples, seed=bootstrap_seed
    )
    analysis = {
        "schema_version": RESULT_ANALYSIS_SCHEMA_VERSION,
        "public_design_sha256": public_design["public_design_sha256"],
        "result_set_sha256": result_set["result_set_sha256"],
        "condition_summary": by_condition,
        "primary_paired_comparison": {
            "contrast": "adequacy_feedback_minus_adequacy_detect_strict_success",
            "unit": "paired model-seed block; uncertainty clustered by requirement",
            "wins": wins,
            "losses": losses,
            "ties": ties,
            "risk_difference": sum(all_differences) / len(all_differences),
            "cluster_bootstrap_95": [
                _percentile(bootstrap, 0.025),
                _percentile(bootstrap, 0.975),
            ],
            "bootstrap_samples": bootstrap_samples,
            "bootstrap_seed": bootstrap_seed,
            "exact_mcnemar_two_sided_p": _exact_mcnemar(wins, losses),
        },
        "scope_note": (
            "Confirmatory claims require a confirmatory_frozen public design and "
            "candidate-blind dual-adjudicated private contracts."
        ),
    }
    analysis["analysis_sha256"] = _canonical_hash(analysis)
    return analysis


__all__ = [
    "RESULT_ANALYSIS_SCHEMA_VERSION",
    "RESULT_SET_SCHEMA_VERSION",
    "analyze_semantic_feedback_results",
    "build_semantic_feedback_result_set",
    "validate_semantic_feedback_results",
]
