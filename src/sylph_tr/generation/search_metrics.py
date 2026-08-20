"""Machine-derived evaluation metrics for Tamarin generation/search runs."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping, Sequence


SEARCH_TERMINAL_STATUSES = (
    "rejected",
    "exhausted",
    "tool_error",
    "falsified",
    "verified",
)


def _stage_outcomes(report: Mapping[str, Any] | None) -> dict[str, list[str]]:
    outcomes: dict[str, list[str]] = defaultdict(list)
    if not isinstance(report, Mapping):
        return outcomes
    results = report.get("results", [])
    if not isinstance(results, list):
        return outcomes
    for result in results:
        if not isinstance(result, Mapping):
            continue
        stages = result.get("stages", [])
        if not isinstance(stages, list):
            continue
        for stage in stages:
            if isinstance(stage, Mapping):
                outcomes[str(stage.get("name", "unknown")).lower()].append(
                    str(stage.get("outcome", "unknown")).lower()
                )
    return outcomes


def _passed(outcomes: Mapping[str, Sequence[str]], *names: str) -> bool:
    rows = [item for name in names for item in outcomes.get(name, [])]
    return bool(rows) and all(item == "passed" for item in rows)


def aggregate_search_metrics(
    runs: Sequence[Mapping[str, Any]],
    *,
    pass_k: int = 4,
) -> dict[str, Any]:
    """Aggregate a common, machine-only metric set for all four modes."""

    total = len(runs)
    if total == 0:
        return {
            "cases": 0,
            "pass@1": 0.0,
            f"pass@{pass_k}": 0.0,
            "parse_rate": 0.0,
            "wellformed_rate": 0.0,
            "reachability_rate": 0.0,
            "property_verification_rate": 0.0,
            "semantic_fidelity_rate": 0.0,
            "complete_success_rate": 0.0,
            "average_model_calls": 0.0,
            "average_tamarin_calls": 0.0,
            "cache_hit_rate": 0.0,
            "average_search_depth": 0.0,
            "regression_rate": 0.0,
            "average_wall_seconds": 0.0,
            "status_counts": {status: 0 for status in SEARCH_TERMINAL_STATUSES},
            "token_cost": {"available": False, "total_tokens": None},
        }
    pass1 = passk = parsed = wellformed = reachable = properties = semantic = complete = 0
    model_calls = tamarin_calls = cache_hits = depth = regressions = attempts = 0
    wall = 0.0
    token_total = 0
    token_available = True
    status_counts = {status: 0 for status in SEARCH_TERMINAL_STATUSES}
    for run in runs:
        best = run.get("best_candidate", run)
        verification = (
            best.get("verification_report")
            if isinstance(best, Mapping)
            else None
        )
        if not isinstance(verification, Mapping):
            verification = run.get("tamarin_verification", {})
        outcomes = _stage_outcomes(verification)
        success = bool(run.get("verified_success"))
        status = str(run.get("status") or ("verified" if success else "rejected"))
        if status in status_counts:
            status_counts[status] += 1
        complete += int(success)
        pass1 += int(bool(run.get("pass_at_1", success)))
        candidates = run.get("candidate_outcomes", [])
        if isinstance(candidates, list) and candidates:
            passk += int(any(bool(item.get("verified_success")) for item in candidates[:pass_k] if isinstance(item, Mapping)))
        else:
            passk += int(success)
        parsed += int(_passed(outcomes, "parse", "syntax", "syntax_wellformed"))
        wellformed += int(_passed(outcomes, "wellformed", "wellformedness", "syntax_wellformed"))
        reachable += int(_passed(outcomes, "executability", "reachability"))
        properties += int(_passed(outcomes, "property_verification", "properties"))
        semantic_report = best.get("semantic_report", {}) if isinstance(best, Mapping) else {}
        semantic += int(bool(isinstance(semantic_report, Mapping) and semantic_report.get("passed")))
        consumed = run.get("consumed_budget", {})
        if not isinstance(consumed, Mapping):
            consumed = {}
        model_calls += int(consumed.get("model_calls", 0))
        tamarin_calls += int(consumed.get("tamarin_calls", 0))
        cache_hits += int(consumed.get("cache_hits", 0))
        depth += int(consumed.get("max_depth_reached", 0))
        wall += float(consumed.get("wall_seconds", 0.0))
        rows = run.get("attempts", [])
        if isinstance(rows, list):
            attempts += len(rows)
            regressions += sum(
                1 for item in rows if isinstance(item, Mapping) and item.get("outcome") == "regressed"
            )
        usage = run.get("token_usage")
        if isinstance(consumed.get("total_tokens"), int) and int(consumed["total_tokens"]) > 0:
            token_total += int(consumed["total_tokens"])
        elif isinstance(usage, Mapping) and isinstance(usage.get("total_tokens"), int):
            token_total += int(usage["total_tokens"])
        else:
            token_available = False
    return {
        "cases": total,
        "pass@1": pass1 / total,
        f"pass@{pass_k}": passk / total,
        "parse_rate": parsed / total,
        "wellformed_rate": wellformed / total,
        "reachability_rate": reachable / total,
        "property_verification_rate": properties / total,
        "semantic_fidelity_rate": semantic / total,
        "complete_success_rate": complete / total,
        "average_model_calls": model_calls / total,
        "average_tamarin_calls": tamarin_calls / total,
        "cache_hit_rate": cache_hits / max(1, cache_hits + tamarin_calls),
        "average_search_depth": depth / total,
        "regression_rate": regressions / max(1, attempts),
        "average_wall_seconds": wall / total,
        "status_counts": status_counts,
        "token_cost": {
            "available": token_available,
            "total_tokens": token_total if token_available else None,
        },
    }


def compare_generation_modes(
    runs_by_mode: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    pass_k: int = 4,
) -> dict[str, Any]:
    required = (
        "single_pass",
        "current_vost",
        "verifier_guided_beam_search",
        "verifier_guided_search_with_trajectory_memory",
    )
    return {
        "schema_version": "1.0",
        "machine_labelled": True,
        "modes": {
            mode: aggregate_search_metrics(runs_by_mode.get(mode, []), pass_k=pass_k)
            for mode in required
        },
    }


__all__ = ["aggregate_search_metrics", "compare_generation_modes"]
