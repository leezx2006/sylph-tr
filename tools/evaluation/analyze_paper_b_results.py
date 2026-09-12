"""Merge and analyze a frozen Paper-B experiment.

The script fails closed unless all expected task/method/seed cells are present,
unique, hash-bound to the frozen experiment, and internally self-hashed.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import random
import shutil
import statistics
import sys
from typing import Any, Iterable, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import write_json  # noqa: E402


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def percentile(values: Sequence[float], probability: float) -> float | None:
    if not values:
        return None
    rows = sorted(float(value) for value in values)
    if len(rows) == 1:
        return rows[0]
    position = (len(rows) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return rows[lower]
    weight = position - lower
    return rows[lower] * (1.0 - weight) + rows[upper] * weight


def distribution(values: Iterable[float]) -> dict[str, Any]:
    rows = [float(value) for value in values]
    return {
        "n": len(rows),
        "median": percentile(rows, 0.5),
        "q1": percentile(rows, 0.25),
        "q3": percentile(rows, 0.75),
        "mean": statistics.fmean(rows) if rows else None,
    }


def primary_success(record: Mapping[str, Any]) -> bool:
    """Use the proof endpoint when present; retain read-only V4 compatibility."""

    if "primary_endpoint_passed" in record:
        return bool(record.get("primary_endpoint_passed"))
    return bool(record.get("bounded_strict_completion"))


def mcnemar_exact(left: Sequence[bool], right: Sequence[bool]) -> dict[str, Any]:
    if len(left) != len(right):
        raise ValueError("paired vectors have different lengths")
    left_only = sum(a and not b for a, b in zip(left, right))
    right_only = sum(b and not a for a, b in zip(left, right))
    discordant = left_only + right_only
    if discordant == 0:
        p_value = 1.0
    else:
        tail = sum(math.comb(discordant, k) for k in range(min(left_only, right_only) + 1))
        p_value = min(1.0, 2.0 * tail / (2**discordant))
    return {
        "left_only": left_only,
        "right_only": right_only,
        "discordant": discordant,
        "p_value_two_sided_exact": p_value,
    }


def clustered_bootstrap(
    by_key: Mapping[tuple[str, int, str], Mapping[str, Any]],
    task_ids: Sequence[str],
    seeds: Sequence[int],
    left: str,
    right: str,
    *,
    replicates: int,
    rng: random.Random,
) -> dict[str, Any]:
    observed = statistics.fmean(
        float(primary_success(by_key[(task, seed, left)]))
        - float(primary_success(by_key[(task, seed, right)]))
        for task in task_ids
        for seed in seeds
    )
    samples: list[float] = []
    for _ in range(replicates):
        selected = [rng.choice(task_ids) for _ in task_ids]
        samples.append(
            statistics.fmean(
                float(primary_success(by_key[(task, seed, left)]))
                - float(primary_success(by_key[(task, seed, right)]))
                for task in selected
                for seed in seeds
            )
        )
    return {
        "difference_left_minus_right": observed,
        "ci95_low": percentile(samples, 0.025),
        "ci95_high": percentile(samples, 0.975),
        "replicates": replicates,
        "cluster": "task_id",
    }


def failure_category(record: Mapping[str, Any]) -> str:
    if primary_success(record):
        return "success"
    error = str(record.get("error", "")).lower()
    if "http 402" in error:
        return "provider_balance"
    if (
        "http " in error
        or "api request" in error
        or "model call failed" in error
        or "codex cli exited" in error
        or "request timed out" in error
    ):
        return "provider_transport"
    if "token ceiling" in error or "budget exhausted" in error:
        return "budget_exhausted"
    if "required json object" in error or "envelope failed" in error:
        return "structured_output_invalid"
    if "rejected-proposal" in error or "branch rejection" in error:
        return "online_rejection"
    if "action " in error and "rejected" in error:
        return "posthoc_replay_rejection"
    if not bool(record.get("static_good", False)) and record.get("static_good_applicable", True):
        return "static_semantic_failure"
    if not bool(record.get("contract_covered", False)):
        return "contract_missing"
    if not bool(record.get("tamarin_accepted", False)):
        return "tamarin_rejection"
    if not bool(record.get("executability_proved", False)):
        return "executability_not_proved"
    if not bool(record.get("security_goal_proved", False)):
        endpoint = record.get("security_endpoint", {})
        if isinstance(endpoint, Mapping) and endpoint.get("status") == "counterexample":
            return "security_counterexample"
        return "security_goal_not_proved"
    return "other_failure"


def holm_adjust(comparisons: list[dict[str, Any]]) -> None:
    ordered = sorted(
        enumerate(comparisons),
        key=lambda item: float(item[1]["mcnemar"]["p_value_two_sided_exact"]),
    )
    running = 0.0
    total = len(ordered)
    for rank, (_, row) in enumerate(ordered):
        raw = float(row["mcnemar"]["p_value_two_sided_exact"])
        running = max(running, min(1.0, (total - rank) * raw))
        row["mcnemar"]["p_value_holm"] = running


def copy_evidence(parts_root: Path, output_dir: Path) -> list[Path]:
    records_dir = output_dir / "records"
    sources_dir = output_dir / "sources"
    records_dir.mkdir(parents=True, exist_ok=True)
    sources_dir.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for part in sorted(path for path in parts_root.iterdir() if path.is_dir()):
        for source in sorted((part / "records").glob("*.json")):
            target = records_dir / source.name
            if target.exists() and target.read_bytes() != source.read_bytes():
                raise RuntimeError(f"conflicting duplicate record: {source.name}")
            shutil.copyfile(source, target)
            copied.append(target)
        for source in sorted((part / "sources").glob("*.spthy")):
            target = sources_dir / source.name
            if target.exists() and target.read_bytes() != source.read_bytes():
                raise RuntimeError(f"conflicting duplicate source: {source.name}")
            shutil.copyfile(source, target)
    return sorted(set(copied))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "full-experiment-v4.json",
    )
    parser.add_argument(
        "--parts-root",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "confirmatory-v4-parts",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "confirmatory-v4",
    )
    parser.add_argument("--bootstrap-replicates", type=int, default=10_000)
    args = parser.parse_args()

    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    output_dir = args.output_dir.resolve()
    paths = copy_evidence(args.parts_root.resolve(), output_dir)
    records = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    expected_hash = str(experiment["experiment_sha256"])
    expected = {
        (str(task["task_id"]), int(seed), str(method))
        for task in experiment["tasks"]
        for seed in experiment["seeds"]
        for method in experiment["methods"]
    }
    by_key: dict[tuple[str, int, str], Mapping[str, Any]] = {}
    invalid_hashes: list[str] = []
    for row in records:
        key = (str(row["task_id"]), int(row["seed"]), str(row["method"]))
        if key in by_key:
            raise RuntimeError(f"duplicate paired cell: {key}")
        by_key[key] = row
        expected_record_hash = canonical_sha256(
            {name: value for name, value in row.items() if name != "record_sha256"}
        )
        if row.get("experiment_sha256") != expected_hash or row.get("record_sha256") != expected_record_hash:
            invalid_hashes.append(str(row.get("run_id")))
    missing = sorted(expected - set(by_key))
    unexpected = sorted(set(by_key) - expected)
    if missing or unexpected or invalid_hashes or len(records) != int(experiment["workflow_count"]):
        raise RuntimeError(
            f"incomplete evidence: records={len(records)}, missing={len(missing)}, "
            f"unexpected={len(unexpected)}, invalid_hashes={len(invalid_hashes)}"
        )

    task_ids = [str(task["task_id"]) for task in experiment["tasks"]]
    seeds = [int(seed) for seed in experiment["seeds"]]
    methods = [str(method) for method in experiment["methods"]]
    method_rows: dict[str, list[Mapping[str, Any]]] = {
        method: [by_key[(task, seed, method)] for task in task_ids for seed in seeds]
        for method in methods
    }
    summaries: dict[str, Any] = {}
    for method, rows in method_rows.items():
        successes = [row for row in rows if primary_success(row)]
        summaries[method] = {
            "n": len(rows),
            "primary_successes": len(successes),
            "primary_rate": len(successes) / len(rows),
            "bounded_strict_completion": sum(bool(row.get("bounded_strict_completion")) for row in rows),
            "executability_proved": sum(bool(row.get("executability_proved")) for row in rows),
            "security_goal_proved": sum(bool(row.get("security_goal_proved")) for row in rows),
            "static_good": sum(bool(row.get("static_good")) for row in rows),
            "contract_covered": sum(bool(row.get("contract_covered")) for row in rows),
            "tamarin_accepted": sum(bool(row.get("tamarin_accepted")) for row in rows),
            "model_calls": distribution(row.get("model_usage", {}).get("call_count", 0) for row in rows),
            "total_tokens": distribution(row.get("model_usage", {}).get("total_tokens", 0) for row in rows),
            "duration_seconds": distribution(row.get("duration_seconds", 0) for row in rows),
            "successful_total_tokens": distribution(
                row.get("model_usage", {}).get("total_tokens", 0) for row in successes
            ),
            "failure_taxonomy": dict(sorted(Counter(failure_category(row) for row in rows).items())),
        }

    comparisons: list[dict[str, Any]] = []
    rng = random.Random(20260824)
    for left_index, left in enumerate(methods):
        for right in methods[left_index + 1 :]:
            left_vector = [primary_success(by_key[(task, seed, left)]) for task in task_ids for seed in seeds]
            right_vector = [primary_success(by_key[(task, seed, right)]) for task in task_ids for seed in seeds]
            comparisons.append(
                {
                    "left": left,
                    "right": right,
                    "mcnemar": mcnemar_exact(left_vector, right_vector),
                    "cluster_bootstrap": clustered_bootstrap(
                        by_key,
                        task_ids,
                        seeds,
                        left,
                        right,
                        replicates=args.bootstrap_replicates,
                        rng=rng,
                    ),
                }
            )
    holm_adjust(comparisons)

    families: dict[str, Any] = {}
    task_family = {str(task["task_id"]): str(task["protocol_family"]) for task in experiment["tasks"]}
    for family in sorted(set(task_family.values())):
        family_tasks = [task for task in task_ids if task_family[task] == family]
        families[family] = {
            method: {
                "n": len(family_tasks) * len(seeds),
                "primary_successes": sum(
                    primary_success(by_key[(task, seed, method)])
                    for task in family_tasks
                    for seed in seeds
                ),
            }
            for method in methods
        }

    pareto: list[str] = []
    for method in methods:
        rate = float(summaries[method]["primary_rate"])
        tokens = float(summaries[method]["total_tokens"]["median"] or 0)
        dominated = any(
            other != method
            and float(summaries[other]["primary_rate"]) >= rate
            and float(summaries[other]["total_tokens"]["median"] or 0) <= tokens
            and (
                float(summaries[other]["primary_rate"]) > rate
                or float(summaries[other]["total_tokens"]["median"] or 0) < tokens
            )
            for other in methods
        )
        if not dominated:
            pareto.append(method)

    body: dict[str, Any] = {
        "schema_version": "sylph-tr.paper-b-statistical-analysis/1.0",
        "experiment_sha256": expected_hash,
        "record_count": len(records),
        "integrity": {
            "complete": True,
            "unique_cells": len(by_key),
            "invalid_record_hashes": [],
            "missing_cells": [],
            "unexpected_cells": [],
        },
        "methods": summaries,
        "pairwise_comparisons": comparisons,
        "protocol_families": families,
        "success_cost_pareto": pareto,
        "analysis_policy": experiment["analysis_policy"],
    }
    body["analysis_sha256"] = canonical_sha256(body)
    write_json(output_dir / "summary.json", body)

    inference_label = (
        "exploratory"
        if str(experiment.get("status", "")).startswith("exploratory")
        else "confirmatory"
    )
    markdown = [
        f"# Paper B {inference_label} results",
        "",
        f"Experiment hash: `{expected_hash}`",
        f"Integrity: complete ({len(records)}/{experiment['workflow_count']} unique workflows)",
        "",
        "Primary endpoint: `executability_proved AND security_goal_proved`.",
        "",
        "| Method | Proof endpoint | Rate | Median calls | Median tokens | Median seconds |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for method in methods:
        row = summaries[method]
        markdown.append(
            f"| `{method}` | {row['primary_successes']}/{row['n']} | {row['primary_rate']:.3f} | "
            f"{row['model_calls']['median']:.1f} | {row['total_tokens']['median']:.1f} | "
            f"{row['duration_seconds']['median']:.2f} |"
        )
    markdown.extend(["", "## Pairwise exact tests", ""])
    for row in comparisons:
        boot = row["cluster_bootstrap"]
        test = row["mcnemar"]
        markdown.append(
            f"- `{row['left']}` minus `{row['right']}`: {boot['difference_left_minus_right']:.3f} "
            f"(task-cluster bootstrap 95% CI {boot['ci95_low']:.3f} to {boot['ci95_high']:.3f}); "
            f"McNemar exact p={test['p_value_two_sided_exact']:.4g}, Holm p={test['p_value_holm']:.4g}."
        )
    markdown.extend(["", "Pareto methods: " + ", ".join(f"`{row}`" for row in pareto), ""])
    (output_dir / "RESULTS.md").write_text("\n".join(markdown), encoding="utf-8", newline="\n")
    print(json.dumps({"records": len(records), "analysis_sha256": body["analysis_sha256"], "output": str(output_dir)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
