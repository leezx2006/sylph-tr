"""Build a hash-validated, explicitly non-inferential Paper-B partial report."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Iterable, Mapping


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
TOOLS = ROOT / "tools" / "evaluation"
for path in (SRC, TOOLS):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from analyze_paper_b_results import (  # noqa: E402
    canonical_sha256,
    failure_category,
    primary_success,
)
from sylph_tr.benchmark.paper_b_experiment import write_json  # noqa: E402


EXPERIMENT = ROOT / "benchmarks" / "paper-b" / "full-experiment-v6-security-proof.json"
PARTS = ROOT / "artifacts" / "paper-b-full" / "v6-security-proof" / "full-720-parts"
OUTPUT = ROOT / "artifacts" / "paper-b-full" / "v6-security-proof" / "partial-analysis-387"


def percentile(values: Iterable[float], q: float) -> float | None:
    rows = sorted(float(value) for value in values)
    if not rows:
        return None
    position = (len(rows) - 1) * q
    lower = int(position)
    upper = min(lower + 1, len(rows) - 1)
    fraction = position - lower
    return rows[lower] * (1 - fraction) + rows[upper] * fraction


def distribution(values: Iterable[float]) -> dict[str, float | int | None]:
    rows = list(values)
    return {
        "n": len(rows),
        "sum": sum(rows),
        "median": percentile(rows, 0.5),
        "q1": percentile(rows, 0.25),
        "q3": percentile(rows, 0.75),
    }


def rate(count: int, n: int) -> float:
    return count / n if n else 0.0


def main() -> int:
    experiment = json.loads(EXPERIMENT.read_text(encoding="utf-8"))
    paths = sorted(PARTS.glob("*/records/*.json"))
    records = [json.loads(path.read_text(encoding="utf-8")) for path in paths]
    expected_hash = str(experiment["experiment_sha256"])
    by_key: dict[tuple[str, str, int], Mapping[str, Any]] = {}
    invalid_hashes: list[str] = []
    for row in records:
        key = (str(row["task_id"]), str(row["method"]), int(row["seed"]))
        if key in by_key:
            raise RuntimeError(f"duplicate partial cell: {key}")
        by_key[key] = row
        expected_record_hash = canonical_sha256(
            {name: value for name, value in row.items() if name != "record_sha256"}
        )
        if (
            row.get("experiment_sha256") != expected_hash
            or row.get("record_sha256") != expected_record_hash
        ):
            invalid_hashes.append(str(row.get("run_id")))
    if invalid_hashes:
        raise RuntimeError(f"invalid record hashes: {invalid_hashes[:5]}")

    task_by_id = {str(row["task_id"]): row for row in experiment["tasks"]}
    methods: dict[str, Any] = {}
    for method in experiment["methods"]:
        rows = [row for row in records if row["method"] == method]
        n = len(rows)
        primary = sum(primary_success(row) for row in rows)
        bounded = sum(bool(row.get("bounded_strict_completion")) for row in rows)
        executable = sum(bool(row.get("executability_proved")) for row in rows)
        security = sum(bool(row.get("security_goal_proved")) for row in rows)
        failed = sum(row.get("status") == "failed" for row in rows)
        provider_failed = sum(
            "model call failed" in str(row.get("error", "")).lower() for row in rows
        )
        methods[method] = {
            "n": n,
            "expected_n": len(experiment["tasks"]) * len(experiment["seeds"]),
            "completion_fraction": rate(n, len(experiment["tasks"]) * len(experiment["seeds"])),
            "primary_successes": primary,
            "primary_rate_observed": rate(primary, n),
            "bounded_strict_completion": bounded,
            "bounded_rate_observed": rate(bounded, n),
            "structural_success_but_primary_failure": sum(
                bool(row.get("bounded_strict_completion")) and not primary_success(row)
                for row in rows
            ),
            "executability_proved": executable,
            "security_goal_proved": security,
            "workflow_failed": failed,
            "provider_call_failed": provider_failed,
            "security_counterexample": sum(
                row.get("security_endpoint", {}).get("status") == "counterexample"
                for row in rows
            ),
            "failure_taxonomy": dict(
                sorted(Counter(failure_category(row) for row in rows).items())
            ),
            "model_calls": distribution(
                float(row.get("model_usage", {}).get("call_count", 0)) for row in rows
            ),
            "total_tokens": distribution(
                float(row.get("model_usage", {}).get("total_tokens", 0)) for row in rows
            ),
            "duration_seconds": distribution(
                float(row.get("duration_seconds", 0)) for row in rows
            ),
        }

    families: dict[str, Any] = {}
    for family in sorted({str(task["protocol_family"]) for task in experiment["tasks"]}):
        rows = [
            row
            for row in records
            if str(task_by_id[str(row["task_id"])]["protocol_family"]) == family
        ]
        families[family] = {
            "n": len(rows),
            "expected_n": 72,
            "primary_successes": sum(primary_success(row) for row in rows),
            "primary_rate_observed": rate(sum(primary_success(row) for row in rows), len(rows)),
        }

    property_groups: dict[str, Any] = {}
    for row in records:
        properties = tuple(
            sorted(
                str(value)
                for value in task_by_id[str(row["task_id"])].get("security_properties", [])
                if str(value) != "executability"
            )
        )
        label = "+".join(properties) or "no_security_goal"
        group = property_groups.setdefault(label, {"n": 0, "primary_successes": 0})
        group["n"] += 1
        group["primary_successes"] += int(primary_success(row))
    for group in property_groups.values():
        group["primary_rate_observed"] = rate(group["primary_successes"], group["n"])

    proof_verdicts = Counter()
    for row in records:
        for proof in row.get("security_endpoint", {}).get("proofs", []):
            proof_verdicts[
                f"{proof.get('property_kind', 'unknown')}:{proof.get('status', 'missing')}"
            ] += 1

    paired_coverage: dict[str, Any] = {}
    units_by_method = {
        method: {
            (str(row["task_id"]), int(row["seed"])): row
            for row in records
            if row["method"] == method
        }
        for method in experiment["methods"]
    }
    for left_index, left in enumerate(experiment["methods"]):
        for right in experiment["methods"][left_index + 1 :]:
            common = sorted(set(units_by_method[left]) & set(units_by_method[right]))
            paired_coverage[f"{left}__vs__{right}"] = {
                "common_units": len(common),
                "left_primary": sum(primary_success(units_by_method[left][key]) for key in common),
                "right_primary": sum(primary_success(units_by_method[right][key]) for key in common),
            }

    total_primary = sum(primary_success(row) for row in records)
    total_bounded = sum(bool(row.get("bounded_strict_completion")) for row in records)
    body = {
        "schema_version": "sylph-tr.paper-b-partial-analysis/1.0",
        "status": "partial_non_inferential",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "experiment_sha256": expected_hash,
        "record_set_sha256": hashlib.sha256(
            "\n".join(sorted(str(row["record_sha256"]) for row in records)).encode("utf-8")
        ).hexdigest(),
        "integrity": {
            "record_count": len(records),
            "unique_cells": len(by_key),
            "invalid_record_hashes": [],
            "expected_workflows": int(experiment["workflow_count"]),
            "completion_fraction": rate(len(records), int(experiment["workflow_count"])),
        },
        "overall": {
            "primary_successes": total_primary,
            "primary_rate_observed": rate(total_primary, len(records)),
            "bounded_strict_completion": total_bounded,
            "bounded_rate_observed": rate(total_bounded, len(records)),
            "structural_success_but_primary_failure": sum(
                bool(row.get("bounded_strict_completion")) and not primary_success(row)
                for row in records
            ),
            "workflow_failed": sum(row.get("status") == "failed" for row in records),
            "provider_call_failed": sum(
                "model call failed" in str(row.get("error", "")).lower() for row in records
            ),
            "model_calls": distribution(
                float(row.get("model_usage", {}).get("call_count", 0)) for row in records
            ),
            "total_tokens": distribution(
                float(row.get("model_usage", {}).get("total_tokens", 0)) for row in records
            ),
        },
        "methods": methods,
        "protocol_families": families,
        "security_property_groups": property_groups,
        "proof_verdicts": dict(sorted(proof_verdicts.items())),
        "paired_coverage": paired_coverage,
        "interpretation_boundary": (
            "The 387 records are an order-dependent, method-imbalanced partial matrix. "
            "Observed rates are descriptive only; no confirmatory comparison, p-value, "
            "or complete-matrix effect claim is valid."
        ),
    }
    body["analysis_sha256"] = canonical_sha256(body)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    write_json(OUTPUT / "summary.json", body)

    lines = [
        "# Paper B V6 partial report: 387/720",
        "",
        "> Status: partial and non-inferential. Method completion is imbalanced; rates below are descriptive only.",
        "",
        f"- Experiment: `{expected_hash}`",
        f"- Record-set hash: `{body['record_set_sha256']}`",
        f"- Integrity: {len(records)}/{len(records)} unique, hash-valid records",
        f"- Primary endpoint: {total_primary}/{len(records)} ({rate(total_primary, len(records)):.1%})",
        f"- Old structural endpoint: {total_bounded}/{len(records)} ({rate(total_bounded, len(records)):.1%})",
        f"- Structural success but proof failure: {body['overall']['structural_success_but_primary_failure']}",
        "",
        "| Method | n/expected | Proof endpoint | Structural | Provider failures | Median calls | Median tokens |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for method in experiment["methods"]:
        row = methods[method]
        lines.append(
            f"| `{method}` | {row['n']}/{row['expected_n']} | "
            f"{row['primary_successes']} ({row['primary_rate_observed']:.1%}) | "
            f"{row['bounded_strict_completion']} ({row['bounded_rate_observed']:.1%}) | "
            f"{row['provider_call_failed']} | {row['model_calls']['median']:.1f} | "
            f"{row['total_tokens']['median']:.0f} |"
        )
    lines.extend(
        [
            "",
            "## Interpretation",
            "",
            "The old structural endpoint substantially exceeds the proof endpoint. "
            "Static action-schema generation is the strongest observed method in this partial set. "
            "The two proof-backed online methods are dominated by provider-call failures and have "
            "no observed security-proof success. This does not isolate the causal effect of online "
            "constraints because the matrix is incomplete and multi-call transport reliability is confounded.",
            "",
            "No McNemar test, bootstrap interval, or final method ranking is reported from this partial matrix.",
            "",
        ]
    )
    (OUTPUT / "REPORT.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(json.dumps({"records": len(records), "primary": total_primary, "bounded": total_bounded, "output": str(OUTPUT), "analysis_sha256": body["analysis_sha256"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
