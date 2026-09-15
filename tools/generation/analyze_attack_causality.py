#!/usr/bin/env python3
"""Create an auditable causal-slice and rollback report for one Paper-B record."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.generation import (  # noqa: E402
    AttackCausalityError,
    analyze_direct_attack_causality,
)
from sylph_tr.hashing import canonical_sha256  # noqa: E402


def _load_object(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain one JSON object")
    return value


def analyze_record(record: Mapping[str, Any], *, record_path: Path) -> dict[str, Any]:
    generation = record.get("generation")
    endpoint = record.get("security_endpoint")
    if not isinstance(generation, Mapping):
        raise ValueError("record has no direct-generation evidence")
    if not isinstance(endpoint, Mapping):
        raise ValueError("record has no security endpoint")
    state = generation.get("state")
    ledger = generation.get("trace")
    bundle = endpoint.get("property_bundle")
    traces = endpoint.get("attack_traces")
    if not isinstance(state, Mapping) or not isinstance(ledger, list):
        raise ValueError("record generation state or ledger is malformed")
    if not isinstance(bundle, Mapping) or not isinstance(bundle.get("property_ast"), Mapping):
        raise ValueError("record property bundle is malformed")
    if not isinstance(traces, list) or not traces:
        raise ValueError("record contains no Tamarin attack trace")

    analyses: list[dict[str, Any]] = []
    for trace in traces:
        if not isinstance(trace, Mapping):
            continue
        try:
            analyses.append(
                analyze_direct_attack_causality(
                    state,
                    bundle["property_ast"],
                    trace,
                    generation_ledger=ledger,
                )
            )
        except AttackCausalityError as exc:
            failure = {
                "schema_version": "sylph-tr.attack-causal-analysis-error/1.0",
                "status": "analysis_failed_closed",
                "attack_trace_sha256": canonical_sha256(trace),
                "error": str(exc),
            }
            failure["analysis_sha256"] = canonical_sha256(failure)
            analyses.append(failure)
    body = {
        "schema_version": "sylph-tr.paper-b-causal-analysis-report/1.0",
        "record_path": str(record_path.resolve()),
        "record_file_sha256": hashlib.sha256(record_path.read_bytes()).hexdigest(),
        "record_sha256": record.get("record_sha256"),
        "run_id": record.get("run_id"),
        "method": record.get("method"),
        "security_endpoint_status": endpoint.get("status"),
        "analysis_count": len(analyses),
        "rollback_selected_count": sum(
            row.get("status") == "rollback_selected" for row in analyses
        ),
        "analyses": analyses,
        "claim_boundary": (
            "Rollback is selected from a conservative backwards may-slice and a "
            "content-addressed generation ledger; it is not a unique-cause claim."
        ),
    }
    body["report_sha256"] = canonical_sha256(body)
    return body


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("record", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    record_path = args.record.resolve()
    report = analyze_record(_load_object(record_path), record_path=record_path)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({
        "output": str(args.output.resolve()),
        "run_id": report["run_id"],
        "analysis_count": report["analysis_count"],
        "rollback_selected_count": report["rollback_selected_count"],
        "report_sha256": report["report_sha256"],
    }, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

