"""Run the legacy fixed signed-challenge vertical-slice baseline."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
import sys
import time
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

from sylph_tr.benchmark.semantic_action_pipeline import (
    SemanticActionPipelineConfig,
    run_semantic_action_pipeline,
)
from sylph_tr.benchmark.signature_operator_pilot import (
    build_signature_operator_pilot_cases,
)
from sylph_tr.generation.executable_protocol_operator import (
    compose_signed_challenge_vertical_slice,
)
from sylph_tr.verification.checker import resolve_tamarin_binary
from sylph_tr.generation.signature_fixed_goal_baseline import compose_signature_goal_fixed_baseline
from sylph_tr.hashing import canonical_sha256
from tools.evaluation.strict_verdict_summary import strict_projection_summary


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _short_run_id(case_id: str) -> str:
    return "fb-" + hashlib.sha256(case_id.encode("utf-8")).hexdigest()[:12]


def _summarize_pipeline(
    case_id: str,
    pipeline: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "status": pipeline.get("status"),
        "rule_seal_passed": pipeline.get("rule_seal_report", {}).get("passed")
        is True,
        "semantic_fidelity_passed": pipeline.get("semantic_fidelity_passed")
        is True,
        "executability_proved": pipeline.get("executability_proved") is True,
        "security_goal_proved": pipeline.get("security_goal_proved") is True,
        **strict_projection_summary(pipeline),
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default="tools/environment/tamarin-wsl.cmd")
    parser.add_argument("--signature-goals", type=Path, help="Goal-only arm B adapter; no supplied message topology")
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        default=Path(
            "artifacts/signature-operator-search-pilot-20260903/ablation/fixed-vertical-slice"
        ),
    )
    parser.add_argument("--rule-seal-timeout", type=float, default=180.0)
    parser.add_argument("--static-timeout", type=float, default=180.0)
    parser.add_argument("--proof-timeout", type=float, default=180.0)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.artifact_dir.exists():
        raise ValueError("artifact directory already exists; use a fresh directory")
    tamarin = resolve_tamarin_binary(args.tamarin)
    cases = json.loads(args.signature_goals.read_text(encoding="utf-8"))["cases"] if args.signature_goals else [
        row
        for row in build_signature_operator_pilot_cases()
        if row["expected"] == "synthesis_supported"
    ]
    if not isinstance(cases, list) or not cases:
        raise ValueError("case inventory must be nonempty")
    seen = set()
    for case in cases:
        case_id = case.get("case_id") if isinstance(case, dict) else None
        if not isinstance(case_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", case_id) or case_id in seen:
            raise ValueError("case inventory needs unique path-safe IDs")
        seen.add(case_id)
        if args.signature_goals and set(case) != {"case_id", "natural_language", "signature_goal"}:
            raise ValueError("Goal input must not contain a supplied topology or other hidden hints")
    records: list[dict[str, Any]] = []
    for case in cases:
        case_id = str(case["case_id"])
        started = time.perf_counter()
        composition = (compose_signature_goal_fixed_baseline(case["signature_goal"]) if args.signature_goals
                       else compose_signed_challenge_vertical_slice(case["requirement_environment"]))
        case_dir = args.artifact_dir / case_id
        _write_json(
            case_dir / ("public-signature-goal.json" if args.signature_goals else "public-requirement-environment.json"),
            case["signature_goal"] if args.signature_goals else case["requirement_environment"],
        )
        _write_json(case_dir / "synthesis-result.json", composition)
        pipeline: dict[str, Any]
        if composition.get("supported") is True:
            pipeline = run_semantic_action_pipeline(
                run_id=_short_run_id(case_id),
                requirement_environment=composition[
                    "augmented_requirement_environment"
                ],
                semantic_action_plan=composition["semantic_action_plan"],
                operator_composition=composition,
                config=SemanticActionPipelineConfig(
                    tamarin=tamarin,
                    artifact_dir=args.artifact_dir / "pipeline",
                    rule_seal_timeout_seconds=args.rule_seal_timeout,
                    static_timeout_seconds=args.static_timeout,
                    proof_timeout_seconds=args.proof_timeout,
                ),
            )
        else:
            pipeline = {
                "status": "composition_rejected",
                "semantic_fidelity_passed": False,
                "executability_proved": False,
                "security_goal_proved": False,
                "accepted": False,
                "rule_seal_report": {"passed": False},
                "diagnostics": composition.get("diagnostics", []),
            }
        _write_json(case_dir / "pipeline-result.json", pipeline)
        record = {
            **_summarize_pipeline(case_id, pipeline),
            "expected": "synthesis_supported",
            "composition_supported": composition.get("supported") is True,
            "duration_seconds": round(time.perf_counter() - started, 6),
            "model_calls": 0,
            "target_isomorphic_fixed_vertical_slice_available": True,
            "public_goal_sha256": canonical_sha256(case["signature_goal"]) if args.signature_goals else None,
        }
        records.append(record)
        _write_json(case_dir / "case-record.json", record)
    report = {
        "schema_version": "sylph-tr.signature-fixed-baseline-report/1.0",
        "arm": "B_fixed_signed_challenge_vertical_slice",
        "method": "legacy_protocol_specific_composer_plus_real_tamarin",
        "public_input_scope": "signature_goal_only" if args.signature_goals else "frozen_semantics_plus_declared_messages",
        "input_sha256": canonical_sha256(cases),
        "cases": records,
        "counts": {
            "total": len(records),
            "composition_supported": sum(
                row["composition_supported"] for row in records
            ),
            "rule_seal_passed": sum(row["rule_seal_passed"] for row in records),
            "executability_proved": sum(
                row["executability_proved"] for row in records
            ),
            "security_goal_proved": sum(
                row["security_goal_proved"] for row in records
            ),
            "strict_three_endpoint": sum(
                row["strict_three_endpoint"] for row in records
            ),
            "model_calls": 0,
        },
        "claim_boundary": (
            "This arm receives only public signature goals, constructs its own fixed topology prior, "
            "and uses the legacy fixed composer. It is not autonomous search, and its goal-level "
            "arm-independent fidelity review remains required."
            if args.signature_goals else
            "This arm receives the complete declared message topology and uses a "
            "protocol-specific fixed composer; it is a template baseline, not "
            "evidence of autonomous topology synthesis."
        ),
    }
    report_path = args.artifact_dir / "REPORT.json"
    _write_json(report_path, report)
    _write_json(
        args.artifact_dir / "MANIFEST.json",
        {
            "report": str(report_path),
            "report_sha256": hashlib.sha256(report_path.read_bytes()).hexdigest(),
            "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        },
    )
    print(json.dumps(report["counts"], ensure_ascii=False, indent=2))
    return 0 if report["counts"]["security_goal_proved"] == len(records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
