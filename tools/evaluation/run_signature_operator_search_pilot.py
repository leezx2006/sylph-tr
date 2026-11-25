"""Run the versioned public 5-positive/5-negative signature-search pilot."""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

from sylph_tr.benchmark.semantic_action_pipeline import (
    SemanticActionPipelineConfig,
    run_semantic_action_pipeline,
)
from sylph_tr.benchmark.signature_operator_pilot import (
    build_signature_operator_pilot_cases,
)
from sylph_tr.generation.signature_operator_search import (
    synthesize_signature_operator_graph,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.checker import (
    get_tamarin_version,
    resolve_tamarin_binary,
)


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tamarin_metadata(tamarin: str) -> dict[str, str]:
    """Resolve wrappers before probing because child checks change cwd."""

    resolved = resolve_tamarin_binary(tamarin)
    return {
        "requested_path": tamarin,
        "resolved_path": resolved,
        "version": get_tamarin_version(resolved, timeout_seconds=30.0),
    }


def _prepare_case_requirement_environment(
    case: dict[str, Any],
    *,
    synthesize_topology: bool,
) -> dict[str, Any]:
    """Return an isolated experiment input, optionally hiding all message edges."""

    environment = deepcopy(case["requirement_environment"])
    if synthesize_topology:
        environment["messages"] = []
    return environment


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default="tools/environment/tamarin-wsl.cmd")
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        default=Path("artifacts/signature-operator-search-pilot-20261016-v2/full10"),
    )
    parser.add_argument("--rule-seal-timeout", type=float, default=180.0)
    parser.add_argument("--static-timeout", type=float, default=180.0)
    parser.add_argument("--proof-timeout", type=float, default=180.0)
    parser.add_argument("--case-id", action="append", default=[])
    parser.add_argument(
        "--synthesize-topology",
        action="store_true",
        help="remove all declared message edges before graph search",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.artifact_dir.exists() and (not args.artifact_dir.is_dir() or any(args.artifact_dir.iterdir())):
        raise SystemExit("artifact directory must be new or empty; existing experiment evidence is preserved")
    tamarin_metadata = _tamarin_metadata(args.tamarin)
    cases = build_signature_operator_pilot_cases()
    selected_ids = set(args.case_id)
    if selected_ids:
        known = {row["case_id"] for row in cases}
        unknown = selected_ids - known
        if unknown:
            raise SystemExit(f"unknown case ids: {sorted(unknown)}")
        cases = [row for row in cases if row["case_id"] in selected_ids]
    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    _write_json(args.artifact_dir / "public-cases.json", cases)
    records: list[dict[str, Any]] = []
    for case in cases:
        case_id = str(case["case_id"])
        case_dir = args.artifact_dir / case_id
        started = time.perf_counter()
        requirement_environment = _prepare_case_requirement_environment(
            case,
            synthesize_topology=args.synthesize_topology,
        )
        synthesis = synthesize_signature_operator_graph(
            requirement_environment,
            synthesis_constraints=case.get("synthesis_constraints"),
        )
        _write_json(
            case_dir / "public-requirement-environment.json",
            requirement_environment,
        )
        _write_json(case_dir / "synthesis-result.json", synthesis)
        expected_positive = case["expected"] == "synthesis_supported"
        tamarin_invoked = False
        pipeline: dict[str, Any] | None = None
        if expected_positive and synthesis.get("supported") is True:
            tamarin_invoked = True
            pipeline = run_semantic_action_pipeline(
                run_id=case_id,
                requirement_environment=synthesis[
                    "augmented_requirement_environment"
                ],
                semantic_action_plan=synthesis["semantic_action_plan"],
                operator_composition=synthesis,
                config=SemanticActionPipelineConfig(
                    tamarin=tamarin_metadata["resolved_path"],
                    artifact_dir=args.artifact_dir / "pipeline",
                    rule_seal_timeout_seconds=args.rule_seal_timeout,
                    static_timeout_seconds=args.static_timeout,
                    proof_timeout_seconds=args.proof_timeout,
                ),
            )
            _write_json(case_dir / "pipeline-result.json", pipeline)
        diagnostic_code = (
            synthesis.get("diagnostics", [{}])[0].get("code")
            if synthesis.get("diagnostics")
            else None
        )
        negative_correct = (
            not expected_positive
            and synthesis.get("supported") is False
            and diagnostic_code == case.get("expected_code")
            and not tamarin_invoked
        )
        endpoint = pipeline or {}
        record = {
            "case_id": case_id,
            "expected": case["expected"],
            "synthesis_supported": synthesis.get("supported") is True,
            "diagnostic_code": diagnostic_code,
            "negative_correctly_rejected": negative_correct,
            "tamarin_invoked": tamarin_invoked,
            "rule_seal_passed": endpoint.get("rule_seal_report", {}).get("passed") is True,
            "static_check_passed": endpoint.get("static_check", {}).get("status") == "passed",
            "semantic_fidelity_passed": endpoint.get("semantic_fidelity_passed") is True,
            "executability_proved": endpoint.get("executability_proved") is True,
            "security_goal_proved": endpoint.get("security_goal_proved") is True,
            "strict_three_endpoint": endpoint.get("accepted") is True,
            "pipeline_status": endpoint.get("status"),
            "topology_mode": synthesis.get("search", {}).get("topology_mode"),
            "search_expanded_nodes": synthesis.get("search", {}).get("expanded_nodes"),
            "search_generated_candidates": synthesis.get("search", {}).get("generated_candidates"),
            "operator_graph_nodes": len(synthesis.get("operator_graph", {}).get("nodes", [])),
            "message_sends": sum(
                operation.get("kind") == "send_message"
                for step in synthesis.get("semantic_action_plan", {}).get("steps", [])
                for operation in step.get("operations", [])
                if isinstance(operation, dict)
            ),
            "target_isomorphic_action_plan_available": False,
            "reference_tamarin_model_available": False,
            "duration_seconds": round(time.perf_counter() - started, 6),
        }
        records.append(record)
        _write_json(case_dir / "case-record.json", record)

    positives = [row for row in records if row["expected"] == "synthesis_supported"]
    negatives = [row for row in records if row["expected"] == "rejected_before_tamarin"]
    report = {
        "schema_version": "sylph-tr.signature-operator-search-pilot-report/1.0",
        "case_set_version": cases[0]["case_set_version"],
        "selected_cases_sha256": canonical_sha256(cases),
        "method": (
            "typed_atomic_operator_graph_search_without_declared_message_edges_plus_real_tamarin"
            if args.synthesize_topology
            else "typed_atomic_operator_graph_search_plus_real_tamarin"
        ),
        "tamarin": tamarin_metadata,
        "cases": records,
        "counts": {
            "total": len(records),
            "positive": len(positives),
            "negative": len(negatives),
            "positive_synthesized": sum(row["synthesis_supported"] for row in positives),
            "positive_rule_seal_passed": sum(row["rule_seal_passed"] for row in positives),
            "positive_executability_proved": sum(row["executability_proved"] for row in positives),
            "positive_security_goal_proved": sum(row["security_goal_proved"] for row in positives),
            "positive_strict_three_endpoint": sum(row["strict_three_endpoint"] for row in positives),
            "negative_correctly_rejected": sum(row["negative_correctly_rejected"] for row in negatives),
            "timeouts": sum(row["pipeline_status"] == "timeout" for row in positives),
            "tool_errors": sum(row["pipeline_status"] == "tool_error" for row in positives),
        },
        "fidelity_boundary": (
            "No independent evaluator signature is manufactured by this runner. "
            "Therefore a machine-proved candidate must remain semantic_fidelity_required "
            "and cannot count as a strict three-endpoint success."
        ),
        "claim_boundary": (
            "This finite pilot tests synthesis inside a fixed symbolic signature vocabulary; "
            "it is not evidence for arbitrary signature-protocol generation, computational "
            "security, implementation security, or standards conformance."
        ),
    }
    report_path = args.artifact_dir / "REPORT.json"
    _write_json(report_path, report)
    manifest = {
        "report": str(report_path),
        "report_sha256": _file_sha256(report_path),
        "source_sha256": _file_sha256(Path(__file__)),
    }
    _write_json(args.artifact_dir / "MANIFEST.json", manifest)
    print(json.dumps(report["counts"], ensure_ascii=False, indent=2))
    expected_complete = (
        len(records) == len(cases)
        and report["counts"]["positive_synthesized"] == len(positives)
        and report["counts"]["positive_rule_seal_passed"] == len(positives)
        and report["counts"]["positive_executability_proved"] == len(positives)
        and report["counts"]["positive_security_goal_proved"] == len(positives)
        and report["counts"]["negative_correctly_rejected"] == len(negatives)
        and report["counts"]["timeouts"] == 0
        and report["counts"]["tool_errors"] == 0
    )
    return 0 if expected_complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
