"""Run topology-free atomic search through the canonical operator+CEGIS API."""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

from sylph_tr.benchmark.signature_operator_pilot import (
    build_signature_operator_pilot_cases,
)
from sylph_tr.hashing import canonical_sha256
from tools.evaluation.strict_verdict_summary import strict_projection_summary
from tools.evaluation.run_signature_operator_llm_baseline import (
    _is_terminal_state,
    _request_json,
    _write_json,
)


def _build_replayable_state_probe_case() -> dict[str, Any]:
    """Build one typed state-reuse task whose first candidate is attackable."""

    case = deepcopy(
        next(
            row
            for row in build_signature_operator_pilot_cases()
            if row["case_id"] == "one_way_signature_challenge"
        )
    )
    case["case_id"] = "real_cegis_replayable_state_probe"
    case["natural_language"] = (
        f"{case['natural_language']} A reusable verifier cache is available as "
        "a candidate state carrier, but injective agreement remains mandatory."
    )
    case["synthesis_constraints"] = {
        **deepcopy(case.get("synthesis_constraints", {})),
        "explore_state_reuse_first": True,
    }
    return case


def _build_operator_workflow_payload(
    case: Mapping[str, Any], *, operator_cegis_enabled: bool = True
) -> dict[str, Any]:
    if "signature_goal" in case:
        requirement_input = {"signature_goal": deepcopy(case["signature_goal"])}
    else:
        environment = deepcopy(case["requirement_environment"])
        environment["messages"] = []
        requirement_input = {"requirement_environment": environment}
    return {
        "workflow_kind": "semantic_action",
        "natural_language": str(case["natural_language"]),
        **requirement_input,
        "provider": "codex_app_cli",
        "model": "gpt-5.6-sol",
        "reasoning_effort": "low",
        "executable_operator_mode": True,
        "operator_cegis_enabled": operator_cegis_enabled,
        "text_rag_enabled": False,
        "benchmark_mode": False,
        "synthesis_constraints": deepcopy(case.get("synthesis_constraints", {})),
        "model_timeout_seconds": 1800,
        "rule_seal_timeout_seconds": 180,
        "static_timeout_seconds": 180,
        "proof_timeout_seconds": 180,
    }


def _summarize_operator_workflow(
    case_id: str,
    workflow: Mapping[str, Any],
) -> dict[str, Any]:
    """Summarize the authenticated service projection, not candidate evidence.

    This offline counter cannot authenticate arbitrary JSON. Its trust boundary
    is the configured service response and preserved response provenance; a
    consistently forged dictionary is not made trustworthy by these checks.
    """
    usage = workflow.get("model_usage_summary")
    usage = usage if isinstance(usage, Mapping) else {}
    cegis = workflow.get("operator_cegis")
    cegis = cegis if isinstance(cegis, list) else []
    composition = workflow.get("operator_composition")
    composition = composition if isinstance(composition, Mapping) else {}
    search = composition.get("search")
    search = search if isinstance(search, Mapping) else {}
    fidelity = workflow.get("semantic_fidelity_passed") is True
    executability = workflow.get("executability_proved") is True
    security = workflow.get("security_goal_proved") is True
    return {
        "case_id": case_id,
        "workflow_id": workflow.get("workflow_id"),
        "state": workflow.get("state"),
        "semantic_fidelity_passed": fidelity,
        "executability_proved": executability,
        "security_goal_proved": security,
        "machine_two_endpoint": executability and security,
        **strict_projection_summary(workflow),
        "cegis_activations": sum(
            isinstance(row, Mapping) and row.get("blocking_constraint") is not None
            for row in cegis
        ),
        "cegis_round_records": len(cegis),
        "model_calls": int(usage.get("call_count", 0) or 0),
        "total_tokens": int(usage.get("total_tokens", 0) or 0),
        "topology_mode": search.get("topology_mode"),
        "accepted_candidate_id": search.get("accepted_candidate_id"),
        "terminal_reason": workflow.get("terminal_reason"),
        "error": workflow.get("error"),
    }


def _goal_probe_passed(counts: Mapping[str, Any]) -> bool:
    return (
        counts.get("total") == 1
        and counts.get("machine_two_endpoint") == 1
        and int(counts.get("cegis_activations", 0)) >= 1
        and int(counts.get("cegis_round_records", 0)) >= 2
    )


def _validate_feedback_mode(workflow: Mapping[str, Any], expected: bool) -> None:
    options = workflow.get("options")
    if not isinstance(options, Mapping) or options.get("operator_cegis_enabled") is not expected:
        raise ValueError("backend feedback mode differs from frozen request or is unacknowledged")
    history = workflow.get("operator_cegis") or []
    if not expected and (len(history) > 1 or any(
        isinstance(row, Mapping) and row.get("blocking_constraint") is not None
        for row in history
    )):
        raise ValueError("backend violated disabled feedback mode; cannot score as arm C")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        default=Path(
            "artifacts/signature-operator-search-pilot-20260903/ablation/canonical-cegis"
        ),
    )
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--workflow-timeout-seconds", type=float, default=1800.0)
    parser.add_argument("--disable-cegis", action="store_true",
                        help="C arm: verify the first searched candidate without counterexample-driven re-search")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--signature-goals", type=Path, help="JSON dataset of requirement-only signature goals; separate from the original ablation")
    parser.add_argument("--explore-state-reuse-first", action="store_true",
                        help="goal-only CEGIS probe: deliberately try a persistent continuation before a linear one")
    parser.add_argument("--derivation-policy", choices=("eager_closure", "interleaved"),
                        help="goal-only local derivation scheduler; omission preserves the existing default")
    parser.add_argument("--transcript-construction", choices=("flat", "staged"),
                        help="goal-only transcript grammar; omission preserves the historical flat default")
    parser.add_argument("--public-key-mode", choices=("registered", "derived_pinned"),
                        help="goal-only key handling; derived_pinned searches explicit derivation and transport while retaining registry trust")
    mode.add_argument(
        "--real-cegis-probe",
        action="store_true",
        help=(
            "run only the persistent-state replay probe; keep it separate "
            "from the five-task primary ablation"
        ),
    )
    return parser.parse_args()


def _load_cases(args: argparse.Namespace) -> list[dict[str, Any]]:
    if args.explore_state_reuse_first and not args.signature_goals:
        raise ValueError("--explore-state-reuse-first requires --signature-goals")
    if args.derivation_policy and not args.signature_goals:
        raise ValueError("--derivation-policy requires --signature-goals")
    if args.transcript_construction and not args.signature_goals:
        raise ValueError("--transcript-construction requires --signature-goals")
    if args.public_key_mode and not args.signature_goals:
        raise ValueError("--public-key-mode requires --signature-goals")
    if args.signature_goals:
        cases = deepcopy(json.loads(args.signature_goals.read_text(encoding="utf-8"))["cases"])
        if args.explore_state_reuse_first:
            for case in cases:
                case["synthesis_constraints"] = {"explore_state_reuse_first": True}
        if args.derivation_policy:
            for case in cases:
                case.setdefault("synthesis_constraints", {})["derivation_policy"] = args.derivation_policy
        if args.transcript_construction:
            for case in cases:
                case.setdefault("synthesis_constraints", {})["transcript_construction_order"] = [args.transcript_construction]
        if args.public_key_mode:
            for case in cases:
                case.setdefault("synthesis_constraints", {})["public_key_mode"] = args.public_key_mode
        return cases
    if args.real_cegis_probe:
        return [_build_replayable_state_probe_case()]
    return [row for row in build_signature_operator_pilot_cases() if row["expected"] == "synthesis_supported"]


def main() -> int:
    args = parse_args()
    cases = _load_cases(args)
    if not isinstance(cases, list) or not cases:
        raise ValueError("case inventory must be a nonempty array")
    seen = set()
    for case in cases:
        case_id = case.get("case_id") if isinstance(case, dict) else None
        if not isinstance(case_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", case_id) or case_id in seen:
            raise ValueError("case inventory needs unique path-safe IDs")
        seen.add(case_id)
        if args.signature_goals:
            from sylph_tr.generation.signature_goal_search import validate_signature_goal
            expected_fields = {"case_id", "natural_language", "signature_goal"}
            if args.explore_state_reuse_first or args.derivation_policy or args.transcript_construction or args.public_key_mode:
                expected_fields.add("synthesis_constraints")
            if set(case) != expected_fields:
                raise ValueError("goal inventory may contain only case_id, natural_language and signature_goal")
            validate_signature_goal(case["signature_goal"])
    payloads = [_build_operator_workflow_payload(
        case, operator_cegis_enabled=not args.disable_cegis
    ) for case in cases]
    input_hash = canonical_sha256(payloads)
    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    state_path = args.artifact_dir / "experiment-state.json"
    state = (
        json.loads(state_path.read_text(encoding="utf-8"))
        if state_path.exists()
        else {
            "schema_version": "sylph-tr.signature-canonical-cegis-state/1.0",
            "cases": {},
        }
    )
    if state_path.exists() and state.get("input_sha256") != input_hash:
        raise ValueError("frozen experiment inputs differ; use a new output directory")
    state["input_sha256"] = input_hash
    _write_json(state_path, state)
    base_url = args.base_url.rstrip("/")
    records: list[dict[str, Any]] = []
    for case, payload in zip(cases, payloads):
        case_id = str(case["case_id"])
        case_state = state["cases"].get(case_id, {})
        workflow_id = case_state.get("workflow_id")
        workflow: dict[str, Any] | None = None
        if isinstance(workflow_id, str) and workflow_id:
            workflow = _request_json(
                "GET", f"{base_url}/api/generation-workflows/{workflow_id}"
            )
        if workflow is None:
            workflow = _request_json(
                "POST", f"{base_url}/api/generation-workflows", payload
            )
            workflow_id = str(workflow["workflow_id"])
            state["cases"][case_id] = {
                "workflow_id": workflow_id,
                "state": workflow.get("state"),
            }
            _write_json(state_path, state)
        _validate_feedback_mode(workflow, not args.disable_cegis)
        deadline = time.monotonic() + args.workflow_timeout_seconds
        while not _is_terminal_state(str(workflow.get("state", ""))):
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"workflow {workflow_id} exceeded the observation budget"
                )
            time.sleep(args.poll_seconds)
            workflow = _request_json(
                "GET", f"{base_url}/api/generation-workflows/{workflow_id}"
            )
            state["cases"][case_id] = {
                "workflow_id": workflow_id,
                "state": workflow.get("state"),
            }
            _write_json(state_path, state)
        _validate_feedback_mode(workflow, not args.disable_cegis)
        case_dir = args.artifact_dir / case_id
        _write_json(case_dir / "workflow.json", workflow)
        if "signature_goal" in payload:
            _write_json(case_dir / "public-signature-goal.json", payload["signature_goal"])
        else:
            _write_json(case_dir / "public-requirement-environment.json", payload["requirement_environment"])
        composition = workflow.get("operator_composition")
        if isinstance(composition, Mapping):
            _write_json(case_dir / "synthesis-result.json", composition)
            if "signature_goal" in payload and composition.get("goal_requirement_environment"):
                _write_json(case_dir / "derived-requirement-environment.json", composition["goal_requirement_environment"])
        record = {
            **_summarize_operator_workflow(case_id, workflow),
            "expected": "synthesis_supported",
        }
        records.append(record)
        _write_json(case_dir / "case-record.json", record)
        state["cases"][case_id] = {
            "workflow_id": workflow_id,
            "state": workflow.get("state"),
            "record": record,
        }
        _write_json(state_path, state)
    report = {
        "schema_version": "sylph-tr.signature-canonical-cegis-report/1.0",
        "arm": (
            "C_atomic_operator_search_without_cegis" if args.disable_cegis else
            ("goal_only_tamarin_cegis_probe" if args.explore_state_reuse_first else "goal_only_atomic_search_functionality")
            if args.signature_goals
            else "D_real_tamarin_cegis_functionality_probe"
            if args.real_cegis_probe
            else "D_atomic_operator_search_plus_tamarin_cegis"
        ),
        "declared_message_edges_exposed": False,
        "operator_cegis_enabled": not args.disable_cegis,
        "input_sha256": input_hash,
        "cases": records,
        "counts": {
            "total": len(records),
            "machine_two_endpoint": sum(
                row["machine_two_endpoint"] for row in records
            ),
            "semantic_fidelity_passed": sum(
                row["semantic_fidelity_passed"] for row in records
            ),
            "strict_three_endpoint": sum(
                row["strict_three_endpoint"] for row in records
            ),
            "cegis_activations": sum(
                row["cegis_activations"] for row in records
            ),
            "cegis_round_records": sum(
                row["cegis_round_records"] for row in records
            ),
            "model_calls": sum(row["model_calls"] for row in records),
            "total_tokens": sum(row["total_tokens"] for row in records),
            "timeouts": sum(row["state"] == "timeout" for row in records),
            "failures": sum(
                row["state"] in {"failed", "rejected", "interrupted", "cancelled"}
                for row in records
            ),
        },
        "cegis_boundary": (
            (
                "This separate functionality probe intentionally offers a typed "
                "persistent state carrier. Tamarin, not the searcher, must reject "
                "its replayable injective-agreement trace before linear-state "
                "re-synthesis. It is not part of the five-task efficacy estimate."
            )
            if args.real_cegis_probe
            else (
                "A zero activation count means every first candidate proved; it is "
                "not evidence that counterexample-guided repair improves this pilot."
            )
        ),
    }
    if args.disable_cegis:
        report["cegis_boundary"] = (
            "Counterexample-driven re-search is disabled. The first candidate is still "
            "verified by Tamarin; failure is retained and no replacement is generated."
        )
    elif args.real_cegis_probe:
        report["probe_assertions"] = {
            "tamarin_counterexample_activated": (
                report["counts"]["cegis_activations"] >= 1
            ),
            "at_least_two_verification_rounds": (
                report["counts"]["cegis_round_records"] >= 2
            ),
            "final_machine_two_endpoint": (
                report["counts"]["machine_two_endpoint"] == len(records)
            ),
        }
    elif args.explore_state_reuse_first:
        report["probe_assertions"] = {
            "tamarin_counterexample_activated": report["counts"]["cegis_activations"] >= 1,
            "at_least_two_verification_rounds": report["counts"]["cegis_round_records"] >= 2,
            "final_machine_two_endpoint": report["counts"]["machine_two_endpoint"] == 1,
        }
        report["cegis_boundary"] = (
            "Separate deliberate state-reuse functionality probe. The first candidate must be "
            "falsified by Tamarin and exact-candidate blocking must yield a verified linear candidate."
        )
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
    required = report["counts"]["machine_two_endpoint"] == len(records)
    if args.real_cegis_probe and not args.disable_cegis:
        required = required and all(report["probe_assertions"].values())
    if args.explore_state_reuse_first and not args.disable_cegis:
        required = required and _goal_probe_passed(report["counts"])
    return 0 if required else 1


if __name__ == "__main__":
    raise SystemExit(main())
