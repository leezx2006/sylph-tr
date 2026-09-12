"""Run the natural-language-only gpt-5.6-sol signature pilot baseline."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

from sylph_tr.benchmark.signature_operator_pilot import (
    build_signature_operator_pilot_cases,
)
from sylph_tr.generation.signature_goal_search import validate_signature_goal
from sylph_tr.hashing import canonical_sha256
from tools.evaluation.strict_verdict_summary import strict_projection_summary


TERMINAL_STATES = {
    "awaiting_fidelity",
    "succeeded",
    "failed",
    "rejected",
    "timeout",
    "cancelled",
    "interrupted",
}


def _build_workflow_payload(case: Mapping[str, Any]) -> dict[str, Any]:
    """Build the frozen direct baseline without exposing its Requirement AST."""

    payload = {
        "workflow_kind": "semantic_action",
        "natural_language": str(case["natural_language"]),
        "provider": "codex_app_cli",
        "model": "gpt-5.6-sol",
        "reasoning_effort": "low",
        "executable_operator_mode": False,
        "text_rag_enabled": False,
        "benchmark_mode": False,
        "model_timeout_seconds": 1800,
        "rule_seal_timeout_seconds": 180,
        "static_timeout_seconds": 180,
        "proof_timeout_seconds": 180,
    }
    if "signature_goal" in case:
        payload["signature_goal"] = validate_signature_goal(case["signature_goal"])
    return payload


def _is_terminal_state(state: str) -> bool:
    return state in TERMINAL_STATES


def _summarize_workflow(case_id: str, workflow: Mapping[str, Any]) -> dict[str, Any]:
    result = workflow.get("result")
    result = result if isinstance(result, Mapping) else {}
    def field(name: str) -> Any:
        return workflow[name] if name in workflow else result.get(name)

    usage = workflow.get("model_usage_summary")
    if not isinstance(usage, Mapping):
        usage = result.get("model_usage_summary")
    usage = usage if isinstance(usage, Mapping) else {}
    fidelity = field("semantic_fidelity_passed") is True
    executability = field("executability_proved") is True
    security = field("security_goal_proved") is True
    return {
        "case_id": case_id,
        "workflow_id": workflow.get("workflow_id"),
        "state": workflow.get("state"),
        "semantic_fidelity_passed": fidelity,
        "executability_proved": executability,
        "security_goal_proved": security,
        **strict_projection_summary(workflow),
        "model_calls": int(usage.get("call_count", 0) or 0),
        "total_tokens": int(usage.get("total_tokens", 0) or 0),
        "terminal_reason": field("terminal_reason"),
        "error": workflow.get("error") or result.get("error"),
        "result_sha256": field("result_sha256"),
    }


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


def _request_json(
    method: str,
    url: str,
    payload: Mapping[str, Any] | None = None,
    *,
    timeout_seconds: float = 60.0,
) -> dict[str, Any]:
    data = None
    headers = {
        "Accept": "application/json",
        "X-Sylph-TR-Client": "benchmark-console",
    }
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            body = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"cannot reach {url}: {exc}") from exc
    if not isinstance(body, dict):
        raise RuntimeError(f"expected JSON object from {url}")
    return body


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument(
        "--artifact-dir",
        type=Path,
        default=Path(
            "artifacts/signature-operator-search-pilot-20260903/ablation/llm-direct"
        ),
    )
    parser.add_argument("--poll-seconds", type=float, default=5.0)
    parser.add_argument("--workflow-timeout-seconds", type=float, default=3600.0)
    parser.add_argument("--case-id", action="append", default=[])
    parser.add_argument("--signature-goals", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.poll_seconds <= 0 or args.workflow_timeout_seconds <= 0:
        raise SystemExit("poll and workflow timeouts must be positive")
    positive_cases = [
        row
        for row in build_signature_operator_pilot_cases()
        if row["expected"] == "synthesis_supported"
    ]
    if args.signature_goals is not None:
        inventory = json.loads(args.signature_goals.read_text(encoding="utf-8"))
        positive_cases = inventory.get("cases", [])
        if not isinstance(positive_cases, list) or not positive_cases:
            raise SystemExit("signature Goal input must contain nonempty cases")
        seen = set()
        for row in positive_cases:
            if not isinstance(row, dict) or set(row) != {"case_id", "natural_language", "signature_goal"}:
                raise SystemExit("signature Goal cases allow only case_id, natural_language and signature_goal")
            case_id = row["case_id"]
            if (not isinstance(case_id, str) or not case_id or case_id in seen
                    or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in case_id)):
                raise SystemExit("signature Goal input requires unique path-safe case ids")
            seen.add(case_id)
            if not isinstance(row["natural_language"], str) or not row["natural_language"].strip():
                raise SystemExit("signature Goal input requires nonempty natural language")
            validate_signature_goal(row["signature_goal"])
    selected_ids = set(args.case_id)
    if selected_ids:
        known = {str(row["case_id"]) for row in positive_cases}
        unknown = selected_ids - known
        if unknown:
            raise SystemExit(f"unknown positive case ids: {sorted(unknown)}")
        positive_cases = [
            row for row in positive_cases if row["case_id"] in selected_ids
        ]
    state_path = args.artifact_dir / "experiment-state.json"
    input_sha256 = canonical_sha256({"cases": [
        {"case_id": row["case_id"], "payload": _build_workflow_payload(row)} for row in positive_cases
    ], "observation_timeout": args.workflow_timeout_seconds, "base_url": args.base_url.rstrip("/")})
    if state_path.exists():
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if args.signature_goals is not None and state.get("input_sha256") != input_sha256:
            raise SystemExit("frozen input or configuration changed; use a new artifact directory")
    else:
        state = {"schema_version": "sylph-tr.signature-llm-baseline-state/1.0", "cases": {}}
        if args.signature_goals is not None:
            if args.artifact_dir.exists():
                raise SystemExit("existing output has no frozen input state; use a new artifact directory")
            state["input_sha256"] = input_sha256
    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    _write_json(state_path, state)
    records: list[dict[str, Any]] = []
    base_url = args.base_url.rstrip("/")
    for case in positive_cases:
        case_id = str(case["case_id"])
        if args.signature_goals is not None:
            _write_json(args.artifact_dir / case_id / "public-signature-goal.json", case["signature_goal"])
        case_state = state["cases"].get(case_id, {})
        workflow_id = case_state.get("workflow_id")
        workflow: dict[str, Any] | None = None
        if isinstance(workflow_id, str) and workflow_id:
            workflow = _request_json(
                "GET",
                f"{base_url}/api/generation-workflows/{workflow_id}",
            )
        if workflow is None or _is_terminal_state(str(workflow.get("state", ""))):
            if workflow is None:
                workflow = _request_json(
                    "POST",
                    f"{base_url}/api/generation-workflows",
                    _build_workflow_payload(case),
                )
                workflow_id = str(workflow["workflow_id"])
                state["cases"][case_id] = {
                    "workflow_id": workflow_id,
                    "state": workflow.get("state"),
                }
                _write_json(state_path, state)
        deadline = time.monotonic() + args.workflow_timeout_seconds
        while not _is_terminal_state(str(workflow.get("state", ""))):
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"workflow {workflow_id} did not terminate within the observation budget"
                )
            time.sleep(args.poll_seconds)
            workflow = _request_json(
                "GET",
                f"{base_url}/api/generation-workflows/{workflow_id}",
            )
            state["cases"][case_id] = {
                "workflow_id": workflow_id,
                "state": workflow.get("state"),
            }
            _write_json(state_path, state)
        _write_json(args.artifact_dir / case_id / "workflow.json", workflow)
        record = _summarize_workflow(case_id, workflow)
        records.append(record)
        state["cases"][case_id] = {
            "workflow_id": workflow_id,
            "state": workflow.get("state"),
            "record": record,
        }
        _write_json(state_path, state)

    report = {
        "schema_version": "sylph-tr.signature-llm-baseline-report/1.0",
        "arm": "A_llm_direct_frozen_signature_goal" if args.signature_goals else "A_llm_direct_natural_language_only",
        "public_input_scope": "signature_goal_and_natural_language" if args.signature_goals else "natural_language_only",
        "input_sha256": input_sha256,
        "provider": "codex_app_cli",
        "model": "gpt-5.6-sol",
        "reasoning_effort": "low",
        "frozen_requirement_environment_exposed": False,
        "text_rag_enabled": False,
        "records": records,
        "counts": {
            "total": len(records),
            "semantic_fidelity_passed": sum(
                row["semantic_fidelity_passed"] for row in records
            ),
            "executability_proved": sum(
                row["executability_proved"] for row in records
            ),
            "security_goal_proved": sum(
                row["security_goal_proved"] for row in records
            ),
            "strict_three_endpoint": sum(
                row["strict_three_endpoint"] for row in records
            ),
            "model_calls": sum(row["model_calls"] for row in records),
            "total_tokens": sum(row["total_tokens"] for row in records),
            "timeouts": sum(row["state"] == "timeout" for row in records),
            "failures": sum(
                row["state"] in {"failed", "rejected", "interrupted", "cancelled"}
                for row in records
            ),
        },
        "fidelity_boundary": (
            "No trusted external natural-language fidelity signature is available; "
            "machine proofs, when present, cannot count as strict success."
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
