#!/usr/bin/env python3
"""Run the canonical Requirement -> Semantic Action -> Tamarin API workflow."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any, Mapping
import urllib.error
import urllib.request


TERMINAL_STATES = {
    "awaiting_fidelity",
    "succeeded",
    "rejected",
    "failed",
    "cancelled",
    "interrupted",
    "timeout",
}


def request_json(
    base_url: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    timeout: int = 90,
) -> dict[str, Any]:
    body = None
    method = "GET"
    headers = {
        "Accept": "application/json",
        "X-Sylph-TR-Client": "benchmark-console",
    }
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        method = "POST"
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=body,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} for {path}: {detail}") from exc
    if not isinstance(result, dict):
        raise RuntimeError(f"non-object response for {path}")
    return result


def canonical_request_payload(
    *,
    natural_language: str,
    protocol_id: str,
    model: str,
    reasoning_effort: str,
    model_timeout_seconds: int,
    proof_timeout_seconds: int,
    benchmark_mode: bool,
    excluded_family_ids: list[str],
) -> dict[str, Any]:
    """Return the same closed model-authority contract used by Web and evals."""

    return {
        "workflow_kind": "semantic_action",
        "natural_language": natural_language,
        "protocol_id": protocol_id,
        "provider": "codex_app_cli",
        "model": model,
        "reasoning_effort": reasoning_effort,
        "model_timeout_seconds": model_timeout_seconds,
        "rule_seal_timeout_seconds": proof_timeout_seconds,
        "static_timeout_seconds": proof_timeout_seconds,
        "proof_timeout_seconds": proof_timeout_seconds,
        "benchmark_mode": benchmark_mode,
        "excluded_family_ids": excluded_family_ids,
    }


def _write_snapshot(path: Path, value: Mapping[str, Any]) -> None:
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--requirement")
    source.add_argument("--requirement-file", type=Path)
    parser.add_argument("--protocol-id", required=True)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument(
        "--reasoning-effort",
        default="low",
        choices=("low", "medium", "high", "xhigh"),
    )
    parser.add_argument("--model-timeout", type=int, default=1800)
    parser.add_argument("--proof-timeout", type=int, default=180)
    parser.add_argument("--observation-timeout", type=int, default=7200)
    parser.add_argument("--poll-seconds", type=float, default=5.0)
    parser.add_argument("--benchmark-mode", action="store_true")
    parser.add_argument("--exclude-family", action="append", default=[])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--confirm-model-calls", action="store_true")
    args = parser.parse_args()

    if not args.confirm_model_calls:
        raise RuntimeError("model-backed execution requires --confirm-model-calls")
    requirement = (
        args.requirement
        if args.requirement is not None
        else args.requirement_file.resolve().read_text(encoding="utf-8")
    )
    payload = canonical_request_payload(
        natural_language=requirement,
        protocol_id=args.protocol_id,
        model=args.model,
        reasoning_effort=args.reasoning_effort,
        model_timeout_seconds=args.model_timeout,
        proof_timeout_seconds=args.proof_timeout,
        benchmark_mode=args.benchmark_mode,
        excluded_family_ids=list(args.exclude_family),
    )
    workflow = request_json(
        args.base_url,
        "/api/generation-workflows",
        payload=payload,
        timeout=180,
    )
    workflow_id = str(workflow["workflow_id"])
    deadline = time.monotonic() + args.observation_timeout
    previous = None
    while str(workflow.get("state")) not in TERMINAL_STATES:
        progress = (
            workflow.get("state"),
            workflow.get("current_node"),
            workflow.get("updated_at"),
        )
        if progress != previous:
            print(
                json.dumps(
                    {
                        "workflow_id": workflow_id,
                        "state": progress[0],
                        "current_node": progress[1],
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
            previous = progress
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f"workflow {workflow_id} exceeded observation timeout"
            )
        time.sleep(args.poll_seconds)
        workflow = request_json(
            args.base_url,
            f"/api/generation-workflows/{workflow_id}",
        )

    if args.output is not None:
        _write_snapshot(args.output, workflow)
    summary = {
        "workflow_id": workflow_id,
        "state": workflow.get("state"),
        "accepted": workflow.get("accepted") is True,
        "semantic_fidelity_passed": workflow.get("semantic_fidelity_passed")
        is True,
        "executability_proved": workflow.get("executability_proved") is True,
        "security_goal_proved": workflow.get("security_goal_proved") is True,
        "model_calls": (workflow.get("model_usage_summary") or {}).get(
            "call_count", 0
        ),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    return 0 if summary["accepted"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
