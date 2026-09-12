"""Submit and follow the canonical Semantic Action workflow through the API."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time
from typing import Any, Mapping
from urllib.error import HTTPError
from urllib.request import Request, urlopen


TERMINAL_STATES = {
    "succeeded",
    "awaiting_fidelity",
    "rejected",
    "failed",
    "timeout",
    "cancelled",
    "interrupted",
}


def request_json(
    base_url: str,
    path: str,
    *,
    token: str,
    payload: Mapping[str, Any] | None = None,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Accept": "application/json", "X-Sylph-TR-Client": "benchmark-console"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(
        base_url.rstrip("/") + path,
        data=data,
        method="POST" if data is not None else "GET",
        headers=headers,
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            body = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        message = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"API returned HTTP {exc.code}: {message}") from exc
    if not isinstance(body, dict):
        raise RuntimeError("API response must be a JSON object")
    return body


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--token", default="")
    parser.add_argument(
        "--requirement-environment",
        type=Path,
        help="Optional trusted Requirement Environment JSON. Omit to run the constrained public requirement stage.",
    )
    parser.add_argument(
        "--protocol-id",
        help="Stable ASCII identifier used when --requirement-environment is omitted.",
    )
    parser.add_argument("--natural-language", required=True)
    parser.add_argument("--provider", choices=("codex_app_cli", "deepseek"), default="codex_app_cli")
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", choices=("low", "medium", "high", "xhigh"), default="low")
    parser.add_argument("--model-timeout", type=int, default=1800)
    parser.add_argument("--rule-seal-timeout", type=int, default=180)
    parser.add_argument("--static-timeout", type=int, default=180)
    parser.add_argument("--proof-timeout", type=int, default=180)
    parser.add_argument("--benchmark-mode", action="store_true")
    parser.add_argument("--exclude-family", action="append", default=[])
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--output", type=Path)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    environment = None
    if args.requirement_environment is not None:
        environment = json.loads(args.requirement_environment.read_text(encoding="utf-8"))
        if not isinstance(environment, dict):
            raise ValueError("requirement environment file must contain a JSON object")
    if environment is None and args.protocol_id is None:
        raise ValueError("--protocol-id is required when --requirement-environment is omitted")
    workflow_payload: dict[str, Any] = {
        "workflow_kind": "semantic_action",
        "natural_language": args.natural_language,
        "provider": args.provider,
        "model": args.model,
        "reasoning_effort": args.reasoning_effort,
        "model_timeout_seconds": args.model_timeout,
        "rule_seal_timeout_seconds": args.rule_seal_timeout,
        "static_timeout_seconds": args.static_timeout,
        "proof_timeout_seconds": args.proof_timeout,
        "benchmark_mode": args.benchmark_mode,
        "excluded_family_ids": list(dict.fromkeys(args.exclude_family)),
    }
    if environment is not None:
        workflow_payload["requirement_environment"] = environment
    else:
        workflow_payload["protocol_id"] = args.protocol_id
    created = request_json(
        args.base_url,
        "/api/generation-workflows",
        token=args.token,
        payload=workflow_payload,
    )
    workflow_id = str(created["workflow_id"])
    current = created
    while str(current.get("state")) not in TERMINAL_STATES:
        time.sleep(max(0.2, args.poll_seconds))
        current = request_json(
            args.base_url,
            f"/api/generation-workflows/{workflow_id}",
            token=args.token,
        )
    rendered = json.dumps(current, ensure_ascii=False, indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if current.get("accepted") is True else 2


if __name__ == "__main__":
    raise SystemExit(main())
