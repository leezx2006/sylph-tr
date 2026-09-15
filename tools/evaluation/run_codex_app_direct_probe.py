#!/usr/bin/env python3
"""Run one real Codex-App direct-generation workflow through Lean and Tamarin."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.generic import run_generic_check  # noqa: E402
from sylph_tr.benchmark.preparation import CandidateSource  # noqa: E402
from sylph_tr.benchmark.security_benchmark import canonical_sha256  # noqa: E402
from sylph_tr.benchmark.server import BenchmarkApiRuntime  # noqa: E402


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def with_executability_lemma(source: str) -> str:
    marker = source.rfind("\nend")
    if marker < 0:
        raise ValueError("rendered theory has no final end marker")
    lemma = '''

lemma Executable:
  exists-trace
  "Ex #i. Completed() @ #i"
'''
    return source[:marker].rstrip() + lemma + "\nend\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v12-codex-app-direct" / "probe-01",
    )
    parser.add_argument(
        "--codex-cli",
        type=Path,
        default=ROOT / "tools" / "environment" / "codex-app-cli.exe",
    )
    parser.add_argument(
        "--tamarin",
        type=Path,
        default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd",
    )
    parser.add_argument("--model", default="gpt-5.6-sol")
    parser.add_argument("--reasoning-effort", default="low")
    parser.add_argument("--max-model-calls", type=int, default=12)
    parser.add_argument("--model-timeout", type=int, default=300)
    parser.add_argument("--workflow-timeout", type=int, default=2400)
    parser.add_argument("--tamarin-timeout", type=float, default=60.0)
    args = parser.parse_args()

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    runtime = BenchmarkApiRuntime(
        repository_root=ROOT,
        cases_path=ROOT / "benchmarks" / "sylph_tr_legacy" / "cases" / "smoke_executable",
        artifacts_root=output / "runtime",
        tamarin=str(args.tamarin.resolve()),
        codex_cli_path=str(args.codex_cli.resolve()),
        codex_model=args.model,
        codex_reasoning_effort=args.reasoning_effort,
        max_model_calls_per_workflow=max(args.max_model_calls, 12),
    )
    started = runtime.start_direct_generation_workflow(
        {
            "theory_name": "CodexAppDirectProbe",
            "natural_language": (
                "Construct the smallest valid protocol execution rule. The rule must emit "
                "the host-owned Completed() action exactly when the execution completes. "
                "Use only the typed operations allowed by the current dynamic schema."
            ),
            "required_actions": [{"name": "Completed", "arity": 0}],
            "max_model_calls": args.max_model_calls,
            "max_rejected_proposals": 4,
            "timeout_seconds": args.model_timeout,
            "provider": "codex_app_cli",
            "model": args.model,
            "reasoning_effort": args.reasoning_effort,
            "paid_provider_confirmed": True,
        }
    )
    deadline = time.monotonic() + args.workflow_timeout
    try:
        while True:
            current = runtime.get_direct_generation_workflow(started.workflow_id)
            if current is None:
                raise RuntimeError("direct workflow disappeared")
            public = current.public_dict()
            metrics = public.get("metrics", {})
            print(
                json.dumps(
                    {
                        "workflow_id": started.workflow_id,
                        "state": current.state,
                        "status": public.get("status"),
                        "model_calls": metrics.get("model_calls", 0),
                        "accepted": metrics.get("accepted_proposals", 0),
                        "rejected": metrics.get("rejected_proposals", 0),
                        "lean_checks": metrics.get("lean_checks", 0),
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
            if current.state in {"succeeded", "failed", "cancelled", "interrupted"}:
                break
            if time.monotonic() >= deadline:
                runtime.cancel_direct_generation_workflow(started.workflow_id)
                raise TimeoutError("direct workflow exceeded the outer timeout")
            time.sleep(5)
    finally:
        runtime.close()

    rendered = public.get("rendered")
    source = rendered.get("source") if isinstance(rendered, dict) else None
    tamarin_report: dict[str, Any] | None = None
    if isinstance(source, str) and source.strip():
        with tempfile.TemporaryDirectory(prefix="sylph-tr-codex-direct-") as temp:
            root = Path(temp)
            candidate_path = root / "candidate.spthy"
            candidate_path.write_text(
                with_executability_lemma(source),
                encoding="utf-8",
                newline="\n",
            )
            checked = run_generic_check(
                candidate=CandidateSource(candidate_path, root),
                display_name="codex-app-direct-probe",
                tamarin=str(args.tamarin.resolve()),
                timeout_seconds=args.tamarin_timeout,
                extra_args=("--quit-on-warning",),
            )
            tamarin_report = {
                "return_code": checked.return_code,
                "message": checked.message,
                "summary_payload": checked.summary_payload,
                "results": checked.results,
                "stdout_sha256": hashlib.sha256(checked.stdout.encode()).hexdigest(),
                "stderr_sha256": hashlib.sha256(checked.stderr.encode()).hexdigest(),
                "stdout_tail": "\n".join(checked.stdout.splitlines()[-25:]),
                "stderr_tail": "\n".join(checked.stderr.splitlines()[-25:]),
            }

    trace = public.get("trace", [])
    records = public.get("model_call_records", [])
    chain = {
        "codex_app_provider_called": bool(records)
        and all(row.get("provider") == "codex_app_cli" for row in records),
        "all_model_calls_tool_free": bool(records)
        and all(row.get("tool_call_count") == 0 for row in records),
        "online_action_trace_present": bool(trace),
        "host_contract_registered": any(
            row.get("event") == "host_contract_registration" for row in trace
        ),
        "lean_boundary_exercised": int(public.get("metrics", {}).get("lean_checks", 0)) >= 2,
        "canonical_render_completed": isinstance(source, str) and bool(source.strip()),
        "tamarin_syntax_wellformed_passed": bool(tamarin_report)
        and int(tamarin_report["summary_payload"]["summary"]["syntax_passed"]) == 1
        and int(tamarin_report["summary_payload"]["summary"]["wellformed_passed"]) == 1,
        "tamarin_executability_proved": bool(tamarin_report)
        and int(tamarin_report["summary_payload"]["summary"]["reachability_verified"]) == 1,
        "property_ast_automatically_attached": False,
        "attack_causality_automatically_invoked": False,
        "action_level_security_repair_automatically_invoked": False,
    }
    required_chain = [
        "codex_app_provider_called",
        "all_model_calls_tool_free",
        "online_action_trace_present",
        "host_contract_registered",
        "lean_boundary_exercised",
        "canonical_render_completed",
        "tamarin_syntax_wellformed_passed",
        "tamarin_executability_proved",
    ]
    body = {
        "schema_version": "sylph-tr.codex-app-direct-probe/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workflow_id": started.workflow_id,
        "workflow": public,
        "tamarin": tamarin_report,
        "chain": chain,
        "generation_chain_passed": all(chain[name] for name in required_chain),
        "full_security_repair_chain_passed": all(chain.values()),
        "claim_boundary": (
            "This probe checks Codex App action generation, dynamic constraints, the Lean boundary, "
            "canonical rendering, and Tamarin executability. Property-AST construction, attack "
            "causality, and action-level security repair are reported separately and fail closed."
        ),
    }
    report = {**body, "record_sha256": canonical_sha256(body)}
    write_json(output / "probe-report.json", report)
    print(
        json.dumps(
            {
                "output": str(output / "probe-report.json"),
                "generation_chain_passed": report["generation_chain_passed"],
                "full_security_repair_chain_passed": report["full_security_repair_chain_passed"],
                "record_sha256": report["record_sha256"],
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    return 0 if report["generation_chain_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
