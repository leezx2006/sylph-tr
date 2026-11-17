#!/usr/bin/env python3
"""Small current-pipeline accuracy evaluation against Sylph-TR hidden oracles."""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CASES = (
    "smoke_executable",
    "shared_key_message",
    "public_key_encryption",
    "signed_identity_binding",
    "signed_dh_binding",
)
CASE_GOALS: dict[str, list[str]] = {
    "smoke_executable": [
        "both generated and published events must be executable",
        "the private fresh value remains unknown to the attacker",
        "the published fresh value becomes known to the attacker",
    ],
    "shared_key_message": [
        "honest send and receive traces must be executable",
        "the protected message remains secret",
        "each receive event corresponds to a send event",
    ],
    "public_key_encryption": [
        "honest send and receive traces must be executable",
        "the fresh application message remains secret",
        "do not add a sender-authentication claim",
    ],
    "signed_identity_binding": [
        "honest running and commit traces must be executable",
        "each acceptance corresponds to an initiator run for the same peers and nonce",
        "the signed and outer identities must agree",
    ],
    "signed_dh_binding": [
        "honest responder and initiator commit traces must be executable",
        "an initiator commit agrees with a responder session on peers and session key",
        "signatures bind both identities and both Diffie-Hellman shares",
    ],
}
METRICS = ("pr", "wfr", "er", "vra", "psr", "sc", "pipeline_pass_rate")


def http_json(
    base_url: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    console_token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN", "").strip()
    if console_token:
        headers["Authorization"] = f"Bearer {console_token}"
    data = None
    method = "GET"
    if payload is not None:
        method = "POST"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers.update(
            {
                "Content-Type": "application/json",
                "X-Sylph-TR-Client": "benchmark-console",
            }
        )
    request = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} for {path}: {detail[:4000]}") from exc


def case_packet(case_id: str) -> dict[str, Any]:
    root = ROOT / "benchmarks" / "sylph_tr_legacy" / "cases" / case_id
    spec = (root / "spec.md").read_text(encoding="utf-8").strip()
    actions = (root / "action_interface.yaml").read_text(encoding="utf-8").strip()
    return {
        "natural_language": f"{spec}\n\nRequired public action interface:\n{actions}",
        "threat_model": "Dolev-Yao active network attacker",
        "security_goals": CASE_GOALS[case_id],
        "modeling_notes": (
            "Emit exactly the required public action facts with the specified arities. "
            "Use the production hybrid retriever and deterministic typed-AST renderer. "
            "Keep variables premise-derivable and include non-vacuous honest traces."
        ),
    }


def wait_for_job(base_url: str, job: dict[str, Any], timeout_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds * 5 + 120
    while job.get("state") not in {"succeeded", "failed"}:
        if time.monotonic() > deadline:
            raise TimeoutError(f"benchmark job {job.get('job_id')} timed out")
        time.sleep(0.75)
        job = http_json(base_url, f"/api/runs/{job['job_id']}", timeout=30)
    return job


def wait_for_workflow(
    base_url: str, workflow: dict[str, Any], timeout_seconds: int
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds + 120
    while workflow.get("state") not in {
        "succeeded", "rejected", "failed", "cancelled", "interrupted"
    }:
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"generation workflow {workflow.get('workflow_id')} timed out"
            )
        time.sleep(0.75)
        workflow = http_json(
            base_url,
            f"/api/generation-workflows/{workflow['workflow_id']}",
            timeout=30,
        )
    return workflow


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    proportion = successes / total
    denominator = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / total + z * z / (4 * total * total)
        )
        / denominator
    )
    return [round(max(0.0, center - margin), 6), round(min(1.0, center + margin), 6)]


def evaluate_case(
    base_url: str,
    case_id: str,
    *,
    model: str,
    timeout_seconds: int,
    output: Path,
    search_budget: dict[str, int] | None = None,
    retrieval_mode: str = "hybrid",
) -> dict[str, Any]:
    started = time.monotonic()
    packet = case_packet(case_id)
    budget = dict(search_budget or {})
    created = http_json(
        base_url,
        "/api/generation-workflows",
        payload={
            **packet,
            "model": model,
            "retrieval_mode": retrieval_mode,
            "max_rounds": min(5, int(budget.get("max_depth", 3))),
            "model_call_budget": min(24, int(budget.get("max_model_calls", 12))),
            "tamarin_call_budget": min(24, int(budget.get("max_tamarin_calls", 12))),
            "timeout_seconds": min(600, int(budget.get("max_wall_seconds", timeout_seconds))),
            "extra_instruction": (
                (
                    "Use only retrieved trusted non-benchmark evidence. "
                    if retrieval_mode == "hybrid"
                    else "Closed-book ablation: use no retrieved evidence. "
                )
                + "Return the smallest faithful typed AST satisfying the exact public action "
                "interface and every security goal."
            ),
        },
        timeout=60,
    )
    workflow = wait_for_workflow(
        base_url,
        created,
        max(timeout_seconds, int(budget.get("max_wall_seconds", 0))),
    )
    source = workflow.get("model_spthy")
    if not isinstance(source, str) or not source:
        raise RuntimeError(
            f"generation workflow ended as {workflow.get('state')} without model_spthy"
        )
    retrieval_context = workflow.get("retrieval", {})
    candidate_path = output / "candidates" / f"{case_id}.spthy"
    candidate_path.write_text(source, encoding="utf-8", newline="\n")
    encoded = base64.b64encode(source.encode("utf-8")).decode("ascii")
    job = http_json(
        base_url,
        "/api/candidate-runs",
        payload={
            "case_id": case_id,
            "candidate": {
                "name": f"{case_id}.spthy",
                "content_base64": encoded,
            },
            "timeout_seconds": timeout_seconds,
            "jobs": 1,
        },
        timeout=60,
    )
    job = wait_for_job(base_url, job, timeout_seconds)
    summary = job.get("summary", {}).get("summary", {})
    metrics = {name: float(summary.get(name, 0.0)) for name in METRICS}
    pipeline = workflow.get("generation_pipeline", {})
    record = {
        "case_id": case_id,
        "workflow_id": created["workflow_id"],
        "job_id": job.get("job_id"),
        "model_sha256": workflow.get("artifact_hashes", {}).get("model_sha256"),
        "generation_strategy": "canonical_typed_dsl_verifier_search",
        "retrieval_mode": retrieval_mode,
        "retrieval_binding": {
            "retriever": retrieval_context.get("retriever"),
            "corpus_hash": retrieval_context.get("corpus_hash"),
            "query_sha256": retrieval_context.get("query_sha256"),
            "hit_count": len(retrieval_context.get("hits", [])),
        },
        "renderer": next(
            (
                stage.get("renderer")
                for stage in pipeline.get("stages", [])
                if stage.get("name") == "tamarin_codegen"
            ),
            None,
        ),
        "ir_validation_passed": bool(workflow.get("ir_validation", {}).get("passed")),
        "codegen_validation_passed": bool(
            workflow.get("codegen_validation", {}).get("passed")
        ),
        "source_gate_passed": bool(
            pipeline.get("source_constraint_report", {}).get("passed")
        ),
        "metrics": metrics,
        "overall_outcome": job.get("results", [{}])[0].get("overall_outcome"),
        "stages": [
            {
                "name": stage.get("name"),
                "outcome": stage.get("outcome"),
                "observed_status": stage.get("observed_status"),
                "diagnostic": stage.get("diagnostic"),
            }
            for stage in job.get("results", [{}])[0].get("stages", [])
        ],
        "duration_seconds": round(time.monotonic() - started, 3),
    }
    (output / "raw" / f"{case_id}.json").write_text(
        json.dumps(
            {"created": created, "workflow": workflow, "benchmark_job": job},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
        newline="\n",
    )
    return record


def summarize(records: list[dict[str, Any]], total: int) -> dict[str, Any]:
    generation_successes = sum("metrics" in record for record in records)
    full_successes = sum(
        record.get("metrics", {}).get("pipeline_pass_rate") == 1.0
        for record in records
    )
    metric_means = {
        metric: round(
            sum(float(record.get("metrics", {}).get(metric, 0.0)) for record in records)
            / total,
            6,
        )
        for metric in METRICS
    }
    return {
        "sample_size": total,
        "generation_successes": generation_successes,
        "generation_completion_rate": round(generation_successes / total, 6),
        "full_pipeline_successes": full_successes,
        "strict_code_generation_accuracy": round(full_successes / total, 6),
        "strict_accuracy_wilson_95": wilson_interval(full_successes, total),
        "macro_metrics_counting_generation_failures_as_zero": metric_means,
    }


def markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Current deterministic code-generation small evaluation",
        "",
        f"- Sample size: {summary['sample_size']}",
        f"- Generation completion: {summary['generation_successes']}/{summary['sample_size']} ({summary['generation_completion_rate']:.1%})",
        f"- Strict full-pipeline accuracy: {summary['full_pipeline_successes']}/{summary['sample_size']} ({summary['strict_code_generation_accuracy']:.1%})",
        f"- Wilson 95% interval: {summary['strict_accuracy_wilson_95'][0]:.1%} to {summary['strict_accuracy_wilson_95'][1]:.1%}",
        "",
        "Strict success requires generation completion, deterministic gates, real Tamarin analysis, hidden property oracle matching, and semantic-contract matching.",
        "",
        "| Case | Generated | PR | WFR | ER | VRA | PSR | SC | Full |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for record in report["records"]:
        metrics = record.get("metrics", {})
        lines.append(
            "| {case} | {generated} | {pr:.0%} | {wfr:.0%} | {er:.0%} | "
            "{vra:.0%} | {psr:.0%} | {sc:.0%} | {full:.0%} |".format(
                case=record["case_id"],
                generated="yes" if metrics else "no",
                pr=float(metrics.get("pr", 0.0)),
                wfr=float(metrics.get("wfr", 0.0)),
                er=float(metrics.get("er", 0.0)),
                vra=float(metrics.get("vra", 0.0)),
                psr=float(metrics.get("psr", 0.0)),
                sc=float(metrics.get("sc", 0.0)),
                full=float(metrics.get("pipeline_pass_rate", 0.0)),
            )
        )
    lines.extend(
        [
            "",
            "This is a stratified pilot, not a stable population estimate. The interval reflects only binomial sampling uncertainty and does not include prompt/model-version drift.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--max-depth", type=int, default=3)
    parser.add_argument("--max-model-calls", type=int, default=12)
    parser.add_argument("--max-tamarin-calls", type=int, default=12)
    parser.add_argument("--max-wall-seconds", type=int, default=600)
    parser.add_argument(
        "--retrieval-mode",
        choices=("hybrid", "closed_book"),
        default="hybrid",
    )
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--cases", nargs="+", choices=tuple(CASE_GOALS), default=list(DEFAULT_CASES))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    budget = {
        "max_depth": args.max_depth,
        "max_model_calls": args.max_model_calls,
        "max_tamarin_calls": args.max_tamarin_calls,
        "max_wall_seconds": args.max_wall_seconds,
    }
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = (args.output or ROOT / "artifacts" / f"current-small-eval-{timestamp}").resolve()
    (output / "candidates").mkdir(parents=True, exist_ok=True)
    (output / "raw").mkdir(parents=True, exist_ok=True)

    health = http_json(args.base_url, "/api/health", timeout=60)
    contract = http_json(args.base_url, "/api/generation-contract", timeout=60)
    if health.get("status") != "ok":
        raise RuntimeError("backend health is not ok")
    renderer = contract.get("generation_workflow", {}).get("codegen_contract", {}).get("renderer")
    if renderer != "typed-protocol-dsl-v1":
        raise RuntimeError(f"unexpected deployed renderer: {renderer!r}")

    records: list[dict[str, Any]] = []
    for index, case_id in enumerate(args.cases, start=1):
        print(f"[{index}/{len(args.cases)}] {case_id}", flush=True)
        case_started = time.monotonic()
        try:
            record = evaluate_case(
                args.base_url,
                case_id,
                model=args.model,
                timeout_seconds=args.timeout_seconds,
                output=output,
                search_budget=budget,
                retrieval_mode=args.retrieval_mode,
            )
            metrics = record["metrics"]
            print(
                f"  full={metrics['pipeline_pass_rate']:.0%} PR={metrics['pr']:.0%} "
                f"WFR={metrics['wfr']:.0%} ER={metrics['er']:.0%} "
                f"VRA={metrics['vra']:.0%} SC={metrics['sc']:.0%}",
                flush=True,
            )
        except Exception as exc:
            record = {
                "case_id": case_id,
                "error": f"{type(exc).__name__}: {exc}",
                "duration_seconds": round(time.monotonic() - case_started, 3),
            }
            print(f"  ERROR {record['error']}", flush=True)
        records.append(record)
        (output / "records.jsonl").write_text(
            "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records),
            encoding="utf-8",
            newline="\n",
        )

    report = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "design": {
            "cases": list(args.cases),
            "model": args.model,
            "temperature": 0.0,
            "generation_strategy": "canonical_typed_dsl_verifier_search",
            "retrieval_mode": args.retrieval_mode,
            "search_budget": budget,
            "renderer": renderer,
            "backend": args.base_url,
            "accuracy_definition": (
                "generation completed AND deterministic gates passed AND real Tamarin/hidden "
                "property oracle/semantic contract produced pipeline_pass_rate=1"
            ),
            "benchmark_leakage": "benchmark sources are not supplied as retrieval context",
            "health": health,
        },
        "summary": summarize(records, len(args.cases)),
        "records": records,
    }
    (output / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
        newline="\n",
    )
    (output / "REPORT.md").write_text(
        markdown_report(report), encoding="utf-8", newline="\n"
    )
    print(json.dumps({"summary": report["summary"], "output": str(output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
