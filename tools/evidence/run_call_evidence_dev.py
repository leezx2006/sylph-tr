#!/usr/bin/env python3
"""Run the pinned ten-case stage-one development evaluation in production."""

from __future__ import annotations

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any, Mapping
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.call_evidence import (  # noqa: E402
    MODEL_CALL_EVIDENCE_SCHEMA,
    model_call_evidence_root,
    verify_model_call_record,
)
from sylph_tr.benchmark.workflow_projection import workflow_acceptance  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402


SCHEMA = ROOT / "benchmarks" / "effectiveness" / "call-evidence-dev-v1.json"
TERMINAL = {"succeeded", "rejected", "failed", "cancelled", "interrupted"}


def request_json(base_url: str, path: str, payload: Mapping[str, Any] | None = None, timeout: int = 240) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    request = Request(
        base_url.rstrip("/") + path,
        data=body,
        method="POST" if body is not None else "GET",
        headers={"Accept": "application/json", **({"Content-Type": "application/json"} if body else {})},
    )
    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def wait_workflow(base_url: str, workflow_id: str, deadline: int) -> dict[str, Any]:
    end = time.monotonic() + deadline
    while True:
        workflow = request_json(base_url, f"/api/generation-workflows/{workflow_id}")
        if workflow.get("state") in TERMINAL:
            return workflow
        if time.monotonic() >= end:
            raise TimeoutError(f"workflow deadline exceeded: {workflow_id}")
        time.sleep(2)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_plan() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    plan = json.loads(SCHEMA.read_text(encoding="utf-8"))
    source = ROOT / str(plan["source_benchmark"])
    dataset = json.loads(source.read_text(encoding="utf-8"))
    if canonical_sha256(dataset) != plan["source_benchmark_sha256"]:
        raise RuntimeError("source benchmark canonical hash drift")
    by_id = {row["id"]: row for row in dataset["cases"]}
    selected = []
    for reference in plan["cases"]:
        source_case = by_id[reference["source_case_id"]]
        if source_case.get("case_sha256") != reference["source_case_sha256"]:
            raise RuntimeError(f"case hash drift: {reference['id']}")
        if canonical_sha256(source_case["input"]) != reference["input_sha256"]:
            raise RuntimeError(f"input hash drift: {reference['id']}")
        selected.append({**reference, "input": source_case["input"]})
    if len(selected) != int(plan["case_count"]):
        raise RuntimeError("case_count mismatch")
    return plan, selected


def tamper_certificate(workflow: Mapping[str, Any]) -> dict[str, bool]:
    input_packet = workflow.get("input")
    if not isinstance(input_packet, Mapping) or not workflow_acceptance(workflow, input_packet):
        return {"precondition_accepted": False}
    outcomes = {"precondition_accepted": True}
    for field in ("prompt_sha256", "context_sha256", "retrieval_sha256", "response_sha256", "source_sha256"):
        changed = deepcopy(dict(workflow))
        records = changed["model_call_records"]
        target = next(row for row in records if row.get("provider_called") is not False)
        target[field] = "0" * 64
        outcomes[field] = not workflow_acceptance(changed, input_packet)
    changed = deepcopy(dict(workflow))
    changed["verification"]["return_code"] = 99
    outcomes["tamarin_result"] = not workflow_acceptance(changed, input_packet)
    changed = deepcopy(dict(workflow))
    changed["model_spthy"] += "\n// tampered\n"
    outcomes["source_model"] = not workflow_acceptance(changed, input_packet)
    return outcomes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:3000/api/sylph")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--max-workflows", type=int, default=10)
    parser.add_argument("--max-paid-calls", type=int, default=30)
    parser.add_argument("--deadline", type=int, default=900)
    args = parser.parse_args()
    plan, cases = load_plan()
    contract = plan["execution_contract"]
    if len(cases) > args.max_workflows:
        raise RuntimeError("schedule exceeds max-workflows")
    paid_ceiling = len(cases) * int(contract["model_call_budget"])
    if paid_ceiling > args.max_paid_calls:
        raise RuntimeError("schedule exceeds max-paid-calls")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = (args.output or ROOT / "artifacts" / f"call-evidence-dev-{timestamp}").resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / "workflows").mkdir()
    health = request_json(args.base_url, "/api/health")
    if health.get("status") != "ok" or health.get("checks", {}).get("deepseek", {}).get("ready") is not True:
        raise RuntimeError("backend or DeepSeek is not ready")
    records: list[dict[str, Any]] = []
    accepted_workflow: dict[str, Any] | None = None
    for index, case in enumerate(cases, start=1):
        print(f"[{index}/10] {case['id']} family={case['protocol_family']}", flush=True)
        payload = {
            **case["input"],
            "model": "deepseek-chat",
            "reasoning_mode": "structured_cot",
            "retrieval_mode": contract["retrieval_mode"],
            "max_rounds": contract["max_rounds"],
            "model_call_budget": contract["model_call_budget"],
            "tamarin_call_budget": contract["tamarin_call_budget"],
            "timeout_seconds": contract["timeout_seconds"],
            "extra_instruction": "Stage-one blinded development evaluation. Never use a benchmark oracle; obey the typed DSL contract.",
        }
        created = request_json(args.base_url, "/api/generation-workflows", payload)
        workflow = wait_workflow(args.base_url, str(created["workflow_id"]), args.deadline)
        (output / "workflows" / f"{case['id']}.json").write_text(
            json.dumps(workflow, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        calls = [row for row in workflow.get("model_call_records", []) if isinstance(row, Mapping) and row.get("provider_called") is not False]
        evidence_valid = bool(calls) and all(
            row.get("schema_version") == MODEL_CALL_EVIDENCE_SCHEMA and verify_model_call_record(row)
            for row in calls
        )
        root_valid = workflow.get("model_call_evidence_root_sha256") == model_call_evidence_root(calls)
        specific = [row for row in calls if row.get("selected_retrieval_ids")]
        retrieval_prompt_bound = bool(specific) and all(row.get("specific_retrieval_in_prompt") is True for row in specific)
        verification = workflow.get("verification") if isinstance(workflow.get("verification"), Mapping) else {}
        usage = workflow.get("model_usage_summary") if isinstance(workflow.get("model_usage_summary"), Mapping) else {}
        record = {
            "case_id": case["id"], "source_case_id": case["source_case_id"], "protocol_family": case["protocol_family"],
            "workflow_id": workflow.get("workflow_id"), "state": workflow.get("state"), "accepted": workflow.get("accepted") is True,
            "model_calls": int(usage.get("call_count", 0) or 0), "token_usage": dict(usage),
            "model_call_evidence_root_sha256": workflow.get("model_call_evidence_root_sha256"),
            "evidence_records_valid": evidence_valid, "evidence_root_valid": root_valid,
            "specific_retrieval_prompt_bound": retrieval_prompt_bound,
            "selected_retrieval_ids": sorted({str(item) for row in specific for item in row.get("selected_retrieval_ids", [])}),
            "tamarin_task_id": verification.get("task_id") or verification.get("checker", {}).get("task_id") if isinstance(verification.get("checker"), Mapping) else verification.get("task_id"),
            "tamarin_version": verification.get("tamarin_version") or health.get("checks", {}).get("tamarin", {}).get("version"),
            "tamarin_return_code": verification.get("return_code"),
            "verification_report_sha256": canonical_sha256(verification) if verification else None,
            "certificate_chain_sha256": workflow.get("certificate_evidence_chain_sha256"),
            "terminal_reason": workflow.get("terminal_reason"),
        }
        records.append(record)
        if record["accepted"] and accepted_workflow is None:
            accepted_workflow = workflow
        print(f"  state={record['state']} accepted={record['accepted']} calls={record['model_calls']} tokens={usage.get('total_tokens', 0)} evidence={evidence_valid and root_valid} retrieval_prompt={retrieval_prompt_bound}", flush=True)
    tamper = tamper_certificate(accepted_workflow or {})
    report = {
        "schema_version": "sylph-tr.call-evidence-dev-report/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "benchmark_schema_sha256": canonical_sha256(plan),
        "production": {
            "base_url": args.base_url, "build_id": health.get("release", {}).get("build_id"),
            "release_verified": health.get("release", {}).get("verified"),
            "tamarin_version": health.get("checks", {}).get("tamarin", {}).get("version"),
        },
        "budget": {"workflow_count": len(cases), "paid_call_ceiling": paid_ceiling, "model_calls_per_workflow": contract["model_call_budget"]},
        "actual_usage": {
            "workflow_count": len(records), "model_calls": sum(row["model_calls"] for row in records),
            "prompt_tokens": sum(int(row["token_usage"].get("prompt_tokens", 0) or 0) for row in records),
            "completion_tokens": sum(int(row["token_usage"].get("completion_tokens", 0) or 0) for row in records),
            "total_tokens": sum(int(row["token_usage"].get("total_tokens", 0) or 0) for row in records),
        },
        "summary": {
            "accepted": sum(row["accepted"] for row in records),
            "evidence_valid": sum(row["evidence_records_valid"] and row["evidence_root_valid"] for row in records),
            "retrieval_prompt_bound": sum(row["specific_retrieval_prompt_bound"] for row in records),
            "real_tamarin_reports": sum(row["tamarin_return_code"] is not None for row in records),
        },
        "tamper_detection": tamper,
        "records": records,
        "failures_retained": [row["case_id"] for row in records if not row["accepted"]],
    }
    report_path = output / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    hashes = {"report_file_sha256": file_sha256(report_path), "report_canonical_sha256": canonical_sha256(report)}
    (output / "hashes.json").write_text(json.dumps(hashes, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(output), "summary": report["summary"], "actual_usage": report["actual_usage"], "tamper_detection": tamper, **hashes}, ensure_ascii=False, indent=2))
    all_evidence = report["summary"]["evidence_valid"] == len(records) and report["summary"]["retrieval_prompt_bound"] == len(records)
    tamper_passed = tamper.get("precondition_accepted") is True and all(value is True for key, value in tamper.items() if key != "precondition_accepted")
    return 0 if all_evidence and tamper_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
