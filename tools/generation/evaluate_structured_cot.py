#!/usr/bin/env python3
"""Paired pilot: current two-stage generation versus structured full-flow CoT."""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.server import BenchmarkApiRuntime, _normalize_tamarin_source  # noqa: E402
from sylph_tr.generation import tamarin_plan_source_report  # noqa: E402
from sylph_tr.obligations import generation_constraint_report  # noqa: E402


DEFAULT_OUTPUT = ROOT / "benchmark/reproduction/evaluation/structured_cot_pilot"
CONDITIONS = ("two_stage", "structured_cot")
CASES = [
    {
        "id": "nonce_echo",
        "natural_language": (
            "Alice creates a fresh nonce Na and sends Na to Bob. Bob returns the same Na. "
            "Alice records acceptance only after receiving that returned nonce."
        ),
        "threat_model": "Dolev-Yao network attacker; no long-term keys exist.",
        "security_goals": ["At least one honest execution reaches Alice acceptance."],
        "modeling_notes": "Use explicit send, return, and acceptance action facts.",
    },
    {
        "id": "signed_challenge",
        "natural_language": (
            "Alice creates a fresh challenge Na and sends it to Bob. Bob signs the tuple "
            "<Alice, Bob, Na> with Bob's long-term signing key and returns the signature. "
            "Alice verifies it and accepts Bob for Na."
        ),
        "threat_model": "Dolev-Yao network attacker; Bob's signing key is not compromised.",
        "security_goals": [
            "If Alice accepts Bob for Na, Bob previously signed the same Alice, Bob, and Na tuple.",
            "At least one honest execution reaches Alice acceptance.",
        ],
        "modeling_notes": "Use the signing builtin and explicit sign and accept action facts.",
    },
    {
        "id": "symmetric_secret",
        "natural_language": (
            "Alice and Bob share a long-term symmetric key. Alice creates a fresh secret message M, "
            "encrypts <Alice, Bob, M> with that shared key, and sends the ciphertext to Bob. "
            "Bob decrypts it and records receipt of M."
        ),
        "threat_model": "Dolev-Yao network attacker; the shared key is not compromised.",
        "security_goals": [
            "The attacker never learns M from an uncompromised honest execution.",
            "At least one honest execution reaches Bob receipt.",
        ],
        "modeling_notes": "Use symmetric-encryption and a Secret action fact suitable for a secrecy lemma.",
    },
    {
        "id": "public_key_secret",
        "natural_language": (
            "Bob publishes his public encryption key. Alice creates a fresh message M and sends "
            "aenc(<Alice, Bob, M>, pk(Bob)) to Bob. Bob decrypts with his private key and records receipt."
        ),
        "threat_model": "Dolev-Yao network attacker; Bob's private decryption key is not compromised.",
        "security_goals": [
            "The attacker never learns M while Bob's private key remains uncompromised.",
            "At least one honest execution reaches Bob receipt.",
        ],
        "modeling_notes": "Use asymmetric-encryption and explicit key-registration and receipt events.",
    },
    {
        "id": "signed_dh",
        "natural_language": (
            "Alice chooses fresh exponent x and sends X=g^x with Alice's identity. Bob chooses fresh y, "
            "computes Y=g^y, signs <Alice, Bob, X, Y>, and sends Y and the signature to Alice. "
            "Alice verifies the signature and both derive g^(x*y)."
        ),
        "threat_model": "Dolev-Yao attacker; Bob's signing key is not compromised.",
        "security_goals": [
            "When Alice accepts a session key with Bob, Bob previously committed to the same identities, X, Y, and key.",
            "At least one honest execution reaches both parties' session-key events.",
        ],
        "modeling_notes": "Use diffie-hellman and signing; bind both identities and both shares in Bob's signature.",
    },
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_records(path: Path) -> dict[tuple[str, str], dict[str, Any]]:
    if not path.is_file():
        return {}
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return {(row["case_id"], row["condition"]): row for row in rows}


def write_records(path: Path, records: dict[tuple[str, str], dict[str, Any]]) -> None:
    rows = [records[key] for key in sorted(records)]
    path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
        newline="\n",
    )


def generation(args: argparse.Namespace) -> int:
    output = args.output.resolve()
    candidates = output / "candidates"
    results_dir = output / "generation"
    candidates.mkdir(parents=True, exist_ok=True)
    results_dir.mkdir(parents=True, exist_ok=True)
    runtime = BenchmarkApiRuntime(
        repository_root=ROOT,
        cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases",
        artifacts_root=output / "runtime",
        tamarin="tamarin-prover",
    )
    if not runtime.deepseek_api_key:
        raise RuntimeError("DEEPSEEK_API_KEY is not configured")
    cases = [case for case in CASES if not args.case_id or case["id"] == args.case_id]
    cases = cases[: args.limit] if args.limit else cases
    records_path = output / "generation_records.jsonl"
    records = read_records(records_path)
    selected_conditions = CONDITIONS if args.condition == "all" else (args.condition,)
    schedule = [(case, condition) for case in cases for condition in selected_conditions]
    random.Random(args.seed).shuffle(schedule)
    original_call = runtime._call_deepseek_chat

    for case, condition in schedule:
        key = (case["id"], condition)
        if records.get(key, {}).get("success") and not args.overwrite:
            print(f"skip {condition}/{case['id']}", flush=True)
            continue
        packet = {
            "natural_language": case["natural_language"],
            "threat_model": case["threat_model"],
            "security_goals": list(case["security_goals"]),
            "modeling_notes": case["modeling_notes"],
        }
        query = "\n".join(
            [packet["natural_language"], packet["threat_model"], *packet["security_goals"]]
        )
        retrieval = runtime._rag.retrieve(
            query=query,
            obligation_ids=["O_sim", "O_live_theta", "O_pres_snd", "O_proof"],
            top_k_per_obligation=2,
            max_total_hits=8,
        )
        calls: list[dict[str, Any]] = []

        def tracked_call(**kwargs: Any):
            started = time.perf_counter()
            response = original_call(**kwargs)
            usage = response.get("usage", {}) if isinstance(response, dict) else {}
            calls.append(
                {
                    "duration_seconds": round(time.perf_counter() - started, 3),
                    "max_tokens": kwargs.get("max_tokens"),
                    "usage": dict(usage) if isinstance(usage, dict) else {},
                }
            )
            return response

        runtime._call_deepseek_chat = tracked_call  # type: ignore[method-assign]
        started = time.perf_counter()
        print(f"run {condition}/{case['id']}", flush=True)
        try:
            common = dict(
                input_packet=packet,
                retrieval_context=retrieval,
                model=args.model or str(runtime.deepseek_model),
                temperature=0.0,
                max_tokens=12_000,
                timeout_seconds=args.timeout,
                extra_instruction="Generate the smallest faithful model; return only the required JSON artifact.",
                enforce_source_gate=True,
            )
            if condition == "structured_cot":
                result = runtime._structured_cot_deepseek_result(**common)
            else:
                result = runtime._two_stage_deepseek_result(**common)
            candidate_name = f"{condition}__{case['id']}.spthy"
            (candidates / candidate_name).write_text(
                result["model_spthy"], encoding="utf-8", newline="\n"
            )
            (results_dir / f"{condition}__{case['id']}.json").write_text(
                json.dumps(result, ensure_ascii=False, indent=2),
                encoding="utf-8",
                newline="\n",
            )
            pipeline = result.get("generation_pipeline", {})
            records[key] = {
                "schema_version": "1.0",
                "generated_at": utc_now(),
                "case_id": case["id"],
                "condition": condition,
                "success": True,
                "candidate": f"candidates/{candidate_name}",
                "duration_seconds": round(time.perf_counter() - started, 3),
                "model_calls": len(calls),
                "prompt_tokens": sum(int(call["usage"].get("prompt_tokens", 0)) for call in calls),
                "completion_tokens": sum(int(call["usage"].get("completion_tokens", 0)) for call in calls),
                "total_tokens": sum(int(call["usage"].get("total_tokens", 0)) for call in calls),
                "call_details": calls,
                "pipeline_mode": pipeline.get("mode"),
                "source_gate_passed": pipeline.get("source_constraint_report", {}).get("passed"),
                "pipeline_stages": pipeline.get("stages", []),
                "error": None,
                "cost_measurement_valid": True,
            }
        except Exception as exc:
            debug = getattr(exc, "debug", {})
            if isinstance(debug, dict) and debug:
                (results_dir / f"{condition}__{case['id']}__failed.json").write_text(
                    json.dumps(debug, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                    newline="\n",
                )
                failed_source = debug.get("model_spthy")
                if isinstance(failed_source, str) and failed_source.strip():
                    (candidates / f"{condition}__{case['id']}__failed.spthy").write_text(
                        failed_source,
                        encoding="utf-8",
                        newline="\n",
                    )
            records[key] = {
                "schema_version": "1.0",
                "generated_at": utc_now(),
                "case_id": case["id"],
                "condition": condition,
                "success": False,
                "candidate": None,
                "duration_seconds": round(time.perf_counter() - started, 3),
                "model_calls": len(calls),
                "prompt_tokens": sum(int(call["usage"].get("prompt_tokens", 0)) for call in calls),
                "completion_tokens": sum(int(call["usage"].get("completion_tokens", 0)) for call in calls),
                "total_tokens": sum(int(call["usage"].get("total_tokens", 0)) for call in calls),
                "call_details": calls,
                "pipeline_mode": condition,
                "source_gate_passed": False,
                "pipeline_stages": [],
                "error": f"{type(exc).__name__}: {exc}",
                "cost_measurement_valid": True,
            }
            print(records[key]["error"], flush=True)
        finally:
            runtime._call_deepseek_chat = original_call  # type: ignore[method-assign]
        write_records(records_path, records)
    print(json.dumps({"records": len(records), "output": str(output)}, ensure_ascii=False))
    return 0


def reassess(args: argparse.Namespace) -> int:
    """Re-evaluate persisted failed candidates after a deterministic gate fix."""

    output = args.output.resolve()
    records_path = output / "generation_records.jsonl"
    records = read_records(records_path)
    recovered = 0
    rejected = 0
    for case in CASES:
        condition = "structured_cot"
        key = (case["id"], condition)
        result_path = output / "generation" / f"{condition}__{case['id']}.json"
        debug_path = output / "generation" / f"{condition}__{case['id']}__failed.json"
        artifact_path = result_path if result_path.is_file() else debug_path
        if not artifact_path.is_file():
            continue
        debug = json.loads(artifact_path.read_text(encoding="utf-8"))
        source = _normalize_tamarin_source(debug.get("model_spthy"))
        ir = debug.get("confirmed_ir")
        plan = debug.get("tamarin_plan")
        if not isinstance(source, str) or not isinstance(ir, dict) or not isinstance(plan, dict):
            continue
        packet = {
            "natural_language": case["natural_language"],
            "threat_model": case["threat_model"],
            "security_goals": list(case["security_goals"]),
            "modeling_notes": case["modeling_notes"],
        }
        ir_gate = generation_constraint_report(
            source=source,
            confirmed_ir=ir,
            input_packet=packet,
        )
        plan_gate = tamarin_plan_source_report(source, plan)
        gate = {
            "schema_version": "1.0",
            "passed": bool(ir_gate["passed"] and plan_gate["passed"]),
            "violations": [*ir_gate["violations"], *plan_gate["violations"]],
            "source_sha256": ir_gate["source_sha256"],
            "protocol_ir_report": ir_gate,
            "tamarin_plan_report": plan_gate,
        }
        print(json.dumps({"case_id": case["id"], "passed": gate["passed"], "violations": [item.get("code") for item in gate["violations"]]}, ensure_ascii=False))
        candidate_name = f"{condition}__{case['id']}.spthy"
        debug["model_spthy"] = source
        debug["source_constraint_report"] = gate
        debug["generation_pipeline"] = {
            "schema_version": "1.0",
            "mode": condition,
            "reassessed_after_gate_fix": True,
            "source_constraint_report": gate,
        }
        result_path.write_text(
            json.dumps(debug, ensure_ascii=False, indent=2),
            encoding="utf-8",
            newline="\n",
        )
        previous = records.get(key, {})
        candidate_rel = f"candidates/{candidate_name}"
        failed_candidate_rel = f"candidates/{condition}__{case['id']}__failed.spthy"
        if gate["passed"]:
            (output / candidate_rel).write_text(source, encoding="utf-8", newline="\n")
            records[key] = {
                **previous,
                "schema_version": "1.0",
                "generated_at": previous.get("generated_at", utc_now()),
                "case_id": case["id"],
                "condition": condition,
                "success": True,
                "candidate": candidate_rel,
                "rejected_candidate": None,
                "pipeline_mode": condition,
                "source_gate_passed": True,
                "pipeline_stages": [],
                "error": None,
                "reassessed_after_gate_fix": True,
                "evidence_note": "Persisted candidate re-evaluated after a deterministic static-gate update; no new model call.",
            }
            recovered += 1
            continue
        records[key] = {
            **previous,
            "schema_version": "1.0",
            "generated_at": previous.get("generated_at", utc_now()),
            "case_id": case["id"],
            "condition": condition,
            "success": False,
            "candidate": None,
            "rejected_candidate": (
                candidate_rel if (output / candidate_rel).is_file() else failed_candidate_rel
            ),
            "pipeline_mode": condition,
            "source_gate_passed": False,
            "pipeline_stages": [],
            "error": "Offline deterministic reassessment rejected candidate: "
            + ", ".join(str(item.get("code")) for item in gate["violations"][:8]),
            "reassessed_after_gate_fix": True,
            "evidence_note": "Candidate preserved as rejected evidence and is not eligible for backend verification.",
        }
        rejected += 1
    write_records(records_path, records)
    print(json.dumps({"recovered": recovered, "rejected": rejected, "records": len(records)}, ensure_ascii=False))
    return 0


def exact_mcnemar(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, k) for k in range(0, min(b, c) + 1)) / (2**n)
    return min(1.0, 2 * tail)


def summarize(args: argparse.Namespace) -> int:
    output = args.output.resolve()
    records = list(read_records(output / "generation_records.jsonl").values())
    verification_path = output / "verification/per_file.jsonl"
    verification = {}
    if verification_path.is_file():
        verification = {
            row["file"]: row
            for row in (
                json.loads(line)
                for line in verification_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            )
        }
    rows: list[dict[str, Any]] = []
    for record in records:
        evidence_candidate = record.get("candidate") or record.get("rejected_candidate")
        filename = Path(evidence_candidate).name if evidence_candidate else None
        checked = verification.get(filename) if filename else None
        rows.append(
            {
                **record,
                "tamarin_status": checked.get("status") if checked else "not_run",
                "tamarin_duration_seconds": checked.get("duration_seconds") if checked else None,
                "tamarin_all_lemmas_verified": bool(checked.get("all_lemmas_verified")) if checked else False,
                "tamarin_proof_results": checked.get("proof_results", []) if checked else [],
            }
        )
    summaries: dict[str, dict[str, Any]] = {}
    for condition in CONDITIONS:
        subset = [row for row in rows if row["condition"] == condition]
        statuses = Counter(row["tamarin_status"] for row in subset)
        cost_subset = [row for row in subset if row.get("cost_measurement_valid", True)]
        summaries[condition] = {
            "n": len(subset),
            "generation_success": sum(bool(row["success"]) for row in subset),
            "static_gate_passed": sum(bool(row["source_gate_passed"]) for row in subset),
            "parser_accepted_or_timed_out": sum(
                row["tamarin_status"] in {"analyzed", "wellformed_error", "timeout"}
                for row in subset
            ),
            "analyzed": statuses["analyzed"],
            "all_lemmas_verified": sum(bool(row["tamarin_all_lemmas_verified"]) for row in subset),
            "statuses": dict(statuses),
            "cost_n": len(cost_subset),
            "total_model_calls": sum(int(row.get("model_calls", 0)) for row in cost_subset),
            "total_tokens": sum(int(row.get("total_tokens", 0)) for row in cost_subset),
            "median_seconds": round(statistics.median(row["duration_seconds"] for row in cost_subset), 3) if cost_subset else None,
        }
    pairs = []
    for case in CASES:
        values = {row["condition"]: row for row in rows if row["case_id"] == case["id"]}
        if all(condition in values for condition in CONDITIONS):
            pairs.append(values)
    metric_rows = []
    for metric in ("success", "source_gate_passed"):
        b = sum(bool(pair["two_stage"][metric]) and not bool(pair["structured_cot"][metric]) for pair in pairs)
        c = sum(not bool(pair["two_stage"][metric]) and bool(pair["structured_cot"][metric]) for pair in pairs)
        metric_rows.append({"metric": metric, "two_stage_only": b, "structured_cot_only": c, "mcnemar_p": exact_mcnemar(b, c)})
    if verification:
        b = sum(
            pair["two_stage"]["tamarin_status"] != "parse_error"
            and pair["structured_cot"]["tamarin_status"] == "parse_error"
            for pair in pairs
        )
        c = sum(
            pair["two_stage"]["tamarin_status"] == "parse_error"
            and pair["structured_cot"]["tamarin_status"] != "parse_error"
            for pair in pairs
        )
        metric_rows.append({"metric": "parser_accepted", "two_stage_only": b, "structured_cot_only": c, "mcnemar_p": exact_mcnemar(b, c)})
        b = sum(
            pair["two_stage"]["tamarin_all_lemmas_verified"]
            and not pair["structured_cot"]["tamarin_all_lemmas_verified"]
            for pair in pairs
        )
        c = sum(
            not pair["two_stage"]["tamarin_all_lemmas_verified"]
            and pair["structured_cot"]["tamarin_all_lemmas_verified"]
            for pair in pairs
        )
        metric_rows.append({"metric": "all_lemmas_verified", "two_stage_only": b, "structured_cot_only": c, "mcnemar_p": exact_mcnemar(b, c)})
    payload = {
        "schema_version": "1.0",
        "generated_at": utc_now(),
        "design": "fixed five-case paired exploratory pilot; identical model, temperature, base RAG, and static retry budget",
        "summaries": summaries,
        "paired": metric_rows,
        "rows": rows,
    }
    (output / "summary.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    lines = [
        "# Structured CoT 小规模配对实验",
        "",
        "- 设计：5 个固定协议任务，每题运行现有两阶段与结构化全流程 CoT。",
        "- 控制：同一模型、temperature=0、同一基础混合 RAG、相同静态修复预算。",
        "- 边界：探索性小样本，只能判断工程信号，不能代替 CrypFormBench 大样本结论。",
        "",
        "| 条件 | 生成成功 | 静态门通过 | 解析器接受/超时 | 完成分析 | 全部 lemma 通过 | 模型调用 | Token | 中位耗时(s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for condition in CONDITIONS:
        value = summaries[condition]
        lines.append(
            f"| {condition} | {value['generation_success']}/{value['n']} | "
            f"{value['static_gate_passed']}/{value['n']} | {value['parser_accepted_or_timed_out']}/{value['n']} | "
            f"{value['analyzed']}/{value['n']} | {value['all_lemmas_verified']}/{value['n']} | "
            f"{value['total_model_calls']} | {value['total_tokens']} | {value['median_seconds']} |"
        )
    lines.extend(["", "## 逐例结果", "", "| 案例 | 条件 | 生成 | 静态门 | Tamarin | 全部 lemma | 调用 | Token | 秒 |", "|---|---|---:|---:|---|---:|---:|---:|---:|"])
    for row in sorted(rows, key=lambda item: (item["case_id"], item["condition"])):
        lines.append(
            f"| {row['case_id']} | {row['condition']} | {str(bool(row['success']))} | "
            f"{str(bool(row['source_gate_passed']))} | {row['tamarin_status']} | {str(bool(row['tamarin_all_lemmas_verified']))} | "
            f"{row['model_calls']} | {row['total_tokens']} | {row['duration_seconds']} |"
        )
    (output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(payload["summaries"], ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    generate_parser = commands.add_parser("generate")
    generate_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    generate_parser.add_argument("--model")
    generate_parser.add_argument("--limit", type=int)
    generate_parser.add_argument("--case-id", choices=tuple(case["id"] for case in CASES))
    generate_parser.add_argument("--timeout", type=int, default=240)
    generate_parser.add_argument("--seed", type=int, default=20260811)
    generate_parser.add_argument(
        "--condition", choices=("all", *CONDITIONS), default="all"
    )
    generate_parser.add_argument("--overwrite", action="store_true")
    summarize_parser = commands.add_parser("summarize")
    summarize_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    reassess_parser = commands.add_parser("reassess")
    reassess_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    if args.command == "generate":
        return generation(args)
    if args.command == "reassess":
        return reassess(args)
    return summarize(args)


if __name__ == "__main__":
    raise SystemExit(main())
