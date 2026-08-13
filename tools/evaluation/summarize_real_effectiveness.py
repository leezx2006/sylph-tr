#!/usr/bin/env python3
"""Summarize the frozen five-case real DeepSeek/Tamarin experiment."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
CASES = (
    "smoke_executable",
    "shared_key_message",
    "public_key_encryption",
    "signed_identity_binding",
    "signed_dh_binding",
)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_records(paths: list[Path]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for path in paths:
        records.extend(
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    by_case = {row["case_id"]: row for row in records}
    if tuple(case for case in CASES if case in by_case) != CASES or len(by_case) != 5:
        raise ValueError(f"condition does not contain exactly the frozen cases: {paths}")
    return [by_case[case] for case in CASES]


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    metric_names = ("pr", "wfr", "er", "vra", "psr", "sc", "pipeline_pass_rate")
    metrics = {
        name: sum(float(row.get("metrics", {}).get(name, 0.0)) for row in records)
        / len(records)
        for name in metric_names
    }
    strict_successes = sum(
        float(row.get("metrics", {}).get("pipeline_pass_rate", 0.0)) == 1.0
        for row in records
    )
    n = len(records)
    z = 1.959963984540054
    proportion = strict_successes / n
    denominator = 1 + z * z / n
    center = (proportion + z * z / (2 * n)) / denominator
    margin = z * math.sqrt(
        proportion * (1 - proportion) / n + z * z / (4 * n * n)
    ) / denominator
    durations = [
        float(row["duration_seconds"])
        for row in records
        if "duration_seconds" in row
    ]
    return {
        "samples": len(records),
        "wall_seconds_observed_samples": len(durations),
        "wall_seconds_total": round(sum(durations), 3) if len(durations) == n else None,
        "wall_seconds_mean": round(sum(durations) / n, 3) if len(durations) == n else None,
        "generation_completed": sum("metrics" in row for row in records),
        "strict_successes": strict_successes,
        "strict_success_wilson_95": [round(center - margin, 6), round(center + margin, 6)],
        "metrics": metrics,
        "cases": [
            {
                "case_id": row["case_id"],
                "generation_completed": "metrics" in row,
                "metrics": row.get("metrics", {}),
                "error": row.get("error"),
            }
            for row in records
        ],
    }


def build(experiment_root: Path) -> dict[str, Any]:
    files = {
        "hybrid_two_stage_smoke": experiment_root / "preflight-two-stage/records.jsonl",
        "hybrid_two_stage_remaining": experiment_root / "two-stage-remaining/records.jsonl",
        "hybrid_search_smoke": experiment_root / "preflight-verifier-guided/records.jsonl",
        "hybrid_search_remaining": experiment_root / "verifier-guided-remaining/records.jsonl",
        "closed_book_two_stage": experiment_root / "rag-closed-book/records.jsonl",
        "search_raw_signed_identity": (
            experiment_root / "verifier-guided-remaining/raw/signed_identity_binding.json"
        ),
        "closed_book_raw_public_key": (
            experiment_root / "rag-closed-book/raw/public_key_encryption.json"
        ),
    }
    missing = [str(path) for path in files.values() if not path.is_file()]
    if missing:
        raise FileNotFoundError(f"missing experiment evidence: {missing}")
    two_stage = load_records([files["hybrid_two_stage_smoke"], files["hybrid_two_stage_remaining"]])
    search = load_records([files["hybrid_search_smoke"], files["hybrid_search_remaining"]])
    closed = load_records([files["closed_book_two_stage"]])
    search_raw = json.loads(files["search_raw_signed_identity"].read_text(encoding="utf-8"))
    test_time = search_raw["generated"]["agent_result"]["test_time_search"]
    verification = search_raw["generated"]["agent_result"]["tamarin_verification"]
    checker = verification["checker"]
    return {
        "schema_version": "1.0",
        "design": {
            "cases": list(CASES),
            "model": "deepseek-chat",
            "temperature": 0.0,
            "repetitions": 1,
            "execution_date": "2026-08-13",
            "randomized_order": False,
            "strict_success": (
                "generation completes, deterministic gates pass, real Tamarin completes, "
                "hidden property oracle matches, and semantic contract matches"
            ),
            "search_budget": test_time["budget"],
            "rag_corpus_hash": search_raw["created"]["prompt_bundle"]["retrieval_binding"][
                "corpus_hash"
            ],
            "limitations": [
                "Only five frozen cases and one repetition were run.",
                "Condition order was not randomized.",
                "Temperature zero does not make a remote model service bit-deterministic.",
                "Generation failures before candidate creation never reached Tamarin.",
            ],
        },
        "toolchain": {
            "tamarin_version": checker["version"],
            "tamarin_binary": checker["command"].split()[0],
            "tamarin_binary_sha256": "9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9",
            "vector_documents": 26938,
            "vector_dimensions": 384,
            "embedding_model_sha256": "634d0f66c29dc934c8fa72b8a4fe91dd4d420a22f1d82a241058d4316e659a99",
        },
        "conditions": {
            "closed_book_two_stage": summarize(closed),
            "hybrid_rag_two_stage": summarize(two_stage),
            "hybrid_rag_verifier_guided_search": summarize(search),
        },
        "paired_conclusions": {
            "hybrid_rag_strict_delta_vs_closed_book": 0.0,
            "search_strict_delta_vs_two_stage": 0.0,
            "strict_mcnemar_p": 1.0,
            "hybrid_rag_generation_delta_vs_closed_book": -0.2,
            "search_generation_delta_vs_two_stage": 0.2,
            "note": "Five pairs have no discordant strict successes; this cannot demonstrate benefit.",
            "historical_51_pair_scope": (
                "The older baseline already received the server's default Hybrid RAG; "
                "that evidence measures additional three-chunk augmentation, not "
                "closed-book versus Hybrid RAG."
            ),
        },
        "search_audit": {
            "pass_at_1": 0.0,
            "pass_at_k": 0.0,
            "cases_reaching_real_tamarin": 1,
            "terminal_reason": test_time["terminal_reason"],
            "verified_success": test_time["verified_success"],
            "consumed_budget": test_time["consumed_budget"],
            "dag_nodes": len(test_time["search_dag"]["nodes"]),
            "dag_edges": len(test_time["search_dag"]["edges"]),
            "patch_rejections": len(test_time["search_dag"]["patch_rejections"]),
            "open_obligations": test_time["open_obligations"],
            "closed_obligations": test_time["closed_obligations"],
            "root_failure_codes": test_time["best_candidate"]["failure_codes"],
            "tamarin_diagnostic": (
                "responder_verify_commit cannot derive ~nonce and ltk_initiator from premises"
            ),
        },
        "cost_accounting": {
            "pipeline_requests": 15,
            "known_search_model_calls": test_time["consumed_budget"]["model_calls"],
            "known_search_tokens": test_time["consumed_budget"]["total_tokens"],
            "known_search_tamarin_calls": test_time["consumed_budget"]["tamarin_calls"],
            "complete_internal_model_call_total": None,
            "reason": "HTTP 502 generation failures do not persist internal token usage.",
        },
        "evidence": {
            name: {"path": path.relative_to(ROOT).as_posix(), "sha256": sha256(path)}
            for name, path in files.items()
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment-root",
        type=Path,
        default=(
            ROOT
            / "benchmarks"
            / "effectiveness"
            / "real-evidence-20260813"
        ),
    )
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = build(args.experiment_root.resolve())
    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
