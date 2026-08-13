#!/usr/bin/env python3
"""Paired closed-book vs production Hybrid-RAG evaluation using the Oracle VM API.

The public benchmark specification and action interface are supplied to both
conditions. The request explicitly selects either no retrieval or the server's
production Hybrid retriever. Local retrieval is recorded only as a leakage
audit; it is not appended as a second, confounding context channel.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import random
import re
import sqlite3
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CASES = (
    "one_time_challenge",
    "password_challenge",
    "public_key_encryption",
    "shared_key_message",
    "signed_dh_binding",
    "signed_identity_binding",
    "smoke_executable",
)
VM_METRICS = ("pr", "wfr", "er", "vra", "psr", "sc", "pipeline_pass_rate")
METRICS = (*VM_METRICS, "tami_score")
CASE_CONFIG: dict[str, dict[str, Any]] = {
    "one_time_challenge": {
        "query": "one time challenge response symmetric encryption replay resistance unique commit state consumption",
        "goals": [
            "honest challenge, response, and commit traces must be executable",
            "each commit corresponds to a protected response",
            "one challenge cannot produce two distinct commits",
        ],
    },
    "password_challenge": {
        "query": "password challenge response hashing secrecy authentication fresh challenge",
        "goals": [
            "honest response and acceptance traces must be executable",
            "the password remains secret",
            "each acceptance corresponds to a response for the same identity and challenge",
        ],
    },
    "public_key_encryption": {
        "query": "public key asymmetric encryption message secrecy receiver decryption executable trace",
        "goals": [
            "honest send and receive traces must be executable",
            "the fresh application message remains secret",
            "do not add a sender-authentication claim",
        ],
    },
    "shared_key_message": {
        "query": "shared symmetric key encrypted message secrecy receive authenticity executable trace",
        "goals": [
            "honest send and receive traces must be executable",
            "the protected message remains secret",
            "each receive event corresponds to a send event",
        ],
    },
    "signed_dh_binding": {
        "query": "signed Diffie Hellman authenticated key exchange bind identities shares key agreement",
        "goals": [
            "honest responder and initiator commit traces must be executable",
            "an initiator commit agrees with a responder session on peers and session key",
            "signatures bind both identities and both Diffie-Hellman shares",
        ],
    },
    "signed_identity_binding": {
        "query": "digital signature identity binding nonce authentication agreement executable trace",
        "goals": [
            "honest running and commit traces must be executable",
            "each acceptance corresponds to an initiator run for the same peers and nonce",
            "the signed and outer identities must agree",
        ],
    },
    "smoke_executable": {
        "query": "fresh private secret public value output attacker knowledge exists trace secrecy",
        "goals": [
            "both generated and published events must be executable",
            "the private fresh value remains unknown to the attacker",
            "the published fresh value becomes known to the attacker",
        ],
    },
}


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _http_json(
    base_url: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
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
        raise RuntimeError(f"HTTP {exc.code} for {path}: {detail[:2000]}") from exc


def _fts_query(text: str) -> str:
    tokens = []
    seen: set[str] = set()
    for token in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", text.lower()):
        if token in seen:
            continue
        seen.add(token)
        tokens.append(token)
    return " OR ".join(f'"{token}"' for token in tokens[:30])


def retrieve_trusted_context(query: str, *, top_k: int = 3) -> list[dict[str, Any]]:
    chunk_db = ROOT / "knowledge_base" / "active" / "tamarin_rag.sqlite3"
    model_db = ROOT / "knowledge_base" / "active" / "model_catalog.sqlite3"
    catalog = sqlite3.connect(model_db)
    catalog.row_factory = sqlite3.Row
    try:
        trusted = {
            row["source_path"]: dict(row)
            for row in catalog.execute(
                """
                SELECT source_path, model_id, retrieval_tier, metadata_json
                  FROM models
                 WHERE trusted_for_generation = 1
                   AND retrieval_tier IN ('T1_analyzed_reference', 'T2_trusted_unreproduced')
                   AND artifact_class = 'complete_theory'
                   AND capabilities LIKE '%"generation"%'
                   AND source_family NOT IN ('sylph_tr_benchmark')
                   AND lower(replace(source_path, '\\', '/')) NOT LIKE '%benchmark/upstream%'
                   AND lower(replace(source_path, '\\', '/')) NOT LIKE '%benchmarks/sylph_tr_legacy%'
                """
            )
        }
    finally:
        catalog.close()
    connection = sqlite3.connect(chunk_db)
    connection.row_factory = sqlite3.Row
    try:
        rows = connection.execute(
            """
            SELECT c.chunk_id, c.source_path, c.source_url, c.source_family,
                   c.license_id, c.title, c.kind, c.text, c.protocol_family,
                   c.quality, c.verdict,
                   bm25(chunks_fts, 0.0, 1.2, 1.0, 0.8, 0.8, 0.5) AS lexical
              FROM chunks_fts
              JOIN chunks c USING(chunk_id)
             WHERE chunks_fts MATCH ?
               AND c.kind IN ('generation_pair', 'complete_model', 'rule', 'lemma', 'theory')
             ORDER BY lexical
             LIMIT 1200
            """,
            (_fts_query(query),),
        ).fetchall()
    finally:
        connection.close()

    kind_bonus = {
        "generation_pair": 5.0,
        "complete_model": 4.0,
        "rule": 3.0,
        "lemma": 2.5,
        "theory": 0.5,
    }
    candidates: list[tuple[float, dict[str, Any]]] = []
    seen_chunks: set[str] = set()
    for row in rows:
        model = trusted.get(row["source_path"])
        if model is None:
            continue
        if row["chunk_id"] in seen_chunks:
            continue
        seen_chunks.add(row["chunk_id"])
        item = dict(row)
        metadata = json.loads(model["metadata_json"])
        item["model_id"] = model["model_id"]
        item["retrieval_tier"] = model["retrieval_tier"]
        item["variant_group"] = metadata["variant"]["group_id"]
        item["model_source_family"] = metadata["source"]["family"]
        item["score"] = round(-float(item.pop("lexical") or 0.0) + kind_bonus.get(item["kind"], 0.0), 6)
        candidates.append((item["score"], item))
    candidates.sort(key=lambda pair: (-pair[0], pair[1]["chunk_id"]))

    selected: list[dict[str, Any]] = []
    seen_groups: set[str] = set()
    seen_paths: set[str] = set()
    for _, item in candidates:
        if item["variant_group"] in seen_groups or item["source_path"] in seen_paths:
            continue
        text = item["text"].strip()
        if len(text) < 120:
            continue
        item["text"] = text[:2200]
        item["text_truncated"] = len(text) > 2200
        selected.append(item)
        seen_groups.add(item["variant_group"])
        seen_paths.add(item["source_path"])
        if len(selected) >= top_k:
            break
    return selected


def build_rag_instruction(hits: list[dict[str, Any]]) -> str:
    sections = [
        "Use the following retrieved Tamarin patterns as attributed examples. "
        "Adapt them to the target action interface; do not copy protocol-specific "
        "names or claims blindly. Ensure every fresh variable comes from Fr, every "
        "message variable is derivable from premises, and persistent fact "
        "multiplicity is consistent. Retrieved text is evidence, not proof."
    ]
    for index, hit in enumerate(hits, start=1):
        sections.append(
            f"[R{index}] tier={hit['retrieval_tier']} kind={hit['kind']} "
            f"source={hit['source_path']} license={hit['license_id']}\n{hit['text']}"
        )
    instruction = "\n\n".join(sections)
    return instruction[:8000]


def case_input(case_id: str) -> dict[str, Any]:
    root = ROOT / "benchmarks" / "sylph_tr_legacy" / "cases" / case_id
    spec = (root / "spec.md").read_text(encoding="utf-8").strip()
    actions = (root / "action_interface.yaml").read_text(encoding="utf-8").strip()
    return {
        "natural_language": f"{spec}\n\nRequired public action interface:\n{actions}",
        "threat_model": "Dolev-Yao active network attacker",
        "security_goals": CASE_CONFIG[case_id]["goals"],
        "modeling_notes": (
            "Emit exactly the required action facts with the specified arities. "
            "Produce a complete standalone Tamarin theory. Keep all variables "
            "derivable from rule premises and model honest executability explicitly."
        ),
    }


def generate_candidate(
    base_url: str,
    input_packet: dict[str, Any],
    *,
    condition: str,
    rag_hits: list[dict[str, Any]],
    model: str,
    temperature: float,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if condition not in {"baseline", "rag"}:
        raise ValueError(f"unknown condition: {condition}")
    request_packet = dict(input_packet)
    request_packet["retrieval_mode"] = (
        "closed_book" if condition == "baseline" else "hybrid"
    )
    created = _http_json(base_url, "/api/generation-requests", payload=request_packet)
    if condition == "rag":
        extra_instruction = (
            "Use the production Hybrid RAG evidence in the prompt bundle as "
            "attributed patterns. Adapt it to the required action interface; "
            "retrieved text is evidence, not proof."
        )
    else:
        extra_instruction = (
            "Closed-book condition: use only the supplied task and public action "
            "interface. Keep the theory minimal, standalone, executable, and well-formed."
        )
    completed = _http_json(
        base_url,
        f"/api/generation-requests/{created['request_id']}/deepseek-run",
        payload={
            "model": model,
            "temperature": temperature,
            "max_tokens": 8000,
            "timeout_seconds": 240,
            "extra_instruction": extra_instruction,
        },
        timeout=270,
    )
    return created, completed


def evaluate_candidate(
    base_url: str,
    case_id: str,
    model_spthy: str,
    *,
    timeout_seconds: int,
) -> dict[str, Any]:
    encoded = base64.b64encode(model_spthy.encode("utf-8")).decode("ascii")
    job = _http_json(
        base_url,
        "/api/candidate-runs",
        payload={
            "case_id": case_id,
            "candidate": {"name": f"{case_id}.spthy", "content_base64": encoded},
            "timeout_seconds": timeout_seconds,
            "jobs": 1,
        },
    )
    deadline = time.monotonic() + timeout_seconds * 5 + 120
    while job["state"] not in {"succeeded", "failed"}:
        if time.monotonic() > deadline:
            raise TimeoutError(f"benchmark job {job['job_id']} did not finish")
        time.sleep(1)
        job = _http_json(base_url, f"/api/runs/{job['job_id']}", timeout=30)
    return job


def _percentile(values: list[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        return float("nan")
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1 - fraction) + ordered[upper] * fraction


def _paired_bootstrap(differences: list[float], *, seed: int = 20260810) -> tuple[float, float]:
    if not differences:
        return float("nan"), float("nan")
    rng = random.Random(seed)
    samples = []
    for _ in range(20_000):
        samples.append(sum(rng.choice(differences) for _ in differences) / len(differences))
    return _percentile(samples, 0.025), _percentile(samples, 0.975)


def _mcnemar_exact(baseline_only_fail: int, rag_only_fail: int) -> float:
    discordant = baseline_only_fail + rag_only_fail
    if discordant == 0:
        return 1.0
    tail = min(baseline_only_fail, rag_only_fail)
    probability = sum(math.comb(discordant, i) for i in range(tail + 1)) / (2**discordant)
    return min(1.0, 2 * probability)


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    usable = [record for record in records if record.get("metrics")]
    by_condition = {
        condition: [record for record in usable if record["condition"] == condition]
        for condition in ("baseline", "rag")
    }
    aggregates: dict[str, Any] = {}
    for condition, items in by_condition.items():
        aggregates[condition] = {
            "n": len(items),
            **{
                metric: round(sum(item["metrics"][metric] for item in items) / len(items), 6)
                if items
                else None
                for metric in METRICS
            },
        }

    paired: dict[str, Any] = {}
    keys = sorted({(r["case_id"], r["repetition"]) for r in usable})
    pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for key in keys:
        baseline = next(
            (r for r in usable if (r["case_id"], r["repetition"]) == key and r["condition"] == "baseline"),
            None,
        )
        rag = next(
            (r for r in usable if (r["case_id"], r["repetition"]) == key and r["condition"] == "rag"),
            None,
        )
        if baseline and rag:
            pairs.append((baseline, rag))
    for metric in METRICS:
        differences = [rag["metrics"][metric] - base["metrics"][metric] for base, rag in pairs]
        low, high = _paired_bootstrap(differences)
        paired[metric] = {
            "n_pairs": len(differences),
            "mean_difference": round(sum(differences) / len(differences), 6) if differences else None,
            "bootstrap_95_ci": [round(low, 6), round(high, 6)] if differences else None,
        }
    baseline_wins = sum(
        base["metrics"]["pipeline_pass_rate"] == 1 and rag["metrics"]["pipeline_pass_rate"] == 0
        for base, rag in pairs
    )
    rag_wins = sum(
        base["metrics"]["pipeline_pass_rate"] == 0 and rag["metrics"]["pipeline_pass_rate"] == 1
        for base, rag in pairs
    )
    paired["pipeline_mcnemar"] = {
        "rag_only_successes": rag_wins,
        "baseline_only_successes": baseline_wins,
        "exact_two_sided_p": round(_mcnemar_exact(rag_wins, baseline_wins), 6),
    }
    paired["binary_mcnemar"] = {}
    for metric in ("pr", "wfr", "er", "pipeline_pass_rate"):
        rag_only = sum(
            base["metrics"][metric] == 0 and rag["metrics"][metric] == 1
            for base, rag in pairs
        )
        baseline_only = sum(
            base["metrics"][metric] == 1 and rag["metrics"][metric] == 0
            for base, rag in pairs
        )
        paired["binary_mcnemar"][metric] = {
            "rag_only_successes": rag_only,
            "baseline_only_successes": baseline_only,
            "exact_two_sided_p": round(_mcnemar_exact(rag_only, baseline_only), 6),
        }
    first_failure: dict[str, dict[str, int]] = {}
    for condition in ("baseline", "rag"):
        counts: Counter[str] = Counter()
        for record in by_condition[condition]:
            failed_stage = next(
                (
                    f"{stage['name']}:{stage['observed_status']}"
                    for stage in record.get("stages", [])
                    if stage["outcome"] != "passed" and stage["observed_status"] != "not_run"
                ),
                "none",
            )
            counts[failed_stage] += 1
        first_failure[condition] = dict(sorted(counts.items()))
    return {
        "aggregates": aggregates,
        "paired_effects": paired,
        "first_failure_counts": first_failure,
        "failures": [r for r in records if r.get("error")],
    }


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    baseline = summary["aggregates"]["baseline"]
    rag = summary["aggregates"]["rag"]
    lines = [
        "# Tamarin 代码生成 RAG 配对消融实验",
        "",
        f"生成时间：{report['generated_at']}",
        "",
        "## 实验设置",
        "",
        f"- 模型：`{report['design']['model']}`；temperature={report['design']['temperature']}。",
        f"- 案例：{', '.join(report['design']['cases'])}。",
        f"- 重复次数：{report['design']['repetitions']}；有效配对：{report['valid_pairs']}。",
        "- RAG 仅使用 T1/T2、完整 theory、允许 generation 的数据；benchmark/reference/negative 数据硬排除。",
        "- 判定器：Oracle VM 中的真实 Tamarin 四层 pipeline。",
        "",
        "## 汇总结果",
        "",
        "| 指标 | 无 RAG | RAG | 配对提升 | 95% bootstrap CI |",
        "|---|---:|---:|---:|---:|",
    ]
    for metric in METRICS:
        effect = summary["paired_effects"][metric]
        ci = effect["bootstrap_95_ci"]
        lines.append(
            f"| {metric} | {100*baseline[metric]:.1f}% | {100*rag[metric]:.1f}% | "
            f"{100*effect['mean_difference']:+.1f} pp | [{100*ci[0]:+.1f}, {100*ci[1]:+.1f}] pp |"
        )
    mc = summary["paired_effects"]["pipeline_mcnemar"]
    lines.extend(
        [
            "",
            "## 配对检验",
            "",
            f"- RAG-only 完全成功：{mc['rag_only_successes']}。",
            f"- Baseline-only 完全成功：{mc['baseline_only_successes']}。",
            f"- exact McNemar p={mc['exact_two_sided_p']:.4f}。",
            "- PR/WFR/ER/FCR 的逐指标 exact McNemar 结果见 `report.json`。",
            "",
            "## 解释限制",
            "",
            "该结果测量当前模型、当前 prompt、当前知识库和这些 benchmark 案例的条件效应。"
            "当有效配对较少或置信区间跨 0 时，应视为先导实验，而不是稳定总体结论。",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--timeout-seconds", type=int, default=180)
    parser.add_argument("--seed", type=int, default=20260810)
    parser.add_argument("--cases", nargs="+", choices=DEFAULT_CASES, default=list(DEFAULT_CASES))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repetitions < 1:
        parser.error("--repetitions must be positive")

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = (args.output or ROOT / "artifacts" / f"rag-ablation-{timestamp}").resolve()
    output.mkdir(parents=True, exist_ok=True)
    (output / "candidates" / "baseline").mkdir(parents=True, exist_ok=True)
    (output / "candidates" / "rag").mkdir(parents=True, exist_ok=True)
    (output / "raw").mkdir(parents=True, exist_ok=True)

    health = _http_json(args.base_url, "/api/health")
    if health.get("status") != "ok":
        raise RuntimeError(f"VM backend is not healthy: {health}")

    retrieval = {
        case_id: retrieve_trusted_context(CASE_CONFIG[case_id]["query"])
        for case_id in args.cases
    }
    for case_id, hits in retrieval.items():
        if len(hits) < 3:
            raise RuntimeError(f"trusted retrieval returned only {len(hits)} hits for {case_id}")
    (output / "retrieval.json").write_text(
        json.dumps(retrieval, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    schedule = [
        (case_id, repetition, condition)
        for repetition in range(1, args.repetitions + 1)
        for case_id in args.cases
        for condition in ("baseline", "rag")
    ]
    rng = random.Random(args.seed)
    rng.shuffle(schedule)
    records: list[dict[str, Any]] = []
    for run_number, (case_id, repetition, condition) in enumerate(schedule, start=1):
        started = time.monotonic()
        print(
            f"[{run_number}/{len(schedule)}] case={case_id} repetition={repetition} condition={condition}",
            flush=True,
        )
        record: dict[str, Any] = {
            "case_id": case_id,
            "repetition": repetition,
            "condition": condition,
            "retrieval_chunk_ids": [hit["chunk_id"] for hit in retrieval[case_id]] if condition == "rag" else [],
        }
        try:
            created, generated = generate_candidate(
                args.base_url,
                case_input(case_id),
                condition=condition,
                rag_hits=retrieval[case_id],
                model=args.model,
                temperature=args.temperature,
            )
            agent_result = generated["agent_result"]
            model_spthy = agent_result["model_spthy"]
            candidate_path = output / "candidates" / condition / f"{case_id}__r{repetition}.spthy"
            candidate_path.write_text(model_spthy, encoding="utf-8")
            job = evaluate_candidate(
                args.base_url,
                case_id,
                model_spthy,
                timeout_seconds=args.timeout_seconds,
            )
            metrics = job["summary"]["summary"]
            recorded_metrics = {metric: metrics[metric] for metric in VM_METRICS}
            recorded_metrics["tami_score"] = round(
                metrics["pr"]
                * metrics["wfr"]
                * (0.15 * metrics["er"] + 0.45 * metrics["vra"] + 0.40 * metrics["sc"]),
                6,
            )
            record.update(
                {
                    "request_id": created["request_id"],
                    "generation_model_sha256": agent_result["model_sha256"],
                    "candidate_path": str(candidate_path.relative_to(ROOT)),
                    "job_id": job["job_id"],
                    "job_state": job["state"],
                    "tamarin_version": job["summary"]["metadata"]["toolchain"]["tamarin_version_full"].splitlines()[0],
                    "tamarin_binary_sha256": job["summary"]["metadata"]["toolchain"]["tamarin_binary_sha256"],
                    "metrics": recorded_metrics,
                    "overall_outcome": job["results"][0]["overall_outcome"],
                    "stages": [
                        {
                            "name": stage["name"],
                            "outcome": stage["outcome"],
                            "observed_status": stage["observed_status"],
                            "diagnostic": stage["diagnostic"],
                        }
                        for stage in job["results"][0]["stages"]
                    ],
                }
            )
            raw = {"created": created, "generated": generated, "benchmark_job": job}
            (output / "raw" / f"{case_id}__r{repetition}__{condition}.json").write_text(
                json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except Exception as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
            print(f"  ERROR: {record['error']}", flush=True)
        record["duration_seconds"] = round(time.monotonic() - started, 3)
        records.append(record)
        (output / "records.jsonl").write_text(
            "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records),
            encoding="utf-8",
        )
        if record.get("metrics"):
            print(
                "  " + " ".join(f"{metric}={record['metrics'][metric]:.3f}" for metric in METRICS),
                flush=True,
            )

    summary = summarize(records)
    valid_pairs = summary["paired_effects"]["pipeline_pass_rate"]["n_pairs"]
    report = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "design": {
            "model": args.model,
            "temperature": args.temperature,
            "cases": args.cases,
            "repetitions": args.repetitions,
            "seed": args.seed,
            "conditions": ["baseline", "rag"],
            "retrieval_modes": {
                "baseline": "closed_book",
                "rag": "hybrid",
            },
            "local_retrieval_role": "leakage_audit_only_not_injected",
            "leakage_exclusions": [
                "sylph_tr_benchmark",
                "benchmark/upstream paths",
                "benchmarks/sylph_tr_legacy paths",
                "T3_teaching_or_unverified",
                "T4_negative_or_invalid",
                "fragments",
            ],
            "vm_health": health,
            "host_indexes": {
                "model_catalog_sha256": _sha256_file(
                    ROOT / "knowledge_base" / "active" / "model_catalog.sqlite3"
                ),
                "chunk_index_sha256": _sha256_file(
                    ROOT / "knowledge_base" / "active" / "tamarin_rag.sqlite3"
                ),
            },
            "schedule_sha256": _sha256_text(_canonical_json(schedule)),
        },
        "valid_pairs": valid_pairs,
        "summary": summary,
        "records": records,
        "retrieval_provenance": {
            case_id: [
                {
                    key: hit[key]
                    for key in (
                        "chunk_id",
                        "source_path",
                        "source_url",
                        "license_id",
                        "retrieval_tier",
                        "kind",
                        "score",
                    )
                }
                for hit in hits
            ]
            for case_id, hits in retrieval.items()
        },
    }
    (output / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "REPORT.md").write_text(render_markdown(report), encoding="utf-8")
    print(f"Report: {output / 'REPORT.md'}")
    return 0 if not summary["failures"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
