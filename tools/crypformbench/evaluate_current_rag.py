#!/usr/bin/env python3
"""Paired no-RAG vs hybrid-RAG evaluation on CrypFormBench Tamarin generation."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.rag import HybridTamarinRetriever  # noqa: E402


DATASET = ROOT / "benchmark/upstream/datasets/generation/spthy_datasets_data_eng_100.json"
DEFAULT_OUTPUT = ROOT / "benchmark/reproduction/evaluation/current_rag_ab"
HOLDOUT_MARKERS = (
    "benchmark/upstream",
    "benchmarks/sylph_tr_legacy",
    "knowledge_base/sources/crypformbench",
)
STATUSES = ("analyzed", "parse_error", "wellformed_error", "timeout", "tool_error")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_env(path: Path) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def safe_stem(source: str, index: int) -> str:
    leaf = source.replace("\\", "/").rsplit("/", 1)[-1]
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(leaf).stem).strip("._")
    return stem or f"task_{index:03d}"


def candidate_name(condition: str, index: int, source: str) -> str:
    return f"{condition}__{index:03d}__{safe_stem(source, index)}.spthy"


def extract_code(content: str) -> str:
    text = content.strip()
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("model_spthy"), str):
            text = parsed["model_spthy"].strip()
    except json.JSONDecodeError:
        pass
    fenced = re.search(r"```(?:spthy|tamarin)?\s*(.*?)```", text, re.I | re.S)
    if fenced:
        text = fenced.group(1).strip()
    start = re.search(r"(?m)^\s*theory\s+", text)
    if start:
        text = text[start.start() :].strip()
    end = list(re.finditer(r"(?m)^\s*end\s*$", text))
    if end:
        text = text[: end[-1].end()].strip()
    if not re.search(r"(?m)^\s*theory\s+", text) or not re.search(r"(?m)^\s*begin\s*$", text):
        raise ValueError("response does not contain a complete Tamarin theory")
    return text + "\n"


def compact_context(result: dict[str, Any], max_chars: int = 7_800) -> tuple[str, list[dict[str, Any]]]:
    sections: list[str] = []
    provenance: list[dict[str, Any]] = []
    for rank, hit in enumerate(result.get("hits", []), start=1):
        source_path = str(hit.get("source_path", "")).replace("\\", "/").lower()
        if any(marker in source_path for marker in HOLDOUT_MARKERS):
            raise RuntimeError(f"benchmark leakage detected: {source_path}")
        text = str(hit.get("text", "")).strip()
        if not text:
            continue
        section = (
            f"[R{rank}] type={hit.get('context_type')} title={hit.get('title')} "
            f"source={hit.get('source_path')}\n{text[:2_600]}"
        )
        if sum(len(item) for item in sections) + len(section) > max_chars:
            continue
        sections.append(section)
        provenance.append(
            {
                "rank": rank,
                "doc_id": hit.get("doc_id") or hit.get("chunk_id") or hit.get("model_id"),
                "context_type": hit.get("context_type"),
                "title": hit.get("title"),
                "source_path": hit.get("source_path"),
                "source_url": hit.get("source_url"),
                "retrieval_tier": hit.get("retrieval_tier"),
                "fusion": hit.get("fusion"),
            }
        )
        if len(sections) >= 4:
            break
    return "\n\n".join(sections), provenance


def prompt_messages(description: str, *, condition: str, context: str) -> list[dict[str, str]]:
    system = (
        "You are an expert Tamarin Prover modeler. Generate one complete standalone .spthy theory "
        "for the supplied protocol description. Model the stated message flow and Dolev-Yao attacker, "
        "not a toy replacement. Declare only supported builtins/functions, keep every variable derivable "
        "from rule premises, and use valid multiset-rewrite syntax. Include at least one non-vacuous "
        "exists-trace executability lemma and encode the stated security goals as Tamarin lemmas with "
        "matching action facts. Do not use #include. Return only the Tamarin theory, without Markdown or explanation."
    )
    user = f"CrypFormBench generation task:\n\n{description.strip()}"
    if condition == "rag":
        user += (
            "\n\nRetrieved trusted patterns follow. Adapt syntax and property shapes, but do not copy "
            "protocol-specific identities, facts, or claims unless the target description requires them. "
            "Retrieved examples are evidence, not proof.\n\n" + context
        )
    else:
        user += "\n\nClosed-book condition: use no retrieved examples."
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def call_chat(
    messages: list[dict[str, str]],
    *,
    api_key: str,
    base_url: str,
    model: str,
    timeout: int,
) -> tuple[str, dict[str, Any], float, str]:
    payload = {
        "model": model,
        "messages": messages,
        "temperature": 0.0,
        "max_tokens": 8_000,
        "stream": False,
    }
    request = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    last_error: Exception | None = None
    for attempt in range(1, 4):
        started = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8")
            elapsed = time.perf_counter() - started
            value = json.loads(raw)
            content = value["choices"][0]["message"]["content"]
            if not isinstance(content, str) or not content.strip():
                raise ValueError("API returned empty content")
            return content, value.get("usage", {}), elapsed, sha256_text(raw)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, KeyError, ValueError, json.JSONDecodeError) as exc:
            last_error = exc
            if attempt < 3:
                time.sleep(2 * attempt)
    raise RuntimeError(f"chat request failed after 3 attempts: {last_error}")


def load_records(path: Path) -> dict[tuple[int, str], dict[str, Any]]:
    if not path.is_file():
        return {}
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return {(int(record["task_index"]), record["condition"]): record for record in records}


def write_records(path: Path, records: dict[tuple[int, str], dict[str, Any]]) -> None:
    ordered = [records[key] for key in sorted(records)]
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in ordered),
        encoding="utf-8",
    )


def generate(args: argparse.Namespace) -> int:
    load_env(ROOT / ".env")
    api_key = os.environ.get("DEEPSEEK_API_KEY", "")
    base_url = os.environ.get("DEEPSEEK_BASE_URL", "https://api.deepseek.com")
    model = args.model or os.environ.get("DEEPSEEK_MODEL", "deepseek-chat")
    if not api_key:
        raise RuntimeError("DEEPSEEK_API_KEY is not configured")
    tasks = read_json(DATASET)
    if args.limit:
        tasks = tasks[: args.limit]
    output = args.output.resolve()
    candidates = output / "candidates"
    candidates.mkdir(parents=True, exist_ok=True)
    records_path = output / "generation_records.jsonl"
    records = load_records(records_path)
    retrieval_path = output / "retrieval.json"
    retrieval: dict[int, dict[str, Any]] = {}
    if retrieval_path.exists():
        cached = read_json(retrieval_path)
        retrieval = {int(index): value for index, value in cached.items()}
        if not all(index in retrieval for index in range(1, len(tasks) + 1)):
            raise RuntimeError("cached retrieval snapshot does not cover the requested tasks")
        for item in retrieval.values():
            for source in item.get("provenance", []):
                source_path = str(source.get("source_path") or "").replace("\\", "/").lower()
                if any(marker in source_path for marker in HOLDOUT_MARKERS):
                    raise RuntimeError(f"benchmark leakage detected in cached snapshot: {source_path}")
        print(f"reusing retrieval snapshot for {len(tasks)} tasks", flush=True)
    else:
        retriever = HybridTamarinRetriever.from_repository(ROOT)
        print(f"retrieving trusted context for {len(tasks)} tasks", flush=True)
        for index, task in enumerate(tasks, start=1):
            result = retriever.retrieve(
                query=task["logic"][:40_000],
                obligation_ids=["O_live_theta", "O_sim", "O_pres_snd", "O_proof", "Tamarin_check"],
                top_k_per_obligation=1,
                max_total_hits=8,
            )
            context, provenance = compact_context(result)
            if not context or not provenance:
                raise RuntimeError(f"no trusted retrieval context for task {index}")
            retrieval[index] = {
                "context": context,
                "provenance": provenance,
                "channels": result.get("channels", {}),
            }
        retrieval_path.write_text(json.dumps(retrieval, ensure_ascii=False, indent=2), encoding="utf-8")
    schedule = [(index, condition) for index in range(1, len(tasks) + 1) for condition in ("baseline", "rag")]
    random.Random(args.seed).shuffle(schedule)
    pending = [(index, condition) for index, condition in schedule if not records.get((index, condition), {}).get("success")]
    print(f"generation schedule: total={len(schedule)} pending={len(pending)} model={model}", flush=True)

    def one(index: int, condition: str) -> dict[str, Any]:
        task = tasks[index - 1]
        context = retrieval[index]["context"] if condition == "rag" else ""
        messages = prompt_messages(task["logic"], condition=condition, context=context)
        started_at = now()
        try:
            content, usage, elapsed, response_sha = call_chat(
                messages, api_key=api_key, base_url=base_url, model=model, timeout=args.timeout
            )
            code = extract_code(content)
            name = candidate_name(condition, index, task["file"])
            (candidates / name).write_text(code, encoding="utf-8", newline="\n")
            return {
                "task_index": index,
                "task_file": task["file"],
                "condition": condition,
                "success": True,
                "candidate": f"candidates/{name}",
                "candidate_sha256": sha256_text(code),
                "description_sha256": sha256_text(task["logic"]),
                "retrieval": retrieval[index]["provenance"] if condition == "rag" else [],
                "model": model,
                "temperature": 0.0,
                "usage": usage,
                "response_sha256": response_sha,
                "duration_seconds": round(elapsed, 3),
                "started_at": started_at,
            }
        except Exception as exc:
            return {
                "task_index": index,
                "task_file": task["file"],
                "condition": condition,
                "success": False,
                "error": f"{type(exc).__name__}: {exc}",
                "description_sha256": sha256_text(task["logic"]),
                "retrieval": retrieval[index]["provenance"] if condition == "rag" else [],
                "model": model,
                "temperature": 0.0,
                "started_at": started_at,
            }

    completed_count = len(schedule) - len(pending)
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        futures = {executor.submit(one, index, condition): (index, condition) for index, condition in pending}
        for future in as_completed(futures):
            index, condition = futures[future]
            record = future.result()
            records[(index, condition)] = record
            completed_count += 1
            write_records(records_path, records)
            status = "ok" if record["success"] else record.get("error", "error")
            print(f"[{completed_count}/{len(schedule)}] task={index:03d} condition={condition} {status}", flush=True)
    successful = sum(record.get("success") for record in records.values() if record["task_index"] <= len(tasks))
    manifest = {
        "schema_version": "1.0",
        "generated_at": now(),
        "benchmark": "CrypFormBench Tamarin generation",
        "source_dataset": DATASET.relative_to(ROOT).as_posix(),
        "source_commit": "b5540654533dbb7a491ece75e50c8da67defc604",
        "task_count": len(tasks),
        "conditions": ["baseline", "rag"],
        "model": model,
        "temperature": 0.0,
        "seed": args.seed,
        "scheduled_generations": len(schedule),
        "successful_generations": successful,
        "failed_generations": len(schedule) - successful,
        "leakage_exclusions": list(HOLDOUT_MARKERS),
    }
    (output / "generation_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0 if successful == len(schedule) else 2


def percentile(values: list[float], q: float) -> float:
    values = sorted(values)
    position = (len(values) - 1) * q
    low, high = math.floor(position), math.ceil(position)
    if low == high:
        return values[low]
    weight = position - low
    return values[low] * (1 - weight) + values[high] * weight


def bootstrap_ci(differences: list[float], seed: int = 20260811) -> list[float]:
    rng = random.Random(seed)
    samples = [sum(rng.choice(differences) for _ in differences) / len(differences) for _ in range(20_000)]
    return [percentile(samples, 0.025), percentile(samples, 0.975)]


def mcnemar_p(rag_only: int, baseline_only: int) -> float:
    n = rag_only + baseline_only
    if not n:
        return 1.0
    tail = min(rag_only, baseline_only)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(tail + 1)) / (2**n))


def summarize(args: argparse.Namespace) -> int:
    output = args.output.resolve()
    generation = load_records(output / "generation_records.jsonl")
    verification = {
        item["file"]: item
        for item in (
            json.loads(line)
            for line in (output / "verification/per_file.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    }
    manifest = read_json(output / "generation_manifest.json")
    tasks = int(manifest["task_count"])
    rows = []
    for index in range(1, tasks + 1):
        for condition in ("baseline", "rag"):
            generated = generation.get((index, condition), {})
            filename = Path(generated.get("candidate", "")).name
            verified = verification.get(filename)
            combined = ((verified or {}).get("stdout_tail", "") + "\n" + (verified or {}).get("stderr_tail", ""))
            status = verified["status"] if verified else "generation_error"
            if status == "tool_error" and re.search(
                r"\bunexpected\b|facts must start with|undefined predicate", combined, re.I
            ):
                status = "parse_error"
            lemma_results = re.findall(r"(?m)^\s*([^\n:]+)\s+\((exists-trace|all-traces)\):\s+(verified|falsified)", combined, re.I)
            rows.append(
                {
                    "task_index": index,
                    "task_file": generated.get("task_file"),
                    "condition": condition,
                    "generation_success": bool(generated.get("success")),
                    "status": status,
                    "parser_accepted_or_timed_out": status in {"analyzed", "wellformed_error", "timeout"},
                    "strict_analyzed": status == "analyzed",
                    "timeout": status == "timeout",
                    "lemma_results": len(lemma_results),
                    "verified_lemmas": sum(item[2].lower() == "verified" for item in lemma_results),
                    "verified_exists_trace": any(item[1].lower() == "exists-trace" and item[2].lower() == "verified" for item in lemma_results),
                    "duration_seconds": (verified or {}).get("duration_seconds"),
                    "candidate_sha256": generated.get("candidate_sha256"),
                }
            )
    metrics = ("generation_success", "parser_accepted_or_timed_out", "strict_analyzed", "verified_exists_trace")
    aggregates: dict[str, Any] = {}
    for condition in ("baseline", "rag"):
        items = [row for row in rows if row["condition"] == condition]
        aggregates[condition] = {
            "n": len(items),
            "statuses": dict(Counter(row["status"] for row in items)),
            **{metric: sum(bool(row[metric]) for row in items) / len(items) for metric in metrics},
            "total_lemma_results": sum(row["lemma_results"] for row in items),
            "verified_lemmas": sum(row["verified_lemmas"] for row in items),
        }
    effects = {}
    for metric in metrics:
        differences = []
        rag_only = baseline_only = 0
        for index in range(1, tasks + 1):
            base = next(row for row in rows if row["task_index"] == index and row["condition"] == "baseline")
            rag = next(row for row in rows if row["task_index"] == index and row["condition"] == "rag")
            b, r = int(bool(base[metric])), int(bool(rag[metric]))
            differences.append(r - b)
            rag_only += r == 1 and b == 0
            baseline_only += b == 1 and r == 0
        effects[metric] = {
            "mean_difference": sum(differences) / len(differences),
            "bootstrap_95_ci": bootstrap_ci(differences),
            "rag_only_successes": rag_only,
            "baseline_only_successes": baseline_only,
            "mcnemar_exact_two_sided_p": mcnemar_p(rag_only, baseline_only),
        }
    verification_summary = read_json(output / "verification/summary.json")
    report = {
        "schema_version": "1.0",
        "generated_at": now(),
        "design": manifest,
        "verifier": verification_summary,
        "aggregates": aggregates,
        "paired_effects": effects,
        "rows": rows,
        "interpretation_limit": (
            "The public artifact lacks complete per-sample semantic labels and original verifier logs. "
            "These are tool-executability metrics; verified lemmas are auxiliary and may still be vacuous or model the wrong protocol."
        ),
    }
    (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    base, rag = aggregates["baseline"], aggregates["rag"]
    lines = [
        "# 当前混合RAG在CrypFormBench Tamarin-generation上的配对评测",
        "",
        f"- 任务：官方公开的全部 {tasks} 条Tamarin generation描述。",
        f"- 模型：`{manifest['model']}`，temperature=0；同一任务分别运行无RAG和混合RAG。",
        f"- 验证器：`{verification_summary['tamarin_version']}`，单文件超时 {verification_summary['timeout_seconds']:.0f}s。",
        "- 评测集、旧benchmark和CrypFormBench下载副本均从RAG索引硬排除。",
        "",
        "| 指标 | 无RAG | 混合RAG | 配对提升 | 95% bootstrap CI | McNemar p |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    labels = {
        "generation_success": "代码提取成功率",
        "parser_accepted_or_timed_out": "解析接受/进入验证率",
        "strict_analyzed": "无warning完成率",
        "verified_exists_trace": "已验证exists-trace率",
    }
    for metric in metrics:
        effect = effects[metric]
        ci = effect["bootstrap_95_ci"]
        lines.append(
            f"| {labels[metric]} | {base[metric]*100:.1f}% | {rag[metric]*100:.1f}% | "
            f"{effect['mean_difference']*100:+.1f} pp | [{ci[0]*100:+.1f}, {ci[1]*100:+.1f}] pp | {effect['mcnemar_exact_two_sided_p']:.4f} |"
        )
    lines.extend(
        [
            "",
            "## Tamarin状态",
            "",
            f"- 无RAG：`{base['statuses']}`",
            f"- 混合RAG：`{rag['statuses']}`",
            "",
            "## 解释边界",
            "",
            "公开artifact没有完整逐样本语义标签和原始验证日志，因此上述结果衡量生成代码能否进入并完成真实Tamarin验证。"
            "即使lemma显示verified，也仍可能存在空洞证明或协议建模偏差，不能直接称为完整语义正确率。",
            "",
        ]
    )
    (output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    write_markdown_report(output, manifest, verification_summary, aggregates, effects, metrics)
    print(json.dumps({"aggregates": aggregates, "paired_effects": effects}, ensure_ascii=False, indent=2))
    return 0


def write_markdown_report(
    output: Path,
    manifest: dict[str, Any],
    verifier: dict[str, Any],
    aggregates: dict[str, Any],
    effects: dict[str, Any],
    metrics: tuple[str, ...],
) -> None:
    baseline, rag = aggregates["baseline"], aggregates["rag"]
    labels = {
        "generation_success": "完整代码生成率",
        "parser_accepted_or_timed_out": "通过解析并进入验证率",
        "strict_analyzed": "无 warning 完成分析率",
        "verified_exists_trace": "已验证 exists-trace 率",
    }
    lines = [
        "# 当前混合 RAG 在 CrypFormBench Tamarin-generation 上的配对评测",
        "",
        f"- 任务：官方公开的全部 {manifest['task_count']} 条 Tamarin generation 描述。",
        f"- 模型：`{manifest['model']}`，temperature=0；每条任务分别运行无 RAG 和混合 RAG。",
        f"- 验证器：`{verifier['tamarin_version']}`，单文件超时 {verifier['timeout_seconds']:.0f}s。",
        "- 评测集、旧 benchmark 和 CrypFormBench 下载副本均从 RAG 索引中硬排除。",
        "- 所有百分比均以每组 51 条任务为分母，生成失败不会被剔除。",
        "",
        "| 指标 | 无 RAG | 混合 RAG | 配对提升 | 95% bootstrap CI | McNemar p |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for metric in metrics:
        effect = effects[metric]
        ci = effect["bootstrap_95_ci"]
        lines.append(
            f"| {labels[metric]} | {baseline[metric]*100:.1f}% | {rag[metric]*100:.1f}% | "
            f"{effect['mean_difference']*100:+.1f} pp | [{ci[0]*100:+.1f}, {ci[1]*100:+.1f}] pp | "
            f"{effect['mcnemar_exact_two_sided_p']:.4f} |"
        )
    lines.extend(
        [
            "",
            "## Tamarin 状态",
            "",
            f"- 无 RAG：`{baseline['statuses']}`",
            f"- 混合 RAG：`{rag['statuses']}`",
            "",
            "## 解释边界",
            "",
            "公开 artifact 没有完整逐样本语义标签和原始验证日志，因此这些结果衡量生成代码能否进入并完成真实 Tamarin 验证。",
            "即使 lemma 显示 verified，也仍可能存在空洞证明或协议建模偏差，不能直接称为完整语义正确率。",
            "",
        ]
    )
    (output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    generate_parser = commands.add_parser("generate")
    generate_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    generate_parser.add_argument("--model")
    generate_parser.add_argument("--limit", type=int)
    generate_parser.add_argument("--workers", type=int, default=2)
    generate_parser.add_argument("--timeout", type=int, default=240)
    generate_parser.add_argument("--seed", type=int, default=20260811)
    summarize_parser = commands.add_parser("summarize")
    summarize_parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    if args.command == "generate":
        if args.limit is not None and args.limit <= 0:
            parser.error("--limit must be positive")
        if args.workers <= 0:
            parser.error("--workers must be positive")
        return generate(args)
    return summarize(args)


if __name__ == "__main__":
    raise SystemExit(main())
