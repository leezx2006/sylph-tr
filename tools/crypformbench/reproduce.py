#!/usr/bin/env python3
"""Audit and reproduce the released CrypFormBench artifact.

This module intentionally does not import the upstream harness.  The public
adapters and aggregator are placeholders, so using them would create a false
claim of verifier-backed reproduction.  The commands here operate on the
immutable upstream snapshot and emit separate, locally generated evidence.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[2]
BENCHMARK_ROOT = ROOT / "benchmark"
UPSTREAM = BENCHMARK_ROOT / "upstream"
REPRODUCTION = BENCHMARK_ROOT / "reproduction"

UPSTREAM_REPOSITORY = "https://github.com/Secbrain/CrypFormBench"
UPSTREAM_COMMIT = "b5540654533dbb7a491ece75e50c8da67defc604"
UPSTREAM_TREE = "fc8ebe3be358f141f105680fe287efb82695bc92"

LANGUAGES = ("spdl", "spthy", "hlpsl", "maude", "pv", "ec", "cv")
MODEL_LABELS = {
    "glm-4-airx": "GLM-4",
    "llama4-maverick-instruct-basic": "LLaMA4-Instruct",
    "deepseek-coder": "DeepSeek-Coder",
    "deepseek-r1-250528": "DeepSeek-R1",
    "gpt-4o-mini": "GPT-4o-mini",
    "gemini-2.5-pro-exp-03-25": "Gemini-2.5-Pro",
    "gpt-4o": "GPT-4o",
    "claude-3-5-sonnet-coder": "Claude-3.5-Sonnet-Coder",
    "grok-3-re": "Grok-3",
}
PAPER_TABLE_3 = {
    "GLM-4": (0.0, 22.8, 14.5, 0.0, 62.3, 16.1),
    "LLaMA4-Instruct": (5.8, 55.6, 57.2, 0.0, 44.4, 27.8),
    "DeepSeek-Coder": (5.8, 68.0, 63.9, 0.0, 93.2, 38.6),
    "DeepSeek-R1": (5.8, 65.2, 56.9, 0.0, 77.4, 34.6),
    "GPT-4o-mini": (0.0, 10.9, 44.8, 0.0, 93.8, 23.0),
    "Gemini-2.5-Pro": (7.7, 25.9, 35.6, 0.0, 69.1, 22.8),
    "GPT-4o": (9.5, 51.5, 54.7, 0.0, 94.1, 35.0),
    "Claude-3.5-Sonnet-Coder": (24.2, 74.4, 71.2, 13.3, 91.7, 48.7),
    "Grok-3": (12.8, 36.7, 0.0, 0.0, 49.6, 18.0),
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def harmonic_mean(left: float, right: float) -> float:
    if left <= 0 or right <= 0:
        return 0.0
    return 2 * left * right / (left + right)


def aggregate_counts(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    records = list(records)
    keys = ("tp", "tn", "fp", "fn", "num_analysis", "num_timeout", "num_generates", "len")
    totals = {key: sum(int(record.get(key, 0)) for record in records) for key in keys}
    classified = totals["tp"] + totals["tn"] + totals["fp"] + totals["fn"]
    f1_denominator = 2 * totals["tp"] + totals["fp"] + totals["fn"]
    analyzability = totals["num_analysis"] / totals["len"] if totals["len"] else 0.0
    accuracy = (totals["tp"] + totals["tn"]) / classified if classified else 0.0
    f1 = 2 * totals["tp"] / f1_denominator if f1_denominator else 0.0
    score = harmonic_mean(analyzability, harmonic_mean(accuracy, f1))
    return {
        **totals,
        "classified": classified,
        "analyzability": analyzability,
        "accuracy_analyzable": accuracy,
        "f1_analyzable": f1,
        "score": score,
    }


def _similarities(model: dict[str, Any]) -> tuple[float, float, int]:
    pairs = [
        pair
        for language in model.values()
        for attempts in language.values()
        for pair in attempts
        if isinstance(pair, list) and len(pair) >= 2
    ]
    if not pairs:
        return 0.0, 0.0, 0
    return (
        sum(float(pair[0]) for pair in pairs) / len(pairs),
        sum(float(pair[1]) for pair in pairs) / len(pairs),
        len(pairs),
    )


def recompute_scores() -> list[dict[str, Any]]:
    results = UPSTREAM / "calculated_results"
    generation_completion = read_json(results / "result_statistics_generation_completion.json")
    correction = read_json(results / "result_statistics_correction.json")
    interpretation = read_json(results / "result_statistics_interpretation.json")
    similarity = read_json(results / "result_statistics_interpretation_similarity.json")
    transformation = read_json(results / "result_statistics_translation.json")
    rows: list[dict[str, Any]] = []
    for model, label in MODEL_LABELS.items():
        gen = aggregate_counts(value["generation"] for value in generation_completion[model].values())
        comp = aggregate_counts(value["completion"] for value in generation_completion[model].values())
        error = aggregate_counts(value["error"] for value in correction[model].values())
        false = aggregate_counts(value["false"] for value in correction[model].values())
        corr = 0.4 * error["score"] + 0.6 * false["score"]
        trans = aggregate_counts([transformation[model]])
        interp_verified = aggregate_counts(interpretation[model].values())
        logic, annotation, similarity_count = _similarities(similarity[model])
        interp = 0.3 * logic + 0.3 * annotation + 0.4 * interp_verified["score"]
        task_scores = [gen["score"], comp["score"], corr, trans["score"], interp]
        overall = (
            0.25 * task_scores[0]
            + 0.20 * task_scores[1]
            + 0.15 * task_scores[2]
            + 0.25 * task_scores[3]
            + 0.15 * task_scores[4]
        )
        paper = PAPER_TABLE_3[label]
        released = tuple(value * 100 for value in (*task_scores, overall))
        rows.append(
            {
                "model_id": model,
                "model": label,
                "generation": released[0],
                "completion": released[1],
                "correction": released[2],
                "transformation": released[3],
                "interpretation": released[4],
                "overall": released[5],
                "paper": dict(zip(("generation", "completion", "correction", "transformation", "interpretation", "overall"), paper)),
                "absolute_delta": dict(
                    zip(
                        ("generation", "completion", "correction", "transformation", "interpretation", "overall"),
                        (abs(actual - expected) for actual, expected in zip(released, paper)),
                    )
                ),
                "components": {
                    "generation": gen,
                    "completion": comp,
                    "correction_error": error,
                    "correction_false": false,
                    "transformation": trans,
                    "interpretation_verifier": interp_verified,
                    "interpretation_logic_similarity": logic,
                    "interpretation_annotation_similarity": annotation,
                    "interpretation_similarity_count": similarity_count,
                },
            }
        )
    return rows


def write_score_report(output: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    rows = recompute_scores()
    payload = {
        "schema_version": "1.0",
        "generated_at": utc_now(),
        "source_commit": UPSTREAM_COMMIT,
        "aggregation": "micro-average counts across seven languages, then apply the paper equations",
        "rows": rows,
    }
    (output / "paper_score_recalculation.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    fields = ("model", "generation", "completion", "correction", "transformation", "interpretation", "overall")
    with (output / "paper_score_recalculation.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["model", *[f"released_{name}" for name in fields[1:]], *[f"paper_{name}" for name in fields[1:]], *[f"abs_delta_{name}" for name in fields[1:]]])
        for row in rows:
            writer.writerow(
                [row["model"], *[round(row[name], 6) for name in fields[1:]], *[row["paper"][name] for name in fields[1:]], *[round(row["absolute_delta"][name], 6) for name in fields[1:]]]
            )
    max_delta = max(row["absolute_delta"][name] for row in rows for name in fields[1:])
    exact = sum(row["absolute_delta"][name] <= 0.05 for row in rows for name in fields[1:])
    total = len(rows) * (len(fields) - 1)
    lines = [
        "# CrypFormBench 论文评分重算",
        "",
        f"- 官方快照提交：`{UPSTREAM_COMMIT}`",
        "- 口径：对七种语言的公开计数做 micro aggregation，再严格代入论文公式。",
        f"- 表 3 的 {total} 个单元格中，{exact} 个在 ±0.05 分内一致；最大绝对偏差为 {max_delta:.2f} 分。",
        "- 这表示公开统计可以重算，但不能逐格复原论文表 3；差异被保留，不作人工校准。",
        "",
        "| 模型 | Gen | Comp | Corr | Trans | Interp | Overall | 论文 Overall | Δ |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| {row['model']} | {row['generation']:.1f} | {row['completion']:.1f} | {row['correction']:.1f} | {row['transformation']:.1f} | {row['interpretation']:.1f} | {row['overall']:.1f} | {row['paper']['overall']:.1f} | {row['overall'] - row['paper']['overall']:+.1f} |"
        )
    (output / "PAPER_SCORE_RECALCULATION.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"models": len(rows), "cells": total, "matching_cells": exact, "max_absolute_delta": max_delta}


def audit_snapshot() -> dict[str, Any]:
    files = sorted(path for path in UPSTREAM.rglob("*") if path.is_file())
    suffixes = Counter(path.suffix.lower() or "[no suffix]" for path in files)
    dataset_rows = []
    for path in sorted((UPSTREAM / "datasets").rglob("*.json")):
        value = read_json(path)
        actual = len(value) if hasattr(value, "__len__") else None
        claims_100 = "_100" in path.name
        dataset_rows.append(
            {
                "path": path.relative_to(UPSTREAM).as_posix(),
                "json_type": type(value).__name__,
                "records": actual,
                "filename_claims_100": claims_100,
                "matches_filename_count": (actual == 100) if claims_100 else None,
            }
        )
    placeholder_patterns = {
        "placeholder_generation": re.compile(r"placeholder\s+\{?tid\}?", re.I),
        "placeholder_adapter_version": re.compile(r"placeholder-0\.0\.1", re.I),
        "placeholder_model_aggregate": re.compile(r"placeholder-model", re.I),
        "sleep_adapter": re.compile(r"time\.sleep\(0\.01\)"),
    }
    findings: dict[str, list[str]] = {name: [] for name in placeholder_patterns}
    for path in sorted((UPSTREAM / "code").rglob("*.py")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for name, pattern in placeholder_patterns.items():
            if pattern.search(text):
                findings[name].append(path.relative_to(UPSTREAM).as_posix())
    expected = ["datasets/tasks.yaml", "datasets/prompts"]
    missing = [item for item in expected if not (UPSTREAM / item).exists()]
    result = {
        "schema_version": "1.0",
        "generated_at": utc_now(),
        "repository": UPSTREAM_REPOSITORY,
        "commit": UPSTREAM_COMMIT,
        "git_tree": UPSTREAM_TREE,
        "snapshot": {
            "files": len(files),
            "bytes": sum(path.stat().st_size for path in files),
            "suffixes": dict(sorted(suffixes.items())),
        },
        "datasets": dataset_rows,
        "dataset_json_files": len(dataset_rows),
        "dataset_files_named_100": sum(bool(row["filename_claims_100"]) for row in dataset_rows),
        "dataset_files_actually_100": sum(row["records"] == 100 for row in dataset_rows if row["filename_claims_100"]),
        "missing_documented_inputs": missing,
        "placeholder_evidence": findings,
        "conclusion": {
            "artifact_score_recalculation": "supported",
            "end_to_end_generation": "not supported by the released snapshot",
            "end_to_end_seven_verifier_replay": "not supported by the released adapters",
            "real_tamarin_replay": "provided by Sylph-TR's separate local reproduction layer",
        },
    }
    return result


def write_audit_report(output: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    audit = audit_snapshot()
    (output / "artifact_audit.json").write_text(json.dumps(audit, ensure_ascii=False, indent=2), encoding="utf-8")
    mismatches = [row for row in audit["datasets"] if row["filename_claims_100"] and not row["matches_filename_count"]]
    lines = [
        "# CrypFormBench 官方快照审计",
        "",
        f"快照固定在 `{audit['commit']}`（tree `{audit['git_tree']}`），共 {audit['snapshot']['files']} 个文件、{audit['snapshot']['bytes']:,} 字节。",
        "",
        "## 可复现性结论",
        "",
        "- 可独立重算：仓库中 `calculated_results` 对应的论文评分公式。",
        "- 不可按仓库 README 端到端重放：文档引用的 `datasets/tasks.yaml` 和 `datasets/prompts/` 不存在。",
        "- 不可把发布的七个 adapter 当作真实验证：adapter 返回固定占位结果，生成器和聚合器也含占位逻辑。",
        "- 本项目另行提供真实 Tamarin 回放，并把输出与官方统计分开保存。",
        "",
        "## 数据规模检查",
        "",
        f"共有 {audit['dataset_files_named_100']} 个 JSON 文件名含 `_100`，其中实际恰为 100 条的有 {audit['dataset_files_actually_100']} 个；{len(mismatches)} 个不一致。",
        "",
        "| 文件 | 实际条数 |",
        "|---|---:|",
    ]
    lines.extend(f"| `{row['path']}` | {row['records']} |" for row in mismatches)
    (output / "ARTIFACT_AUDIT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "files": audit["snapshot"]["files"],
        "dataset_json_files": audit["dataset_json_files"],
        "mismatched_100_files": len(mismatches),
        "missing_documented_inputs": audit["missing_documented_inputs"],
    }


def _safe_name(source_key: str, index: int) -> str:
    leaf = source_key.replace("\\", "/").rsplit("/", 1)[-1]
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(leaf).stem).strip("._") or f"case_{index:03d}"
    return f"{index:03d}_{stem}.spthy"


def extract_tamarin(model: str, task: str, output: Path) -> dict[str, Any]:
    if task not in {"generation", "completion"}:
        raise ValueError("Tamarin extraction currently supports generation or completion")
    source = UPSTREAM / "model_outputs" / model / task / "spthy" / "spthy_files_all.json"
    records = read_json(source)
    output.mkdir(parents=True, exist_ok=True)
    manifest = []
    for index, (source_key, attempts) in enumerate(records.items(), start=1):
        candidate = attempts[0] if attempts else []
        generated = bool(candidate and candidate[0])
        code = candidate[1] if len(candidate) > 1 and isinstance(candidate[1], str) else ""
        filename = _safe_name(source_key, index)
        path = output / filename
        path.write_text(code, encoding="utf-8", newline="\n")
        manifest.append(
            {
                "index": index,
                "source_key": source_key,
                "filename": filename,
                "generated_flag": generated,
                "bytes": path.stat().st_size,
                "sha256": sha256(path),
            }
        )
    payload = {
        "schema_version": "1.0",
        "generated_at": utc_now(),
        "source": source.relative_to(UPSTREAM).as_posix(),
        "source_commit": UPSTREAM_COMMIT,
        "model": model,
        "task": task,
        "count": len(manifest),
        "files": manifest,
    }
    (output / "manifest.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"model": model, "task": task, "count": len(manifest), "output": str(output.resolve())}


def write_tamarin_comparison(output: Path) -> dict[str, Any]:
    replay_root = REPRODUCTION / "tamarin" / "claude_generation"
    replay = read_json(replay_root / "verification" / "summary.json")
    manifest = read_json(replay_root / "manifest.json")
    per_file = [
        json.loads(line)
        for line in (replay_root / "verification" / "per_file.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    official = read_json(UPSTREAM / "calculated_results" / "result_statistics_generation_completion.json")
    published = official["claude-3-5-sonnet-coder"]["spthy"]["generation"]
    expected_hashes = {item["filename"]: item["sha256"] for item in manifest["files"]}
    hash_matches = sum(expected_hashes.get(item["file"]) == item["source_sha256"] for item in per_file)
    counts = replay["counts"]
    parser_accepted_or_timed_out = replay["total"] - counts["parse_error"] - counts["tool_error"]
    completed_without_warning = counts["analyzed"]
    payload = {
        "schema_version": "1.0",
        "generated_at": utc_now(),
        "source_commit": UPSTREAM_COMMIT,
        "model": "claude-3-5-sonnet-coder",
        "language": "spthy",
        "task": "generation",
        "candidate_integrity": {
            "manifest_files": manifest["count"],
            "replayed_files": len(per_file),
            "matching_sha256": hash_matches,
            "all_match": hash_matches == manifest["count"] == len(per_file),
        },
        "published_counts": published,
        "real_replay": {
            **replay,
            "parser_accepted_or_timed_out": parser_accepted_or_timed_out,
            "parser_accepted_or_timed_out_rate": parser_accepted_or_timed_out / replay["total"],
            "strict_completed_without_warning": completed_without_warning,
            "strict_completed_without_warning_rate": completed_without_warning / replay["total"],
        },
        "comparison": {
            "published_num_analysis": published["num_analysis"],
            "real_parser_accepted_or_timed_out": parser_accepted_or_timed_out,
            "count_delta": parser_accepted_or_timed_out - published["num_analysis"],
            "published_num_timeout": published["num_timeout"],
            "real_num_timeout": counts["timeout"],
            "timeout_delta": counts["timeout"] - published["num_timeout"],
        },
        "interpretation_note": (
            "The released adapters do not expose the original command/parser, and the released per-sample labels/logs are absent. "
            "Parser acceptance is therefore a coverage cross-check, not a TP/TN/FP/FN reproduction."
        ),
    }
    output.mkdir(parents=True, exist_ok=True)
    (output / "tamarin_replay_comparison.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# CrypFormBench Tamarin 真实回放",
        "",
        f"- 输入：Claude-3.5-Sonnet-Coder / generation / SPTHY，共 {manifest['count']} 个官方模型输出。",
        f"- 完整性：{hash_matches}/{len(per_file)} 个回放文件的 SHA-256 与提取 manifest 一致。",
        f"- 工具：`{replay['tamarin_version']}`",
        f"- 命令：`tamarin-prover candidate.spthy --quit-on-warning --prove`，单文件超时 {replay['timeout_seconds']:.0f}s，{replay['jobs']} 路并发。",
        "",
        "| 观测 | 数量 |",
        "|---|---:|",
        f"| 无 warning 完成 | {completed_without_warning} |",
        f"| 良构检查失败 | {counts['wellformed_error']} |",
        f"| 解析失败 | {counts['parse_error']} |",
        f"| 超时 | {counts['timeout']} |",
        f"| 工具错误 | {counts['tool_error']} |",
        f"| 解析已接受或进入超时 | {parser_accepted_or_timed_out} |",
        "",
        f"官方聚合文件记录 `num_analysis={published['num_analysis']}`、`num_timeout={published['num_timeout']}`；真实回放得到可进入 Tamarin 后续阶段或超时的文件 {parser_accepted_or_timed_out} 个、超时 {counts['timeout']} 个，分别相差 {parser_accepted_or_timed_out - published['num_analysis']:+d} 和 {counts['timeout'] - published['num_timeout']:+d}。",
        "",
        "发布仓库没有逐样本期望标签、原始 Tamarin 日志和真实 adapter 命令，因此不能从公开材料诚实恢复同一套 TP/TN/FP/FN。本结果验证的是发布候选在 Tamarin 1.12.0 下的覆盖率与可执行路径，不把近似覆盖率当作语义正确率。",
    ]
    (output / "TAMARIN_REPLAY_COMPARISON.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "files": len(per_file),
        "hash_matches": hash_matches,
        "published_num_analysis": published["num_analysis"],
        "real_parser_accepted_or_timed_out": parser_accepted_or_timed_out,
        "published_timeouts": published["num_timeout"],
        "real_timeouts": counts["timeout"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    audit_parser = commands.add_parser("audit")
    audit_parser.add_argument("--output", type=Path, default=REPRODUCTION / "reports")
    score_parser = commands.add_parser("score")
    score_parser.add_argument("--output", type=Path, default=REPRODUCTION / "reports")
    all_parser = commands.add_parser("all")
    all_parser.add_argument("--output", type=Path, default=REPRODUCTION / "reports")
    extract_parser = commands.add_parser("extract-tamarin")
    extract_parser.add_argument("--model", default="claude-3-5-sonnet-coder")
    extract_parser.add_argument("--task", choices=("generation", "completion"), default="generation")
    extract_parser.add_argument("--output", type=Path, default=REPRODUCTION / "tamarin" / "claude_generation")
    replay_parser = commands.add_parser("tamarin-report")
    replay_parser.add_argument("--output", type=Path, default=REPRODUCTION / "reports")
    args = parser.parse_args()
    if args.command == "audit":
        result = write_audit_report(args.output)
    elif args.command == "score":
        result = write_score_report(args.output)
    elif args.command == "all":
        result = {"audit": write_audit_report(args.output), "score": write_score_report(args.output)}
    elif args.command == "extract-tamarin":
        result = extract_tamarin(args.model, args.task, args.output)
    else:
        result = write_tamarin_comparison(args.output)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
