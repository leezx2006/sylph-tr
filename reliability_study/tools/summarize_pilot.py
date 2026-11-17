"""Summarize a static-audit JSON report by model and render Markdown."""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path


def model_from_source(source: str) -> str:
    match = re.search(r"[\\/]model_outputs[\\/]([^\\/]+)", source)
    return match.group(1) if match else "unknown"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--md-out", type=Path, required=True)
    args = parser.parse_args()

    report = json.loads(args.report.read_text(encoding="utf-8"))
    buckets: dict[str, list[dict]] = defaultdict(list)
    for artifact in report["artifacts"]:
        buckets[model_from_source(artifact["source"])].append(artifact)

    rows = []
    for model, artifacts in sorted(buckets.items()):
        severity = Counter()
        codes = Counter()
        critical_artifacts = 0
        for artifact in artifacts:
            severities = {finding["severity"] for finding in artifact["findings"]}
            critical_artifacts += "critical" in severities
            severity.update(finding["severity"] for finding in artifact["findings"])
            codes.update(finding["code"] for finding in artifact["findings"])
        rows.append(
            {
                "model": model,
                "artifacts": len(artifacts),
                "flagged_artifacts": sum(bool(x["findings"]) for x in artifacts),
                "critical_artifacts": critical_artifacts,
                "mean_risk_score": round(sum(x["risk_score"] for x in artifacts) / len(artifacts), 2),
                "severity_counts": dict(severity),
                "top_findings": codes.most_common(5),
            }
        )

    summary = {
        "schema_version": "0.1.0",
        "source_report": str(args.report),
        "interpretation": "Heuristic triage prevalence, not verifier-confirmed error rates.",
        "models": rows,
    }
    args.json_out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# CrypFormBench Tamarin 生成样本：静态筛查试点",
        "",
        "> 重要：下表是启发式风险信号，不是 Tamarin 验证结论，也不是模型真实错误率。",
        "",
        "| 模型 | 样本 | 有信号 | 含严重信号 | 平均风险分 |",
        "|---|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| {row['model']} | {row['artifacts']} | {row['flagged_artifacts']} | "
            f"{row['critical_artifacts']} | {row['mean_risk_score']:.2f} |"
        )
    lines.extend(
        [
            "",
            "## 总体信号",
            "",
            f"- 样本数：{report['summary']['artifacts']}",
            f"- 至少一项信号：{report['summary']['artifacts_with_findings']}",
            "- 高频信号：",
            "",
        ]
    )
    for code, count in list(report["summary"]["finding_counts"].items())[:10]:
        lines.append(f"  - `{code}`: {count}")
    lines.extend(
        [
            "",
            "## 下一步确认流程",
            "",
            "1. 用真实 `tamarin-prover` 分离 parser failure、wellformedness failure、timeout 与 verified/falsified。",
            "2. 对 lemma 事件做可达性 sanity lemma；不可达事件对应的安全证明标为空洞候选。",
            "3. 对通过模型注入受控语义变异，计算 mutation kill rate 和 unsafe-mutant survival rate。",
            "4. 抽样双人盲审，报告一致率与 Cohen's kappa，并校准静态规则的 precision/recall。",
            "",
        ]
    )
    args.md_out.write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"models": len(rows), "artifacts": report["summary"]["artifacts"]}, indent=2))


if __name__ == "__main__":
    main()
