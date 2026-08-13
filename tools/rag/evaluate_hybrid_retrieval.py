#!/usr/bin/env python3
"""Run a fixed property-routing ablation and save auditable metrics."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag import HybridTamarinRetriever, retrieve_property_templates  # noqa: E402


EVAL_ROOT = ROOT / "knowledge_base" / "hybrid_retrieval"


def _rank(template_ids: list[str], expected: str) -> int | None:
    try:
        return template_ids.index(expected) + 1
    except ValueError:
        return None


def main() -> int:
    cases = json.loads((EVAL_ROOT / "evaluation_cases.json").read_text(encoding="utf-8"))
    hybrid = HybridTamarinRetriever.from_repository(ROOT)
    rows = []
    for case in cases:
        baseline = retrieve_property_templates(
            ROOT / "knowledge_base/security_property_templates/property_templates.sqlite3",
            case["query"], top_k=5,
        )
        result = hybrid.retrieve(
            query=case["query"], obligation_ids=["O_pres_snd", "O_proof"],
            max_total_hits=8,
        )
        hybrid_templates = [
            hit["template_id"] for hit in result["hits"]
            if hit.get("context_type") == "property_template"
        ]
        baseline_rank = _rank([item["template_id"] for item in baseline], case["expected_template"])
        hybrid_rank = _rank(hybrid_templates, case["expected_template"])
        rows.append({
            **case,
            "baseline_bm25_rank": baseline_rank,
            "hybrid_rank": hybrid_rank,
            "hybrid_top_template": hybrid_templates[0] if hybrid_templates else None,
            "has_verified_template": any(
                hit.get("validation_status") == "verified_pair" for hit in result["hits"]
            ),
            "has_code_context": any(hit.get("context_type") == "code_example" for hit in result["hits"]),
            "active_channels": [name for name, count in result["channels"].items() if count > 0],
        })

    def metrics(field: str) -> dict[str, float | int]:
        ranks = [row[field] for row in rows]
        return {
            "recall_at_1": round(sum(rank == 1 for rank in ranks) / len(rows), 4),
            "recall_at_3": round(sum(rank is not None and rank <= 3 for rank in ranks) / len(rows), 4),
            "mrr": round(sum(0.0 if rank is None else 1.0 / rank for rank in ranks) / len(rows), 4),
        }

    report = {
        "schema_version": "1.0",
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "evaluation_scope": "fixed development/regression property-template routing set; not a held-out test and not end-to-end code-generation accuracy",
        "case_count": len(rows),
        "baseline": {"retriever": "property-template FTS5/BM25 only", **metrics("baseline_bm25_rank")},
        "hybrid": {"retriever": "hybrid-tamarin-rag-v1", **metrics("hybrid_rank")},
        "context_coverage": {
            "verified_template_rate": round(sum(row["has_verified_template"] for row in rows) / len(rows), 4),
            "code_context_rate": round(sum(row["has_code_context"] for row in rows) / len(rows), 4),
        },
        "cases": rows,
    }
    (EVAL_ROOT / "evaluation_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    summary = f"""# 混合检索消融评测

本评测固定了 {len(rows)} 条中文安全目标释义，比较性质模板 BM25 单路检索与完整混合检索。
它是开发/回归集而不是独立盲测；部分双语别名来自开发阶段失败分析。结果只测量性质路由
和上下文覆盖，不把结果冒充未知查询泛化能力或端到端代码生成正确率。

| 系统 | Recall@1 | Recall@3 | MRR |
|---|---:|---:|---:|
| BM25 单路 | {report['baseline']['recall_at_1']:.1%} | {report['baseline']['recall_at_3']:.1%} | {report['baseline']['mrr']:.4f} |
| 混合检索 | {report['hybrid']['recall_at_1']:.1%} | {report['hybrid']['recall_at_3']:.1%} | {report['hybrid']['mrr']:.4f} |

混合结果中，已验证性质模板覆盖率为 {report['context_coverage']['verified_template_rate']:.1%}，
Tamarin 代码上下文覆盖率为 {report['context_coverage']['code_context_rate']:.1%}。

逐例结果和实际排名见 `evaluation_report.json`。
"""
    (EVAL_ROOT / "EVALUATION.md").write_text(summary, encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("case_count", "baseline", "hybrid", "context_coverage")}, ensure_ascii=False, indent=2))
    return 0 if report["hybrid"]["recall_at_1"] == 1.0 and report["context_coverage"]["code_context_rate"] == 1.0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
