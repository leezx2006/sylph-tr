#!/usr/bin/env python3
"""Run a fixed property-routing ablation and save auditable metrics."""

from __future__ import annotations

from datetime import datetime, timezone
import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag import HybridTamarinRetriever, retrieve_property_templates  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402


EVAL_ROOT = ROOT / "knowledge_base" / "hybrid_retrieval"


def _rank(template_ids: list[str], expected: str) -> int | None:
    try:
        return template_ids.index(expected) + 1
    except ValueError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / ".local/rag-evaluations/property-routing")
    parser.add_argument("--template-policy", choices=("legacy_guardrail", "independent_hypotheses", "raw_only"))
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    cases = json.loads((EVAL_ROOT / "evaluation_cases.json").read_text(encoding="utf-8"))
    hybrid = HybridTamarinRetriever.from_repository(ROOT)
    rows = []
    cancellation = None
    retriever_name = None
    for case in cases:
        if cancellation is not None:
            rows.append({**case, "status": "not_run", "baseline_bm25_rank": None, "hybrid_rank": None,
                "has_verified_template": False, "has_code_context": False, "active_channels": []})
            continue
        baseline = []
        try:
            baseline = retrieve_property_templates(hybrid.templates / "property_templates.sqlite3", case["query"], top_k=5)
            result = hybrid.retrieve(query=case["query"], obligation_ids=["O_pres_snd", "O_proof"],
                max_total_hits=8, template_policy=args.template_policy)
        except BaseException as exc:
            if not isinstance(exc, Exception):
                cancellation = exc
            rows.append({**case, "status": "cancelled" if cancellation else "failed", "error_type": type(exc).__name__,
                "error": str(exc)[:1000], "baseline_bm25_rank": _rank([item["template_id"] for item in baseline], case["expected_template"]),
                "hybrid_rank": None, "has_verified_template": False, "has_code_context": False, "active_channels": []})
            continue
        hybrid_templates = [
            hit["template_id"] for hit in result["hits"]
            if hit.get("context_type") == "property_template"
        ]
        retriever_name = result["retriever"]
        baseline_rank = _rank([item["template_id"] for item in baseline], case["expected_template"])
        hybrid_rank = _rank(hybrid_templates, case["expected_template"])
        rows.append({
            **case,
            "status": "retrieved", "context_sha256": canonical_sha256(result["hits"]),
            "baseline_bm25_rank": baseline_rank,
            "hybrid_rank": hybrid_rank,
            "hybrid_top_template": hybrid_templates[0] if hybrid_templates else None,
            "has_verified_template": any(
                hit.get("validation_status") == "verified_pair" for hit in result["hits"]
            ),
            "has_code_context": any(hit.get("context_type") == "code_example" for hit in result["hits"]),
            "active_channels": [name for name, count in result["channels"].items() if count > 0],
        })
    corpus_hash = hybrid.corpus_hash
    hybrid.close()
    attempted = [row for row in rows if row["status"] != "not_run"]

    def metrics(field: str) -> dict[str, float | int]:
        ranks = [row[field] for row in rows if row["status"] != "not_run"]
        return {
            "denominator": len(ranks),
            "recall_at_1": round(sum(rank == 1 for rank in ranks) / len(ranks), 4) if ranks else None,
            "recall_at_3": round(sum(rank is not None and rank <= 3 for rank in ranks) / len(ranks), 4) if ranks else None,
            "mrr": round(sum(0.0 if rank is None else 1.0 / rank for rank in ranks) / len(ranks), 4) if ranks else None,
        }

    report = {
        "schema_version": "1.0",
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "evaluation_scope": "fixed development/regression property-template routing set; not a held-out test and not end-to-end code-generation accuracy",
        "case_count": len(rows),
        "failures": sum(row["status"] in {"failed", "cancelled"} for row in rows),
        "not_run": sum(row["status"] == "not_run" for row in rows),
        "benchmark_sha256": canonical_sha256(cases),
        "release_sha256": (getattr(hybrid, "_deployment", None) or {}).get("release_sha256"),
        "corpus_hash": corpus_hash,
        "baseline": {"retriever": "property-template FTS5/BM25 only", **metrics("baseline_bm25_rank")},
        "hybrid": {"retriever": retriever_name, **metrics("hybrid_rank")},
        "context_coverage": {
            "denominator": len(attempted),
            "verified_template_rate": round(sum(row["has_verified_template"] for row in attempted) / len(attempted), 4) if attempted else None,
            "code_context_rate": round(sum(row["has_code_context"] for row in attempted) / len(attempted), 4) if attempted else None,
        },
        "cases": rows,
    }
    (args.output_dir / "evaluation_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    if cancellation is not None:
        raise cancellation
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
    (args.output_dir / "EVALUATION.md").write_text(summary, encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("case_count", "baseline", "hybrid", "context_coverage")}, ensure_ascii=False, indent=2))
    return 0 if report["hybrid"]["recall_at_1"] == 1.0 and report["context_coverage"]["code_context_rate"] == 1.0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
