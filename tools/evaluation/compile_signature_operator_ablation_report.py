"""Compile the frozen signature-pilot A/B/C/D evidence into one report."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _case_index(report: Mapping[str, Any], label: str) -> dict[str, Mapping[str, Any]]:
    records = report.get("cases", report.get("records"))
    if not isinstance(records, list) or not records:
        raise ValueError(f"{label}: per-case evidence is required; aggregate counts are insufficient")
    indexed = {}
    for row in records:
        if not isinstance(row, Mapping) or not isinstance(row.get("case_id"), str) or not row["case_id"]:
            raise ValueError(f"{label}: invalid case identity")
        if row["case_id"] in indexed:
            raise ValueError(f"{label}: duplicate case identity")
        indexed[row["case_id"]] = row
    return indexed


def _comparison_rows(
    *,
    llm: Mapping[str, Any],
    fixed: Mapping[str, Any],
    fixed_strict: Mapping[str, Any],
    atomic: Mapping[str, Any],
    atomic_strict: Mapping[str, Any],
    cegis: Mapping[str, Any],
    cegis_strict: Mapping[str, Any],
) -> list[dict[str, Any]]:
    # This importer describes the historical heterogeneous arms, not a general
    # fair-ablation schema. Never reconstruct intersections from marginal totals.
    specs = [
        ("A", "gpt-5.6-sol direct canonical generation", "natural_language_only", False, False, llm, None),
        ("B", "fixed signed-challenge vertical slice", "frozen_semantics_plus_declared_messages", True, True, fixed, fixed_strict),
        ("C", "typed atomic operator graph search", "frozen_semantics_without_declared_messages", False, False, atomic, atomic_strict),
        ("D", "canonical atomic search plus Tamarin CEGIS", "frozen_semantics_without_declared_messages", False, False, cegis, cegis_strict),
    ]
    result = []
    expected_ids = None
    for arm, method, scope, topology, template, report, review in specs:
        cases = _case_index(report, arm)
        if expected_ids is None:
            expected_ids = set(cases)
        if set(cases) != expected_ids:
            raise ValueError(f"{arm}: different task inventory; cannot join comparison arms")
        reviews = _case_index(review, arm + " review") if review is not None else cases
        if set(reviews) != set(cases):
            raise ValueError(f"{arm}: review task identities do not match primary evidence")
        executable = sum(row.get("executability_proved") is True for row in cases.values())
        secure = sum(row.get("security_goal_proved") is True for row in cases.values())
        joint = sum(row.get("executability_proved") is True and row.get("security_goal_proved") is True
                    for row in cases.values())
        strict = sum(
            row.get("strict_three_endpoint") is True
            and row.get("executability_proved") is True
            and row.get("security_goal_proved") is True
            and (row.get("semantic_fidelity_passed") is True if review is None else
                 row.get("signed_evidence_verified") is True and row.get("review_passed") is True
                 and row.get("status") == "verified")
            for row in reviews.values()
        )
        result.append({
            "arm": arm, "method": method, "input_scope": scope,
            "declared_message_topology_exposed": topology, "protocol_specific_template": template,
            "total": len(cases), "executability_proved": executable,
            "security_goal_proved": secure, "machine_two_endpoint": joint,
            "strict_three_endpoint": strict,
            "strict_evidence_phase": "separate_review_and_rerun" if review is not None else "original_workflow",
            "model_calls": sum(int(row.get("model_calls", 0) or 0) for row in cases.values()),
            "total_tokens": sum(int(row.get("total_tokens", 0) or 0) for row in cases.values()),
            "cegis_activations": sum(int(row.get("cegis_activations", 0) or 0) for row in cases.values()),
            "endpoint_source": "per_case_boolean_conjunction_not_aggregate_minimum",
        })
    return result


def _git(command: list[str]) -> str:
    completed = subprocess.run(
        ["git", *command],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return completed.stdout.strip()


def _markdown(report: Mapping[str, Any]) -> str:
    rows = report["comparison"]
    probe = report.get("cegis_functionality_probe", {})
    lines = [
        "# 签名认证协议历史实验：逐样本证据汇总", "",
        "## 结论", "",
        "各组输入信息及保真审查条件不同，不能据此判断方法优劣或成功率提升。",
        "下表仅汇总已提供的逐样本记录；没有记录就不能推断通过。",
        "严格端点中的后置审查与重新验证不回填为原始生成任务当时已成功。", "",
        "## A/B/C/D 结果", "",
        "| 组 | 方法 | 暴露消息拓扑 | 模板专用 | 机器两端点 | 严格三端点 | 模型调用 | tokens | CEGIS 激活 |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            "| {arm} | {method} | {topology} | {template} | {machine}/{total} | "
            "{strict}/{total} | {calls} | {tokens} | {cegis} |".format(
                arm=row["arm"], method=row["method"],
                topology="是" if row["declared_message_topology_exposed"] else "否",
                template="是" if row["protocol_specific_template"] else "否",
                machine=row["machine_two_endpoint"], strict=row["strict_three_endpoint"],
                total=row["total"], calls=row["model_calls"], tokens=row["total_tokens"],
                cegis=row["cegis_activations"],
            )
        )
    lines.extend([
        "", "## 结果解释", "",
        "- A 接收自然语言；B 接收完整声明消息拓扑；C/D 接收更多冻结语义信息但没有声明消息边。这不是同信息输入的比较。",
        "- 机器两端点要求同一样本的可执行性与安全性质同时为 true，不使用两个边际通过数的较小值。",
        "- 严格端点还要求该记录的保真证据；后置审查组同时检查其重新证明结果，不能只相信总数或成功标签。",
        "- 汇总器只核对记录与任务身份，不重新验证证明日志或证书签名；原始验证产物仍是审计依据。",
        "- 目标名匹配不等于需求、模型和预算匹配；后续公平实验还需冻结并核对这些输入摘要。",
        "", "## 独立 CEGIS 功能探针", "",
        f"该探针不并入五任务成功率：记录 {probe.get('activations', 0)} 次真实 Tamarin 反例激活、"
        f"{probe.get('verification_rounds', 0)} 轮验证，最终严格三端点 "
        f"{probe.get('strict_three_endpoint', 0)}/{probe.get('total', 0)}。",
        "探针结果只能说明该受控案例的闭环表现，不能代替主实验中的增益证据。",
        "", "## 负向任务", "",
        f"源报告记载预期拒绝 {report.get('negative_correctly_rejected', 0)}/{report.get('negative_total', 0)}；"
        "这是宿主语法拒绝统计，不是密码学不可能性证明。",
        "", "## 证据边界", "",
        "- 结构化保真审查不等于外部专家对自然语言需求的独立验证。",
        "- 有限算子语法不是任意签名协议生成；固定符号模型证明不是计算安全或实现安全。",
        "- 没有实际调用或结果的项目不得算作成功；历史结果不冒充本轮新证明。",
        "", "## 可复现性", "",
        f"- Git 分支：`{report['git']['branch']}`",
        f"- Git HEAD：`{report['git']['head']}`",
        f"- 工作区：{'dirty' if report['git']['dirty'] else 'clean'}",
        "- 源报告位置和摘要见同次生成的 JSON 报告；本次操作只重新汇总，不调用 Tamarin。", "",
    ])
    return "\n".join(lines)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    base = Path("artifacts/signature-operator-search-pilot-20260903")
    parser.add_argument("--llm", type=Path, default=base / "ablation/llm-direct/REPORT.json")
    parser.add_argument("--fixed", type=Path, default=base / "ablation/fixed-vertical-slice/REPORT.json")
    parser.add_argument("--fixed-strict", type=Path, default=base / "ablation/fixed-vertical-slice/STRICT-REPORT.json")
    parser.add_argument("--atomic", type=Path, default=base / "topology-free5/REPORT.json")
    parser.add_argument("--atomic-strict", type=Path, default=base / "topology-free5/STRICT-REPORT.json")
    parser.add_argument("--cegis", type=Path, default=base / "ablation/canonical-cegis/REPORT.json")
    parser.add_argument("--cegis-strict", type=Path, default=base / "ablation/canonical-cegis/STRICT-REPORT.json")
    parser.add_argument("--cegis-probe", type=Path, default=base / "real-canonical-cegis-probe-r2/REPORT.json")
    parser.add_argument("--cegis-probe-strict", type=Path, default=base / "real-canonical-cegis-probe-r2/STRICT-REPORT.json")
    parser.add_argument("--negative", type=Path, default=base / "full10/REPORT.json")
    parser.add_argument("--output", type=Path, default=base / "ablation/COMPARISON.json")
    parser.add_argument("--markdown", type=Path, default=Path("docs/research/signature-operator-self-generation-pilot-20260904-zh.md"))
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.output.exists() or args.markdown.exists():
        raise ValueError("output paths already exist; use new paths to preserve historical evidence")
    paths = {
        "llm": args.llm,
        "fixed": args.fixed,
        "fixed_strict": args.fixed_strict,
        "atomic": args.atomic,
        "atomic_strict": args.atomic_strict,
        "cegis": args.cegis,
        "cegis_strict": args.cegis_strict,
        "cegis_probe": args.cegis_probe,
        "cegis_probe_strict": args.cegis_probe_strict,
        "negative": args.negative,
    }
    loaded = {name: _read_json(path) for name, path in paths.items()}
    rows = _comparison_rows(
        llm=loaded["llm"],
        fixed=loaded["fixed"],
        fixed_strict=loaded["fixed_strict"],
        atomic=loaded["atomic"],
        atomic_strict=loaded["atomic_strict"],
        cegis=loaded["cegis"],
        cegis_strict=loaded["cegis_strict"],
    )
    if any(row["total"] != 5 for row in rows):
        raise SystemExit("each frozen comparison arm must contain exactly five cases")
    negative_count = int(
        loaded["negative"]["counts"]["negative_correctly_rejected"]
    )
    probe_counts = loaded["cegis_probe"]["counts"]
    probe_strict_counts = loaded["cegis_probe_strict"]["counts"]
    if (
        int(probe_counts["total"]) != 1
        or int(probe_counts["cegis_activations"]) < 1
        or int(probe_counts["cegis_round_records"]) < 2
        or int(probe_strict_counts["strict_three_endpoint"]) != 1
    ):
        raise SystemExit("the separate real CEGIS probe is incomplete")
    report = {
        "schema_version": "sylph-tr.signature-operator-ablation-comparison/2.0",
        "effect_comparison_admissible": False,
        "comparison_limitations": ["unequal_public_inputs", "unequal_fidelity_review_conditions", "matched_total_budgets_not_established"],
        "comparison": rows,
        "negative_correctly_rejected": negative_count,
        "negative_total": int(loaded["negative"]["counts"]["negative"]),
        "cegis_functionality_probe": {
            "total": int(probe_counts["total"]),
            "activations": int(probe_counts["cegis_activations"]),
            "verification_rounds": int(probe_counts["cegis_round_records"]),
            "machine_two_endpoint": int(probe_counts["machine_two_endpoint"]),
            "strict_three_endpoint": int(
                probe_strict_counts["strict_three_endpoint"]
            ),
            "included_in_primary_efficacy_estimate": False,
        },
        "source_reports": {
            name: {"path": str(path), "sha256": _sha256(path)}
            for name, path in paths.items()
        },
        "git": {
            "branch": _git(["branch", "--show-current"]),
            "head": _git(["rev-parse", "HEAD"]),
            "dirty": bool(_git(["status", "--porcelain"])),
        },
        "supported_claim": (
            "Descriptive historical per-case evidence only. The input and review "
            "conditions differ; no comparative efficacy claim is admitted. "
            "This aggregation does not rerun proofs or authenticate source certificates."
        ),
        "unsupported_claims": [
            "arbitrary signature-protocol generation",
            "computational security",
            "implementation security",
            "standards conformance",
            "empirical CEGIS improvement in this five-case pilot",
            "external expert natural-language fidelity validation",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    args.markdown.parent.mkdir(parents=True, exist_ok=True)
    args.markdown.write_text(
        _markdown(report), encoding="utf-8", newline="\n"
    )
    print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
