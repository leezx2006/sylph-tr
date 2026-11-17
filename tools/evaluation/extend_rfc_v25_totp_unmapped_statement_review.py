"""Record a source-only review of 12 still-unmapped RFC 6238 statements.

Acceptance here means the statement and its omission are faithfully recorded;
it does not mean the behavior has been modeled, compiled, or task-approved.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_gaps import validate_source_interpretation_review


BASE = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v1"
BASE_HANDOFF_SHA256 = "a1952f22fbb75d62ae734502a4b947673bbf46e50b8d72ec18a882853ba0f955"
BASE_REVIEW_SHA256 = "b93707e2185fece5f175b2e85dbc7c347997f80371d191cabb414c631a5d050f"
BASE_REPORT_SHA256 = "37873fd44be54771e4a982ed2d6f84f7eafcaf5fb8de374c8f576cc0a5609418"

UNMAPPED_RATIONALES = {
    "stmt_006": "RFC 6238 §4.2 明示配置流程不在本文范围内；候选只记录此边界，未声称已有配置事实。",
    "stmt_012": "RFC 6238 §3 的 [UT] 只是 Unix time 定义的外部参考；候选未把引用误作协议步骤。",
    "stmt_013": "RFC 6238 §3 仅说 prover 时间精度影响时钟同步频率，候选保持未映射，未虚构固定同步周期。",
    "stmt_015": "RFC 6238 §5.2 明示同一时间步生成的 OTP 相同；候选如实记录，但没有可执行事实承载它。",
    "stmt_016": "RFC 6238 §5.2 说验证系统不知道客户端生成 OTP 的精确时间；候选保持未映射。",
    "stmt_017": "RFC 6238 §5.2 的接收时间比较是 may typically，不是强制接受检查；候选未将其升格。",
    "stmt_018": "RFC 6238 §5.2 说网络延迟可能造成较大的时间步差；候选未将这种可能性写成固定值。",
    "stmt_019": "RFC 6238 §5.2 说接收和生成可能落在不同时间步；候选保留 may 的不确定性。",
    "stmt_020": "RFC 6238 §5.2 的窗口末尾例子是很可能下一窗口收到；候选没有断言必然发生。",
    "stmt_021": "RFC 6238 §5.2 对可接受传输延迟策略使用 SHOULD；候选保留 SHOULD 且尚无事实映射。",
    "stmt_024": "RFC 6238 §5.2 对最多一个时间步网络延迟使用 RECOMMEND；候选未写成强制常量。",
    "stmt_026": "RFC 6238 §5.2 把 30 秒默认值解释为安全性与可用性的平衡；候选仅作未映射说明。",
}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def build_review(base_dir: Path):
    handoff = read(base_dir / "handoff.json")
    review = deepcopy(read(base_dir / "review.json"))
    base_report = read(base_dir / "report.json")
    if (canonical_sha256(handoff) != BASE_HANDOFF_SHA256
            or canonical_sha256(review) != BASE_REVIEW_SHA256
            or canonical_sha256(base_report) != BASE_REPORT_SHA256):
        raise ValueError("unmapped_review.binding: frozen v1 review changed")
    source_statements = {row["id"]: row for row in handoff["structure"]["statements"]}
    if (any(identity not in source_statements
            or source_statements[identity]["status"] != "unmapped"
            or source_statements[identity]["fact_ids"] != []
            for identity in UNMAPPED_RATIONALES)):
        raise ValueError("unmapped_review.source: expected unmapped source statements changed")
    seen = set()
    for row in review["statement_decisions"]:
        identity = row["statement_id"]
        if identity not in UNMAPPED_RATIONALES:
            continue
        if row["verdict"] != "revision_required" or identity in seen:
            raise ValueError("unmapped_review.verdict: source decision changed")
        row["verdict"] = "accepted"
        row["rationale"] = UNMAPPED_RATIONALES[identity]
        seen.add(identity)
    if seen != set(UNMAPPED_RATIONALES):
        raise ValueError("unmapped_review.verdict: source statement missing")
    review["review_sha256"] = canonical_sha256({
        key: value for key, value in review.items() if key != "review_sha256"})
    assessed = validate_source_interpretation_review(handoff, review)
    accepted_targets = sorted(
        f"{id_key}/{row[id_key]}"
        for id_key, rows in (("statement_id", review["statement_decisions"]),
                             ("field_id", review["field_decisions"]),
                             ("object_id", review["object_decisions"]),
                             ("logic_id", review["logic_decisions"]))
        for row in rows if row["verdict"] == "accepted")
    if (len(accepted_targets) != len(base_report["accepted_targets"]) + len(UNMAPPED_RATIONALES)
            or len(assessed["unapproved_targets"]) != 156):
        raise ValueError("unmapped_review.verdict: unexpected approval scope")
    body = {
        "schema_version": "sylph-tr.rfc-v25-totp-partial-source-review/2.0",
        "origin": "source_only_adjudication_of_still_unmapped_rfc_statements",
        "source_uri": "https://www.rfc-editor.org/rfc/rfc6238.html",
        "source_sha256": base_report["source_sha256"],
        "candidate_proposal_sha256": base_report["candidate_proposal_sha256"],
        "handoff_sha256": handoff["content_sha256"],
        "base_review_sha256": base_report["review_sha256"],
        "review_sha256": review["review_sha256"],
        "newly_accepted_unmapped_statement_ids": sorted(UNMAPPED_RATIONALES),
        "accepted_targets": accepted_targets,
        "unapproved_count": len(assessed["unapproved_targets"]),
        "independent_semantic_review": False,
        "correct_layer1_label_issued": False,
        "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "limitations": [
            "Acceptance of an unmapped statement is source interpretation, not model completeness.",
            "The 156 remaining decisions require revision or independent adjudication.",
            "The handoff remains an analyst-built development artifact, not stored user confirmation.",
        ],
    }
    return handoff, review, {**body, "report_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-review-dir", type=Path, default=BASE)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    base = args.base_review_dir.resolve()
    output = args.output_dir.resolve()
    if output == base or base in output.parents:
        raise ValueError("unmapped_review.output: refuse modifying frozen base")
    if output.exists():
        raise FileExistsError(output)
    values = build_review(base)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("handoff.json", "review.json", "report.json"), values):
        save(output / name, value)
    print(json.dumps({"status": "partial_review_unmapped_statements_only", "output": str(output)},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
