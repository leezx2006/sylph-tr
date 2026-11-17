"""Build a source-bound, deliberately incomplete analyst review of TOTP v5.

This records a few manually checked RFC 6238 interpretations. It never turns
the analyst candidate into a correct Layer 1 example or authenticates a reviewer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import build_handoff, review_structure
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_gaps import validate_source_interpretation_review
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_outline


CANDIDATE = ROOT / "tests/fixtures/rfc_v25_totp_key_identity_candidate_v1"
PROPOSAL_SHA256 = "52de15d3d08a49ef0c66756d6436eb56a70e2e8e359497eb6bf28ef76446bf6f"
DRAFT_SHA256 = "4d7b8fa09a01a9b302286c6d3b1acb099cef6bbb3ed041c87ffe60808ac03d71"
REPORT_SHA256 = "0e6bfb925326223794427962aa3ffa97dd57d939c11a7cb4be62f0dff080a41e"
SOURCE_SHA256 = "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"
PENDING = "尚未完成该目标的独立逐项来源解释审核；不能凭引文或结构检查批准。"

ACCEPTED = {
    "statement_id/stmt_001": ("RFC 6238 §3 R2 明示两种获得共享秘密的知识条件；候选保留未选择状态，"
                              "未将任何分支写成既成部署事实。"),
    "object_id/data_secret_transformation_knowledge": (
        "RFC 6238 §3 R2 明示对秘密变换的知识；与生成出的共享秘密不是同一对象，范围保持未说明。"),
    "field_id/fact_key_shared_secret/key_kind": "RFC 6238 §3 R2 明示共享秘密这一类型。",
    "field_id/fact_key_shared_secret/acquisition": (
        "RFC 6238 §3 R2 允许直接共享或凭秘密变换知识产生共享秘密；此文字未选定分支。"),
    "field_id/fact_key_unique_secret/key_kind": "RFC 6238 §3 R5 明示每个 prover 的秘密应唯一。",
    "logic_id/logic_r2_secret_acquisition": (
        "RFC 6238 §3 R2 是至少满足一项的备选；原文未断言互斥。两个备选文字和独立知识对象均可追溯，"
        "逻辑组未选择分支。"),
}
SPECIFIC_PENDING = {
    "object_id/key_shared_secret": (
        "R2 的共享密钥对象存在，但候选的 protocol 作用域与 R5 每 prover 实例化关系尚需独立审核。"),
    "field_id/fact_key_unique_secret/key": (
        "把 R5 的唯一秘密与 R2/§4.2 的有效 K 视作同一对象是跨句分析者解释，仍待独立裁决。"),
    "field_id/fact_function_unique_secret/data": (
        "R5 功能事实对有效 K 的对象引用及实例范围仍待独立裁决。"),
}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def build_review(candidate_dir: Path):
    request = read(candidate_dir / "request.json")
    proposal = read(candidate_dir / "proposal.json")
    frozen_draft = read(candidate_dir / "draft.json")
    candidate_report = read(candidate_dir / "report.json")
    if (hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != SOURCE_SHA256
            or canonical_sha256(proposal) != PROPOSAL_SHA256
            or frozen_draft.get("draft_sha256") != DRAFT_SHA256
            or canonical_sha256(candidate_report) != REPORT_SHA256):
        raise ValueError("partial_review.binding: frozen v5 candidate changed")
    compiled, receipt = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    rebuilt = build_outline(request, compiled, section_source_spans=receipt["section_source_spans"])
    if rebuilt != frozen_draft:
        raise ValueError("partial_review.binding: frozen v5 draft changed")
    documents = [{"id": "original", "kind": "original", "text": request["natural_language"]}]
    structured_review = review_structure(frozen_draft["structure"], documents,
                                         decisions=[], supplements=[])
    sections = {key: {"text": row["text"], "retain_unknown": bool(row["question"]),
                      "origin": "confirmed_proposal"}
                for key, row in frozen_draft["sections"].items()}
    handoff = build_handoff(draft=frozen_draft, reviewed_sections=sections,
                            review=structured_review, answers_sha256="0" * 64)

    def decision(id_key, identity, snapshot):
        target = f"{id_key}/{identity}"
        if target in ACCEPTED:
            verdict, rationale = "accepted", ACCEPTED[target]
        else:
            verdict, rationale = "revision_required", SPECIFIC_PENDING.get(target, PENDING)
        return {id_key: identity, "snapshot_sha256": canonical_sha256(snapshot),
                "verdict": verdict, "rationale": rationale}

    structure = handoff["structure"]
    statement_rows = [decision("statement_id", row["id"], row)
                      for row in structure["statements"]]
    object_rows = [decision("object_id", row["id"], row)
                   for row in structure["objects"]]
    field_rows = []
    for _, _, fact in iter_facts(structure):
        for name in fact["fields"]:
            identity = f"{fact['id']}/{name}"
            source = handoff.get("field_sources", {}).get(identity, fact["source"])
            field_rows.append(decision("field_id", identity,
                {"fact": fact, "field": name, "field_source": source}))
    logic_rows = [decision("logic_id", row["id"], row)
                  for row in structure["logic_groups"]]
    review_body = {
        "schema_version": "sylph-tr.source-interpretation-review/1.1",
        "layer1_output_sha256": handoff["content_sha256"],
        "source_sha256": SOURCE_SHA256,
        "reviewer_id": "codex_analyst_partial_pass_not_independent",
        "statement_decisions": statement_rows,
        "field_decisions": field_rows,
        "object_decisions": object_rows,
        "logic_decisions": logic_rows,
    }
    review = {**review_body, "review_sha256": canonical_sha256(review_body)}
    assessed = validate_source_interpretation_review(handoff, review)
    accepted_targets = sorted(
        f"{id_key}/{row[id_key]}"
        for id_key, rows in (("statement_id", statement_rows), ("field_id", field_rows),
                             ("object_id", object_rows), ("logic_id", logic_rows))
        for row in rows if row["verdict"] == "accepted")
    if set(accepted_targets) != set(ACCEPTED) or not assessed["unapproved_targets"]:
        raise ValueError("partial_review.verdict: reviewed subset differs or was accidentally approved")
    report_body = {
        "schema_version": "sylph-tr.rfc-v25-totp-partial-source-review/1.0",
        "origin": "analyst_partial_source_check_of_frozen_v5_candidate",
        "source_uri": "https://www.rfc-editor.org/rfc/rfc6238.html",
        "source_sha256": SOURCE_SHA256,
        "candidate_proposal_sha256": PROPOSAL_SHA256,
        "candidate_draft_sha256": DRAFT_SHA256,
        "candidate_report_sha256": REPORT_SHA256,
        "handoff_sha256": handoff["content_sha256"],
        "review_sha256": review["review_sha256"],
        "accepted_targets": accepted_targets,
        "unapproved_count": len(assessed["unapproved_targets"]),
        "independent_semantic_review": False,
        "correct_layer1_label_issued": False,
        "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "limitations": [
            "The handoff is rebuilt from an analyst candidate for review; it is not a stored human confirmation.",
            "Only listed accepted targets received a source check; all others require revision or independent review.",
            "Reviewer identity independence and semantic fidelity are not authenticated by hashes.",
        ],
    }
    report = {**report_body, "report_sha256": canonical_sha256(report_body)}
    return handoff, review, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", type=Path, default=CANDIDATE)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    source = args.candidate_dir.resolve()
    output = args.output_dir.resolve()
    if output == source or source in output.parents:
        raise ValueError("partial_review.output: refuse modifying source candidate")
    if output.exists():
        raise FileExistsError(output)
    values = build_review(source)
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("handoff.json", "review.json", "report.json"), values):
        save(output / name, value)
    print(json.dumps({"status": "partial_review_not_admitted", "output": str(output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
