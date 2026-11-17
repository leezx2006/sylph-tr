"""Build a partial source review for the v6 RFC 6238 analyst candidate.

Only unchanged v5 decisions are carried. Eleven additional source targets are
adjudicated below; the new candidate is not approved for generation or LoRA.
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


CANDIDATE = ROOT / "tests/fixtures/rfc_v26_totp_source_attribution_candidate_v1"
PREVIOUS = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v2"
CANDIDATE_HASHES = {
    "request.json": "42b9aba185349a2a89e6eaa25f5a38994e7a869ab069c217f98933ada32e157b",
    "proposal.json": "2fe78c14b17ee3dd32637aabe8c40b777c8a498ff6c55a74f64a8fc161e98762",
    "draft.json": "aee6a285826233ec40f73fa9d35373d08fcd13557696fe4b5a51f68d40cf61c6",
    "report.json": "f285463d5213905318e606bb8aaee8d62179b26efb814d9fb733c5992ab618ab",
}
PREVIOUS_HASHES = {
    "handoff.json": "a1952f22fbb75d62ae734502a4b947673bbf46e50b8d72ec18a882853ba0f955",
    "review.json": "e7c80deb6a559c5f22e80997ca17bc239b71b0d01dfe98ab9e553547a1e94d5a",
    "report.json": "3dd31489e4ca0c329864675661b3e5cd8ad532d1b154ab0bf5ba58d959235e6d",
}
SOURCE_SHA256 = "fe86330a1ae9eff387756321604baae9eb17a1a177dabf5cc8692dbfe2e4b26b"
PENDING = "尚未完成该目标在 v6 候选上的逐项来源解释审核。"

NEW_ACCEPTED = {
    "statement_id/stmt_005": (
        "RFC 6238 §4.2 明示 X 与 T0 在配置期间预先确定，并在 prover 与 verifier 之间传达；两端知识事实仅记录参数可用，不指定配置消息流程。"),
    "statement_id/stmt_007": (
        "RFC 6238 §5.2 允许 prover 在同一时间步多次发送同一 OTP 给 verifier；消息事实保留 may 和同一步条件，未强制重复。"),
    "statement_id/stmt_009": (
        "RFC 6238 §3 R4 明示 prover 与 verifier MUST 使用相同的时间步长 X；候选保留双方、同一 X 与强制语气。"),
    "statement_id/stmt_011": (
        "RFC 6238 §3 R1 明示 prover 和 verifier MUST 知道或能推导当前 Unix 时间；候选保留双方及 know-or-derive 的备选。"),
    "field_id/fact_operation_totp/actor": (
        "RFC 6238 §4.2 定义 TOTP = HOTP(K,T)，该句未指定此次操作的执行者；v6 明确保留未知。"),
    "field_id/fact_operation_compute_T/actor": (
        "RFC 6238 §4.2 给出时间公式和向下取整，但该句未指定计算者；v6 明确保留未知。"),
    "field_id/fact_function_support_large_T/subject": (
        "RFC 6238 §4.2 的 MUST 约束 implementation，并未单独指向 prover；v6 不再冒充原文明示的角色。"),
    "field_id/fact_function_use_hotp/subject": (
        "RFC 6238 §3 R3 约束 algorithm 使用 HOTP，并未单独指向 prover；v6 保留执行主体未知。"),
    "field_id/fact_function_default_time_step/subject": (
        "RFC 6238 §5.2 建议默认 X=30 秒，该句没有指定 prover 为唯一主体；v6 保留未知。"),
    "field_id/fact_function_default_time_step/peer": (
        "RFC 6238 §5.2 的默认值建议没有指定 verifier 为 peer；v6 保留未知。"),
    "field_id/fact_threat_delay_window/capabilities": (
        "RFC 6238 §5.2 仅说更大延迟窗口暴露更大攻击窗口，没有定义具体攻击动作；v6 不补造攻击能力。"),
}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def _frozen(directory, hashes, label):
    values = {name: read(directory / name) for name in hashes}
    if any(canonical_sha256(values[name]) != digest for name, digest in hashes.items()):
        raise ValueError(f"v26_review.binding: frozen {label} changed")
    return values


def build_review(candidate_dir=CANDIDATE, previous_dir=PREVIOUS):
    candidate = _frozen(Path(candidate_dir), CANDIDATE_HASHES, "v6 candidate")
    previous = _frozen(Path(previous_dir), PREVIOUS_HASHES, "v5 review")
    request, proposal, draft, candidate_report = (candidate[name] for name in
                                                   ("request.json", "proposal.json", "draft.json", "report.json"))
    if (hashlib.sha256(request["natural_language"].encode("utf8")).hexdigest() != SOURCE_SHA256
            or candidate_report["source_sha256"] != SOURCE_SHA256
            or candidate_report["proposal_sha256"] != canonical_sha256(proposal)
            or candidate_report["draft_sha256"] != draft["draft_sha256"]):
        raise ValueError("v26_review.binding: source or candidate lineage changed")
    compiled, transport = compile_anchored_extraction(
        proposal, source_text=request["natural_language"])
    if build_outline(request, compiled,
                     section_source_spans=transport["section_source_spans"]) != draft:
        raise ValueError("v26_review.binding: frozen draft changed")
    documents = [{"id": "original", "kind": "original", "text": request["natural_language"]}]
    structured_review = review_structure(draft["structure"], documents,
                                         decisions=[], supplements=[])
    sections = {key: {"text": row["text"], "retain_unknown": bool(row["question"]),
                      "origin": "confirmed_proposal"}
                for key, row in draft["sections"].items()}
    handoff = build_handoff(draft=draft, reviewed_sections=sections,
                            review=structured_review, answers_sha256="0" * 64)

    old_review = previous["review.json"]
    old_accepted = {f"{id_key}/{row[id_key]}": row
                    for id_key, collection in (("statement_id", "statement_decisions"),
                                               ("object_id", "object_decisions"),
                                               ("field_id", "field_decisions"),
                                               ("logic_id", "logic_decisions"))
                    for row in old_review[collection] if row["verdict"] == "accepted"}
    if len(old_accepted) != 18 or set(old_accepted) & set(NEW_ACCEPTED):
        raise ValueError("v26_review.scope: previous accepted set changed")
    if previous["report.json"]["accepted_targets"] != sorted(old_accepted):
        raise ValueError("v26_review.scope: previous report differs from review")
    carried = set()
    newly = set()

    def decision(id_key, identity, snapshot):
        target = f"{id_key}/{identity}"
        digest = canonical_sha256(snapshot)
        if target in old_accepted:
            prior = old_accepted[target]
            if prior["snapshot_sha256"] != digest:
                raise ValueError("v26_review.scope: accepted old target changed; review anew")
            verdict, rationale = prior["verdict"], prior["rationale"]
            carried.add(target)
        elif target in NEW_ACCEPTED:
            verdict, rationale = "accepted", NEW_ACCEPTED[target]
            newly.add(target)
        else:
            verdict, rationale = "revision_required", PENDING
        return {id_key: identity, "snapshot_sha256": digest,
                "verdict": verdict, "rationale": rationale}

    structure = handoff["structure"]
    statements = [decision("statement_id", row["id"], row)
                  for row in structure["statements"]]
    objects = [decision("object_id", row["id"], row)
               for row in structure["objects"]]
    fields = []
    for _, _, fact in iter_facts(structure):
        for name, cell in fact["fields"].items():
            identity = f"{fact['id']}/{name}"
            if f"field_id/{identity}" in NEW_ACCEPTED and (
                    cell["status"] != "not_stated" or cell["value"] is not None):
                raise ValueError("v26_review.scope: new source unknown changed")
            source = handoff.get("field_sources", {}).get(identity, fact["source"])
            fields.append(decision("field_id", identity,
                                   {"fact": fact, "field": name, "field_source": source}))
    logic = [decision("logic_id", row["id"], row)
             for row in structure["logic_groups"]]
    if carried != set(old_accepted) or newly != set(NEW_ACCEPTED):
        raise ValueError("v26_review.scope: source target inventory changed")
    body = {
        "schema_version": "sylph-tr.source-interpretation-review/1.1",
        "layer1_output_sha256": handoff["content_sha256"],
        "source_sha256": SOURCE_SHA256,
        "reviewer_id": "codex_analyst_partial_pass_not_independent",
        "statement_decisions": statements, "field_decisions": fields,
        "object_decisions": objects, "logic_decisions": logic,
    }
    review = {**body, "review_sha256": canonical_sha256(body)}
    assessed = validate_source_interpretation_review(handoff, review)
    if len(assessed["unapproved_targets"]) != 145:
        raise ValueError("v26_review.scope: candidate accidentally approved or target count changed")
    report_body = {
        "schema_version": "sylph-tr.rfc-v26-totp-partial-source-review/1.0",
        "origin": "partial_analyst_source_check_of_frozen_v6_candidate",
        "source_uri": "https://www.rfc-editor.org/rfc/rfc6238.html",
        "source_sha256": SOURCE_SHA256,
        "candidate_proposal_sha256": canonical_sha256(proposal),
        "candidate_draft_sha256": draft["draft_sha256"],
        "candidate_report_sha256": canonical_sha256(candidate_report),
        "previous_review_sha256": old_review["review_sha256"],
        "handoff_sha256": handoff["content_sha256"],
        "review_sha256": review["review_sha256"],
        "carried_forward_unchanged_targets": len(carried),
        "newly_accepted_targets": len(newly),
        "accepted_targets": sorted(carried | newly),
        "unapproved_count": len(assessed["unapproved_targets"]),
        "independent_semantic_review": False,
        "correct_layer1_label_issued": False,
        "runtime_admission_granted": False,
        "model_calls": 0, "second_layer_calls": 0, "prover_calls": 0,
        "limitations": [
            "Only unchanged v5 decision snapshots were carried; the new v6 handoff has its own review hash.",
            "The 145 remaining targets need source correction or independent adjudication.",
            "This analyst-built handoff is not stored user confirmation or a correct Layer1 label.",
        ],
    }
    return handoff, review, {**report_body, "report_sha256": canonical_sha256(report_body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", type=Path, default=CANDIDATE)
    parser.add_argument("--previous-review-dir", type=Path, default=PREVIOUS)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    output = args.output_dir.resolve()
    base = args.candidate_dir.resolve()
    if output == base or base in output.parents or output.exists():
        raise ValueError("v26_review.output: refuse modifying frozen candidate or existing output")
    values = build_review(base, args.previous_review_dir.resolve())
    output.mkdir(parents=True, exist_ok=False)
    for name, value in zip(("handoff.json", "review.json", "report.json"), values):
        save(output / name, value)
    print(json.dumps({"status": "partial_review_not_admitted", "output": str(output)},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
