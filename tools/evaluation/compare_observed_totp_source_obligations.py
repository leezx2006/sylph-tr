"""Compare a frozen TOTP task checklist with an observed draft by source location.

This is an unconfirmed, read-only coverage preview. A containing citation is a
location match, never evidence that the draft fact entails the source claim.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import check_structure
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.requirement_outline import build_outline


TASK_ID = "totp_validation_core_shared_secret"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def validate_span(span, source):
    if (not isinstance(span, dict) or not {'start', 'end', 'quote'} <= set(span)
            or type(span['start']) is not int or type(span['end']) is not int
            or not 0 <= span['start'] < span['end'] <= len(source)
            or source[span['start']:span['end']] != span['quote']):
        raise ValueError("source_bridge.binding: source span differs from frozen source")


def spans_contain(required_spans, candidate_spans):
    return all(any(stated["start"] <= required["start"] and required["end"] <= stated["end"]
                   for stated in candidate_spans) for required in required_spans)


def build_report(candidate_dir: Path, readiness_path: Path):
    candidate = read(candidate_dir / "report.json")
    draft = read(candidate_dir / "draft.json")
    proposal = read(candidate_dir / "proposal.json")
    request = read(candidate_dir / "request.json")
    readiness = read(readiness_path)
    if (candidate.get("origin") != "analyst_revision_of_observed_model_proposal"
            or candidate.get("correct_layer1_label_issued") is not False
            or candidate.get("human_confirmation") is not False
            or candidate.get("semantic_fidelity_passed") is not False
            or candidate.get("draft_sha256") != draft.get("draft_sha256")
            or candidate.get("request_sha256") != canonical_sha256(request)
            or candidate.get("amended_proposal_sha256") != canonical_sha256(proposal)):
        raise ValueError("source_bridge.binding: analyst candidate changed or claimed approval")
    if draft["draft_sha256"] != canonical_sha256({
            key: value for key, value in draft.items() if key != "draft_sha256"}):
        raise ValueError("source_bridge.binding: draft integrity changed")
    source = draft["input"]["natural_language"]
    if source != request["natural_language"]:
        raise ValueError("source_bridge.binding: draft source differs from frozen request")
    compiled, transport = compile_anchored_extraction(proposal, source_text=source)
    rebuilt = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if rebuilt != draft:
        raise ValueError("source_bridge.binding: draft does not reconstruct from source and proposal")
    if (draft["source_sha256"] != text_sha256(source)
            or candidate["source_sha256"] != draft["source_sha256"]
            or candidate["consistency"] != check_structure(draft["structure"])):
        raise ValueError("source_bridge.binding: candidate source or consistency changed")
    if (readiness.get("schema_version") != "sylph-tr.rfc-task-readiness/7.0"
            or readiness.get("report_sha256") != canonical_sha256({
                key: value for key, value in readiness.items() if key != "report_sha256"})):
        raise ValueError("source_bridge.readiness: frozen report integrity changed")
    task = readiness["tasks"].get(TASK_ID)
    if (not isinstance(task, dict)
            or task["source_candidate"]["source_sha256"] != draft["source_sha256"]
            or task["source_candidate"]["case_id"] != "rfc6238_fragment"):
        raise ValueError("source_bridge.readiness: different RFC source or task")

    statements = draft["structure"]["statements"]
    facts = [fact for _, _, fact in iter_facts(draft["structure"])]
    for row in statements:
        for span in row["source"]["spans"]:
            validate_span(span, source)
    for fact in facts:
        for span in fact["source"]["spans"]:
            validate_span(span, source)
    rows = []
    for obligation in task["source_obligations"]:
        for span in obligation["source"]["spans"]:
            validate_span(span, source)
        candidates = [row for row in statements if spans_contain(
            obligation["source"]["spans"], row["source"]["spans"])]
        location_facts = [fact for fact in facts if spans_contain(
            obligation["source"]["spans"], fact["source"]["spans"])]
        linked_ids = {identity for row in candidates for identity in row["fact_ids"]}
        rows.append({
            "obligation_id": obligation["id"],
            "prior_statement_id": obligation["statement_id"],
            "candidate_statement_ids": [row["id"] for row in candidates],
            "candidate_statement_statuses": {row["id"]: row["status"] for row in candidates},
            "candidate_fact_ids": {row["id"]: row["fact_ids"] for row in candidates},
            "location_fact_ids_not_linked_by_matched_statements": [
                fact["id"] for fact in location_facts if fact["id"] not in linked_ids],
            "location_status": ("missing_location" if not candidates else
                                "single_location" if len(candidates) == 1 else "ambiguous_location"),
            "match_authority": "source_location_only_not_semantic_correspondence",
            "independent_interpretation_review_needed": True,
        })
    body = {
        "schema_version": "sylph-tr.observed-totp-source-bridge/1.0",
        "task_id": TASK_ID,
        "candidate_draft_sha256": draft["draft_sha256"],
        "candidate_proposal_sha256": candidate["amended_proposal_sha256"],
        "source_sha256": draft["source_sha256"],
        "prior_readiness_sha256": readiness["report_sha256"],
        "status": "incomplete_unconfirmed_source_location_preview",
        "obligations": rows,
        "location_matched_count": sum(row["location_status"] != "missing_location" for row in rows),
        "ambiguous_location_count": sum(row["location_status"] == "ambiguous_location" for row in rows),
        "prior_blocking_source_obligation_ids": task["blocking_source_obligation_ids"],
        "unmapped_candidate_statement_ids": [row["id"] for row in statements if row["status"] != "mapped"],
        "candidate_consistency_status": candidate["consistency"]["status"],
        "candidate_unresolved_diagnostic_count": len(candidate["consistency"]["diagnostics"]),
        "candidate_relation_ids_pending_review": [row["id"] for row in draft["structure"]["relations"]],
        "semantic_fidelity_passed": False,
        "correct_layer1_label_issued": False,
        "normal_generation_eligible": False,
        "runtime_admission_granted": False,
        "second_layer_calls": 0,
        "prover_calls": 0,
        "proof_authority": "none",
    }
    return {**body, "report_sha256": canonical_sha256(body)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate-dir", type=Path, required=True)
    parser.add_argument("--readiness", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    target = args.output.resolve()
    candidate = args.candidate_dir.resolve()
    if target == args.readiness.resolve() or target == candidate or candidate in target.parents:
        raise ValueError("source_bridge.output: refuse modifying input evidence")
    if args.output.exists():
        raise FileExistsError(args.output)
    report = build_report(args.candidate_dir, args.readiness)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps({"status": report["status"], "location_matched_count": report["location_matched_count"],
                      "ambiguous_location_count": report["ambiguous_location_count"],
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
