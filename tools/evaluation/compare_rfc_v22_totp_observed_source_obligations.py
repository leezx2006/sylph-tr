"""Read-only location bridge from a real TOTP 2.2 response to the v7 checklist.

The old checklist contains broad source spans. A sentence-level extraction can
split one such span across mapped and unmapped statements. Neither a location
match nor a fact ID establishes semantic entailment or model correctness.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import check_structure
from sylph_tr.requirements.layer1_extraction import (
    anchored_extraction_schema, compile_anchored_extraction, source_catalog,
)
from sylph_tr.requirements.requirement_outline import build_outline


TASK_ID = "totp_validation_core_shared_secret"


def read(path: Path):
    return json.loads(path.read_text(encoding="utf8"))


def verify_hashed_report(report, *, label):
    if report.get("report_sha256") != canonical_sha256({
            key: value for key, value in report.items() if key != "report_sha256"}):
        raise ValueError(f"{label}.binding: report integrity changed")


def verify_span(span, source):
    if (not isinstance(span, dict) or not {"start", "end", "quote"} <= set(span)
            or type(span["start"]) is not int or type(span["end"]) is not int
            or not 0 <= span["start"] < span["end"] <= len(source)
            or source[span["start"]:span["end"]] != span["quote"]):
        raise ValueError("source_bridge.binding: source span differs from frozen source")


def overlap(first, second):
    return first["start"] < second["end"] and second["start"] < first["end"]


def complete_nonwhitespace_location(required_spans, statement_spans, source):
    return all(any(start["start"] <= position < start["end"] for start in statement_spans)
               for required in required_spans
               for position in range(required["start"], required["end"])
               if not source[position].isspace())


def build_report(observed_dir: Path, readiness_path: Path, *, source_verification_path: Path | None = None):
    report = read(observed_dir / "report.json")
    request = read(observed_dir / "request.json")
    catalog = read(observed_dir / "source-catalog.json")
    schema = read(observed_dir / "output-schema.json")
    draft = read(observed_dir / "observed-draft.json")
    verification = read(source_verification_path or observed_dir / "source-verification.json")
    readiness = read(readiness_path)
    responses = list((observed_dir / "runtime/model-calls").glob("**/response.json"))
    if len(responses) != 1:
        raise ValueError("source_bridge.binding: expected exactly one original model response")
    raw_bytes = responses[0].read_bytes()
    response = json.loads(raw_bytes)

    source = request["natural_language"]
    if (report.get("schema_version") != "sylph-tr.rfc-v22-observed-extraction/1.0"
            or report.get("status") != "draft_created_unconfirmed"
            or report.get("case_id") != "rfc6238_fragment"
            or report.get("task_mode") != "model_existing"
            or report.get("model_calls") != 1
            or report.get("prover_calls") != 0
            or report.get("second_layer_calls") != 0
            or report.get("human_confirmation") is not False
            or report.get("correct_layer1_label_issued") is not False
            or request.get("outline_format") != "structured_v2_2"
            or report.get("request_sha256") != canonical_sha256(request)
            or report.get("source_sha256") != text_sha256(source)):
        raise ValueError("source_bridge.binding: observed run differs from frozen unconfirmed case")
    if (source_catalog(source, granularity="sentence") != catalog
            or report.get("source_catalog_sha256") != catalog.get("catalog_sha256")
            or anchored_extraction_schema(source, revision="2.2") != schema
            or report.get("output_schema_sha256") != canonical_sha256(schema)):
        raise ValueError("source_bridge.binding: source catalog or output schema changed")
    verify_hashed_report(verification, label="source_verification")
    if verification["report_sha256"] != report.get("v12_source_report_sha256"):
        raise ValueError("source_bridge.binding: source verification changed")
    verify_hashed_report(readiness, label="readiness")
    if readiness.get("schema_version") != "sylph-tr.rfc-task-readiness/7.0":
        raise ValueError("source_bridge.readiness: wrong checklist version")
    task = readiness["tasks"].get(TASK_ID)
    if (not isinstance(task, dict)
            or task["source_candidate"]["case_id"] != "rfc6238_fragment"
            or task["source_candidate"]["source_sha256"] != report["source_sha256"]):
        raise ValueError("source_bridge.readiness: different source or task")

    choices = response.get("choices", [])
    if len(choices) != 1 or choices[0].get("finish_reason") != "stop":
        raise ValueError("source_bridge.binding: original model response is not complete")
    proposal = json.loads(choices[0]["message"]["content"])
    compiled, transport = compile_anchored_extraction(proposal, source_text=source)
    rebuilt = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    if (any(draft.get(key) != value for key, value in rebuilt.items())
            or report.get("draft_sha256") != rebuilt["draft_sha256"]
            or report.get("consistency") != check_structure(rebuilt["structure"])
            or draft.get("consistency") != report["consistency"]
            or draft.get("input", {}).get("natural_language") != source):
        raise ValueError("source_bridge.reconstruct: draft differs from original response and source")

    statements = draft["structure"]["statements"]
    for statement in statements:
        for span in statement["source"]["spans"]:
            verify_span(span, source)

    rows = []
    for obligation in task["source_obligations"]:
        required_spans = obligation["source"]["spans"]
        for span in required_spans:
            verify_span(span, source)
        matched = [row for row in statements if any(
            overlap(required, stated)
            for required in required_spans for stated in row["source"]["spans"])]
        statement_spans = [span for row in matched for span in row["source"]["spans"]]
        complete = complete_nonwhitespace_location(required_spans, statement_spans, source)
        linked_facts = list(dict.fromkeys(
            fact_id for row in matched for fact_id in row["fact_ids"]))
        rows.append({
            "obligation_id": obligation["id"],
            "prior_statement_id": obligation["statement_id"],
            "matched_statement_ids": [row["id"] for row in matched],
            "matched_statement_statuses": {row["id"]: row["status"] for row in matched},
            "linked_fact_ids": linked_facts,
            "unmapped_statement_ids": [row["id"] for row in matched if row["status"] != "mapped"],
            "location_status": ("missing_location" if not matched else
                                "complete_source_location" if complete else "partial_source_location"),
            "match_authority": "source_location_only_not_semantic_correspondence",
            "independent_interpretation_review_needed": True,
        })

    body = {
        "schema_version": "sylph-tr.observed-totp-source-bridge/2.0",
        "task_id": TASK_ID,
        "source_sha256": report["source_sha256"],
        "source_catalog_sha256": catalog["catalog_sha256"],
        "prior_readiness_sha256": readiness["report_sha256"],
        "candidate_draft_sha256": rebuilt["draft_sha256"],
        "candidate_proposal_sha256": canonical_sha256(proposal),
        "original_response_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "status": "incomplete_unconfirmed_source_location_preview",
        "obligations": rows,
        "location_complete_count": sum(row["location_status"] == "complete_source_location" for row in rows),
        "obligations_with_unmapped_statement_count": sum(bool(row["unmapped_statement_ids"]) for row in rows),
        "prior_blocking_source_obligation_ids": task["blocking_source_obligation_ids"],
        "unmapped_candidate_statement_ids": [row["id"] for row in statements if row["status"] != "mapped"],
        "candidate_consistency_status": report["consistency"]["status"],
        "candidate_unresolved_diagnostic_count": len(report["consistency"]["diagnostics"]),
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
    parser.add_argument("--observed-dir", type=Path, required=True)
    parser.add_argument("--readiness", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    observed = args.observed_dir.resolve()
    if (output == args.readiness.resolve() or output == observed
            or observed in output.parents):
        raise ValueError("source_bridge.output: refuse modifying input evidence")
    if args.output.exists():
        raise FileExistsError(args.output)
    result = build_report(args.observed_dir, args.readiness)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps({
        "status": result["status"],
        "location_complete_count": result["location_complete_count"],
        "obligations_with_unmapped_statement_count": result["obligations_with_unmapped_statement_count"],
        "output": str(args.output),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
