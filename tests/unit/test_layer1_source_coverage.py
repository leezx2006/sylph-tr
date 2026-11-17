"""A missing assertion must be visible even when the candidate asserts nothing."""
from copy import deepcopy

import pytest

from unit.test_layer1_source_repair import original
from sylph_tr.requirements.source_agreement import (
    build_source_agreement_request, validate_source_agreement_response,
)
from sylph_tr.requirements.source_review import create_review, transition_review
from sylph_tr.requirements.layer1_source_repair import inspect_candidate


def _coverage_response(query, *, findings=None, coverage_findings=None):
    return {"schema_version": "sylph-tr.layer1-source-agreement/2.0",
            "request_sha256": query["request_sha256"],
            "reviewed_fact_ids": [p["fact_id"] for p in query["probes"]],
            "reviewed_source_segment_ids": [p["id"] for p in query["source_probes"]],
            "findings": findings or [], "coverage_findings": coverage_findings or []}


def test_source_screen_includes_unknown_cells_and_unmapped_source_segments():
    request, _, candidate = original("totp")
    candidate = deepcopy(candidate)
    fact = candidate["structure"]["modules"]["interaction"]["facts"][0]
    fact["fields"]["message"] = {"status": "not_stated", "value": None,
                                    "question": "Which message is sent?"}
    query = build_source_agreement_request(candidate, request["natural_language"],
                                           revision="2.0")
    probe = next(p for p in query["probes"] if p["fact_id"] == fact["id"])
    assert probe["fields"]["message"]["status"] == "not_stated"
    assert {p["id"] for p in query["source_probes"]}
    finding = {"fact_id": fact["id"], "path": probe["path_prefix"] + "/message",
               "verdict": "contradicted", "source_segment_ids": fact["source"]["citation_ids"][:1],
               "candidate_interpretation": "The message is not stated",
               "source_interpretation": "The source names an OTP message",
               "reason": "Explicit source content was marked unknown"}
    segment_id = query["source_probes"][0]["id"]
    gap = {"source_segment_id": segment_id, "candidate_gap": "No mapped fact",
           "source_interpretation": "The source states a requirement", "reason": "Needs mapping"}
    report = validate_source_agreement_response(query, _coverage_response(
        query, findings=[finding], coverage_findings=[gap]))
    review = create_review(candidate, request["natural_language"], report)
    assert len(review["findings"]) == 2
    assert all(row["state"] == "pending_review" for row in review["findings"])
    assert review["source_segments"][segment_id] == query["source_probes"][0]["text"]
    coverage_row = next(row for row in review["findings"] if row["id"].startswith("coverage_"))
    reviewed = transition_review(review, {"review_sha256": review["review_sha256"],
        "source_assessment": "not_reviewed", "decisions": [{"id": coverage_row["id"],
            "state": "confirmed_error", "reason": "Reviewer found an omitted requirement",
            "source_segment_ids": [segment_id]}]}, candidate, request["natural_language"])
    assert reviewed["findings"][1]["state"] == "confirmed_error"
    field_row = next(row for row in reviewed["findings"] if row["id"].startswith("suspect_"))
    field_review = transition_review(review, {"review_sha256": review["review_sha256"],
        "source_assessment": "not_reviewed", "decisions": [{"id": field_row["id"],
            "state": "confirmed_error", "reason": "The original text names the message",
            "source_segment_ids": finding["source_segment_ids"]}]}, candidate, request["natural_language"])
    inspection = inspect_candidate(candidate, source_text=request["natural_language"],
                                   source_agreement=report, source_review=field_review)
    assert finding["path"] in inspection["allowed"]["cell_paths"]
    assert fact["id"] not in inspection["allowed"]["remove_fact_ids"]


def test_coverage_response_requires_complete_segment_accounting_and_valid_source_ids():
    request, _, candidate = original("totp")
    query = build_source_agreement_request(candidate, request["natural_language"], revision="2.0")
    response = _coverage_response(query)
    response["reviewed_source_segment_ids"].pop()
    with pytest.raises(ValueError, match="coverage"):
        validate_source_agreement_response(query, response)
    response = _coverage_response(query, coverage_findings=[
        {"source_segment_id": "invented", "candidate_gap": "gap",
         "source_interpretation": "claim", "reason": "reason"}])
    with pytest.raises(ValueError, match="source|scope"):
        validate_source_agreement_response(query, response)
