"""Evaluation boundaries: ancestry, denominators, evidence and assessor authority."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "evaluation"))
from layer1_semantic_evaluation import aggregate_rows, validate_rows, verified_edges
from sylph_tr.hashing import canonical_sha256, text_sha256


def test_independent_generation_is_never_a_repair_even_with_round_filename():
    records = [{"role": "first_pass", "candidate": {"n": n},
                "candidate_sha256": canonical_sha256({"n": n}),
                "attempt_sha256": str(n), "filename": f"extraction-{n}.json"}
               for n in (1, 2)]
    assert verified_edges(records, "source") == []


def test_pair_requires_parent_candidate_source_and_receipt_binding():
    first = {"role": "first_pass", "candidate": {"n": 1},
             "candidate_sha256": canonical_sha256({"n": 1}), "attempt_sha256": "first"}
    child = {"role": "automatic_repair", "candidate": {"n": 2},
             "candidate_sha256": canonical_sha256({"n": 2}), "attempt_sha256": "child",
             "parent_attempt_sha256": "first", "decision": "patch", "patch": {"edits": []},
             "context": {"source_sha256": "source", "parent_candidate_sha256": first["candidate_sha256"]}}
    child["patch_sha256"] = canonical_sha256(child["patch"])
    child["receipt"] = {"source_sha256": "source", "parent_candidate_sha256": first["candidate_sha256"],
                        "candidate_sha256": child["candidate_sha256"], "patch_sha256": child["patch_sha256"]}
    assert verified_edges([child, first], "source")[0]["changed"] is True
    child["context"]["parent_candidate_sha256"] = "stale"
    assert verified_edges([first, child], "source") == []


def test_failed_patch_does_not_create_an_applied_child():
    first = {"role": "first_pass", "candidate": {}, "candidate_sha256": canonical_sha256({}), "attempt_sha256": "p"}
    rejected = {"role": "automatic_repair", "parent_attempt_sha256": "p", "candidate": {},
                "candidate_sha256": canonical_sha256({}), "decision": "patch", "error": "outside scope"}
    assert verified_edges([first, rejected], "s") == []


def test_failed_candidates_remain_in_denominator_and_no_accuracy_label():
    rows = [{"verdict": "preserved", "important": True},
            {"verdict": "partial", "important": True},
            {"verdict": "unavailable", "important": True},
            {"verdict": "omitted", "important": False}]
    got = aggregate_rows(rows)
    assert got["all_planned_units"] == 4
    assert got["important_units"]["denominator"] == 3
    assert got["important_units"]["preserved"] == 1
    assert got["important_units"]["unavailable"] == 1
    assert got["independent_semantic_accuracy"] is None


def test_ledger_refuses_missing_rows_fake_human_decisions_and_changed_quotes():
    source = "If successful, accept."
    unit = {"unit_id": "u", "source_sha256": text_sha256(source), "important": True,
            "source_evidence": [{"start": 0, "end": len(source), "quote": source}]}
    row = {"unit_id": "u", "candidate_sha256": canonical_sha256({"value": "accept"}),
           "source_sha256": text_sha256(source), "important": True,
           "verdict": "partial", "reason": "Success condition missing.", "evidence_paths": ["/value"],
           "authority": "model_assisted_preliminary", "human_decision": None}
    validate_rows([unit], [row], source, {"value": "accept"})
    with pytest.raises(ValueError, match="coverage"):
        validate_rows([unit], [], source, {"value": "accept"})
    row["human_decision"] = "approved"
    with pytest.raises(ValueError, match="authority"):
        validate_rows([unit], [row], source, {"value": "accept"})
    row["human_decision"] = None
    unit["source_evidence"][0]["quote"] = "accept"
    with pytest.raises(ValueError, match="source"):
        validate_rows([unit], [row], source, {"value": "accept"})


@pytest.mark.parametrize("field,value,error", [
    ("source_sha256", "stale", "source"),
    ("important", False, "importance"),
])
def test_row_cannot_change_source_or_remove_difficult_units_from_important_denominator(field, value, error):
    source = "Verify before accepting."
    unit = {"unit_id": "u", "source_sha256": text_sha256(source), "important": True,
            "source_evidence": [{"start": 0, "end": len(source), "quote": source}]}
    candidate = {"action": "accept"}
    row = {"unit_id": "u", "source_sha256": text_sha256(source), "important": True,
           "candidate_sha256": canonical_sha256(candidate), "verdict": "partial",
           "reason": "Successful verification prerequisite is absent.",
           "evidence_paths": ["/action"], "authority": "model_assisted_preliminary", "human_decision": None}
    row[field] = value
    with pytest.raises(ValueError, match=error):
        validate_rows([unit], [row], source, candidate)
