"""A mapped source statement must not hide a disjoint fact citation."""
from copy import deepcopy

from layer1_cases import evidence, structure
from sylph_tr.requirements.layer1_checks import check_structure


def test_mapped_fact_from_disjoint_source_is_located_for_review():
    value = structure()
    statement = value["statements"][0]
    statement["source"] = evidence("Alice sends m and sig to Bob.")
    statement["fact_ids"] = ["sign_m"]
    operation = value["modules"]["cryptography"]["facts"][0]
    operation["source"] = evidence("Alice signs m with sk_A producing sig.")

    report = check_structure(value)

    assert {"code": "coverage.fact_source_unaligned", "fact_ids": ["statement_1", "sign_m"],
            "status": "unknown", "path": "/statements/0", "detail": "disjoint cited source spans"} in report["diagnostics"]
    assert report["consistent"] is True
    assert report["status"] == "needs_review"


def test_mapped_fact_with_overlapping_source_needs_no_alignment_diagnostic():
    value = structure()
    statement = value["statements"][0]
    statement["source"] = evidence("Alice signs m with sk_A producing sig.")
    statement["fact_ids"] = ["sign_m"]
    value["modules"]["cryptography"]["facts"][0]["source"] = deepcopy(statement["source"])

    report = check_structure(value)

    assert not any(row["code"] == "coverage.fact_source_unaligned" for row in report["diagnostics"])

