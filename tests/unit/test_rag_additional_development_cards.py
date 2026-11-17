from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.rag.source_ledger import validate_card_source_bindings
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION, signature_atomic_operator_catalog)


ROOT = Path(__file__).resolve().parents[2]


def test_additional_eight_cards_are_distinct_source_bound_and_pending() -> None:
    initial = json.loads((ROOT / "knowledge_base/rag_cards/development/initial-10.json").read_text(encoding="utf-8"))
    added = json.loads((ROOT / "knowledge_base/rag_cards/development/additional-8.json").read_text(encoding="utf-8"))
    ledger = json.loads((ROOT / "knowledge_base/rag_sources/source_ledger.json").read_text(encoding="utf-8"))
    cards = added["documents"]
    assert len(cards) == 8
    assert added["status"] == "analyst_development_pending_independent_review"
    assert added["runtime_admission_granted"] is False
    assert added["source_ledger_sha256"] == initial["source_ledger_sha256"]
    assert not ({card["document_id"] for card in cards} &
                {card["document_id"] for card in initial["documents"]})
    assert validate_card_source_bindings(cards, ledger)["ok"] is True
    operators = [row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]]
    for card in cards:
        assert card["knowledge"]["provenance"]["interpretation_status"] == added["status"]
        knowledge_eligibility(card, None, phase="initial", operator_ids=operators)
    combined = json.loads((ROOT / "knowledge_base/rag_cards/development/candidate-18.json").read_text(encoding="utf-8"))
    reviews = json.loads((ROOT / "knowledge_base/rag_cards/development/candidate-18-claim-review-template.json").read_text(encoding="utf-8"))
    assert len(combined["documents"]) == len(reviews["claim_reviews"]) == 18
    assert all(row["reviewer_id"] == "" and all(claim["decision"] == "unassessed"
               for claim in row["claims"]) for row in reviews["claim_reviews"])


def test_additional_queries_have_valid_evidence_and_are_not_gold() -> None:
    output = ROOT / "output/rag-build-implementation-20260928/evaluation/additional-16-queries.json"
    queries = json.loads(output.read_text(encoding="utf-8"))["queries"]
    cards = json.loads((ROOT / "knowledge_base/rag_cards/development/additional-8.json").read_text(encoding="utf-8"))["documents"]
    ids = {row["document_id"] for row in cards}
    by_id = {row["document_id"]: row for row in cards}
    assert len(queries) == 16
    assert len({row["query_id"] for row in queries}) == 16
    assert all(set(row["expected_evidence_document_ids"]) <= ids for row in queries)
    assert all(row["source_passage_id"] in by_id[row["expected_evidence_document_ids"][0]]["knowledge"]["provenance"]["source_passage_ids"]
               for row in queries)
    assert all(row["answer_in_corpus"] is None and
               row["label_status"] == "machine_proposed_pending_independent_review"
               for row in queries)
    coverage = json.loads((ROOT / "output/rag-build-implementation-20260928/coverage-matrix-candidate-18.json").read_text(encoding="utf-8"))
    assert {row["module"] for row in coverage["rows"]} == {
        "participants", "cryptography", "initial_trust", "interaction", "state_and_threat", "goals"}
    assert all(row["candidate_document_ids"] and row["query_ids"] for row in coverage["rows"])


def test_proposed_no_answer_queries_remain_separate_from_verified_gold() -> None:
    path = ROOT / "output/rag-build-implementation-20260928/evaluation/development-32-queries.json"
    queries = json.loads(path.read_text(encoding="utf-8"))["queries"]
    assert len(queries) == len({row["query_id"] for row in queries}) == 32
    no_answer = [row for row in queries if row.get("proposed_answer_in_corpus") is False]
    assert len(no_answer) == 4
    assert all(row["expected_evidence_document_ids"] == [] and
               row["answer_in_corpus"] is None and row["proposed_reason"] and
               row["label_status"] == "machine_proposed_pending_independent_review"
               for row in no_answer)
