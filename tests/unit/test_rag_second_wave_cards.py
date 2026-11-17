from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.rag.source_ledger import validate_card_source_bindings
from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION, signature_atomic_operator_catalog)


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output/rag-build-implementation-20260928"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_second_wave_cards_are_distinct_pending_and_source_bound() -> None:
    ledger = _load(ROOT / "knowledge_base/rag_sources/source_ledger.json")
    previous = _load(ROOT / "knowledge_base/rag_cards/development/candidate-18.json")
    added = _load(ROOT / "knowledge_base/rag_cards/development/additional-11.json")
    combined = _load(ROOT / "knowledge_base/rag_cards/development/candidate-29.json")
    review = _load(ROOT / "knowledge_base/rag_cards/development/candidate-29-claim-review-template.json")
    assert len(added["documents"]) == 11
    assert len(combined["documents"]) == len(review["claim_reviews"]) == 29
    assert combined["documents"] == previous["documents"] + added["documents"]
    assert combined["source_ledger_sha256"] == canonical_sha256(ledger)
    assert combined["runtime_admission_granted"] is False
    assert len({row["document_id"] for row in combined["documents"]}) == 29
    assert validate_card_source_bindings(combined["documents"], ledger)["ok"] is True
    operators = [row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]]
    for card in added["documents"]:
        assert card["proof_authority"] == "none"
        assert card["knowledge"]["provenance"]["interpretation_status"] == added["status"]
        knowledge_eligibility(card, None, phase="initial", operator_ids=operators)
    assert all(row["reviewer_id"] == "" and
               all(claim["decision"] == "unassessed" for claim in row["claims"])
               for row in review["claim_reviews"])


def test_second_wave_queries_extend_coverage_without_claiming_gold() -> None:
    query_file = _load(OUT / "evaluation/development-54-queries.json")
    cards = _load(ROOT / "knowledge_base/rag_cards/development/candidate-29.json")
    by_id = {row["document_id"]: row for row in cards["documents"]}
    queries = query_file["queries"]
    assert len(queries) == len({row["query_id"] for row in queries}) == 54
    assert all(row["answer_in_corpus"] is None and
               row["label_status"] == "machine_proposed_pending_independent_review"
               for row in queries)
    for row in queries[32:]:
        assert len(row["expected_evidence_document_ids"]) == 1
        card = by_id[row["expected_evidence_document_ids"][0]]
        assert row["source_passage_id"] in card["knowledge"]["provenance"]["source_passage_ids"]
    matrix = _load(OUT / "coverage-matrix-candidate-29.json")
    assert {row["module"] for row in matrix["rows"]} == {
        "participants", "cryptography", "initial_trust", "interaction", "state_and_threat", "goals"}
