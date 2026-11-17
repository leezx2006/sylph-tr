"""The new Tamarin property cards stay source-bound and outside formal runtime."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.development_query_dossier import build_development_query_dossier
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.rag.source_ledger import validate_card_source_bindings, verify_source_ledger
from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION, signature_atomic_operator_catalog)


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output/rag-build-implementation-20260928"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_third_wave_source_passages_and_cards_are_pinned() -> None:
    ledger = _load(ROOT / "knowledge_base/rag_sources/source_ledger_candidate-34.json")
    previous = _load(ROOT / "knowledge_base/rag_cards/development/candidate-29.json")
    added = _load(ROOT / "knowledge_base/rag_cards/development/additional-5-tamarin.json")
    combined = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34.json")
    review = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34-claim-review-template.json")
    expected_passages = {
        "tamarin-manual-007-secrecy-action",
        "tamarin-manual-007-message-authentication",
        "tamarin-manual-007-restrictions-trace-filter",
        "tamarin-manual-007-only-once-restriction",
        "tamarin-manual-007-sources-lemma",
    }
    source = next(row for row in ledger["sources"] if row["source_id"] == "tamarin-manual-007")
    assert expected_passages <= {row["passage_id"] for row in source["passages"]}
    assert verify_source_ledger(ROOT / "knowledge_base/rag_sources/source_ledger_candidate-34.json",
                                root=ROOT)["ok"] is True
    assert len(added["documents"]) == 5
    assert len(combined["documents"]) == len(review["claim_reviews"]) == 34
    assert combined["documents"] == previous["documents"] + added["documents"]
    assert combined["source_ledger_sha256"] == canonical_sha256(ledger)
    assert combined["runtime_admission_granted"] is False
    assert validate_card_source_bindings(combined["documents"], ledger)["ok"] is True
    assert all(card["proof_authority"] == "none"
               and card["knowledge"]["provenance"]["interpretation_status"] == combined["status"]
               for card in added["documents"])
    assert sum(not card["knowledge"]["operator_ids"] for card in added["documents"]) == 4
    assert all(card["knowledge"]["allowed_uses"] == ["explanation"]
               for card in added["documents"] if not card["knowledge"]["operator_ids"])
    operators = [row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]]
    runnable_advice = next(card for card in added["documents"] if card["knowledge"]["operator_ids"])
    knowledge_eligibility(runnable_advice, None, phase="initial", operator_ids=operators)
    unsupported = next(card for card in added["documents"] if not card["knowledge"]["operator_ids"])
    with pytest.raises(ValueError, match="executable operator references"):
        knowledge_eligibility(unsupported, None, phase="initial", operator_ids=operators)
    assert all(row["reviewer_id"] == ""
               and all(claim["decision"] == "unassessed" for claim in row["claims"])
               for row in review["claim_reviews"])


def test_third_wave_queries_and_coverage_do_not_claim_gold() -> None:
    ledger = _load(ROOT / "knowledge_base/rag_sources/source_ledger_candidate-34.json")
    catalog = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34.json")
    queries = _load(OUT / "evaluation/development-64-queries.json")
    assert len(queries["queries"]) == 64
    assert len({row["query_id"] for row in queries["queries"]}) == 64
    assert all(row["answer_in_corpus"] is None
               and row["label_status"] == "machine_proposed_pending_independent_review"
               for row in queries["queries"])
    dossier = build_development_query_dossier(queries, catalog, ledger)
    assert dossier["query_count"] == 64
    assert dossier["proposed_no_answer_count"] == 4
    matrix = _load(OUT / "coverage-matrix-detailed-candidate-34.json")
    assert len(matrix["rows"]) == 34
    assert matrix["catalog_sha256"] == canonical_sha256(catalog)
    assert matrix["query_file_sha256"] == canonical_sha256(queries)
    assert sum(row["runtime_status"] == "development_explanation_only_not_formal_admissible"
               for row in matrix["rows"]) == 4
