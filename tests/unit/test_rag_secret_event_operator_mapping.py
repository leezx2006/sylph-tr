"""A declared secret event has a host operator, without granting a release."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION,
    signature_atomic_operator_catalog,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.development_query_dossier import build_development_query_dossier
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.rag.source_ledger import validate_card_source_bindings


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output/rag-build-implementation-20260928"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_secret_event_operator_mapping_is_conditional_and_source_bound() -> None:
    old = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34.json")
    revised = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34-operator-mapped.json")
    ledger = _load(ROOT / "knowledge_base/rag_sources/source_ledger_candidate-34.json")
    assert len(old["documents"]) == len(revised["documents"]) == 34
    assert revised["status"] == old["status"]
    assert revised["runtime_admission_granted"] is False
    assert revised["source_ledger_sha256"] == canonical_sha256(ledger)
    assert validate_card_source_bindings(revised["documents"], ledger)["ok"] is True
    old_by_id = {row["document_id"]: row for row in old["documents"]}
    new_by_id = {row["document_id"]: row for row in revised["documents"]}
    assert old_by_id.keys() == new_by_id.keys()
    assert all(old_by_id[key] == row for key, row in new_by_id.items()
               if key != "knowledge-tamarin-secrecy-action")

    card = new_by_id["knowledge-tamarin-secrecy-action"]
    knowledge = card["knowledge"]
    assert knowledge["operator_ids"] == ["emit_secret"]
    assert {"generation", "repair", "explanation"} <= set(knowledge["allowed_uses"])
    assert any("declared secret event" in item.lower() for item in knowledge["preconditions"])
    assert any("locally available" in item.lower() for item in knowledge["preconditions"])
    assert any("does not prove secrecy" in item.lower() for item in knowledge["negative_conditions"])
    assert knowledge["provenance"]["source_passage_ids"] == ["tamarin-manual-007-secrecy-action"]
    operators = {row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    assert "emit_secret" in operators
    assert knowledge_eligibility(card, None, phase="initial", operator_ids=operators)["status"] != "excluded"
    assert knowledge_eligibility(card, None, phase="repair", operator_ids=operators)["status"] != "excluded"
    unsupported = [row for row in revised["documents"] if not row["knowledge"]["operator_ids"]]
    assert len(unsupported) == 3
    assert all(row["knowledge"]["allowed_uses"] == ["explanation"] for row in unsupported)
    for row in unsupported:
        with pytest.raises(ValueError, match="executable operator references"):
            knowledge_eligibility(row, None, phase="initial", operator_ids=operators)


def test_revision_packets_are_bound_and_remain_pending() -> None:
    revised = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34-operator-mapped.json")
    review = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34-operator-mapped-claim-review-template.json")
    proposals = _load(OUT / "review-machine-proposals-candidate-34-operator-mapped.json")
    matrix = _load(OUT / "coverage-matrix-detailed-candidate-34-operator-mapped.json")
    dossier = _load(OUT / "evaluation/development-64-query-evidence-dossier-operator-mapped.json")
    old = _load(ROOT / "knowledge_base/rag_cards/development/candidate-34.json")
    old_matrix = _load(OUT / "coverage-matrix-detailed-candidate-34.json")
    ledger = _load(ROOT / "knowledge_base/rag_sources/source_ledger_candidate-34.json")
    queries = _load(OUT / "evaluation/development-64-queries.json")
    digest = canonical_sha256(revised)
    assert old_matrix["catalog_sha256"] == canonical_sha256(old)
    assert review["catalog_sha256"] == proposals["catalog_sha256"] == matrix["catalog_sha256"] == digest
    assert len(review["claim_reviews"]) == 34
    assert all(row["reviewer_id"] == "" and all(claim["decision"] == "unassessed"
               for claim in row["claims"]) for row in review["claim_reviews"])
    assert len(proposals["proposals"]) == sum(len(row["claims"]) for row in review["claim_reviews"])
    assert all(row["review_decision"] == "unassessed" for row in proposals["proposals"])
    assert len(matrix["rows"]) == 34
    secret_row = next(row for row in matrix["rows"]
                      if row["document_id"] == "knowledge-tamarin-secrecy-action")
    assert secret_row["host_operator_ids"] == ["emit_secret"]
    assert secret_row["runtime_status"] == "pending_review_no_formal_release"
    assert sum(row["runtime_status"] == "development_explanation_only_not_formal_admissible"
               for row in matrix["rows"]) == 3
    assert dossier == build_development_query_dossier(queries, revised, ledger)
    assert dossier["query_count"] == 64
