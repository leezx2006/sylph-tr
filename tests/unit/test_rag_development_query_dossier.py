from __future__ import annotations

from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.development_query_dossier import build_development_query_dossier


def _fixtures():
    passage = {"passage_id": "p1", "locator": "Section 1; extracted lines 2-3",
               "start": 5, "end": 20, "text_sha256": "a" * 64}
    ledger = {"schema_version": "sylph-tr.rag-source-ledger/1.0",
              "sources": [{"source_id": "rfc", "url": "https://example.org/rfc.txt",
                           "revision": "RFC 1", "raw_sha256": "b" * 64,
                           "extracted_sha256": "c" * 64, "passages": [passage]}]}
    card = {"document_id": "key-origin", "semantic_intent": "Bind the verification key to its signer.",
            "development_module_mapping": ["participants"],
            "knowledge": {"provenance": {"source_passage_ids": ["p1"]}}}
    catalog = {"schema_version": "sylph-tr.rag-development-catalog/1.0",
               "source_ledger_sha256": canonical_sha256(ledger), "documents": [card]}
    queries = {"schema_version": "sylph-tr.rag-development-queries/1.0",
               "queries": [
                   {"query_id": "q1", "module": "participants", "text": "Who owns this key?",
                    "source_passage_id": "p1", "expected_evidence_document_ids": ["key-origin"],
                    "answer_in_corpus": None, "label_status": "machine_proposed_pending_independent_review",
                    "split": "development"},
                   {"query_id": "q2", "module": "participants", "text": "Which unknown account owns it?",
                    "source_passage_id": "p1", "expected_evidence_document_ids": [],
                    "proposed_answer_in_corpus": False,
                    "proposed_reason": "The deployment account mapping is absent.",
                    "answer_in_corpus": None, "label_status": "machine_proposed_pending_independent_review",
                    "split": "development"}]}
    return queries, catalog, ledger


def test_dossier_binds_each_query_to_exact_source_and_distinguishes_proposed_no_answer():
    queries, catalog, ledger = _fixtures()
    packet = build_development_query_dossier(queries, catalog, ledger)
    assert packet["query_count"] == 2
    assert packet["proposed_answerable_count"] == 1
    assert packet["proposed_no_answer_count"] == 1
    answerable, no_answer = packet["queries"]
    assert answerable["source"]["passage_sha256"] == "a" * 64
    assert answerable["expected_evidence"][0]["document_id"] == "key-origin"
    assert answerable["expected_evidence"][0]["binds_query_passage"] is True
    assert no_answer["expected_evidence"] == []
    assert no_answer["proposed_reason"] == "The deployment account mapping is absent."
    assert packet["authority"] == "machine_review_packet_not_gold_or_runtime_release"


@pytest.mark.parametrize("mutation", ["ledger", "unknown_passage", "unlinked_card", "no_reason", "fake_gold"])
def test_dossier_rejects_missing_provenance_or_review_boundary(mutation):
    queries, catalog, ledger = _fixtures()
    queries, catalog, ledger = deepcopy((queries, catalog, ledger))
    if mutation == "ledger":
        catalog["source_ledger_sha256"] = "d" * 64
    elif mutation == "unknown_passage":
        queries["queries"][0]["source_passage_id"] = "missing"
    elif mutation == "unlinked_card":
        catalog["documents"][0]["knowledge"]["provenance"]["source_passage_ids"] = ["other"]
    elif mutation == "no_reason":
        queries["queries"][1]["proposed_reason"] = ""
    else:
        queries["queries"][0]["label_status"] = "independently_reviewed_gold"
    with pytest.raises(ValueError):
        build_development_query_dossier(queries, catalog, ledger)
