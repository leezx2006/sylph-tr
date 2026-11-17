"""Source and admission guard for the fourth pending development card wave."""

from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION,
    signature_atomic_operator_catalog,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.source_ledger import (
    validate_card_source_bindings,
    verify_source_ledger,
)
from sylph_tr.requirements.layer1_schema import FIELDS, MODULE_BUCKETS


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output" / "rag-build-implementation-20260928"
CATALOG = ROOT / "knowledge_base/rag_cards/development/candidate-38.json"
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger_candidate-38.json"
QUERIES = OUT / "evaluation/development-72-queries.json"
MATRIX = OUT / "coverage-matrix-detailed-candidate-38.json"
CLAIMS = ROOT / "knowledge_base/rag_cards/development/candidate-38-claim-review-template.json"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_new_source_bound_cards_remain_pending_and_map_to_real_host_fields():
    old = load(ROOT / "knowledge_base/rag_cards/development/candidate-34-operator-mapped.json")
    catalog, ledger, matrix = load(CATALOG), load(LEDGER), load(MATRIX)
    assert verify_source_ledger(LEDGER, root=ROOT)["ok"] is True
    assert catalog["runtime_admission_granted"] is False
    assert catalog["source_ledger_sha256"] == canonical_sha256(ledger)
    assert catalog["documents"][:34] == old["documents"]
    assert len(catalog["documents"]) == 38
    assert validate_card_source_bindings(catalog["documents"], ledger)["ok"] is True

    added = catalog["documents"][34:]
    assert {row["document_id"] for row in added} == {
        "knowledge-tamarin-untrusted-network-io",
        "knowledge-tamarin-keypair-origin-state",
        "knowledge-tamarin-session-progress-handle",
        "knowledge-tamarin-signing-equation",
    }
    valid_ops = {row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    mapped = {row["document_id"]: row for row in matrix["rows"]}
    assert len(mapped) == 38
    for row in added:
        knowledge = row["knowledge"]
        assert knowledge["operator_ids"] and set(knowledge["operator_ids"]) <= valid_ops
        assert knowledge["preconditions"] and knowledge["negative_conditions"]
        assert knowledge["provenance"]["interpretation_status"] == "analyst_development_pending_independent_review"
        assert set(mapped[row["document_id"]]["module_field_refs"]) == set(row["development_module_mapping"])
        for module, references in mapped[row["document_id"]]["module_field_refs"].items():
            permitted_kinds = set().union(*map(set, MODULE_BUCKETS[module].values()))
            for reference in references:
                kind, field = reference.split(".", 1)
                assert kind in permitted_kinds and field in FIELDS[kind]
        assert mapped[row["document_id"]]["runtime_status"] == "pending_review_no_formal_release"


def test_new_queries_and_claims_are_review_material_not_gold():
    catalog, ledger, queries, review = load(CATALOG), load(LEDGER), load(QUERIES), load(CLAIMS)
    passage_ids = {passage["passage_id"] for source in ledger["sources"] for passage in source["passages"]}
    card_ids = {row["document_id"] for row in catalog["documents"]}
    assert len(queries["queries"]) == 72
    assert len({row["query_id"] for row in queries["queries"]}) == 72
    for row in queries["queries"][-8:]:
        assert row["expected_evidence_document_ids"] and set(row["expected_evidence_document_ids"]) <= card_ids
        assert row["source_passage_id"] in passage_ids
        assert row["answer_in_corpus"] is None
        assert row["label_status"] == "machine_proposed_pending_independent_review"
    assert review["status"] == "pending_independent_review"
    assert review["catalog_sha256"] == canonical_sha256(catalog)
    assert len(review["claim_reviews"]) == 38
