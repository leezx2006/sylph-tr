"""Authentication-goal development cards stay source-bound and non-admitted."""

from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.generation.search.signature_operator_search import (
    SIGNATURE_TYPED_CONTRACT_VERSION,
    signature_atomic_operator_catalog,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.source_ledger import validate_card_source_bindings, verify_source_ledger
from sylph_tr.requirements.layer1_schema import FIELDS, MODULE_BUCKETS


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output" / "rag-build-implementation-20260928"
CATALOG = ROOT / "knowledge_base/rag_cards/development/candidate-42.json"
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger_candidate-42.json"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_distinct_authentication_goal_cards_bind_to_official_passages_and_host_events():
    previous = load(ROOT / "knowledge_base/rag_cards/development/candidate-38.json")
    catalog, ledger = load(CATALOG), load(LEDGER)
    matrix = load(OUT / "coverage-matrix-detailed-candidate-42.json")
    assert catalog["documents"][:38] == previous["documents"]
    assert catalog["source_ledger_sha256"] == canonical_sha256(ledger)
    assert verify_source_ledger(LEDGER, root=ROOT)["ok"]
    assert validate_card_source_bindings(catalog["documents"], ledger)["ok"]
    assert catalog["runtime_admission_granted"] is False
    added = catalog["documents"][38:]
    assert len(added) == 4
    assert len({row["semantic_intent"] for row in added}) == 4
    assert {row["document_id"] for row in added} == {
        "knowledge-tamarin-authentication-event-role-tuple",
        "knowledge-tamarin-weak-agreement",
        "knowledge-tamarin-noninjective-agreement",
        "knowledge-tamarin-injective-agreement",
    }
    allowed_ops = {item["operator_id"] for item in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    coverage = {row["document_id"]: row for row in matrix["rows"]}
    assert len(coverage) == 42
    for row in added:
        knowledge = row["knowledge"]
        assert knowledge["operator_ids"] and set(knowledge["operator_ids"]) <= allowed_ops
        assert {"emit_running", "emit_commit"} <= set(knowledge["operator_ids"])
        assert len(knowledge["provenance"]["source_passage_ids"]) == 1
        assert knowledge["provenance"]["interpretation_status"] == "analyst_development_pending_independent_review"
        assert knowledge["preconditions"] and knowledge["negative_conditions"]
        mapping = coverage[row["document_id"]]["module_field_refs"]
        assert set(mapping) == set(row["development_module_mapping"])
        for module, references in mapping.items():
            allowed_kinds = set().union(*map(set, MODULE_BUCKETS[module].values()))
            for reference in references:
                kind, field = reference.split(".", 1)
                assert kind in allowed_kinds and field in FIELDS[kind]
        assert coverage[row["document_id"]]["runtime_status"] == "pending_review_no_formal_release"
    weak = next(row for row in added if row["document_id"].endswith("weak-agreement"))
    noninjective = next(row for row in added if row["document_id"].endswith("noninjective-agreement"))
    injective = next(row for row in added if row["document_id"].endswith("injective-agreement"))
    assert "same term" not in weak["semantic_intent"].lower()
    assert "same term" in noninjective["semantic_intent"].lower()
    assert "unique" in injective["semantic_intent"].lower()


def test_candidate_42_queries_and_claims_are_review_material_only():
    catalog = load(CATALOG)
    ledger = load(LEDGER)
    query_file = load(OUT / "evaluation/development-88-queries.json")
    dossier = load(OUT / "evaluation/development-88-query-evidence-dossier.json")
    reviews = load(ROOT / "knowledge_base/rag_cards/development/candidate-42-claim-review-template.json")
    passage_ids = {passage["passage_id"] for source in ledger["sources"] for passage in source["passages"]}
    new_ids = {row["document_id"] for row in catalog["documents"][38:]}
    assert len(query_file["queries"]) == dossier["query_count"] == 88
    assert len({row["query_id"] for row in query_file["queries"]}) == 88
    for row in query_file["queries"][-16:]:
        assert row["expected_evidence_document_ids"] and set(row["expected_evidence_document_ids"]) <= new_ids
        assert row["source_passage_id"] in passage_ids
        assert row["answer_in_corpus"] is None
        assert row["label_status"] == "machine_proposed_pending_independent_review"
    assert reviews["status"] == "pending_independent_review"
    assert reviews["catalog_sha256"] == canonical_sha256(catalog)
    assert len(reviews["claim_reviews"]) == 42
    assert all(claim["decision"] == "unassessed"
               for review in reviews["claim_reviews"] for claim in review["claims"])
