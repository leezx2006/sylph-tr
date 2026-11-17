"""The next development wave must remain source-bound and non-admitted."""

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
CATALOG = ROOT / "knowledge_base/rag_cards/development/candidate-48.json"
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger_candidate-48.json"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_six_distinct_protocol_tasks_have_pinned_sources_and_real_host_vocabulary():
    previous = load(ROOT / "knowledge_base/rag_cards/development/candidate-42-order-audited.json")
    catalog, ledger = load(CATALOG), load(LEDGER)
    matrix = load(OUT / "coverage-matrix-detailed-candidate-48.json")
    assert catalog["documents"][:42] == previous["documents"]
    assert len(catalog["documents"]) == 48
    assert catalog["source_ledger_sha256"] == canonical_sha256(ledger)
    assert verify_source_ledger(LEDGER, root=ROOT)["ok"]
    assert validate_card_source_bindings(catalog["documents"], ledger)["ok"]
    assert catalog["runtime_admission_granted"] is False
    added = catalog["documents"][42:]
    assert {row["document_id"] for row in added} == {
        "knowledge-jws-protected-signing-input",
        "knowledge-jws-algorithm-acceptance",
        "knowledge-dpop-explicit-proof-type",
        "knowledge-dpop-issued-nonce-match",
        "knowledge-hotp-bounded-lookahead-resync",
        "knowledge-totp-recorded-clock-drift",
    }
    assert len({row["semantic_intent"] for row in added}) == 6
    allowed = {row["operator_id"] for row in signature_atomic_operator_catalog(
        version=SIGNATURE_TYPED_CONTRACT_VERSION)["operators"]}
    coverage = {row["document_id"]: row for row in matrix["rows"]}
    assert len(coverage) == 48
    for row in added:
        knowledge = row["knowledge"]
        assert knowledge["operator_ids"] and set(knowledge["operator_ids"]) <= allowed
        assert knowledge["preconditions"] and knowledge["negative_conditions"]
        assert knowledge["abstractions"]
        assert knowledge["provenance"]["source_passage_ids"]
        assert knowledge["provenance"]["interpretation_status"] == "analyst_development_pending_independent_review"
        assert knowledge["proof_scope"] == "none"
        fields = coverage[row["document_id"]]["module_field_refs"]
        assert set(fields) == set(row["development_module_mapping"])
        for module, refs in fields.items():
            kinds = set().union(*(set(bucket) for bucket in MODULE_BUCKETS[module].values()))
            for ref in refs:
                kind, field = ref.split(".", 1)
                assert kind in kinds and field in FIELDS[kind]
        assert coverage[row["document_id"]]["runtime_status"] == "pending_review_no_formal_release"
    by_id = {row["document_id"]: row for row in added}
    assert "construct_transcript" in by_id["knowledge-jws-protected-signing-input"]["knowledge"]["operator_ids"]
    assert "check_equality" in by_id["knowledge-dpop-issued-nonce-match"]["knowledge"]["operator_ids"]
    assert "consume_state" in by_id["knowledge-hotp-bounded-lookahead-resync"]["knowledge"]["operator_ids"]
    assert "create_state" in by_id["knowledge-totp-recorded-clock-drift"]["knowledge"]["operator_ids"]


def test_queries_and_claims_are_explicitly_pending_not_gold():
    catalog, ledger = load(CATALOG), load(LEDGER)
    query_file = load(OUT / "evaluation/development-112-queries.json")
    dossier = load(OUT / "evaluation/development-112-query-evidence-dossier.json")
    reviews = load(ROOT / "knowledge_base/rag_cards/development/candidate-48-claim-review-template.json")
    proposals = load(OUT / "review-machine-proposals-candidate-48.json")
    added_ids = {row["document_id"] for row in catalog["documents"][42:]}
    passages = {p["passage_id"] for source in ledger["sources"] for p in source["passages"]}
    assert len(query_file["queries"]) == dossier["query_count"] == 112
    assert len({row["query_id"] for row in query_file["queries"]}) == 112
    for row in query_file["queries"][-24:]:
        assert set(row["expected_evidence_document_ids"]) <= added_ids
        assert row["source_passage_id"] in passages
        assert row["answer_in_corpus"] is None
        assert row["label_status"] == "machine_proposed_pending_independent_review"
    assert reviews["status"] == "pending_independent_review"
    assert reviews["catalog_sha256"] == proposals["catalog_sha256"] == canonical_sha256(catalog)
    assert len(reviews["claim_reviews"]) == 48
    assert all(claim["decision"] == "unassessed"
               for review in reviews["claim_reviews"] for claim in review["claims"])
    assert all(row["review_decision"] == "unassessed" for row in proposals["proposals"])
