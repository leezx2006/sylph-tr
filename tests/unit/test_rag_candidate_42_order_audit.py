"""Keep Tamarin authentication prose distinct from its displayed lemma order."""

from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.source_ledger import validate_card_source_bindings, verify_source_ledger


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output" / "rag-build-implementation-20260928"
CATALOG = ROOT / "knowledge_base/rag_cards/development/candidate-42-order-audited.json"
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger_candidate-42.json"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_order_audit_preserves_source_and_revises_only_two_authentication_claims():
    previous, audited, ledger = load(ROOT / "knowledge_base/rag_cards/development/candidate-42.json"), load(CATALOG), load(LEDGER)
    assert verify_source_ledger(LEDGER, root=ROOT)["ok"]
    assert audited["source_ledger_sha256"] == canonical_sha256(ledger)
    assert validate_card_source_bindings(audited["documents"], ledger)["ok"]
    assert audited["runtime_admission_granted"] is False
    assert len(audited["documents"]) == len(previous["documents"]) == 42
    changed = {after["document_id"] for before, after in zip(previous["documents"], audited["documents"])
               if before != after}
    assert changed == {"knowledge-tamarin-weak-agreement", "knowledge-tamarin-noninjective-agreement"}
    by_id = {row["document_id"]: row for row in audited["documents"]}
    for identifier in changed:
        text = by_id[identifier]["semantic_intent"] + " " + " ".join(by_id[identifier]["knowledge"]["abstractions"])
        assert "j < i" in text
        assert "not" in text.lower() or "without" in text.lower()
    source = next(row for row in ledger["sources"] if row["source_id"] == "tamarin-manual-007")
    extracted = (ROOT / source["extracted_path"]).read_text(encoding="utf-8")
    passages = {row["passage_id"]: extracted[row["start"]:row["end"]] for row in source["passages"]}
    assert "j < i" not in passages["tamarin-manual-007-weak-agreement"]
    assert "j < i" not in passages["tamarin-manual-007-noninjective-agreement"]
    assert "j < i" in passages["tamarin-manual-007-injective-agreement"]


def test_order_audit_keeps_queries_and_claims_machine_proposed():
    catalog = load(CATALOG)
    queries = load(OUT / "evaluation/development-88-queries-order-audited.json")
    dossier = load(OUT / "evaluation/development-88-query-evidence-dossier-order-audited.json")
    matrix = load(OUT / "coverage-matrix-detailed-candidate-42-order-audited.json")
    review = load(ROOT / "knowledge_base/rag_cards/development/candidate-42-order-audited-claim-review-template.json")
    proposals = load(OUT / "review-machine-proposals-candidate-42-order-audited.json")
    assert len(queries["queries"]) == dossier["query_count"] == 88
    assert matrix["catalog_sha256"] == review["catalog_sha256"] == proposals["catalog_sha256"] == canonical_sha256(catalog)
    assert all(row["answer_in_corpus"] is None and row["label_status"] == "machine_proposed_pending_independent_review"
               for row in queries["queries"])
    assert all(claim["decision"] == "unassessed"
               for row in review["claim_reviews"] for claim in row["claims"])
    by_query = {row["query_id"]: row for row in queries["queries"]}
    assert "j < i" in by_query["q077"]["text"]
    assert "order" in by_query["q082"]["text"].lower()
