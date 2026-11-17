"""Real pending inputs and explicitly synthetic formal reviews for H1 tests."""
from copy import deepcopy
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_index_admission import load_card_snapshot

ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger_candidate-53.json"
CATALOG = ROOT / "knowledge_base/rag_cards/development/candidate-53.json"
DRAFT = ROOT / "knowledge_base/rag_hierarchy/development/candidate-53-hierarchy-20260930.json"


def development_inputs():
    draft = json.loads(DRAFT.read_text(encoding="utf-8"))
    snapshot = load_card_snapshot(namespace="development", catalog_path=CATALOG,
                                 source_ledger=LEDGER, repository_root=ROOT)
    entries = deepcopy(draft["entries"])
    for entry in entries:
        entry["classification_review"] = {"status": "pending_independent_review",
            "reviewer_id": None, "reviewed_entry_sha256": None, "notes": None}
    value = {"schema_version": "sylph-tr.knowledge-hierarchy/1.0",
        "taxonomy_revision": draft["taxonomy_revision"], "namespace": "development",
        "classification_status": "pending_independent_review",
        "catalog_sha256": draft["catalog_sha256"], "release_sha256": None,
        "source_ledger_sha256": draft["source_ledger_sha256"], "author_id": draft["machine_author"],
        "origin": {"schema_version": draft["schema_version"], "hierarchy_sha256": canonical_sha256(draft)},
        "source_nodes": deepcopy(draft["source_nodes"]), "entries": entries}
    return snapshot, value


def formal_inputs(tmp_path):
    """Exercise the real release-v2 loader; the review records are test fixtures."""
    from sylph_tr.rag.knowledge_claim_review import claim_review_template
    from unit.test_reviewed_public_release import candidate
    development, hierarchy = development_inputs()
    documents = deepcopy(development.documents[:2])
    for card in documents:
        card["knowledge"]["provenance"]["interpretation_status"] = "independently_reviewed"
    manifest = deepcopy(candidate()["manifest"])
    manifest["documents"] = [{"document_id": c["document_id"], "kind": "protocol_unit",
        "family_ids": [c["family_id"]], "source_ids": c["source_ids"],
        "content_sha256": canonical_sha256(c), "derived_from": []} for c in documents]
    reviews = [{"document_id": c["document_id"], "content_sha256": canonical_sha256(c),
        "source_ids": c["source_ids"], "author_id": "synthetic-content-author",
        "reviewer_id": "synthetic-content-reviewer", "source_fidelity": "accepted",
        "modeling_applicability": "accepted", "review_notes": "Synthetic H1 test only; no human review."}
        for c in documents]
    claim_reviews = []
    for card in documents:
        record = claim_review_template(card)
        record["reviewer_id"] = "synthetic-content-reviewer"
        for claim in record["claims"]:
            claim.update(decision="accepted", evidence_type="source_direct",
                support_source_ids=[card["source_ids"][0]],
                review_notes="Synthetic H1 test only; does not certify semantic truth.")
        claim_reviews.append(record)
    release = {"schema_version": "sylph-tr.reviewed-public-release/2.0",
        "release_id": "synthetic-h1-test", "status": "active", "documents": documents,
        "reviews": reviews, "claim_reviews": claim_reviews, "manifest": manifest}
    release["release_sha256"] = canonical_sha256(release)
    path = tmp_path / "synthetic-release.json"
    write(path, release)
    snapshot = load_card_snapshot(namespace="formal", release_path=path,
        expected_release_sha256=release["release_sha256"], source_ledger=LEDGER,
        expected_source_ledger_sha256=development.source_ledger_sha256, repository_root=ROOT)
    hierarchy.update(namespace="formal", classification_status="independently_reviewed",
        catalog_sha256=canonical_sha256(snapshot.catalog), release_sha256=release["release_sha256"],
        author_id="synthetic-classification-author")
    hierarchy["entries"] = hierarchy["entries"][:2]
    for entry, card in zip(hierarchy["entries"], documents):
        entry["content_sha256"] = canonical_sha256(card)
        entry["classification_authority"] = "independently_reviewed"
        entry["classification_review"] = {"status": "independently_reviewed",
            "reviewer_id": "synthetic-classification-reviewer",
            "reviewed_entry_sha256": canonical_sha256({k:v for k,v in entry.items() if k != "classification_review"}),
            "notes": "Synthetic H1 contract test only; no actual independent classification review."}
    return snapshot, hierarchy


def write(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, allow_nan=False), encoding="utf-8")
