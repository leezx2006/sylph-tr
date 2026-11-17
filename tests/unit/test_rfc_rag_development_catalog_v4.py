"""The five mixed knowledge-card fields are separated without publication."""
import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"
OLD = BASE / "rfc-rag-development-catalog-v3.json"
NEW = BASE / "rfc-rag-development-catalog-v4.json"
PACKET = BASE / "rfc-rag-claim-review-packet-v2.json"
DOSSIER = BASE / "rfc-rag-claim-evidence-dossier-v2.json"
PREVIEW = BASE / "rfc-rag-abc-preview-v15.json"
PROJECTED_PREVIEW = BASE / "rfc-rag-abc-preview-v16.json"


def load_script(name):
    path = ROOT / "tools/evaluation" / name
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v4_catalog_separates_direct_source_and_modeling_advice():
    old_bytes = OLD.read_bytes()
    old = json.loads(old_bytes)
    current = load_script("prepare_rfc_rag_development_catalog_v4.py").build_snapshot(ROOT)
    assert current == json.loads(NEW.read_text(encoding="utf8"))
    assert OLD.read_bytes() == old_bytes
    assert current["schema_version"] == "sylph-tr.rfc-rag-development-snapshot/4.0"
    assert current["previous_snapshot_sha256"] == old["snapshot_sha256"]
    assert current["snapshot_sha256"] == canonical_sha256({
        key: value for key, value in current.items() if key != "snapshot_sha256"})
    assert current["reviewed_public_snapshot"] is False
    assert current["runtime_admission_granted"] is False
    cards = {row["document_id"]: row for row in current["documents"]}
    old_cards = {row["document_id"]: row for row in old["documents"]}
    assert all(cards[key]["source_ids"] == old_cards[key]["source_ids"] for key in cards)
    jws = cards["knowledge-jws-key-trust"]["knowledge"]
    assert "application must supply" not in jws["reference_fragment"].lower()
    assert "application" in jws["usage_notes"].lower()
    tamarin = cards["knowledge-tamarin-state-resources"]
    assert "ledger" not in tamarin["semantic_intent"].lower()
    assert "transition" not in tamarin["knowledge"]["reference_fragment"].lower()
    assert "ledger" in tamarin["knowledge"]["usage_notes"].lower()
    hotp = cards["knowledge-hotp-attempt-window"]["knowledge"]
    assert "must not be copied" not in hotp["reference_fragment"].lower()
    assert "inference" in hotp["usage_notes"].lower()


def test_v4_review_packet_and_dossier_are_pending_and_bound():
    catalog = json.loads(NEW.read_text(encoding="utf8"))
    previous_packet = json.loads((BASE / "rfc-rag-claim-review-packet-v1.json")
                                 .read_text(encoding="utf8"))
    previous_dossier = json.loads((BASE / "rfc-rag-claim-evidence-dossier-v1.json")
                                  .read_text(encoding="utf8"))
    packet = load_script("build_rfc_rag_claim_review_packet_v2.py").build_packet(ROOT)
    dossier = load_script("build_rfc_rag_claim_evidence_dossier_v2.py").build_dossier(ROOT)
    assert packet == json.loads(PACKET.read_text(encoding="utf8"))
    assert dossier == json.loads(DOSSIER.read_text(encoding="utf8"))
    assert packet["catalog_snapshot_sha256"] == catalog["snapshot_sha256"]
    assert dossier["catalog_snapshot_sha256"] == catalog["snapshot_sha256"]
    assert dossier["review_packet_sha256"] == packet["packet_sha256"]
    assert packet["previous_packet_sha256"] == previous_packet["packet_sha256"]
    assert dossier["previous_dossier_sha256"] == previous_dossier["dossier_sha256"]
    assert packet["status"] == "pending_independent_review"
    assert dossier["status"] == "analyst_suggestions_pending_independent_review"
    assert len(dossier["entries"]) == sum(len(row["claims"]) for row in packet["claim_reviews"]) == 34
    assert all(row["reviewer_id"] == "" for row in packet["claim_reviews"])
    assert all(claim["decision"] == "unassessed" for row in packet["claim_reviews"]
               for claim in row["claims"])
    assert not any(entry["review_action"] == "split_mixed_claim" for entry in dossier["entries"])
    assert all(entry["review_status"] == "unassessed" for entry in dossier["entries"])


def test_v15_offline_preview_binds_v4_without_generation():
    preview = load_script("run_rfc_rag_abc_preview.py").build_preview(
        ROOT, catalog_name=NEW.name, candidate_revision="v12",
        query_revision="1.7", query_analysis_revision="1.1")
    previous = json.loads((BASE / "rfc-rag-abc-preview-v14.json").read_text(encoding="utf8"))
    assert preview == json.loads(PREVIEW.read_text(encoding="utf8"))
    assert preview["schema_version"] == "sylph-tr.rfc-rag-abc-preview/15.0"
    assert preview["previous_preview_sha256"] == previous["preview_sha256"]
    assert preview["model_calls"] == preview["prover_calls"] == 0
    assert preview["normal_generation_eligible"] is False
    assert preview["runtime_admission_granted"] is False
    for identity, case in preview["cases"].items():
        for strategy, arm in case["arms"].items():
            assert arm["omitted_fact_ids"] == arm["omitted_relation_ids"] == []
            prior = previous["cases"][identity]["arms"][strategy]
            assert arm["query_preview"] == prior["query_preview"]
            assert arm["selected_document_ids"] == prior["selected_document_ids"]


def test_v16_offline_preview_changes_only_card_index_analysis():
    preview = load_script("run_rfc_rag_abc_preview.py").build_preview(
        ROOT, catalog_name=NEW.name, candidate_revision="v12",
        query_revision="1.7", query_analysis_revision="1.1",
        document_analysis_revision="1.1")
    previous = json.loads(PREVIEW.read_text(encoding="utf8"))
    assert preview == json.loads(PROJECTED_PREVIEW.read_text(encoding="utf8"))
    assert preview["schema_version"] == "sylph-tr.rfc-rag-abc-preview/16.0"
    assert preview["previous_preview_sha256"] == previous["preview_sha256"]
    assert preview["catalog_snapshot_sha256"] == previous["catalog_snapshot_sha256"]
    assert preview["document_analysis_revision"] == "1.1"
    assert preview["model_calls"] == preview["prover_calls"] == 0
    assert preview["normal_generation_eligible"] is False
    for identity, case in preview["cases"].items():
        for strategy, arm in case["arms"].items():
            prior = previous["cases"][identity]["arms"][strategy]
            assert arm["query_preview"] == prior["query_preview"]
            assert arm["omitted_fact_ids"] == arm["omitted_relation_ids"] == []
            assert arm["ranking"]["collections"]["units"]["schema_version"] == (
                "sylph-tr.public-subset-ranking/2.1")
