"""Analyst source suggestions cover every current claim without signing review."""
import importlib.util
import json
from pathlib import Path
from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/build_rfc_rag_claim_evidence_dossier.py"
PACKET = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-claim-review-packet-v1.json"
CATALOG = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json"
DOSSIER = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-claim-evidence-dossier-v1.json"


def test_dossier_binds_every_pending_claim_without_review_decisions():
    spec = importlib.util.spec_from_file_location("rfc_claim_evidence_dossier", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    packet = json.loads(PACKET.read_text(encoding="utf8"))
    catalog = json.loads(CATALOG.read_text(encoding="utf8"))
    dossier = module.build_dossier(ROOT)
    assert dossier == json.loads(DOSSIER.read_text(encoding="utf8"))
    assert dossier["status"] == "analyst_suggestions_pending_independent_review"
    assert dossier["review_packet_sha256"] == packet["packet_sha256"]
    assert dossier["catalog_snapshot_sha256"] == catalog["snapshot_sha256"]
    assert dossier["dossier_sha256"] == canonical_sha256({
        key: value for key, value in dossier.items() if key != "dossier_sha256"})
    expected = {(review["document_id"], claim["claim_id"])
                for review in packet["claim_reviews"] for claim in review["claims"]}
    actual = {(entry["document_id"], entry["claim_id"])
              for entry in dossier["entries"]}
    assert len(dossier["entries"]) == len(expected) == len(actual) == 34
    assert actual == expected
    assert all(entry["review_status"] == "unassessed" and "decision" not in entry
               and "reviewer_id" not in entry for entry in dossier["entries"])
    sources = {card["document_id"]: set(card["source_ids"])
               for card in catalog["documents"]}
    assert all(set(entry["support_source_ids"]) <= sources[entry["document_id"]]
               for entry in dossier["entries"])
    assert all(entry["support_source_ids"] for entry in dossier["entries"]
               if entry["suggested_evidence_type"] == "source_direct")
    mixed = {(entry["document_id"], entry["field_path"]) for entry in dossier["entries"]
             if entry["review_action"] == "split_mixed_claim"}
    assert ("knowledge-tamarin-state-resources", "/semantic_intent") in mixed
    assert ("knowledge-hotp-attempt-window", "/knowledge/reference_fragment") in mixed


@pytest.mark.parametrize("mutation", ["catalog_rewrite", "packet_rewrite"])
def test_dossier_rejects_rehashed_rewrites_of_frozen_inputs(tmp_path, mutation):
    spec = importlib.util.spec_from_file_location("rfc_claim_evidence_dossier", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    packet = deepcopy(json.loads(PACKET.read_text(encoding="utf8")))
    catalog = deepcopy(json.loads(CATALOG.read_text(encoding="utf8")))
    if mutation == "catalog_rewrite":
        catalog["documents"][0]["semantic_intent"] += " changed"
        catalog["snapshot_sha256"] = canonical_sha256({
            key: value for key, value in catalog.items() if key != "snapshot_sha256"})
        packet["catalog_snapshot_sha256"] = catalog["snapshot_sha256"]
    else:
        packet["claim_reviews"][0]["claims"][0]["text"] += " changed"
    packet["packet_sha256"] = canonical_sha256({
        key: value for key, value in packet.items() if key != "packet_sha256"})
    base = tmp_path / "artifacts/layer1-handoff-20260923"
    base.mkdir(parents=True)
    (base / CATALOG.name).write_text(json.dumps(catalog), encoding="utf8")
    (base / PACKET.name).write_text(json.dumps(packet), encoding="utf8")
    with pytest.raises(ValueError, match="catalog|packet|claim|frozen"):
        module.build_dossier(tmp_path)
