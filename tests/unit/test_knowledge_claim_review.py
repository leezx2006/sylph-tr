"""Claim-level source review is bound to card text, not just a release label."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_reviewed_public_release import candidate


ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v3.json"
PACKET = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-claim-review-packet-v1.json"
SCRIPT = ROOT / "tools/evaluation/build_rfc_rag_claim_review_packet.py"


def claim_api():
    from sylph_tr.rag import knowledge_claim_review
    return knowledge_claim_review


def release_v2():
    release = candidate()
    release["schema_version"] = "sylph-tr.reviewed-public-release/2.0"
    release["claim_reviews"] = []
    for card, card_review in zip(release["documents"], release["reviews"]):
        review = claim_api().claim_review_template(card)
        review["reviewer_id"] = card_review["reviewer_id"]
        for claim in review["claims"]:
            claim["decision"] = "accepted"
            if (card["document_id"] == "knowledge-tamarin-state-resources"
                    and claim["field_path"] == "/knowledge/usage_notes"):
                claim["evidence_type"] = "modeling_inference"
                claim["support_source_ids"] = []
            elif (card["document_id"] == "knowledge-jws-key-trust"
                    and claim["field_path"] == "/knowledge/inputs/2"):
                claim["evidence_type"] = "application_condition"
                claim["support_source_ids"] = []
            else:
                claim["evidence_type"] = "source_direct"
                claim["support_source_ids"] = [card["source_ids"][0]]
            claim["review_notes"] = "Synthetic source check for contract testing only."
        release["claim_reviews"].append(review)
    release["release_sha256"] = canonical_sha256({
        key: value for key, value in release.items() if key != "release_sha256"})
    return release


def test_review_packet_is_frozen_pending_and_covers_each_card_claim():
    spec = importlib.util.spec_from_file_location("rfc_claim_review_packet", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    catalog = json.loads(CATALOG.read_text(encoding="utf8"))
    packet = module.build_packet(ROOT)
    assert packet == json.loads(PACKET.read_text(encoding="utf8"))
    assert packet["catalog_snapshot_sha256"] == catalog["snapshot_sha256"]
    assert packet["status"] == "pending_independent_review"
    assert {r["document_id"] for r in packet["claim_reviews"]} == {
        d["document_id"] for d in catalog["documents"]}
    for card, review in zip(catalog["documents"], packet["claim_reviews"]):
        assert review == claim_api().claim_review_template(card)
        assert review["reviewer_id"] == ""
        assert review["claims"]
        assert all(row["decision"] == row["evidence_type"] == "unassessed"
                   and row["review_notes"] == "" for row in review["claims"])
        assert any(row["field_path"] == "/semantic_intent" for row in review["claims"])
        assert any(row["field_path"] == "/knowledge/reference_fragment"
                   for row in review["claims"])


def test_v2_release_accepts_complete_current_claim_reviews():
    from sylph_tr.rag.knowledge_release import validate_reviewed_public_release
    release = release_v2()
    loaded = validate_reviewed_public_release(
        release, expected_release_sha256=release["release_sha256"])
    assert loaded.review_count == len(release["documents"])
    assert loaded.documents == release["documents"]


@pytest.mark.parametrize("mutation", [
    "pending", "missing_claim", "stale_content", "stale_text", "bad_source",
    "missing_source", "blank_notes", "wrong_reviewer", "extra_claim",
])
def test_v2_release_rejects_incomplete_or_stale_claim_review(mutation):
    from sylph_tr.rag.knowledge_release import validate_reviewed_public_release
    release = release_v2()
    review = release["claim_reviews"][0]
    claim = review["claims"][0]
    if mutation == "pending":
        claim["decision"] = "unassessed"
    elif mutation == "missing_claim":
        review["claims"].pop()
    elif mutation == "stale_content":
        release["documents"][0]["semantic_intent"] += " changed"
        release["manifest"]["documents"][0]["content_sha256"] = canonical_sha256(
            release["documents"][0])
        release["reviews"][0]["content_sha256"] = canonical_sha256(
            release["documents"][0])
    elif mutation == "stale_text":
        claim["text"] += " changed"
    elif mutation == "bad_source":
        claim["support_source_ids"] = ["https://invalid.example/not-on-card"]
    elif mutation == "missing_source":
        claim["support_source_ids"] = []
    elif mutation == "blank_notes":
        claim["review_notes"] = ""
    elif mutation == "wrong_reviewer":
        review["reviewer_id"] = "third-reviewer"
    else:
        review["claims"].append(deepcopy(claim))
    release["release_sha256"] = canonical_sha256({
        key: value for key, value in release.items() if key != "release_sha256"})
    with pytest.raises(ValueError, match="claim|review"):
        validate_reviewed_public_release(
            release, expected_release_sha256=release["release_sha256"])


def test_reviewable_content_hash_survives_only_status_promotion():
    card = candidate()["documents"][0]
    before = claim_api().reviewable_content_sha256(card)
    card["knowledge"]["provenance"]["interpretation_status"] = (
        "analyst_development_pending_independent_review")
    assert claim_api().reviewable_content_sha256(card) == before
    card["source_ids"].append("https://www.rfc-editor.org/rfc/rfc7515.html#section-10.3")
    assert claim_api().reviewable_content_sha256(card) != before


@pytest.mark.parametrize("pending", [False, True])
def test_abc_entry_uses_v2_release_and_rejects_pending_before_output(tmp_path, pending):
    from unit.test_layer1_rag_comparison import inputs
    release = release_v2()
    if pending:
        release["claim_reviews"][0]["claims"][0]["decision"] = "unassessed"
        release["release_sha256"] = canonical_sha256({
            key: value for key, value in release.items() if key != "release_sha256"})
    path = tmp_path / "release.json"
    path.write_text(json.dumps(release, ensure_ascii=False), encoding="utf8")
    args = inputs()
    spec = {key: args[key] for key in (
        "case_id", "model_input", "model_config", "budget", "audit")}
    spec.update(public_release={"path": str(path),
                                "expected_release_sha256": release["release_sha256"]},
                task_id="totp-development")
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec, ensure_ascii=False), encoding="utf8")
    output = tmp_path / "run"
    result = subprocess.run([
        sys.executable, str(ROOT / "tools/evaluation/prepare_layer1_rag_comparison.py"),
        "--spec", str(spec_path), "--output", str(output),
    ], capture_output=True, text=True)
    if pending:
        assert result.returncode != 0
        assert "claim_reviews" in result.stderr
        assert not output.exists()
    else:
        assert result.returncode == 0, result.stderr
        binding = json.loads((output / "release-binding.json").read_text(encoding="utf8"))
        assert binding["release_sha256"] == release["release_sha256"]
