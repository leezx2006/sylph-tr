"""Human decisions must be complete and source-bound before release assembly."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_release import validate_reviewed_public_release


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output" / "rag-build-implementation-20260928"


def _assembly():
    from sylph_tr.rag.reviewed_release_assembly import assemble_reviewed_release_candidate

    return assemble_reviewed_release_candidate


def _inputs():
    packet = json.loads((OUT / "independent-review-packet-candidate-53-20260929"
                         / "review-packet.json").read_text(encoding="utf-8"))
    catalog = json.loads((ROOT / "knowledge_base/rag_cards/development/candidate-53.json")
                         .read_text(encoding="utf-8"))
    ledger = json.loads((ROOT / "knowledge_base/rag_sources/source_ledger_candidate-53.json")
                        .read_text(encoding="utf-8"))
    rows = []
    for index, card_row in enumerate(packet["cards"]):
        if index:
            rows.append({"document_id": card_row["document_id"],
                         "disposition": "excluded", "author_id": "synthetic-author",
                         "reviewer_id": "synthetic-reviewer",
                         "source_fidelity": "unassessed",
                         "modeling_applicability": "unassessed",
                         "review_notes": "Synthetic exclusion for contract testing only.",
                         "claim_review": None})
            continue
        claim_review = deepcopy(card_row["claim_review_template"])
        claim_review["reviewer_id"] = "synthetic-reviewer"
        for claim in claim_review["claims"]:
            claim.update(decision="accepted", evidence_type="source_direct",
                         support_source_ids=[card_row["card"]["source_ids"][0]],
                         review_notes="Synthetic source check for contract testing only.")
        rows.append({"document_id": card_row["document_id"],
                     "disposition": "accepted", "author_id": "synthetic-author",
                     "reviewer_id": "synthetic-reviewer", "source_fidelity": "accepted",
                     "modeling_applicability": "accepted",
                     "review_notes": "Synthetic card decision for contract testing only.",
                     "claim_review": claim_review})
    decisions = {"schema_version": "sylph-tr.rag-card-review-decisions/1.0",
                 "review_packet_sha256": canonical_sha256(packet),
                 "cards": rows}
    policy = {"schema_version": "sylph-tr.benchmark-rag-policy/1.0",
              "policy_version": "synthetic-contract-test",
              "family_aliases": {}, "documents": [],
              "tasks": {"ordinary": {"usage": "ordinary", "target_family_ids": [],
                                     "excluded_document_ids": [],
                                     "excluded_source_ids": [],
                                     "excluded_content_sha256": [],
                                     "host_target_skeleton_status": "absent"}}}
    return packet, catalog, ledger, decisions, policy


def test_assembly_accepts_only_a_complete_current_synthetic_review():
    packet, catalog, ledger, decisions, policy = _inputs()
    release = _assembly()(packet=packet, catalog=catalog, source_ledger=ledger,
                          decisions=decisions, host_policy=policy,
                          repository_root=ROOT, release_id="synthetic-contract")
    assert release["schema_version"] == "sylph-tr.reviewed-public-release/2.0"
    assert [row["document_id"] for row in release["documents"]] == [
        packet["cards"][0]["document_id"]]
    assert release["documents"][0]["knowledge"]["provenance"][
        "interpretation_status"] == "independently_reviewed"
    assert release["reviews"][0]["reviewer_id"] == "synthetic-reviewer"
    assert validate_reviewed_public_release(
        release, expected_release_sha256=release["release_sha256"]).review_count == 1
    assert catalog["documents"][0]["knowledge"]["provenance"][
        "interpretation_status"] == "analyst_development_pending_independent_review"


@pytest.mark.parametrize("mutation,match", [
    ("missing_card", "card set"),
    ("pending_claim", "claim"),
    ("wrong_packet", "packet"),
    ("changed_card", "packet|catalog"),
    ("changed_source", "source|passage"),
    ("self_review", "author|reviewer"),
    ("unreviewed_policy", "policy|document"),
    ("no_ordinary_policy", "ordinary|policy"),
    ("zero_accepted", "nonempty|accepted"),
])
def test_assembly_rejects_incomplete_or_changed_inputs(mutation, match):
    packet, catalog, ledger, decisions, policy = _inputs()
    if mutation == "missing_card":
        decisions["cards"].pop()
    elif mutation == "pending_claim":
        decisions["cards"][0]["claim_review"]["claims"][0]["decision"] = "unassessed"
    elif mutation == "wrong_packet":
        decisions["review_packet_sha256"] = "0" * 64
    elif mutation == "changed_card":
        catalog["documents"][0]["semantic_intent"] += " changed"
    elif mutation == "changed_source":
        ledger["sources"][0]["passages"][0]["text_sha256"] = "0" * 64
    elif mutation == "self_review":
        decisions["cards"][0]["author_id"] = "synthetic-reviewer"
    elif mutation == "unreviewed_policy":
        policy["documents"] = [{"document_id": "forged"}]
    elif mutation == "no_ordinary_policy":
        policy["tasks"] = {"benchmark-only": {"usage": "benchmark",
                                               "target_family_ids": ["generic-jws-key-trust"]}}
    else:
        decisions["cards"][0] = {
            "document_id": decisions["cards"][0]["document_id"],
            "disposition": "excluded", "author_id": "synthetic-author",
            "reviewer_id": "synthetic-reviewer",
            "source_fidelity": "unassessed",
            "modeling_applicability": "unassessed",
            "review_notes": "Synthetic exclusion for contract testing only.",
            "claim_review": None}
    with pytest.raises(ValueError, match=match):
        _assembly()(packet=packet, catalog=catalog, source_ledger=ledger,
                    decisions=decisions, host_policy=policy,
                    repository_root=ROOT, release_id="synthetic-contract")


def test_blank_decision_template_cannot_be_assembled_as_reviewed_release():
    packet, catalog, ledger, _decisions, policy = _inputs()
    from sylph_tr.rag.reviewed_release_assembly import card_review_decisions_template

    blank = card_review_decisions_template(packet)
    assert len(blank["cards"]) == 53
    assert all(row["disposition"] == "unassessed" and row["reviewer_id"] == ""
               and row["claim_review"]["reviewer_id"] == ""
               for row in blank["cards"])
    with pytest.raises(ValueError, match="decision"):
        _assembly()(packet=packet, catalog=catalog, source_ledger=ledger,
                    decisions=blank, host_policy=policy,
                    repository_root=ROOT, release_id="synthetic-contract")
