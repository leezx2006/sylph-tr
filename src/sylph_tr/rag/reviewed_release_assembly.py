"""Assemble a release candidate from externally completed card decisions.

This checks completeness, hashes, sources, and existing release contracts. It
cannot authenticate a reviewer, judge source fidelity, or approve activation.
The host must still pin the resulting release through its acceptance process.
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.independent_review_packet import SCHEMA as PACKET_SCHEMA, _source_passages
from sylph_tr.rag.knowledge_claim_review import claim_review_template, validate_claim_review
from sylph_tr.rag.knowledge_release import (
    RELEASE_SCHEMA_V2, validate_reviewed_public_release,
)
from sylph_tr.rag.source_ledger import validate_card_source_bindings


DECISIONS_SCHEMA = "sylph-tr.rag-card-review-decisions/1.0"
POLICY_SCHEMA = "sylph-tr.benchmark-rag-policy/1.0"
_ACCEPTED_FIELDS = {"document_id", "disposition", "author_id", "reviewer_id",
                    "source_fidelity", "modeling_applicability", "review_notes",
                    "claim_review"}
_EXCLUDED_FIELDS = _ACCEPTED_FIELDS


def _nonblank(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def card_review_decisions_template(packet: Mapping[str, Any]) -> dict[str, Any]:
    """Produce blank rows only; every row must be decided externally."""
    if (not isinstance(packet, Mapping)
            or packet.get("schema_version") != PACKET_SCHEMA
            or packet.get("status") != "pending_independent_review"
            or not isinstance(packet.get("cards"), list)):
        raise ValueError("decision template requires the pending review packet")
    rows = []
    for card in packet["cards"]:
        if (not isinstance(card, Mapping)
                or not _nonblank(card.get("document_id"))
                or not isinstance(card.get("claim_review_template"), Mapping)):
            raise ValueError("decision template packet card is invalid")
        rows.append({"document_id": card["document_id"],
                     "disposition": "unassessed", "author_id": "",
                     "reviewer_id": "", "source_fidelity": "unassessed",
                     "modeling_applicability": "unassessed", "review_notes": "",
                     "claim_review": deepcopy(card["claim_review_template"])})
    return {"schema_version": DECISIONS_SCHEMA,
            "review_packet_sha256": canonical_sha256(packet), "cards": rows}


def _validate_packet(packet: Mapping[str, Any], catalog: Mapping[str, Any],
                     source_ledger: Mapping[str, Any], repository_root: Path) -> list[dict]:
    if (packet.get("schema_version") != PACKET_SCHEMA
            or packet.get("authority") != "review_material_only_not_gold_or_release"
            or packet.get("status") != "pending_independent_review"):
        raise ValueError("review packet is not the pending independent-review material")
    if (catalog.get("schema_version") != "sylph-tr.rag-development-catalog/1.0"
            or catalog.get("status") != "analyst_development_pending_independent_review"
            or catalog.get("runtime_admission_granted") is not False
            or source_ledger.get("schema_version") != "sylph-tr.rag-source-ledger/1.0"
            or packet.get("catalog_sha256") != canonical_sha256(catalog)
            or packet.get("source_ledger_sha256") != canonical_sha256(source_ledger)
            or catalog.get("source_ledger_sha256") != canonical_sha256(source_ledger)):
        raise ValueError("review packet differs from current catalog or source ledger")
    documents = catalog.get("documents")
    if (not isinstance(documents, list) or not documents
            or len({card.get("document_id") for card in documents
                    if isinstance(card, Mapping)}) != len(documents)
            or not validate_card_source_bindings(documents, dict(source_ledger))["ok"]):
        raise ValueError("review packet catalog has invalid source bindings")
    passages = _source_passages(source_ledger, Path(repository_root).resolve())
    if packet.get("passages") != passages:
        raise ValueError("review packet passages differ from fixed source files")
    rows = packet.get("cards")
    if not isinstance(rows, list) or len(rows) != len(documents):
        raise ValueError("review packet card set differs from current catalog")
    total_claims = 0
    for packet_row, card in zip(rows, documents):
        if not isinstance(packet_row, Mapping) or packet_row.get("card") != card:
            raise ValueError("review packet card differs from current catalog")
        template = claim_review_template(card)
        claims = packet_row.get("claims")
        if (packet_row.get("document_id") != card["document_id"]
                or packet_row.get("review_status") != "pending_independent_review"
                or packet_row.get("reviewable_content_sha256") !=
                   template["reviewable_content_sha256"]
                or packet_row.get("claim_review_template") != template
                or packet_row.get("source_passage_ids") !=
                   card["knowledge"]["provenance"]["source_passage_ids"]
                or not isinstance(claims, list)
                or len(claims) != len(template["claims"])
                or any(not isinstance(item, Mapping) for item in claims)
                or [(item.get("claim_id"), item.get("field_path"), item.get("text"))
                    for item in claims] !=
                   [(item["claim_id"], item["field_path"], item["text"])
                    for item in template["claims"]]):
            raise ValueError("review packet claim template differs from current card")
        total_claims += len(template["claims"])
    counts = packet.get("counts")
    if (not isinstance(counts, Mapping)
            or counts.get("sources") != len(source_ledger["sources"])
            or counts.get("passages") != len(passages)
            or counts.get("cards") != len(rows)
            or counts.get("claims") != total_claims
            or not isinstance(packet.get("queries"), list)
            or counts.get("queries") != len(packet["queries"])):
        raise ValueError("review packet counts differ from bound material")
    return documents


def assemble_reviewed_release_candidate(*, packet: Mapping[str, Any],
                                        catalog: Mapping[str, Any],
                                        source_ledger: Mapping[str, Any],
                                        decisions: Mapping[str, Any],
                                        host_policy: Mapping[str, Any],
                                        repository_root: Path,
                                        release_id: str) -> dict[str, Any]:
    """Return a structurally valid v2 release; identity remains external."""
    if not all(isinstance(value, Mapping) for value in
               (packet, catalog, source_ledger, decisions, host_policy)):
        raise ValueError("review packet, catalog, source, decisions and policy must be objects")
    if not _nonblank(release_id):
        raise ValueError("reviewed release candidate ID is required")
    documents = _validate_packet(packet, catalog, source_ledger, repository_root)
    if (decisions.get("schema_version") != DECISIONS_SCHEMA
            or decisions.get("review_packet_sha256") != canonical_sha256(packet)
            or not isinstance(decisions.get("cards"), list)):
        raise ValueError("card decisions differ from pinned review packet")
    decision_rows = decisions["cards"]
    if ([row.get("document_id") if isinstance(row, Mapping) else None
         for row in decision_rows] != [card["document_id"] for card in documents]):
        raise ValueError("card decision card set differs from review packet")
    if (host_policy.get("schema_version") != POLICY_SCHEMA
            or not _nonblank(host_policy.get("policy_version"))
            or not isinstance(host_policy.get("tasks"), Mapping)
            or not host_policy["tasks"]
            or not isinstance(host_policy["tasks"].get("ordinary"), Mapping)
            or host_policy["tasks"]["ordinary"].get("usage") != "ordinary"
            or not isinstance(host_policy.get("family_aliases"), Mapping)
            or host_policy.get("documents") != []):
        raise ValueError("host task policy needs ordinary six-module use and no documents")

    selected, reviews, claim_reviews = [], [], []
    for card, decision in zip(documents, decision_rows):
        if decision.get("disposition") == "excluded":
            if (set(decision) != _EXCLUDED_FIELDS
                    or not _nonblank(decision.get("reviewer_id"))
                    or not _nonblank(decision.get("review_notes"))
                    or (decision.get("author_id") not in ("", None)
                        and (not _nonblank(decision["author_id"])
                             or decision["author_id"] == decision["reviewer_id"]))
                    or decision.get("source_fidelity") not in
                       {"unassessed", "accepted", "rejected", "not_applicable"}
                    or decision.get("modeling_applicability") not in
                       {"unassessed", "accepted", "rejected", "not_applicable"}
                    or decision.get("claim_review") is not None):
                raise ValueError("excluded card needs an explicit reviewer and reason")
            continue
        if decision.get("disposition") != "accepted" or set(decision) != _ACCEPTED_FIELDS:
            raise ValueError("card decision is neither complete acceptance nor exclusion")
        if (any(not _nonblank(decision.get(key)) for key in
                ("author_id", "reviewer_id", "review_notes"))
                or decision["author_id"] == decision["reviewer_id"]):
            raise ValueError("accepted card author and reviewer must be distinct")
        if (decision["source_fidelity"] != "accepted"
                or decision["modeling_applicability"] != "accepted"):
            raise ValueError("accepted card source and modeling review are incomplete")
        reviewed_card = deepcopy(card)
        reviewed_card["knowledge"]["provenance"]["interpretation_status"] = (
            "independently_reviewed")
        review = deepcopy(decision["claim_review"])
        validate_claim_review(reviewed_card, review,
                              expected_reviewer_id=decision["reviewer_id"])
        selected.append(reviewed_card)
        reviews.append({"document_id": card["document_id"],
                        "content_sha256": canonical_sha256(reviewed_card),
                        "source_ids": deepcopy(card["source_ids"]),
                        "author_id": decision["author_id"],
                        "reviewer_id": decision["reviewer_id"],
                        "source_fidelity": "accepted",
                        "modeling_applicability": "accepted",
                        "review_notes": decision["review_notes"]})
        claim_reviews.append(review)
    if not selected:
        raise ValueError("reviewed release candidate needs a nonempty accepted card set")

    manifest = deepcopy(dict(host_policy))
    manifest["documents"] = [
        {"document_id": card["document_id"], "kind": "protocol_unit",
         "family_ids": [card["family_id"]],
         "source_ids": deepcopy(card["source_ids"]),
         "content_sha256": canonical_sha256(card),
         "derived_from": deepcopy(card.get("derived_from", []))}
        for card in selected]
    body = {"schema_version": RELEASE_SCHEMA_V2, "release_id": release_id,
            "status": "active", "documents": selected,
            "reviews": reviews, "claim_reviews": claim_reviews,
            "manifest": manifest}
    release = {**body, "release_sha256": canonical_sha256(body)}
    validate_reviewed_public_release(
        release, expected_release_sha256=release["release_sha256"])
    return release


__all__ = ["DECISIONS_SCHEMA", "card_review_decisions_template",
           "assemble_reviewed_release_candidate"]
