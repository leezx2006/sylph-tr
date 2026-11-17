"""Mechanical claim inventory and review binding for public RAG cards.

An accepted record reports a review decision; this module cannot authenticate a
reviewer or establish that the interpretation is semantically correct.
"""
from __future__ import annotations

from copy import deepcopy
import json
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256


_CLAIM_FIELDS = (
    "semantic_intent",
    "knowledge.inputs",
    "knowledge.outputs",
    "knowledge.preconditions",
    "knowledge.state_effects",
    "knowledge.negative_conditions",
    "knowledge.abstractions",
    "knowledge.reference_fragment",
    "knowledge.usage_notes",
    "knowledge.assumptions",
    "knowledge.ir_operations",
    "knowledge.requirements",
    "knowledge.unresolved_conditions",
    "knowledge.source_condition_checks",
)
_REVIEW_FIELDS = {"document_id", "reviewable_content_sha256", "reviewer_id", "claims"}
_CLAIM_REVIEW_FIELDS = {"claim_id", "field_path", "text", "decision",
                        "evidence_type", "support_source_ids", "review_notes"}
_EVIDENCE_TYPES = {"source_direct", "modeling_inference", "application_condition"}


def reviewable_content_sha256(card: Mapping[str, Any]) -> str:
    """Bind all card content except the pending-to-reviewed provenance marker."""
    normalized = deepcopy(dict(card))
    normalized["knowledge"]["provenance"].pop("interpretation_status")
    return canonical_sha256(normalized)


def _pointer_part(value: str | int) -> str:
    return str(value).replace("~", "~0").replace("/", "~1")


def _text_leaves(value: Any, path: str):
    if isinstance(value, str):
        if value.strip():
            yield path, value
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _text_leaves(item, f"{path}/{index}")
    elif isinstance(value, dict):
        for key in sorted(value):
            yield from _text_leaves(value[key], f"{path}/{_pointer_part(key)}")
    elif value is None or isinstance(value, (bool, int, float)):
        yield path, json.dumps(value, ensure_ascii=False, allow_nan=False)


def card_claims(card: Mapping[str, Any]) -> list[dict[str, str]]:
    """Enumerate the substantive prose fields in stable card order."""
    result = []
    for dotted in _CLAIM_FIELDS:
        value: Any = card
        for part in dotted.split("."):
            if not isinstance(value, Mapping) or part not in value:
                value = None
                break
            value = value[part]
        if value is None:
            continue
        path = "/" + "/".join(_pointer_part(part) for part in dotted.split("."))
        for field_path, content in _text_leaves(value, path):
            result.append({"claim_id": canonical_sha256({
                "field_path": field_path, "text": content}),
                "field_path": field_path, "text": content})
    return result


def claim_review_template(card: Mapping[str, Any]) -> dict[str, Any]:
    """Create a blank review sheet; it is never an accepted decision."""
    return {
        "document_id": card["document_id"],
        "reviewable_content_sha256": reviewable_content_sha256(card),
        "reviewer_id": "",
        "claims": [
            {**claim, "decision": "unassessed", "evidence_type": "unassessed",
             "support_source_ids": [], "review_notes": ""}
            for claim in card_claims(card)
        ],
    }


def validate_claim_review(card: Mapping[str, Any], review: Mapping[str, Any], *,
                          expected_reviewer_id: str) -> None:
    """Reject missing, stale, or undecided prose claims for release 2.0."""
    if not isinstance(review, Mapping) or set(review) != _REVIEW_FIELDS:
        raise ValueError("release.claim_reviews: exact claim review required")
    if (review["document_id"] != card["document_id"]
            or review["reviewable_content_sha256"] != reviewable_content_sha256(card)
            or review["reviewer_id"] != expected_reviewer_id):
        raise ValueError("release.claim_reviews: stale card or different reviewer")
    expected = card_claims(card)
    claims = review["claims"]
    if not expected or not isinstance(claims, list) or len(claims) != len(expected):
        raise ValueError("release.claim_reviews: every substantive claim needs a decision")
    sources = set(card["source_ids"])
    for actual, source in zip(claims, expected):
        if (not isinstance(actual, dict) or set(actual) != _CLAIM_REVIEW_FIELDS
                or any(actual[key] != source[key]
                       for key in ("claim_id", "field_path", "text"))):
            raise ValueError("release.claim_reviews: changed or omitted claim")
        support = actual["support_source_ids"]
        if (actual["decision"] != "accepted"
                or not isinstance(actual["evidence_type"], str)
                or actual["evidence_type"] not in _EVIDENCE_TYPES
                or not isinstance(support, list)
                or any(not isinstance(item, str) or item not in sources for item in support)
                or len(set(support)) != len(support)
                or (actual["evidence_type"] == "source_direct" and not support)
                or not isinstance(actual["review_notes"], str)
                or not actual["review_notes"].strip()):
            raise ValueError("release.claim_reviews: pending or unsupported claim decision")
