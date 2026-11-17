from __future__ import annotations

import pytest

from sylph_tr.rag.card_encoding_view import project_card_encoding_views


def _tokens(text: str) -> int:
    return len(text.split())


def _card() -> dict:
    return {
        "document_id": "card-1", "family_id": "example-family",
        "source_ids": ["https://example.org/primary"],
        "semantic_intent": "Verify signed request",
        "knowledge": {
            "preconditions": ["Trusted public key is available"],
            "negative_conditions": ["Do not infer signer identity from a supplied key"],
            "abstractions": ["Byte encoding is outside the symbolic model"],
            "inputs": ["request", "signature"],
            "outputs": ["checked request"],
            "state_effects": [],
            "reference_fragment": "Primary source discusses key origin and verification.",
            "usage_notes": "Keep conditions visible.",
            "provenance": {"source_url": "https://example.org/primary", "audit_hash": "secret-metadata"},
        },
        "private_gold": "must never enter encoder",
    }


def test_card_encoding_excludes_metadata_and_keeps_conditions() -> None:
    views = project_card_encoding_views(_card(), token_count=_tokens, max_tokens=100)
    assert len(views) == 1
    text = views[0]["text"]
    assert "Verify signed request" in text
    assert "Do not infer signer identity" in text
    assert "Trusted public key is available" in text
    assert "secret-metadata" not in text
    assert "private_gold" not in text
    assert "https://example.org" not in text
    assert views[0]["token_count"] <= 100


def test_long_card_splits_by_semantic_field_with_conditions_on_every_view() -> None:
    card = _card()
    card["knowledge"]["reference_fragment"] = "detail " * 15
    card["knowledge"]["usage_notes"] = "usage " * 15
    views = project_card_encoding_views(card, token_count=_tokens, max_tokens=48)
    assert len(views) > 1
    assert all("Do not infer signer identity" in view["text"] for view in views)
    assert all("Trusted public key is available" in view["text"] for view in views)
    assert all(view["token_count"] <= 48 for view in views)
    assert any("detail" in view["text"] for view in views)
    assert any("usage" in view["text"] for view in views)


def test_oversized_condition_fails_without_truncating() -> None:
    card = _card()
    card["knowledge"]["negative_conditions"] = ["critical " * 100]
    with pytest.raises(ValueError, match="conditions exceed"):
        project_card_encoding_views(card, token_count=_tokens, max_tokens=40)


def test_many_conditions_split_without_dropping_any_condition() -> None:
    card = _card()
    card["knowledge"]["preconditions"] = [
        "First role has an authenticated key", "Second role has a bound transcript",
        "Third role has a current session",
    ]
    card["knowledge"]["negative_conditions"] = [
        "Do not infer a signer from key presentation", "Do not omit the failure branch",
    ]
    views = project_card_encoding_views(card, token_count=_tokens, max_tokens=30)
    assert len(views) > 1
    combined = "\n".join(view["text"] for view in views)
    for item in card["knowledge"]["preconditions"] + card["knowledge"]["negative_conditions"]:
        assert item in combined
    assert all("Verify signed request" in view["text"] for view in views)
    assert all(view["token_count"] <= 30 for view in views)
