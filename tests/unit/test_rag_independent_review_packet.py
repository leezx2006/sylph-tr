"""A reviewer packet must bind every proposed claim and query to fixed sources."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.independent_review_packet import (
    build_review_packet, render_card_review_markdown, render_query_review_markdown,
)


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "output" / "rag-build-implementation-20260928"
CATALOG = ROOT / "knowledge_base/rag_cards/development/candidate-53.json"
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger_candidate-53.json"
PROPOSALS = OUT / "review-machine-proposals-candidate-53.json"
QUERIES = OUT / "evaluation/development-132-queries.json"
DOSSIER = OUT / "evaluation/development-132-query-evidence-dossier.json"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _build(**changes):
    material = {
        "catalog": _load(CATALOG), "ledger": _load(LEDGER),
        "claim_proposals": _load(PROPOSALS), "queries": _load(QUERIES),
        "query_dossier": _load(DOSSIER),
    }
    material.update(changes)
    return build_review_packet(repository_root=ROOT, **material)


def test_full_review_packet_preserves_unreviewed_status_and_exact_source_spans():
    packet = _build()
    assert packet["authority"] == "review_material_only_not_gold_or_release"
    assert packet["counts"] == {"sources": 10, "passages": 45, "cards": 53,
                                "claims": 591, "queries": 132}
    assert packet["catalog_sha256"] == canonical_sha256(_load(CATALOG))
    passages = {row["passage_id"]: row for row in packet["passages"]}
    assert len(passages) == 45
    for row in passages.values():
        assert hashlib.sha256(row["text"].encode("utf-8")).hexdigest() == row["text_sha256"]
    cards = {row["document_id"]: row for row in packet["cards"]}
    first = cards["knowledge-jws-key-trust"]
    assert first["source_passage_ids"] == ["rfc7515-section-6-key-identification",
                                             "rfc7515-section-10-3-key-origin"]
    assert first["claims"][0]["machine_assessment"] == "supported"
    assert all(row["review_template"]["decision"] == "unassessed"
               for card in packet["cards"] for row in card["claims"])
    assert all(row["review_template"]["answer_in_corpus"] is None
               for row in packet["queries"])
    assert all(row["label_status"] == "machine_proposed_pending_independent_review"
               for row in packet["queries"])


def test_packet_rejects_changed_claim_proposal_even_when_card_is_unchanged():
    proposals = deepcopy(_load(PROPOSALS))
    proposals["proposals"][0]["text"] = "different assertion"
    with pytest.raises(ValueError, match="claim proposal"):
        _build(claim_proposals=proposals)


def test_packet_rejects_machine_query_promoted_to_gold():
    queries = deepcopy(_load(QUERIES))
    queries["queries"][0]["answer_in_corpus"] = True
    with pytest.raises(ValueError, match="query dossier|pending"):
        _build(queries=queries)


def test_packet_rejects_stale_or_unverified_source_excerpt():
    ledger = deepcopy(_load(LEDGER))
    ledger["sources"][0]["passages"][0]["text_sha256"] = "0" * 64
    catalog = deepcopy(_load(CATALOG))
    catalog["source_ledger_sha256"] = canonical_sha256(ledger)
    with pytest.raises(ValueError, match="source passage"):
        _build(ledger=ledger, catalog=catalog)


def test_packet_rejects_runtime_admitted_development_catalog():
    catalog = deepcopy(_load(CATALOG))
    catalog["runtime_admission_granted"] = True
    with pytest.raises(ValueError, match="pending development catalog"):
        _build(catalog=catalog)


def test_review_pages_include_exact_excerpt_and_leave_human_decisions_blank():
    packet = _build()
    passages = {row["passage_id"]: row for row in packet["passages"]}
    card = next(row for row in packet["cards"]
                if row["document_id"] == "knowledge-jws-key-trust")
    page = render_card_review_markdown(card, passages)
    assert passages["rfc7515-section-10-3-key-origin"]["text"] in page
    assert "机器建议" in page and "待独立裁决" in page
    assert card["claims"][0]["claim_id"] in page
    queries = render_query_review_markdown(packet)
    assert "q001" in queries
    assert "独立判断：待填" in queries
    assert "机器建议不是 gold" in queries
