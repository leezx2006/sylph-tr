"""Freeze source-family query holdouts without promoting machine labels to gold."""

from __future__ import annotations

from collections import Counter
import hashlib
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256


SCHEMA = "sylph-tr.rag-frozen-family-query-splits/1.0"
SPLITS = frozenset({"development", "confirmation", "ood"})
MODULES = frozenset({"participants", "cryptography", "initial_trust",
                     "interaction", "state_and_threat", "goals"})


def build_frozen_family_split_spec(packet: Mapping[str, Any],
                                   ledger: Mapping[str, Any],
                                   plan: Mapping[str, Any],
                                   prior_comparison: Mapping[str, Any]) -> dict[str, Any]:
    """Group previously scored queries by family without claiming a clean holdout."""
    if (packet.get("schema_version") != "sylph-tr.rag-independent-review-packet/1.0"
            or packet.get("authority") != "review_material_only_not_gold_or_release"
            or packet.get("status") != "pending_independent_review"
            or not isinstance(packet.get("queries"), list)
            or len(packet["queries"]) < 120):
        raise ValueError("frozen split requires a pending review packet with at least 120 queries")
    if (ledger.get("schema_version") != "sylph-tr.rag-source-ledger/1.0"
            or packet.get("source_ledger_sha256") != canonical_sha256(ledger)):
        raise ValueError("frozen split source ledger differs from review packet")
    mapping = plan.get("family_to_split")
    if (plan.get("schema_version") != "sylph-tr.rag-family-split-plan/1.0"
            or plan.get("status") != "prelabel_policy"
            or not isinstance(plan.get("rationale"), str)
            or not plan["rationale"].strip()
            or not isinstance(mapping, dict)
            or not mapping
            or any(not isinstance(family, str) or not family
                   or split not in SPLITS for family, split in mapping.items())
            or set(mapping.values()) != SPLITS):
        raise ValueError("family split plan must fix all three nonempty holdouts")

    by_passage: dict[str, dict[str, str]] = {}
    for source in ledger.get("sources", []):
        family = source.get("protocol_family")
        source_id = source.get("source_id")
        if not isinstance(family, str) or not family or not isinstance(source_id, str):
            raise ValueError("source ledger has no family identity")
        for passage in source.get("passages", []):
            identifier = passage.get("passage_id")
            if not isinstance(identifier, str) or not identifier or identifier in by_passage:
                raise ValueError("source ledger passage identity is invalid or repeated")
            by_passage[identifier] = {"source_family": family, "source_id": source_id,
                                      "text_sha256": passage["text_sha256"]}
    packet_passages = packet.get("passages")
    if not isinstance(packet_passages, list) or len(packet_passages) != len(by_passage):
        raise ValueError("review packet passages differ from source ledger")
    seen_packet_passages: set[str] = set()
    for row in packet_passages:
        identifier = row.get("passage_id")
        expected = by_passage.get(identifier)
        if (identifier in seen_packet_passages or expected is None
                or row.get("source_id") != expected["source_id"]
                or row.get("text_sha256") != expected["text_sha256"]
                or hashlib.sha256(row.get("text", "").encode("utf-8")).hexdigest()
                   != expected["text_sha256"]):
            raise ValueError("review packet passage differs from source ledger")
        seen_packet_passages.add(identifier)

    rows = []
    seen_queries: set[str] = set()
    used_families: set[str] = set()
    for query in packet["queries"]:
        identifier = query.get("query_id")
        passage = by_passage.get(query.get("source_passage_id"))
        if passage is None:
            raise ValueError("query source passage is not in the pinned ledger")
        family = passage["source_family"]
        if (not isinstance(identifier, str) or not identifier
                or identifier in seen_queries or query.get("module") not in MODULES
                or not isinstance(query.get("text"), str) or not query["text"].strip()
                or query.get("query_sha256") != canonical_sha256(query["text"])
                or query.get("label_status") != "machine_proposed_pending_independent_review"
                or query.get("review_template", {}).get("answer_in_corpus") is not None):
            raise ValueError("query identity or pending label differs from review packet")
        seen_queries.add(identifier)
        used_families.add(family)
        rows.append({"query_id": identifier, "query_sha256": query["query_sha256"],
                     "module": query["module"],
                     "source_passage_id": query["source_passage_id"],
                     "source_id": passage["source_id"], "source_family": family,
                     "split": mapping.get(family)})
    if set(mapping) != used_families or any(row["split"] not in SPLITS for row in rows):
        raise ValueError("family split plan omits or adds a query source family")
    counts = Counter(row["split"] for row in rows)
    if any(not counts[split] for split in SPLITS):
        raise ValueError("family split plan produced an empty holdout")
    card_ids = [row["document_id"] for row in packet.get("cards", [])]
    if not card_ids or len(card_ids) != len(set(card_ids)):
        raise ValueError("review packet card identities are missing or repeated")
    prior_rows = prior_comparison.get("queries")
    if (prior_comparison.get("schema_version") !=
            "sylph-tr.rag-development-retrieval-comparison/1.0"
            or prior_comparison.get("label_status") != "machine_proposed_unverified"
            or prior_comparison.get("answer_quality_evaluated") is not False
            or prior_comparison.get("query_count") != len(rows)
            or prior_comparison.get("allowed_document_ids") != sorted(card_ids)
            or not isinstance(prior_rows, list)
            or len(prior_rows) != len(rows)):
        raise ValueError("prior comparison exposure must cover the identical query and card set")
    prior_by_id = {row.get("query_id"): row for row in prior_rows
                   if isinstance(row, Mapping)}
    if (len(prior_by_id) != len(rows)
            or set(prior_by_id) != seen_queries
            or any(prior_by_id[row["query_id"]].get("query_sha256") !=
                   row["query_sha256"] for row in rows)):
        raise ValueError("prior comparison query identity differs from review packet")
    return {"schema_version": SCHEMA, "status": "frozen_without_gold",
            "label_authority": "none_machine_proposals_excluded",
            "evaluation_scope": "retrospective_grouping_not_formal_confirmation",
            "prior_exposure": {
                "all_queries_previously_scored": True,
                "comparison_sha256": canonical_sha256(prior_comparison),
                "query_count": len(rows),
                "label_status": prior_comparison["label_status"],
            },
            "packet_sha256": canonical_sha256(packet),
            "source_ledger_sha256": canonical_sha256(ledger),
            "split_plan_sha256": canonical_sha256(plan),
            "catalog_sha256": packet["catalog_sha256"],
            "allowed_document_ids": sorted(card_ids),
            "family_to_split": dict(sorted(mapping.items())),
            "query_count": len(rows),
            "split_counts": {split: counts[split] for split in
                             ("development", "confirmation", "ood")},
            "queries": rows}
