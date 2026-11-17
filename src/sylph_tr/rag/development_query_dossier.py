"""Source-bound review packet for unlabelled development retrieval queries."""

from __future__ import annotations

from collections import Counter
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256


MODULES = frozenset({"participants", "cryptography", "initial_trust", "interaction",
                     "state_and_threat", "goals"})
SCHEMA = "sylph-tr.rag-development-query-dossier/1.0"


def build_development_query_dossier(queries: Mapping[str, Any],
                                    catalog: Mapping[str, Any],
                                    ledger: Mapping[str, Any]) -> dict[str, Any]:
    """Trace machine proposals to pinned passages and pending cards without creating gold."""
    if (queries.get("schema_version") != "sylph-tr.rag-development-queries/1.0"
            or catalog.get("schema_version") != "sylph-tr.rag-development-catalog/1.0"
            or ledger.get("schema_version") != "sylph-tr.rag-source-ledger/1.0"
            or catalog.get("source_ledger_sha256") != canonical_sha256(ledger)):
        raise ValueError("development dossier requires matching query, card and source artifacts")
    source_by_passage = {}
    for source in ledger.get("sources", []):
        for passage in source.get("passages", []):
            identifier = passage.get("passage_id")
            if not isinstance(identifier, str) or not identifier or identifier in source_by_passage:
                raise ValueError("source passage identity is invalid or duplicated")
            source_by_passage[identifier] = (source, passage)
    cards = {}
    for card in catalog.get("documents", []):
        identifier = card.get("document_id")
        if not isinstance(identifier, str) or not identifier or identifier in cards:
            raise ValueError("development card identity is invalid or duplicated")
        cards[identifier] = card
    if not cards or not source_by_passage:
        raise ValueError("development dossier needs cards and pinned source passages")

    seen_queries = set()
    rows = []
    for query in queries.get("queries", []):
        identifier = query.get("query_id")
        text = query.get("text")
        passage_id = query.get("source_passage_id")
        evidence_ids = query.get("expected_evidence_document_ids")
        if (not isinstance(identifier, str) or not identifier or identifier in seen_queries
                or not isinstance(text, str) or not text.strip()
                or query.get("module") not in MODULES
                or query.get("split") != "development"
                or query.get("label_status") != "machine_proposed_pending_independent_review"
                or query.get("answer_in_corpus") is not None
                or passage_id not in source_by_passage
                or not isinstance(evidence_ids, list)
                or len(set(evidence_ids)) != len(evidence_ids)
                or any(document_id not in cards for document_id in evidence_ids)):
            raise ValueError("development query identity, source or pending label is invalid")
        seen_queries.add(identifier)
        proposed_no_answer = not evidence_ids
        if proposed_no_answer:
            if (query.get("proposed_answer_in_corpus") is not False
                    or not isinstance(query.get("proposed_reason"), str)
                    or not query["proposed_reason"].strip()):
                raise ValueError("proposed no-answer query needs an explicit rationale")
        elif query.get("proposed_answer_in_corpus") is False:
            raise ValueError("answerable query contradicts no-answer proposal")

        source, passage = source_by_passage[passage_id]
        evidence = []
        for document_id in evidence_ids:
            card = cards[document_id]
            bound = card.get("knowledge", {}).get("provenance", {}).get("source_passage_ids", [])
            evidence.append({"document_id": document_id,
                             "semantic_intent": card.get("semantic_intent"),
                             "source_passage_ids": bound,
                             "binds_query_passage": passage_id in bound,
                             "candidate_modules": card.get("development_module_mapping", [])})
        if evidence and not any(item["binds_query_passage"] for item in evidence):
            raise ValueError("proposed evidence is unrelated to the query source passage")
        rows.append({
            "query_id": identifier, "module": query["module"], "text": text,
            "query_sha256": canonical_sha256(text),
            "proposed_answer_in_corpus": not proposed_no_answer,
            "source": {"source_id": source["source_id"], "url": source["url"],
                       "revision": source["revision"], "raw_sha256": source["raw_sha256"],
                       "extracted_sha256": source["extracted_sha256"],
                       "passage_id": passage_id, "locator": passage["locator"],
                       "passage_sha256": passage["text_sha256"]},
            "expected_evidence": evidence,
            "proposed_reason": query.get("proposed_reason") if proposed_no_answer else None,
            "review_questions": ["Does the cited passage support the proposed evidence?",
                                 "Does the advice apply to the current module and task?",
                                 "Is the corpus-answerability proposal correct?"],
            "label_status": "machine_proposed_pending_independent_review",
        })
    if not rows:
        raise ValueError("development dossier requires queries")
    modules = Counter(row["module"] for row in rows)
    return {"schema_version": SCHEMA,
            "authority": "machine_review_packet_not_gold_or_runtime_release",
            "query_file_sha256": canonical_sha256(queries),
            "catalog_sha256": canonical_sha256(catalog),
            "source_ledger_sha256": canonical_sha256(ledger),
            "query_count": len(rows),
            "proposed_answerable_count": sum(row["proposed_answer_in_corpus"] for row in rows),
            "proposed_no_answer_count": sum(not row["proposed_answer_in_corpus"] for row in rows),
            "modules": dict(sorted(modules.items())), "queries": rows}
