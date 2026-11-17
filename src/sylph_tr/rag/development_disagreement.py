"""Explain paired development retrieval disagreements without promoting proposals to gold."""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256


CHANNELS = ("bm25", "dense", "bm25_dense_rrf")
ALL_CHANNELS = ("no_rag", *CHANNELS)
MODULES = frozenset({"participants", "cryptography", "initial_trust",
                     "interaction", "state_and_threat", "goals"})


def _rows(payload: Mapping[str, Any], name: str) -> dict[str, Mapping[str, Any]]:
    rows = payload.get("queries")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{name} queries must be a nonempty list")
    by_id: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError(f"{name} query row must be an object")
        identifier = row.get("query_id")
        if not isinstance(identifier, str) or not identifier or identifier in by_id:
            raise ValueError(f"{name} query ID is blank or repeated")
        by_id[identifier] = row
    return by_id


def _aggregate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    answerable = [row for row in rows if row["proposed_answer_in_corpus"]]
    no_answer = [row for row in rows if not row["proposed_answer_in_corpus"]]
    return {channel: {
        "answerable_denominator": len(answerable),
        "top1_evidence_hits": sum(row["top1"][channel] for row in answerable),
        "topk_evidence_hits": sum(row["topk"][channel] for row in answerable),
        "proposed_no_answer_denominator": len(no_answer),
        "proposed_no_answer_recommendations": sum(bool(row["rankings"][channel])
                                                   for row in no_answer),
    } for channel in CHANNELS}


def analyze_development_disagreement(spec: Mapping[str, Any],
                                     query_file: Mapping[str, Any],
                                     comparison: Mapping[str, Any]) -> dict[str, Any]:
    """Recompute proposed evidence hits from pinned rankings for review triage."""
    if (spec.get("schema_version") != "sylph-tr.rag-development-comparison-spec/1.0"
            or spec.get("label_status") != "machine_proposed_unverified"
            or spec.get("channels") != list(ALL_CHANNELS)):
        raise ValueError("development comparison spec identity is invalid")
    if (query_file.get("schema_version") != "sylph-tr.rag-development-queries/1.0"
            or canonical_sha256(query_file) != spec.get("query_file_sha256")):
        raise ValueError("development query file digest differs from pinned spec")
    if (comparison.get("schema_version") !=
            "sylph-tr.rag-development-retrieval-comparison/1.0"
            or comparison.get("label_status") != "machine_proposed_unverified"
            or comparison.get("answer_quality_evaluated") is not False
            or comparison.get("run_spec_sha256") != canonical_sha256(spec)
            or comparison.get("index_manifest_sha256") != spec.get("index_manifest_sha256")
            or comparison.get("encoder_fingerprint_sha256") !=
               spec.get("encoder_fingerprint_sha256")):
        raise ValueError("development comparison differs from pinned spec")
    allowed_list = spec.get("allowed_document_ids")
    top_k = spec.get("top_k")
    if (not isinstance(allowed_list, list) or not allowed_list
            or allowed_list != sorted(set(allowed_list))
            or any(not isinstance(item, str) or not item for item in allowed_list)
            or comparison.get("allowed_document_ids") != allowed_list
            or type(top_k) is not int or not 1 <= top_k <= 100):
        raise ValueError("development comparison allowed set or top_k is invalid")
    allowed = set(allowed_list)
    queries = _rows(query_file, "query file")
    compared = _rows(comparison, "comparison")
    if (set(queries) != set(compared)
            or spec.get("query_count") != len(queries)
            or comparison.get("query_count") != len(queries)):
        raise ValueError("development query identities or count differ from comparison")

    analysis_rows: list[dict[str, Any]] = []
    triage: list[dict[str, Any]] = []
    paired: dict[str, list[str]] = {
        "bm25_only_top1_query_ids": [], "dense_only_top1_query_ids": [],
        "bm25_only_topk_query_ids": [], "dense_only_topk_query_ids": [],
        "rrf_loses_bm25_top1_query_ids": [], "rrf_loses_bm25_topk_query_ids": [],
    }
    for identifier, query in queries.items():
        result = compared[identifier]
        text = query.get("text")
        expected = query.get("expected_evidence_document_ids")
        proposed_answer = bool(expected)
        if (not isinstance(text, str) or not text.strip()
                or query.get("module") not in MODULES
                or query.get("label_status") !=
                   "machine_proposed_pending_independent_review"
                or query.get("answer_in_corpus") is not None
                or not isinstance(expected, list)
                or any(not isinstance(item, str) or not item for item in expected)
                or len(expected) != len(set(expected))
                or not set(expected) <= allowed
                or query.get("proposed_answer_in_corpus", proposed_answer) is not proposed_answer
                or result.get("query_sha256") != canonical_sha256(text)
                or result.get("module") != query["module"]
                or result.get("source_passage_id") != query.get("source_passage_id")
                or result.get("proposed_answer_in_corpus") is not proposed_answer
                or result.get("proposed_expected_evidence_document_ids") != expected):
            raise ValueError(f"development query or proposed label differs: {identifier}")
        rankings = result.get("rankings")
        if not isinstance(rankings, Mapping) or set(rankings) != set(ALL_CHANNELS):
            raise ValueError(f"development rankings are incomplete: {identifier}")
        for channel, ids in rankings.items():
            if (not isinstance(ids, list) or len(ids) > top_k
                    or len(ids) != len(set(ids))
                    or any(not isinstance(item, str) or not item for item in ids)):
                raise ValueError(f"development ranking IDs are invalid: {identifier}/{channel}")
            if not set(ids) <= allowed:
                raise ValueError(f"development ranking contains an ID outside allowed set: {identifier}/{channel}")
        if rankings["no_rag"]:
            raise ValueError("no_rag channel must not contain retrieved documents")
        top1 = {channel: bool(proposed_answer and rankings[channel]
                              and rankings[channel][0] in expected)
                for channel in CHANNELS}
        topk = {channel: bool(proposed_answer and set(rankings[channel]) & set(expected))
                for channel in CHANNELS}
        row = {"query_id": identifier, "module": query["module"],
               "proposed_answer_in_corpus": proposed_answer,
               "rankings": {channel: list(rankings[channel]) for channel in CHANNELS},
               "top1": top1, "topk": topk}
        analysis_rows.append(row)
        if proposed_answer:
            if top1["bm25"] and not top1["dense"]:
                paired["bm25_only_top1_query_ids"].append(identifier)
            if top1["dense"] and not top1["bm25"]:
                paired["dense_only_top1_query_ids"].append(identifier)
            if topk["bm25"] and not topk["dense"]:
                paired["bm25_only_topk_query_ids"].append(identifier)
            if topk["dense"] and not topk["bm25"]:
                paired["dense_only_topk_query_ids"].append(identifier)
            if top1["bm25"] and not top1["bm25_dense_rrf"]:
                paired["rrf_loses_bm25_top1_query_ids"].append(identifier)
            if topk["bm25"] and not topk["bm25_dense_rrf"]:
                paired["rrf_loses_bm25_topk_query_ids"].append(identifier)
        if (not proposed_answer or len(set(top1.values())) > 1
                or len(set(topk.values())) > 1):
            triage.append({"query_id": identifier, "query_text": text,
                           "query_sha256": result["query_sha256"],
                           "module": query["module"],
                           "source_passage_id": query.get("source_passage_id"),
                           "proposed_answer_in_corpus": proposed_answer,
                           "proposed_expected_evidence_document_ids": list(expected),
                           "rankings": row["rankings"], "top1": top1, "topk": topk})
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in analysis_rows:
        grouped[row["module"]].append(row)
    return {
        "schema_version": "sylph-tr.rag-development-disagreement/1.0",
        "status": "development_observation_not_gold",
        "label_authority": "machine_proposed_unverified",
        "formal_algorithm_selection": None,
        "input_sha256": {"spec": canonical_sha256(spec),
                         "queries": canonical_sha256(query_file),
                         "comparison": canonical_sha256(comparison)},
        "index_manifest_sha256": spec["index_manifest_sha256"],
        "encoder_fingerprint_sha256": spec["encoder_fingerprint_sha256"],
        "query_count": len(analysis_rows),
        "answerable_query_count": sum(row["proposed_answer_in_corpus"]
                                      for row in analysis_rows),
        "proposed_no_answer_query_count": sum(not row["proposed_answer_in_corpus"]
                                             for row in analysis_rows),
        "overall": _aggregate(analysis_rows),
        "by_module": {module: {"query_count": len(rows), "channels": _aggregate(rows)}
                      for module, rows in sorted(grouped.items())},
        "paired": paired,
        "no_answer_recommended_query_ids": [row["query_id"] for row in analysis_rows
                                             if not row["proposed_answer_in_corpus"]
                                             and any(row["rankings"][channel]
                                                     for channel in CHANNELS)],
        "triage": triage,
    }
