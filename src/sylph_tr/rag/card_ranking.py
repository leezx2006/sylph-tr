"""Exact dense and lexical+dense fusion over one host-allowed card subset."""

from __future__ import annotations

from copy import deepcopy
import math
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import weighted_reciprocal_rank_fusion
from sylph_tr.rag.ranking import validate_query_allowed_sets


CARD_RANKING_SCHEMA = "sylph-tr.public-subset-ranking/3.0"


def _fused(lexical: Mapping[str, Any], dense_queries: Mapping[str, Any],
           mode: str) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    channels = {name: [hit["document_id"] for hit in rows["hits"]]
                for name, rows in dense_queries.items()}
    dense = weighted_reciprocal_rank_fusion(channels,
        weights={name: 1.0 / len(channels) for name in channels}, rrf_k=60)
    dense_ids = [row["id"] for row in dense]
    if mode == "dense":
        rankings = {"dense": dense_ids}
    else:
        lexical_ids = [row["id"] for row in lexical["ranked_candidates"] if row["score"] > 0]
        rankings = {"lexical": lexical_ids, "dense": dense_ids}
    fused = weighted_reciprocal_rank_fusion(rankings,
        weights={name: 1.0 for name in rankings}, rrf_k=60)
    return fused, rankings


def rank_card_subset(*, lexical: Mapping[str, Any],
                     documents: Sequence[Mapping[str, Any]],
                     query_texts: Mapping[str, str], engine,
                     mode: str, candidate_limit: int, min_score: float,
                     index_manifest_sha256: str,
                     encoder_fingerprint_sha256: str,
                     query_allowed_document_ids=None) -> dict[str, Any]:
    if mode not in {"dense", "bm25_dense_rrf"}:
        raise ValueError("card dense ranking mode is unsupported")
    if (not isinstance(query_texts, Mapping) or not 1 <= len(query_texts) <= 6
            or any(not isinstance(text, str) or not text.strip() for text in query_texts.values())
            or type(candidate_limit) is not int or not 1 <= candidate_limit <= 64
            or type(min_score) not in {int, float} or not math.isfinite(min_score)):
        raise ValueError("card dense ranking query, candidate limit or threshold is invalid")
    if engine.index.manifest["binding"].get("namespace") != "formal":
        raise ValueError("card dense ranking requires a formal reviewed index")
    allowed = {row["document_id"] for row in documents}
    if len(allowed) != len(documents) or set(lexical["ordered_ids"]) != allowed:
        raise ValueError("card dense ranking candidate set differs from the lexical subset")
    query_allowed = (validate_query_allowed_sets(query_allowed_document_ids,
        queries=query_texts,document_ids=allowed) if query_allowed_document_ids is not None else None)
    if lexical.get("query_allowed_document_ids")!=query_allowed:
        raise ValueError("card dense query allowed sets differ from the lexical route")
    dense_queries = {}
    for channel, query in sorted(query_texts.items()):
        channel_allowed=set(query_allowed[channel]) if query_allowed is not None else allowed
        hits = engine.search(query, allowed_document_ids=channel_allowed,
                             limit=min(candidate_limit, len(channel_allowed)) if channel_allowed else 1,
                             min_score=min_score) if channel_allowed else []
        if (len({hit["document_id"] for hit in hits}) != len(hits)
                or any(hit["document_id"] not in channel_allowed for hit in hits)):
            raise ValueError("card dense index returned a duplicate or disallowed document")
        dense_queries[channel] = {"query_sha256": canonical_sha256(query), "hits": hits}
    fused, channels = _fused(lexical, dense_queries, mode)
    by_id = {row["id"]: row for row in fused}
    result = deepcopy(dict(lexical))
    candidates = []
    for original in lexical["ranked_candidates"]:
        row = deepcopy(original)
        row.update(by_id.get(row["id"], {"score": 0.0, "channels": {}}))
        candidates.append(row)
    candidates.sort(key=lambda row: (-row["score"], row["id"]))
    result.update(schema_version=CARD_RANKING_SCHEMA, mode=mode,
        ranked_candidates=candidates, ordered_ids=[row["id"] for row in candidates],
        channel_rankings=channels,
        parameters={"algorithm": "dense_rrf/1.0" if mode == "dense" else "bm25_dense_rrf/1.0",
                    "weights": {name: 1.0 for name in channels}, "rrf_k": 60,
                    "candidate_limit": candidate_limit, "min_dense_score": min_score,
                    "statistics_scope": "host_allowed_subset_only", "tie_break": "stable_identifier"},
        dense_evidence={"index_manifest_sha256": index_manifest_sha256,
                        "encoder_fingerprint_sha256": encoder_fingerprint_sha256,
                        "query_channels": dense_queries},
        lexical_ranking=deepcopy(dict(lexical)),
        lexical_ranking_sha256=canonical_sha256(lexical))
    if query_allowed is not None:
        result["dense_evidence"]["query_allowed_document_ids"]=deepcopy(query_allowed)
    return result


def validate_card_ranking(ranking: Mapping[str, Any], *, lexical: Mapping[str, Any],
                          allowed_document_ids: set[str],query_allowed_document_ids=None) -> bool:
    """Verify recorded dense IDs and fused scores without re-encoding the query."""
    if ranking.get("schema_version") != CARD_RANKING_SCHEMA or ranking.get("mode") not in {
            "dense", "bm25_dense_rrf"}:
        raise ValueError("card dense ranking schema is invalid")
    if ranking.get("lexical_ranking_sha256") != canonical_sha256(lexical):
        raise ValueError("card dense ranking lexical audit differs")
    if set(lexical["ordered_ids"]) != allowed_document_ids:
        raise ValueError("card dense ranking allowed set differs")
    evidence = ranking.get("dense_evidence", {})
    queries = evidence.get("query_channels")
    if not isinstance(queries, dict) or not 1 <= len(queries) <= 6:
        raise ValueError("card dense query evidence is missing")
    query_allowed = (validate_query_allowed_sets(query_allowed_document_ids,
        queries=queries,document_ids=allowed_document_ids) if query_allowed_document_ids is not None else None)
    if (evidence.get("query_allowed_document_ids")!=query_allowed
            or lexical.get("query_allowed_document_ids")!=query_allowed):
        raise ValueError("card dense recorded query allowed sets differ from host route")
    for channel,row in queries.items():
        channel_allowed=set(query_allowed[channel]) if query_allowed is not None else allowed_document_ids
        hits = row.get("hits")
        if (not isinstance(row.get("query_sha256"), str) or not isinstance(hits, list)
                or len({hit["document_id"] for hit in hits}) != len(hits)
                or any(hit["document_id"] not in channel_allowed for hit in hits)):
            raise ValueError("card dense ranking contains a disallowed or duplicate hit")
    fused, channels = _fused(lexical, queries, ranking["mode"])
    by_id = {row["id"]: row for row in fused}
    expected = []
    for original in lexical["ranked_candidates"]:
        row = deepcopy(original)
        row.update(by_id.get(row["id"], {"score": 0.0, "channels": {}}))
        expected.append(row)
    expected.sort(key=lambda row: (-row["score"], row["id"]))
    if (ranking.get("channel_rankings") != channels
            or ranking.get("ranked_candidates") != expected
            or ranking.get("ordered_ids") != [row["id"] for row in expected]):
        raise ValueError("card dense fused ranking differs from recorded inputs")
    return True
