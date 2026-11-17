"""Exact dense and lexical+dense fusion over one host-allowed card subset."""

from __future__ import annotations

from copy import deepcopy
import math
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import weighted_reciprocal_rank_fusion
from sylph_tr.rag.ranking import validate_query_allowed_sets


CARD_RANKING_SCHEMA = "sylph-tr.public-subset-ranking/3.0"
# Normalized float32 dot products can exceed unit magnitude by a few ulps.
# This tolerance only validates the score domain; the configured floor is exact.
_COSINE_ROUNDOFF = 1e-6


def _validate_dense_bounds(candidate_limit, min_score) -> None:
    if (type(candidate_limit) is not int or not 1 <= candidate_limit <= 64
            or type(min_score) not in {int, float} or not math.isfinite(min_score)
            or not -1 <= min_score <= 1):
        raise ValueError("card dense candidate limit or cosine threshold is invalid")


def _parameters(mode, candidate_limit, min_score) -> dict[str, Any]:
    channels = ["dense"] if mode == "dense" else ["lexical", "dense"]
    return {"algorithm": "dense_rrf/1.0" if mode == "dense" else "bm25_dense_rrf/1.0",
            "weights": {name: 1.0 for name in channels}, "rrf_k": 60,
            "candidate_limit": candidate_limit, "min_dense_score": min_score,
            "statistics_scope": "host_allowed_subset_only", "tie_break": "stable_identifier"}


def _validate_dense_hits(hits, *, allowed, candidate_limit, min_score) -> None:
    if not isinstance(hits, list) or len(hits) > min(candidate_limit, len(allowed)):
        raise ValueError("card dense hit list exceeds the candidate limit")
    identities = set()
    for hit in hits:
        if not isinstance(hit, Mapping):
            raise ValueError("card dense hit must contain an identity and cosine score")
        identity, score = hit.get("document_id"), hit.get("score")
        if not isinstance(identity, str) or identity not in allowed or identity in identities:
            raise ValueError("card dense hit is duplicate or disallowed")
        if (type(score) not in {int, float} or not math.isfinite(score)
                or score < min_score or not -1 - _COSINE_ROUNDOFF <= score <= 1 + _COSINE_ROUNDOFF):
            raise ValueError("card dense hit cosine score is invalid or below the configured threshold")
        identities.add(identity)
    if hits != sorted(hits, key=lambda row: (-row["score"], row["document_id"])):
        raise ValueError("card dense hit order differs from exact cosine ranking")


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
            or any(not isinstance(text, str) for text in query_texts.values())):
        raise ValueError("card dense ranking query, candidate limit or threshold is invalid")
    _validate_dense_bounds(candidate_limit, min_score)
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
                             min_score=min_score) if channel_allowed and query.strip() else []
        _validate_dense_hits(hits, allowed=channel_allowed,
                             candidate_limit=candidate_limit, min_score=min_score)
        dense_queries[channel] = {"query_sha256": canonical_sha256(query), "hits": hits}
        if not query.strip():
            dense_queries[channel]["encoding_skip_reason"] = "empty_public_projection"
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
        parameters=_parameters(mode, candidate_limit, min_score),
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
    parameters = ranking.get("parameters")
    if not isinstance(parameters, Mapping):
        raise ValueError("card dense ranking parameters are missing")
    candidate_limit, min_score = parameters.get("candidate_limit"), parameters.get("min_dense_score")
    _validate_dense_bounds(candidate_limit, min_score)
    if parameters != _parameters(ranking["mode"], candidate_limit, min_score):
        raise ValueError("card dense ranking parameters differ from the supported fusion contract")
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
        if "encoding_skip_reason" in row and (
                row["encoding_skip_reason"] != "empty_public_projection" or hits):
            raise ValueError("card dense skipped query cannot contain hits or another reason")
        if not isinstance(row.get("query_sha256"), str):
            raise ValueError("card dense query evidence hash is missing")
        _validate_dense_hits(hits, allowed=channel_allowed,
                             candidate_limit=candidate_limit, min_score=min_score)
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
