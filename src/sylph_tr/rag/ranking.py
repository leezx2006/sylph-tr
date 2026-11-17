"""Deterministic ranking of an explicitly supplied in-memory public subset.

These primitives never open an index or expand the candidate set. Callers own
provenance filtering BEFORE ranking. Relevance scores carry no proof authority.
BM25 here uses this finite subset's statistics, not a hidden/full corpus.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
import math
import re
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from .crypto_lexical import (analyze, analyzer_identity, tokens,
                             project_public_card_text, PUBLIC_CARD_TEXT_PROJECTION_VERSION,
                             PUBLIC_CARD_TEXT_PROJECTION_VERSION_12)

RANKING_SCHEMA = "sylph-tr.public-subset-ranking/2.0"
PROJECTED_RANKING_SCHEMA = "sylph-tr.public-subset-ranking/2.1"
PROJECTED_RANKING_SCHEMA_12 = "sylph-tr.public-subset-ranking/2.2"
LEGACY_RANKING_SCHEMA = "sylph-tr.public-subset-ranking/1.0"
_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_-]{2,}|[\u4e00-\u9fff]{2,}")


def _legacy_tokens(value: Any) -> list[str]:
    """Frozen overlap behavior. Never reinterpret old packet scores/hashes."""
    material = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    return [token.lower() for token in _TOKEN.findall(material)]


def reciprocal_rank_contribution(*, rank: int, weight: float, rrf_k: int = 60) -> float:
    if type(rank) is not int or rank < 1 or type(rrf_k) is not int or rrf_k < 0:
        raise ValueError("RRF rank and offset must be valid integers")
    if type(weight) not in (int, float) or not math.isfinite(weight) or weight < 0:
        raise ValueError("RRF weight must be finite and non-negative")
    return weight / (rrf_k + rank)


def weighted_reciprocal_rank_fusion(
    rankings: Mapping[str, Sequence[str]], *, weights: Mapping[str, float], rrf_k: int = 60,
) -> list[dict[str, Any]]:
    """Fuse unique channel ranks; repeated hits cannot inflate their score."""
    if not isinstance(rankings, Mapping) or set(rankings) != set(weights):
        raise ValueError("RRF channel weights must exactly match the ranked channels")
    candidates: dict[str, dict[str, Any]] = {}
    for channel in sorted(rankings):
        reciprocal_rank_contribution(rank=1, weight=weights[channel], rrf_k=rrf_k)
        rows = rankings[channel]
        if not isinstance(channel, str) or not channel or not isinstance(rows, (list, tuple)):
            raise ValueError("RRF channels must be explicit ranked identifier sequences")
        unique: list[str] = []
        seen: set[str] = set()
        for identifier in rows:
            if not isinstance(identifier, str) or not identifier:
                raise ValueError("RRF candidate identifier must be a non-empty string")
            if identifier not in seen:
                seen.add(identifier)
                unique.append(identifier)
        for rank, identifier in enumerate(unique, 1):
            contribution = reciprocal_rank_contribution(rank=rank, weight=weights[channel], rrf_k=rrf_k)
            row = candidates.setdefault(identifier, {"id": identifier, "score": 0.0, "channels": {}})
            row["score"] += contribution
            row["channels"][channel] = {"rank": rank, "contribution": contribution}
    return sorted(candidates.values(), key=lambda row: (-row["score"], row["id"]))


def rank_documents(*, query: Any, documents: Sequence[Mapping[str, Any]], id_key: str,
                   mode: str = "bm25_rrf", document_analysis_revision: str = "1.0",
                   text_key: str | None = None) -> dict[str, Any]:
    """Return an auditable ranking without mutating/copying content into a prompt."""
    if mode not in {"overlap", "bm25_rrf"}:
        raise ValueError("unknown public subset ranking mode")
    if (document_analysis_revision not in {"1.0", "1.1", "1.2"}
            or document_analysis_revision in {"1.1", "1.2"} and mode != "bm25_rrf"):
        raise ValueError("unsupported document analysis revision")
    if not isinstance(documents, (list, tuple)):
        raise ValueError("ranking candidates must be an explicit document sequence")
    if text_key is not None and (not isinstance(text_key, str) or not text_key
                                 or document_analysis_revision != "1.0"):
        raise ValueError("explicit lexical text key requires the unprojected ranking revision")
    by_id: dict[str, dict[str, Any]] = {}
    for document in documents:
        identifier = document.get(id_key) if isinstance(document, Mapping) else None
        if not isinstance(identifier, str) or not identifier or identifier in by_id:
            raise ValueError("ranking candidate identity must be present and unique")
        by_id[identifier] = deepcopy(dict(document))
    ordered = sorted(by_id)
    if text_key is not None and any(not isinstance(by_id[identifier].get(text_key), str)
                                    for identifier in ordered):
        raise ValueError("explicit lexical text body is absent or non-text")
    analyze_input = (lambda value: {"terms": _legacy_tokens(value)}) if mode == "overlap" else analyze
    analyzed = {identifier: analyze_input(
        by_id[identifier][text_key] if text_key is not None else
        project_public_card_text(by_id[identifier], revision=document_analysis_revision)
        if document_analysis_revision in {"1.1", "1.2"} and by_id[identifier].get("knowledge") is not None
        else by_id[identifier]) for identifier in ordered}
    analyzed_query = analyze_input(query)
    terms = {identifier: Counter(analyzed[identifier]["terms"]) for identifier in ordered}
    query_terms = sorted(set(analyzed_query["terms"]))
    overlap = {identifier: sum(term in terms[identifier] for term in query_terms) for identifier in ordered}
    lengths = {identifier: sum(terms[identifier].values()) for identifier in ordered}
    average_length = sum(lengths.values()) / len(ordered) if ordered else 0.0
    bm25: dict[str, float] = {identifier: 0.0 for identifier in ordered}
    k1, b, rrf_k = 1.2, 0.75, 60
    for term in query_terms:
        frequency = sum(term in terms[identifier] for identifier in ordered)
        if not frequency:
            continue
        idf = math.log(1 + (len(ordered) - frequency + 0.5) / (frequency + 0.5))
        for identifier in ordered:
            count = terms[identifier][term]
            if count:
                normalization = k1 * (1 - b + b * lengths[identifier] / average_length)
                bm25[identifier] += idf * count * (k1 + 1) / (count + normalization)
    channels = {"overlap": sorted(ordered, key=lambda identifier: (-overlap[identifier], identifier)),
                "bm25": sorted(ordered, key=lambda identifier: (-bm25[identifier], identifier))}
    if mode == "bm25_rrf":
        scores = {"overlap": overlap, "bm25": bm25}
        weights = {"overlap": 1.0, "bm25": 2.0, "cjk_bigrams": 0.25, "identifiers": 0.1}
        for name in ("cjk_bigrams", "identifiers"):
            query_set = set(analyzed_query[name])
            scores[name] = {identifier: len(query_set & set(analyzed[identifier][name])) for identifier in ordered}
            channels[name] = sorted(ordered, key=lambda identifier: (-scores[name][identifier], identifier))
        fused = weighted_reciprocal_rank_fusion(
            {name: [identifier for identifier in values if scores[name][identifier] > 0]
             for name, values in channels.items()}, weights=weights, rrf_k=rrf_k)
        fused_by_id = {row["id"]: row for row in fused}
        ranked = [fused_by_id.get(identifier, {"id": identifier, "score": 0.0, "channels": {}}) for identifier in ordered]
        ranked.sort(key=lambda row: (-row["score"], row["id"]))
    else:
        weights = {"overlap": 1.0}
        ranked = [{"id": identifier, "score": float(overlap[identifier]),
                   "channels": {"overlap": {"rank": rank, "contribution": float(overlap[identifier])}}}
                  for rank, identifier in enumerate(channels["overlap"], 1)]
    for row in ranked:
        row["content_sha256"] = canonical_sha256(by_id[row["id"]])
        row["overlap_count"] = overlap[row["id"]]
        row["bm25_score"] = bm25[row["id"]]
        if mode == "bm25_rrf":
            row["analyzed_content_sha256"] = canonical_sha256(analyzed[row["id"]])
            row["fallback_counts"] = {name: scores[name][row["id"]] for name in ("cjk_bigrams", "identifiers")}
    return {"schema_version": (LEGACY_RANKING_SCHEMA if mode == "overlap" else
                                PROJECTED_RANKING_SCHEMA_12 if document_analysis_revision == "1.2" else
                                PROJECTED_RANKING_SCHEMA if document_analysis_revision == "1.1" else RANKING_SCHEMA),
            "mode": mode,
            **({"document_analysis_revision": document_analysis_revision,
                "document_projection_version": (PUBLIC_CARD_TEXT_PROJECTION_VERSION_12 if document_analysis_revision == "1.2"
                                                else PUBLIC_CARD_TEXT_PROJECTION_VERSION)}
               if document_analysis_revision in {"1.1", "1.2"} else {}),
            **({"analyzer": analyzer_identity(), "analyzed_query_sha256": canonical_sha256(analyzed_query)}
               if mode == "bm25_rrf" else {}),
            "query_sha256": canonical_sha256(query),
            **({"text_key": text_key} if text_key is not None else {}),
            "candidates_sha256": canonical_sha256([by_id[identifier] for identifier in ordered]),
            "candidate_count": len(ordered), "ordered_ids": [row["id"] for row in ranked],
            "ranked_candidates": ranked, "channel_rankings": channels,
            "parameters": {"bm25_k1": k1, "bm25_b": b, "rrf_k": rrf_k, "weights": weights,
                           "statistics_scope": "supplied_subset_only", "tie_break": "stable_identifier"},
            "proof_authority": "none"}


def validate_query_allowed_sets(mapping, *, queries, document_ids):
    if (not isinstance(mapping, Mapping) or set(mapping)!=set(queries)
            or any(not isinstance(ids,(list,tuple))
                or any(not isinstance(i,str) or i not in document_ids for i in ids)
                or len(ids)!=len(set(ids)) for ids in mapping.values())
            or {i for ids in mapping.values() for i in ids}!=set(document_ids)):
        raise ValueError("query allowed sets must exactly cover the unique supplied subset")
    return {key:sorted(ids) for key,ids in sorted(mapping.items())}


def rank_query_channels(*, queries, documents, id_key, mode="bm25_rrf",
                        document_analysis_revision="1.0", query_allowed_document_ids=None):
    """Fuse bounded query views after caller-owned corpus isolation.

    Each query receives equal total weight. Zero-match candidates never gain
    relevance merely by appearing in a ranked list. All limits apply after fusion.
    """
    if (not isinstance(queries, Mapping) or not 1 <= len(queries) <= 6
            or any(not isinstance(key, str) or not key for key in queries) or mode != "bm25_rrf"):
        raise ValueError("multi-query ranking requires 1..6 named public queries and bm25_rrf")
    allowed = (validate_query_allowed_sets(query_allowed_document_ids, queries=queries,
                  document_ids={d[id_key] for d in documents})
               if query_allowed_document_ids is not None else None)
    audits = {key: rank_documents(query=queries[key],
                                  documents=([d for d in documents if d[id_key] in allowed[key]]
                                             if allowed is not None else documents), id_key=id_key,
                                  mode=mode, document_analysis_revision=document_analysis_revision)
              for key in sorted(queries)}
    first = next(iter(audits.values()))
    channels = {key: [r["id"] for r in audit["ranked_candidates"] if r["score"] > 0] for key, audit in audits.items()}
    weights = {key: 1.0 / len(audits) for key in audits}
    fused = {r["id"]: r for r in weighted_reciprocal_rank_fusion(channels, weights=weights)}
    result = deepcopy(first)
    ranked = []
    representatives = {r["id"]:r for audit in reversed(list(audits.values())) for r in audit["ranked_candidates"]}
    for old in (representatives[i] for i in sorted(representatives)):
        row = deepcopy(old)
        row.update(fused.get(row["id"], {"score": 0.0, "channels": {}}))
        ranked.append(row)
    ranked.sort(key=lambda row: (-row["score"], row["id"]))
    result.update(query_sha256=canonical_sha256(queries), analyzed_query_sha256=canonical_sha256({k: a["analyzed_query_sha256"] for k, a in audits.items()}),
                  ranked_candidates=ranked, ordered_ids=[r["id"] for r in ranked], channel_rankings=channels,
                  query_channels=audits, parameters={"algorithm": "allowed_query_rrf/1.0" if allowed is not None else "equal_query_rrf/1.0", "weights": weights, "rrf_k": 60,
                  "statistics_scope": "supplied_subset_only", "tie_break": "stable_identifier"})
    if allowed is not None:
        result.update(query_allowed_document_ids=allowed,candidate_count=len(documents),
            candidates_sha256=canonical_sha256(sorted(documents,key=lambda d:d[id_key])))
    return result


__all__ = ["rank_documents", "rank_query_channels", "tokens", "analyze", "analyzer_identity", "reciprocal_rank_contribution", "weighted_reciprocal_rank_fusion"]
