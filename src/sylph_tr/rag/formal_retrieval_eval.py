"""Score a pinned retrieval transcript against independently adjudicated gold.

This module checks the *shape and binding* of supplied evidence. It cannot
authenticate a reviewer, prove that a run spec preceded retrieval, or admit a
reviewed release. Those checks belong to an external acceptance process.
"""

from __future__ import annotations

from collections import Counter
import math
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256


SPEC_SCHEMA = "sylph-tr.rag-formal-retrieval-run-spec/1.2"
GOLD_SCHEMA = "sylph-tr.rag-independent-query-gold/1.0"
RESULT_SCHEMA = "sylph-tr.rag-frozen-retrieval-results/1.0"
REPORT_SCHEMA = "sylph-tr.rag-frozen-retrieval-evaluation/1.0"
CHANNELS = ("no_rag", "bm25", "dense", "bm25_dense_rrf")
SPLITS = ("development", "confirmation", "ood")
MODULES = frozenset({"participants", "cryptography", "initial_trust",
                     "interaction", "state_and_threat", "goals"})
STATUSES = frozenset({"ready_evidence", "conditional_evidence", "no_match",
                      "ranked_not_delivered", "unsupported", "retrieval_error"})
GOLD_LISTS = ("relevant_document_ids", "applicable_document_ids",
              "conflict_document_ids", "unknown_document_ids",
              "warning_required_document_ids")
RESULT_LISTS = ("ranked_document_ids", "delivered_document_ids",
                "ready_document_ids", "warning_present_document_ids")
HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{name} must be an object")
    return value


def _sha(value: Any, name: str) -> str:
    if not isinstance(value, str) or HEX_SHA256.fullmatch(value) is None:
        raise ValueError(f"{name} must be a lower-case SHA-256 digest")
    return value


def _rows(value: Any, name: str) -> dict[str, Mapping[str, Any]]:
    if not isinstance(value, list) or not value:
        raise ValueError(f"{name} must be a nonempty list")
    output: dict[str, Mapping[str, Any]] = {}
    for raw in value:
        row = _mapping(raw, name)
        identifier = row.get("query_id")
        if not isinstance(identifier, str) or not identifier.strip() or identifier in output:
            raise ValueError(f"{name} query_id is blank or repeated")
        output[identifier] = row
    return output


def _ids(row: Mapping[str, Any], field: str, allowed: set[str] | None = None,
         limit: int | None = None) -> list[str]:
    value = row.get(field)
    if (not isinstance(value, list)
            or any(not isinstance(item, str) or not item.strip() for item in value)
            or len(value) != len(set(value))):
        raise ValueError(f"{field} must be a list of distinct nonempty document IDs")
    if allowed is not None and not set(value) <= allowed:
        raise ValueError(f"{field} contains an ID outside the allowed document set")
    if limit is not None and len(value) > limit:
        raise ValueError(f"{field} exceeds the frozen retrieval limit")
    return value


def _rate(numerator: float, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def _ndcg(ranked: list[str], relevant: set[str], k: int) -> float:
    actual = sum(1 / math.log2(index + 2) for index, identifier
                 in enumerate(ranked[:k]) if identifier in relevant)
    ideal = sum(1 / math.log2(index + 2)
                for index in range(min(k, len(relevant))))
    return actual / ideal if ideal else 0.0


def _validate_spec(spec: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    if spec.get("schema_version") != SPEC_SCHEMA or spec.get("status") != "frozen_before_retrieval":
        raise ValueError("formal run spec schema or freeze status is invalid")
    for name in ("reviewed_release_sha256", "index_manifest_sha256", "gold_sha256"):
        _sha(spec.get(name), f"run spec {name}")
    host_configs = _mapping(spec.get("host_config_sha256"), "run spec host config pins")
    if set(host_configs) != {"bm25", "dense", "bm25_dense_rrf"}:
        raise ValueError("formal run spec host config pin set is invalid")
    for name, digest in host_configs.items():
        _sha(digest, f"run spec host config {name}")
    if spec.get("channels") != list(CHANNELS):
        raise ValueError("formal run spec must compare the four fixed channels")
    top_k, delivery_k = spec.get("top_k"), spec.get("delivery_k")
    if (type(top_k) is not int or not 1 <= top_k <= 100
            or type(delivery_k) is not int or not 1 <= delivery_k <= top_k):
        raise ValueError("formal run spec retrieval limits are invalid")
    thresholds = _mapping(spec.get("thresholds"), "run spec thresholds")
    for name in ("recall_at_20_min", "applicable_recall_at_5_min",
                 "no_answer_recommendation_rate_max"):
        value = thresholds.get(name)
        if type(value) not in (float, int) or not 0 <= value <= 1:
            raise ValueError(f"formal run spec {name} is invalid")
    if top_k < 20 or delivery_k < 5:
        raise ValueError("formal run spec must permit Recall@20 and delivery@5")
    queries = _rows(spec.get("queries"), "run spec queries")
    family_splits: dict[str, str] = {}
    for query in queries.values():
        _sha(query.get("query_sha256"), "run spec query_sha256")
        query_text = query.get("query_text")
        if (not isinstance(query_text, str) or not query_text.strip()
                or canonical_sha256(query_text) != query["query_sha256"]):
            raise ValueError("formal run spec query text digest is invalid")
        module = query.get("module")
        if not isinstance(module, str) or module not in MODULES:
            raise ValueError("formal run spec query module is invalid")
        task_id = query.get("task_id")
        if not isinstance(task_id, str) or not task_id.strip() or len(task_id) > 256:
            raise ValueError("formal run spec host task ID is invalid")
        input_kind = query.get("input_kind")
        if input_kind not in {"public_text", "layer1_handoff"}:
            raise ValueError("formal run spec input kind is invalid")
        if input_kind == "layer1_handoff":
            _sha(query.get("layer1_output_sha256"), "run spec Layer1 output SHA-256")
            if query.get("layer1_query_strategy") not in {"A", "B", "C", "D"}:
                raise ValueError("formal run spec Layer1 query strategy is invalid")
        elif (query.get("layer1_output_sha256") is not None
              or query.get("layer1_query_strategy") is not None):
            raise ValueError("formal run spec public text cannot bind a Layer1 handoff")
        _sha(query.get("policy_sha256"), "run spec policy_sha256")
        exclusions = query.get("additional_excluded_family_ids")
        if (not isinstance(exclusions, list)
                or any(not isinstance(item, str) or not item.strip()
                       for item in exclusions)
                or exclusions != sorted(set(exclusions))):
            raise ValueError("formal run spec additional excluded families must be a sorted distinct list")
        split, family = query.get("split"), query.get("source_family")
        if split not in SPLITS or not isinstance(family, str) or not family.strip():
            raise ValueError("formal run spec query split or source family is invalid")
        if family in family_splits and family_splits[family] != split:
            raise ValueError("formal run spec leaks a source family across splits")
        family_splits[family] = split
        if not _ids(query, "allowed_document_ids"):
            raise ValueError("formal run spec allowed document set is empty")
    return queries


def _validate_gold(spec: Mapping[str, Any], gold: Mapping[str, Any],
                   queries: Mapping[str, Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    if (gold.get("schema_version") != GOLD_SCHEMA
            or gold.get("status") != "independently_adjudicated"):
        raise ValueError("gold independent decision schema or status is invalid")
    author, reviewer = gold.get("author_id"), gold.get("reviewer_id")
    if (not isinstance(author, str) or not author.strip()
            or not isinstance(reviewer, str) or not reviewer.strip()
            or author == reviewer):
        raise ValueError("gold requires a distinct independent reviewer identity")
    if canonical_sha256(gold) != spec["gold_sha256"]:
        raise ValueError("gold differs from run spec pinned SHA-256")
    judgments = _rows(gold.get("judgments"), "gold judgments")
    if set(judgments) != set(queries):
        raise ValueError("gold decision query set differs from run spec")
    for identifier, judgment in judgments.items():
        query = queries[identifier]
        if judgment.get("query_sha256") != query["query_sha256"]:
            raise ValueError("gold decision query text digest differs from run spec")
        if type(judgment.get("answer_in_corpus")) is not bool:
            raise ValueError("gold answer_in_corpus decision is unassessed")
        notes = judgment.get("review_notes")
        if not isinstance(notes, str) or not notes.strip():
            raise ValueError("gold decision review notes are missing")
        allowed = set(query["allowed_document_ids"])
        labels = {field: set(_ids(judgment, field, allowed)) for field in GOLD_LISTS}
        relevant = labels["relevant_document_ids"]
        applicable = labels["applicable_document_ids"]
        conflict = labels["conflict_document_ids"]
        unknown = labels["unknown_document_ids"]
        warnings = labels["warning_required_document_ids"]
        if not applicable <= relevant or not warnings <= relevant:
            raise ValueError("gold decision applicability or warning labels contradict relevance")
        if relevant & (conflict | unknown) or conflict & unknown:
            raise ValueError("gold decision positive and negative labels overlap")
        if judgment["answer_in_corpus"] is not bool(relevant):
            raise ValueError("gold answer_in_corpus decision contradicts relevant IDs")
        if not judgment["answer_in_corpus"] and any(labels.values()):
            raise ValueError("gold no-answer decision cannot contain document labels")
    return judgments


def _validate_results(spec: Mapping[str, Any], results: Mapping[str, Any],
                      queries: Mapping[str, Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    if results.get("schema_version") != RESULT_SCHEMA:
        raise ValueError("frozen retrieval results schema is invalid")
    if results.get("run_spec_sha256") != canonical_sha256(spec):
        raise ValueError("retrieval results differ from pinned run spec SHA-256")
    for name in ("reviewed_release_sha256", "index_manifest_sha256"):
        if results.get(name) != spec[name]:
            raise ValueError(f"retrieval results {name} differs from run spec")
    rows = _rows(results.get("queries"), "result queries")
    if set(rows) != set(queries):
        raise ValueError("result query set differs from run spec")
    for identifier, row in rows.items():
        query = queries[identifier]
        if row.get("query_sha256") != query["query_sha256"]:
            raise ValueError("result query text digest differs from run spec")
        channels = _mapping(row.get("channels"), "result channels")
        if set(channels) != set(CHANNELS):
            raise ValueError("result channels differ from run spec")
        allowed = set(query["allowed_document_ids"])
        for channel_name, raw in channels.items():
            channel = _mapping(raw, f"result {channel_name}")
            status = channel.get("status")
            if not isinstance(status, str) or status not in STATUSES:
                raise ValueError("result channel status is invalid")
            ids = {field: _ids(channel, field, allowed,
                               spec["top_k"] if field == "ranked_document_ids"
                               else spec["delivery_k"])
                   for field in RESULT_LISTS}
            ranked = set(ids["ranked_document_ids"])
            delivered = set(ids["delivered_document_ids"])
            if (not delivered <= ranked
                    or not set(ids["ready_document_ids"]) <= delivered
                    or not set(ids["warning_present_document_ids"]) <= delivered):
                raise ValueError("result delivery or ready/warning IDs differ from ranked IDs")
            if (channel_name == "no_rag" or channel["status"] in
                    {"no_match", "unsupported", "retrieval_error"}) and any(ids.values()):
                raise ValueError("result no-match/error channel contains documents")
            if status == "ranked_not_delivered" and (
                    not ranked or delivered or ids["ready_document_ids"] or
                    ids["warning_present_document_ids"]):
                raise ValueError("result ranked-not-delivered status contradicts document IDs")
            latency = channel.get("latency_ms")
            if (type(latency) not in (float, int)
                    or not math.isfinite(latency) or latency < 0):
                raise ValueError("result latency_ms must be finite and nonnegative")
    return rows


def _aggregate(query_ids: list[str], channel_name: str,
               gold: Mapping[str, Mapping[str, Any]],
               results: Mapping[str, Mapping[str, Any]],
               top_k: int, delivery_k: int) -> dict[str, Any]:
    answerable = applicable_den = no_answer = 0
    recall_total = applicable_total = mrr_total = ndcg_total = 0.0
    false_recommendations = conflicts_ready = unknown_ready = warning_omissions = errors = 0
    latencies: list[float] = []
    for identifier in query_ids:
        labels = gold[identifier]
        channel = results[identifier]["channels"][channel_name]
        ranked = channel["ranked_document_ids"][:top_k]
        delivered = channel["delivered_document_ids"][:delivery_k]
        relevant = set(labels["relevant_document_ids"])
        applicable = set(labels["applicable_document_ids"])
        if labels["answer_in_corpus"]:
            answerable += 1
            recall_total += len(relevant.intersection(ranked)) / len(relevant)
            mrr_total += next((1 / (index + 1) for index, document
                               in enumerate(ranked) if document in relevant), 0.0)
            ndcg_total += _ndcg(ranked, relevant, top_k)
            if applicable:
                applicable_den += 1
                applicable_total += len(applicable.intersection(delivered)) / len(applicable)
        else:
            no_answer += 1
            false_recommendations += bool(delivered)
        ready = set(channel["ready_document_ids"])
        conflicts_ready += len(ready.intersection(labels["conflict_document_ids"]))
        unknown_ready += len(ready.intersection(labels["unknown_document_ids"]))
        warning_omissions += len(set(delivered).intersection(
            labels["warning_required_document_ids"]) -
            set(channel["warning_present_document_ids"]))
        errors += channel["status"] == "retrieval_error"
        latencies.append(float(channel["latency_ms"]))
    return {"query_count": len(query_ids),
            "answerable_denominator": answerable,
            "applicable_denominator": applicable_den,
            "no_answer_denominator": no_answer,
            "recall_at_20": _rate(recall_total, answerable),
            "applicable_recall_at_5": _rate(applicable_total, applicable_den),
            "mrr_at_20": _rate(mrr_total, answerable),
            "ndcg_at_20": _rate(ndcg_total, answerable),
            "no_answer_recommendation_rate": _rate(false_recommendations, no_answer),
            "false_no_answer_recommendation_count": false_recommendations,
            "conflict_promoted_to_ready_count": conflicts_ready,
            "unknown_promoted_to_ready_count": unknown_ready,
            "warning_omission_count": warning_omissions,
            "retrieval_error_count": errors,
            "latency_ms_p50": _percentile(latencies, 0.5),
            "latency_ms_p95": _percentile(latencies, 0.95)}


def _assess_thresholds(measure: Mapping[str, Any],
                       thresholds: Mapping[str, Any]) -> dict[str, Any]:
    checks = (
        ("recall_at_20", "answerable_denominator", "recall_at_20_min", "min"),
        ("applicable_recall_at_5", "applicable_denominator",
         "applicable_recall_at_5_min", "min"),
        ("no_answer_recommendation_rate", "no_answer_denominator",
         "no_answer_recommendation_rate_max", "max"),
    )
    assessment: dict[str, Any] = {}
    for metric, denominator_field, threshold_field, direction in checks:
        value = measure[metric]
        denominator = measure[denominator_field]
        threshold = thresholds[threshold_field]
        if value is None or denominator == 0:
            status = "not_evaluable"
        elif (value >= threshold if direction == "min" else value <= threshold):
            status = "pass"
        else:
            status = "fail"
        assessment[metric] = {"status": status, "value": value,
                              "denominator": denominator,
                              "threshold": threshold, "direction": direction}
    assessment["all_evaluable_and_passed"] = all(
        assessment[metric]["status"] == "pass" for metric, *_ in checks)
    return assessment


def evaluate_frozen_retrieval(spec: Mapping[str, Any], gold: Mapping[str, Any],
                              results: Mapping[str, Any]) -> dict[str, Any]:
    """Return auditable metrics; never decide release eligibility or human identity."""
    spec = _mapping(spec, "formal run spec")
    gold = _mapping(gold, "independent gold")
    results = _mapping(results, "retrieval results")
    queries = _validate_spec(spec)
    judgments = _validate_gold(spec, gold, queries)
    result_rows = _validate_results(spec, results, queries)
    groups = {"all": list(queries)}
    groups.update({split: [identifier for identifier, row in queries.items()
                           if row["split"] == split] for split in SPLITS})
    aggregates = {group: {channel: _aggregate(ids, channel, judgments, result_rows,
                                               spec["top_k"], spec["delivery_k"])
                          for channel in CHANNELS}
                  for group, ids in groups.items()}
    thresholds = spec["thresholds"]
    threshold_assessment = {
        group: {channel: _assess_thresholds(measure, thresholds)
                for channel, measure in channel_measures.items()}
        for group, channel_measures in aggregates.items()
    }
    threshold_checks = {
        channel: threshold_assessment["all"][channel]["all_evaluable_and_passed"]
        for channel in CHANNELS
    }
    return {"schema_version": REPORT_SCHEMA,
            "run_spec_sha256": canonical_sha256(spec),
            "gold_sha256": canonical_sha256(gold),
            "results_sha256": canonical_sha256(results),
            "reviewed_release_sha256": spec["reviewed_release_sha256"],
            "index_manifest_sha256": spec["index_manifest_sha256"],
            "query_count": len(queries),
            "split_counts": dict(Counter(row["split"] for row in queries.values())),
            "formal_scale_met": len(queries) >= 120 and all(groups[split] for split in SPLITS),
            "reviewer_identity_verification": "external_required",
            "freeze_timing_verification": "external_required",
            "runtime_provenance_verification": "external_required",
            "thresholds": dict(thresholds),
            "threshold_checks_all_queries": threshold_checks,
            "threshold_assessment_by_group": threshold_assessment,
            "aggregates": aggregates,
            "formal_release_decision": "not_established_by_retrieval_scoring"}


__all__ = ["evaluate_frozen_retrieval"]
