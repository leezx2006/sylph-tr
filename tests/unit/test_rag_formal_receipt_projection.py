"""Native host contexts must be checked before they become scoring rows."""

from __future__ import annotations

from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
from sylph_tr.rag.benchmark_rag_isolation import (
    filter_public_documents, resolve_benchmark_rag_policy,
)
from sylph_tr.rag import formal_receipt_projection
from sylph_tr.rag.formal_receipt_projection import project_retrieval_context
from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval
from sylph_tr.rag.knowledge_release import validate_reviewed_public_release
from unit.test_knowledge_claim_review import release_v2
from unit.test_layer1_retrieval import bundle
from unit.test_rag_dense_integration import FakeReviewedEngine
from unit.test_reviewed_public_release import candidate


QUERY = "JWS signature key validation"


def _fixture(mode="bm25_rrf", enabled=True, extra=(), layer1=None):
    release = release_v2()
    loaded = validate_reviewed_public_release(
        release, expected_release_sha256=release["release_sha256"])
    policy = resolve_benchmark_rag_policy(
        "totp-development", host_manifest=release["manifest"],
        additional_excluded_family_ids=extra)
    safe, _blocked = filter_public_documents(release["documents"], policy)
    allowed = {row["document_id"] for row in safe}
    engine = FakeReviewedEngine(release["documents"][0]["document_id"])
    context = prepare_retrieval_search_context(
        natural_language=QUERY, candidate_id="formal-projection-fixture",
        phase="initial", rag_enabled=enabled, benchmark_policy=policy,
        layer1_output=layer1, layer1_query_strategy="A",
        trusted_catalog=release["documents"], ranking_mode=mode,
        card_query_engine=engine if mode in {"dense", "bm25_dense_rrf"} else None,
        dense_candidate_limit=5, min_dense_score=0.4)
    return context, policy, allowed, engine, loaded


def _project(context, policy, allowed, channel, loaded, engine=None):
    return project_retrieval_context(
        context=context, benchmark_policy=policy, reviewed_release=loaded,
        query_text=QUERY,
        channel=channel, allowed_document_ids=allowed,
        top_k=20, delivery_k=5, latency_ms=3.5,
        expected_index_manifest_sha256=(canonical_sha256(engine.index.manifest)
                                        if engine is not None else None))


@pytest.mark.parametrize("mode,channel", [
    ("bm25_rrf", "bm25"), ("dense", "dense"),
    ("bm25_dense_rrf", "bm25_dense_rrf"),
])
def test_native_context_projection_records_actual_rank_and_prompt_delivery(mode, channel):
    context, policy, allowed, engine, loaded = _fixture(mode)
    row = _project(context, policy, allowed, channel, loaded,
                   engine if mode != "bm25_rrf" else None)
    delivered = [item["document_id"] for item in
                 context["prompt_context"]["retrieved_cross_family_semantics"]]
    assert row["delivered_document_ids"] == delivered
    assert row["ranked_document_ids"][0] == delivered[0]
    assert row["status"] == "conditional_evidence"
    assert row["ready_document_ids"] == []
    assert row["warning_present_document_ids"] == delivered
    assert row["native_context_sha256"] == context["context_sha256"]
    assert row["latency_ms"] == 3.5


def test_no_rag_projection_has_no_retrieved_documents():
    context, policy, allowed, _engine, loaded = _fixture(enabled=False)
    row = _project(context, policy, allowed, "no_rag", loaded)
    assert row["status"] == "no_match"
    assert row["ranked_document_ids"] == []
    assert row["delivered_document_ids"] == []


def test_ranked_card_excluded_by_delivery_budget_is_not_reported_as_no_match():
    release = release_v2()
    loaded = validate_reviewed_public_release(
        release, expected_release_sha256=release["release_sha256"])
    policy = resolve_benchmark_rag_policy(
        "totp-development", host_manifest=release["manifest"])
    allowed, _blocked = filter_public_documents(release["documents"], policy)
    context = prepare_retrieval_search_context(
        natural_language=QUERY, candidate_id="small-budget-fixture",
        phase="initial", rag_enabled=True, benchmark_policy=policy,
        trusted_catalog=release["documents"], ranking_mode="bm25_rrf",
        delivery_token_budget=1200)
    assert context["ranking"]["collections"]["units"]["ranked_candidates"]
    assert not context["prompt_context"]["retrieved_cross_family_semantics"]
    row = project_retrieval_context(
        context=context, benchmark_policy=policy, reviewed_release=loaded,
        query_text=QUERY, channel="bm25",
        allowed_document_ids={item["document_id"] for item in allowed},
        top_k=20, delivery_k=5, latency_ms=1.0,
        expected_index_manifest_sha256=None)
    assert row["status"] == "ranked_not_delivered"
    assert row["ranked_document_ids"]
    assert row["delivered_document_ids"] == []


@pytest.mark.parametrize("mutation,match", [
    ("tampered_prompt", "checksum|prompt content"),
    ("wrong_query", "query text"),
    ("wrong_channel", "channel"),
    ("disallowed_delivery", "allowed document"),
    ("missing_index_pin", "index manifest"),
    ("old_release", "2.0"),
])
def test_projection_rejects_unbound_or_tampered_native_context(mutation, match):
    context, policy, allowed, engine, loaded = _fixture("dense")
    context = deepcopy(context)
    kwargs = {"context": context, "benchmark_policy": policy,
              "reviewed_release": loaded,
              "query_text": QUERY, "channel": "dense",
              "allowed_document_ids": allowed, "top_k": 20,
              "delivery_k": 5, "latency_ms": 3.5,
              "expected_index_manifest_sha256": canonical_sha256(engine.index.manifest)}
    if mutation == "tampered_prompt":
        context["prompt_context"]["retrieved_cross_family_semantics"].clear()
    elif mutation == "wrong_query":
        kwargs["query_text"] = "different query"
    elif mutation == "wrong_channel":
        kwargs["channel"] = "bm25"
        kwargs["expected_index_manifest_sha256"] = None
    elif mutation == "disallowed_delivery":
        kwargs["allowed_document_ids"] = allowed - {
            context["prompt_context"]["retrieved_cross_family_semantics"][0]["document_id"]}
    elif mutation == "old_release":
        old = candidate()
        kwargs["reviewed_release"] = validate_reviewed_public_release(
            old, expected_release_sha256=old["release_sha256"])
    else:
        kwargs["expected_index_manifest_sha256"] = None
    with pytest.raises(ValueError, match=match):
        project_retrieval_context(**kwargs)


def _frozen_fixture(extra=(), handoff=False):
    contexts = {}
    loaded = None
    engine = None
    layer1 = bundle() if handoff else None
    for channel, mode, enabled in (
        ("no_rag", "bm25_rrf", False), ("bm25", "bm25_rrf", True),
        ("dense", "dense", True), ("bm25_dense_rrf", "bm25_dense_rrf", True),
    ):
        context, policy, allowed, engine, loaded = _fixture(mode, enabled, extra, layer1)
        contexts[channel] = {"context": context, "latency_ms": 1.0}
    assert loaded is not None and engine is not None
    target = loaded.documents[0]["document_id"]
    query = {"query_id": "q1", "query_text": QUERY,
             "query_sha256": canonical_sha256(QUERY), "module": "cryptography",
             "task_id": "totp-development", "split": "development",
             "source_family": "jws", "allowed_document_ids": sorted(allowed),
             "additional_excluded_family_ids": list(extra),
             "policy_sha256": policy.policy_sha256,
             "input_kind": "layer1_handoff" if handoff else "public_text",
             "layer1_output_sha256": layer1["content_sha256"] if handoff else None,
             "layer1_query_strategy": "A" if handoff else None}
    gold = {"schema_version": "sylph-tr.rag-independent-query-gold/1.0",
            "status": "independently_adjudicated", "author_id": "fixture-author",
            "reviewer_id": "fixture-reviewer", "judgments": [{
                "query_id": "q1", "query_sha256": query["query_sha256"],
                "answer_in_corpus": True, "relevant_document_ids": [target],
                "applicable_document_ids": [target],
                "conflict_document_ids": [], "unknown_document_ids": [],
                "warning_required_document_ids": [target],
                "review_notes": "Synthetic fixture only."}]}
    spec = {"schema_version": "sylph-tr.rag-formal-retrieval-run-spec/1.2",
            "status": "frozen_before_retrieval",
            "reviewed_release_sha256": loaded.release_sha256,
            "index_manifest_sha256": canonical_sha256(engine.index.manifest),
            "host_config_sha256": {"bm25": "d" * 64, "dense": "e" * 64,
                                   "bm25_dense_rrf": "f" * 64},
            "gold_sha256": canonical_sha256(gold), "queries": [query],
            "channels": ["no_rag", "bm25", "dense", "bm25_dense_rrf"],
            "top_k": 20, "delivery_k": 5,
            "thresholds": {"recall_at_20_min": 0.9,
                           "applicable_recall_at_5_min": 0.8,
                           "no_answer_recommendation_rate_max": 0.05}}
    return spec, gold, loaded, {"q1": contexts}


def test_native_four_channel_projection_can_be_scored_without_hand_written_rankings():
    spec, gold, release, contexts = _frozen_fixture()
    results = formal_receipt_projection.project_frozen_retrieval_results(
        spec=spec, reviewed_release=release,
        index_manifest_sha256=spec["index_manifest_sha256"],
        contexts=contexts)
    assert results["run_spec_sha256"] == canonical_sha256(spec)
    assert results["queries"][0]["channels"]["dense"]["native_context_sha256"]
    report = evaluate_frozen_retrieval(spec, gold, results)
    assert report["aggregates"]["all"]["dense"]["recall_at_20"] == 1.0
    assert report["formal_release_decision"] == "not_established_by_retrieval_scoring"


def test_frozen_projection_reconstructs_host_additional_family_exclusion():
    spec, gold, release, contexts = _frozen_fixture(("generic-tamarin-state",))
    results = formal_receipt_projection.project_frozen_retrieval_results(
        spec=spec, reviewed_release=release,
        index_manifest_sha256=spec["index_manifest_sha256"],
        contexts=contexts)
    report = evaluate_frozen_retrieval(spec, gold, results)
    assert report["aggregates"]["all"]["dense"]["recall_at_20"] == 1.0
    assert len(spec["queries"][0]["allowed_document_ids"]) == 1


def test_frozen_projection_rejects_a_handoff_digest_changed_after_capture():
    spec, _gold, release, contexts = _frozen_fixture(handoff=True)
    spec["queries"][0]["layer1_output_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="Layer1 output"):
        formal_receipt_projection.project_frozen_retrieval_results(
            spec=spec, reviewed_release=release,
            index_manifest_sha256=spec["index_manifest_sha256"], contexts=contexts)


def test_frozen_projection_scores_a_bound_six_module_handoff():
    spec, gold, release, contexts = _frozen_fixture(handoff=True)
    results = formal_receipt_projection.project_frozen_retrieval_results(
        spec=spec, reviewed_release=release,
        index_manifest_sha256=spec["index_manifest_sha256"], contexts=contexts)
    assert evaluate_frozen_retrieval(spec, gold, results)["query_count"] == 1


def test_frozen_projection_keeps_a_query_error_in_the_scoring_denominator():
    spec, gold, release, contexts = _frozen_fixture(handoff=True)
    contexts["q1"]["dense"] = {"error_type": "CardQueryTooLong",
                                "error_message_sha256": "a" * 64,
                                "latency_ms": 7.0}
    results = formal_receipt_projection.project_frozen_retrieval_results(
        spec=spec, reviewed_release=release,
        index_manifest_sha256=spec["index_manifest_sha256"], contexts=contexts)
    dense = results["queries"][0]["channels"]["dense"]
    assert dense["status"] == "retrieval_error"
    assert dense["ranked_document_ids"] == dense["delivered_document_ids"] == []
    report = evaluate_frozen_retrieval(spec, gold, results)
    assert report["aggregates"]["all"]["dense"]["retrieval_error_count"] == 1
    assert report["aggregates"]["all"]["dense"]["recall_at_20"] == 0.0


@pytest.mark.parametrize("mutation,match", [
    ("missing_channel", "context channel set"),
    ("stale_release", "reviewed release"),
    ("stale_index", "index manifest"),
    ("wrong_allowed", "allowed document"),
    ("wrong_policy_pin", "policy"),
])
def test_four_channel_projection_rejects_unbound_contexts(mutation, match):
    spec, _gold, release, contexts = _frozen_fixture()
    if mutation == "missing_channel":
        del contexts["q1"]["dense"]
    elif mutation == "stale_release":
        spec["reviewed_release_sha256"] = "0" * 64
    elif mutation == "stale_index":
        spec["index_manifest_sha256"] = "0" * 64
    elif mutation == "wrong_policy_pin":
        spec["queries"][0]["policy_sha256"] = "0" * 64
    else:
        spec["queries"][0]["allowed_document_ids"].pop()
    with pytest.raises(ValueError, match=match):
        formal_receipt_projection.project_frozen_retrieval_results(
            spec=spec, reviewed_release=release,
            index_manifest_sha256=canonical_sha256(
                _fixture("dense")[3].index.manifest), contexts=contexts)
