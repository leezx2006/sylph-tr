"""A versioned public-card index reads reviewed semantic fields, not metadata."""
import json
from copy import deepcopy
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.ranking import rank_documents
from sylph_tr.rag.crypto_lexical import project_public_card_text
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.generation.search.retrieval_search import (
    prepare_retrieval_search_context, validate_retrieval_search_context,
)
from sylph_tr.evaluation.layer1_rag_comparison import (
    prepare_abc_comparison, validate_abc_comparison,
)
from unit.test_layer1_rag_comparison import inputs


ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / "artifacts/layer1-handoff-20260923/rfc-rag-development-catalog-v4.json"


def catalog():
    return json.loads(CATALOG.read_text(encoding="utf8"))


def test_knowledge_body_is_indexed_without_identity_or_source_metadata():
    cards = catalog()["documents"]
    hotp = next(row for row in cards if row["document_id"] == "knowledge-hotp-attempt-window")
    projected = project_public_card_text(hotp)
    assert "lockout" in " ".join(projected).lower()
    assert "knowledge-hotp-attempt-window" not in " ".join(projected)
    assert "https://www.rfc-editor.org" not in " ".join(projected)
    old = rank_documents(query="lockout", documents=cards, id_key="document_id")
    new = rank_documents(query="lockout", documents=cards, id_key="document_id",
                         document_analysis_revision="1.1")
    assert all(row["score"] == 0 for row in old["ranked_candidates"])
    assert new["ranked_candidates"][0]["id"] == hotp["document_id"]
    assert new["ranked_candidates"][0]["score"] > 0
    assert new["ranked_candidates"][0]["content_sha256"] == canonical_sha256(hotp)
    assert new["document_analysis_revision"] == "1.1"
    assert new["schema_version"] == "sylph-tr.public-subset-ranking/2.1"


def test_source_and_identity_canaries_do_not_become_relevance_hits():
    card = {"document_id": "lockout-metadata-only", "semantic_intent": "signature validation",
            "source_ids": ["https://example.org/lockout"], "knowledge": {
                "reference_fragment": "public key origin", "preconditions": ["trusted key"]}}
    result = rank_documents(query="lockout", documents=[card], id_key="document_id",
                            document_analysis_revision="1.1")
    assert result["ranked_candidates"][0]["score"] == 0
    assert result["ranked_candidates"][0]["bm25_score"] == 0


def test_negative_condition_alone_does_not_create_positive_relevance_in_opt_in_projection():
    card = {"document_id": "ordinary-signature", "semantic_intent": "ordinary signature verification",
            "knowledge": {"reference_fragment": "verify a signature with a public key",
                          "negative_conditions": ["message recovery is not supported"]}}
    old = rank_documents(query="message recovery", documents=[card], id_key="document_id",
                         document_analysis_revision="1.1")
    revised = rank_documents(query="message recovery", documents=[card], id_key="document_id",
                             document_analysis_revision="1.2")
    assert old["ranked_candidates"][0]["score"] > 0
    assert revised["ranked_candidates"][0]["score"] == 0
    assert revised["schema_version"] == "sylph-tr.public-subset-ranking/2.2"
    assert revised["document_projection_version"] == "sylph-tr.public-card-text-projection/1.2"
    assert card["knowledge"]["negative_conditions"] == ["message recovery is not supported"]


def test_negative_condition_projection_is_pinned_across_abc_arms():
    args = inputs()
    comparison = prepare_abc_comparison(**args, layer1_query_revision="1.7",
                                        query_analysis_revision="1.1",
                                        document_analysis_revision="1.2")
    assert comparison["document_analysis_revision"] == "1.2"
    assert all(row["retrieval"]["binding"]["document_analysis_revision"] == "1.2"
               for row in comparison["arms"].values())
    validate_abc_comparison(comparison, benchmark_policy=args["benchmark_policy"])
    changed = deepcopy(comparison)
    changed["arms"]["B"]["retrieval"]["binding"]["document_analysis_revision"] = "1.1"
    changed["comparison_sha256"] = canonical_sha256({
        key: value for key, value in changed.items() if key != "comparison_sha256"})
    with pytest.raises(ValueError, match="document|revision|context"):
        validate_abc_comparison(changed, benchmark_policy=args["benchmark_policy"])


def test_versioned_card_projection_is_visible_in_retrieval_audit():
    data = catalog()
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=data["manifest"])
    common = dict(natural_language="HOTP lockout", trusted_catalog=data["documents"],
                  benchmark_policy=policy, ranking_mode="bm25_rrf", phase="initial")
    old = build_ranked_semantic_action_retrieval(**common)
    new = build_ranked_semantic_action_retrieval(**common,
        document_analysis_revision="1.1")
    assert "document_analysis_revision" not in old["ranking"]
    assert new["ranking"]["schema_version"] == "sylph-tr.semantic-action-ranking/2.1"
    assert new["ranking"]["document_analysis_revision"] == "1.1"
    assert new["retrieval"]["query_sha256"] != old["retrieval"]["query_sha256"]
    assert new["retrieval"]["catalog_sha256"] == old["retrieval"]["catalog_sha256"]
    assert "knowledge-hotp-attempt-window" in new["retrieval"]["retrieved_pilot_ids"]
    assert new["ranking"]["ranking_sha256"] == canonical_sha256({
        key: value for key, value in new["ranking"].items() if key != "ranking_sha256"})


def test_body_only_hotp_term_changes_delivered_public_retrieval():
    data = catalog()
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=data["manifest"])
    common = dict(natural_language="OTP lockout", trusted_catalog=data["documents"],
                  benchmark_policy=policy, ranking_mode="bm25_rrf", phase="initial")
    old = build_ranked_semantic_action_retrieval(**common)
    new = build_ranked_semantic_action_retrieval(**common,
        document_analysis_revision="1.1")
    assert old["retrieval"]["retrieved_pilot_ids"] == []
    assert new["retrieval"]["retrieved_pilot_ids"] == ["knowledge-hotp-attempt-window"]
    assert new["ranking"]["compatibility"]["knowledge-hotp-attempt-window"]["status"] != "excluded"


def test_topic_anchor_filters_unrelated_transfer_word_in_card_body():
    data = catalog()
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=data["manifest"])
    ranked = rank_documents(query="garbled circuit oblivious transfer",
                            documents=data["documents"], id_key="document_id",
                            document_analysis_revision="1.1")
    assert ranked["ranked_candidates"][0]["id"] == "knowledge-hotp-attempt-window"
    assert ranked["ranked_candidates"][0]["score"] > 0
    delivered = build_ranked_semantic_action_retrieval(
        natural_language="garbled circuit oblivious transfer",
        trusted_catalog=data["documents"], benchmark_policy=policy,
        document_analysis_revision="1.1")
    assert delivered["retrieval"]["retrieved_pilot_ids"] == []
    assert delivered["ranking"]["compatibility"]["knowledge-hotp-attempt-window"]["reason"] == "retrieval_anchor_absent"


def test_projection_revision_marker_cannot_inflate_public_overlap_score():
    data = catalog()
    hotp = next(row for row in data["documents"]
                if row["document_id"] == "knowledge-hotp-attempt-window")
    hotp["knowledge"]["usage_notes"] += " document_analysis_revision."
    registry = next(row for row in data["manifest"]["documents"]
                    if row["document_id"] == hotp["document_id"])
    registry["content_sha256"] = canonical_sha256(hotp)
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=data["manifest"])
    result = build_ranked_semantic_action_retrieval(
        natural_language="HOTP lockout", trusted_catalog=data["documents"],
        benchmark_policy=policy, document_analysis_revision="1.1")
    assert result["retrieval"]["retrieved_pilot_ids"] == [hotp["document_id"]]
    assert result["retrieval"]["scores"] == [2]


def test_search_context_binds_projection_and_rejects_rehashed_mismatch():
    data = catalog()
    policy = resolve_benchmark_rag_policy("dpop-development", host_manifest=data["manifest"])
    context = prepare_retrieval_search_context(
        natural_language="HOTP lockout", candidate_id="card-projection-probe", phase="initial",
        rag_enabled=True, benchmark_policy=policy, trusted_catalog=data["documents"],
        document_analysis_revision="1.1")
    assert context["binding"]["document_analysis_revision"] == "1.1"
    validate_retrieval_search_context(context, benchmark_policy=policy)
    changed = deepcopy(context)
    changed["binding"]["document_analysis_revision"] = "1.0"
    changed["context_sha256"] = canonical_sha256({
        key: value for key, value in changed.items() if key != "context_sha256"})
    with pytest.raises(ValueError, match="document|revision|ranking"):
        validate_retrieval_search_context(changed, benchmark_policy=policy)


def test_abc_comparison_pins_document_projection_across_arms():
    args = inputs()
    old = prepare_abc_comparison(**args, layer1_query_revision="1.7",
                                 query_analysis_revision="1.1")
    current = prepare_abc_comparison(**args, layer1_query_revision="1.7",
                                     query_analysis_revision="1.1",
                                     document_analysis_revision="1.1")
    assert current["document_analysis_revision"] == "1.1"
    assert current["comparison_sha256"] != old["comparison_sha256"]
    assert all(row["retrieval"]["binding"]["document_analysis_revision"] == "1.1"
               for row in current["arms"].values())
    validate_abc_comparison(current, benchmark_policy=args["benchmark_policy"])
    changed = deepcopy(current)
    changed["arms"]["B"] = deepcopy(old["arms"]["B"])
    changed["comparison_sha256"] = canonical_sha256({
        key: value for key, value in changed.items() if key != "comparison_sha256"})
    with pytest.raises(ValueError, match="document|pairing|revision"):
        validate_abc_comparison(changed, benchmark_policy=args["benchmark_policy"])


@pytest.mark.parametrize("revision", ["unknown", "1.1-incomplete", 1.1])
def test_unknown_projection_revision_is_rejected(revision):
    with pytest.raises(ValueError, match="document|revision"):
        rank_documents(query="HOTP", documents=[], id_key="document_id",
                       document_analysis_revision=revision)
