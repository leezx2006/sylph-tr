"""Structured Layer1 query text must not rank JSON metadata as evidence."""

import json
from unittest.mock import patch

import pytest

from sylph_tr.rag.crypto_lexical import analyze, project_layer1_query_text
from sylph_tr.rag.semantic_action_rag import build_ranked_semantic_action_retrieval
from sylph_tr.rag import semantic_action_rag
from sylph_tr.hashing import canonical_sha256


def _query(*, fact_id="operation_1", object_id="secret_1", primitive="ordinary signature",
           relation_id="relation_1", question=None):
    return json.dumps({
        "modules": ["cryptography"],
        "objects": [{"id": object_id, "kind": "key", "name": "session key",
                     "aliases": ["K"], "scope": {"status": "not_stated"}}],
        "facts": [{"id": fact_id, "kind": "operation", "object_ids": [object_id],
                   "fields": {"primitive": {"status": "specified", "value": primitive},
                              "key": {"status": "specified", "value": object_id},
                              "scope": {"status": "not_stated", "cause": "source_unspecified"}}}],
        "relations": [{"id": relation_id, "kind": "depends_on", "from_id": fact_id,
                       "to_id": "other_fact"}],
        "sections": [{"module": "cryptography", "text": "Signature verification step.",
                      "origin": "unreviewed_proposal", "retain_unknown": False}],
        "modeling_questions": ([{"fact_id": fact_id, "authority": "retrieval_question_not_source_fact",
                                 "text": question},
                                {"fact_id": fact_id, "authority": "retrieval_question_not_source_fact",
                                 "text": question}] if question else []),
    }, ensure_ascii=False)


def test_projection_ignores_ids_json_metadata_and_repeated_questions():
    first = project_layer1_query_text(_query(question="Which signature key is trusted?"))
    renamed = project_layer1_query_text(_query(fact_id="different_20", object_id="changed_20",
                                                relation_id="changed_relation",
                                                question="Which signature key is trusted?"))
    assert first == renamed
    assert first.count("Which signature key is trusted?") == 1
    terms = set(analyze({"semantic_intent": first})["terms"])
    assert {"ordinary", "signature", "verification", "depends_on"} <= terms
    assert not {"specified", "status", "source_unspecified", "unreviewed_proposal",
                "object_ids", "different_20", "changed_relation"} & terms


def test_projection_keeps_distinct_cryptographic_operation_content():
    ordinary = project_layer1_query_text(_query(primitive="ordinary signature verification"))
    recovering = project_layer1_query_text(_query(primitive="message recovery signature verification"))
    assert ordinary != recovering
    assert "ordinary signature verification" in ordinary
    assert "message recovery signature verification" in recovering


def test_projection_requires_versioned_query_shape():
    with pytest.raises(ValueError, match="layer1 query text"):
        project_layer1_query_text("{bad JSON")
    with pytest.raises(ValueError, match="layer1 query text"):
        project_layer1_query_text(json.dumps({"facts": []}))


def test_opt_in_ranking_uses_semantic_projection_and_preserves_legacy_result():
    query = _query(question="Which signature key is trusted?")
    kwargs = {"natural_language": "Signature verification", "query_channels": {"whole": query},
              "atomic_only": True, "max_atomic_operators": 3}
    baseline = build_ranked_semantic_action_retrieval(**kwargs)
    assert baseline == build_ranked_semantic_action_retrieval(**kwargs, query_analysis_revision="1.0")
    clean = build_ranked_semantic_action_retrieval(**kwargs, query_analysis_revision="1.1")
    assert clean["ranking"]["public_query"]["query_analysis_revision"] == "1.1"
    query_audit = clean["ranking"]["collections"]["atomic_operators"]["query_channels"]["whole"]
    expected = {"semantic_intent": project_layer1_query_text(query), "query_analysis_revision": "1.1"}
    assert query_audit["query_sha256"] == canonical_sha256(expected)
    assert query_audit["analyzed_query_sha256"] != baseline["ranking"]["collections"]["atomic_operators"]["query_channels"]["whole"]["analyzed_query_sha256"]


def test_opt_in_ranking_requires_structured_query_channels():
    with pytest.raises(ValueError, match="query analysis"):
        build_ranked_semantic_action_retrieval(natural_language="signature", atomic_only=True,
                                               query_analysis_revision="1.1")
    with pytest.raises(ValueError, match="query analysis"):
        build_ranked_semantic_action_retrieval(natural_language="signature", atomic_only=True,
                                               query_channels={"whole": _query()},
                                               query_analysis_revision="unknown")


def test_clean_overlap_and_anchor_terms_exclude_query_channel_names():
    with patch.object(semantic_action_rag, "_tokens", wraps=semantic_action_rag._tokens) as tokenized:
        build_ranked_semantic_action_retrieval(
            natural_language="Signature verification", query_channels={"metadata_canary": _query()},
            query_analysis_revision="1.1", atomic_only=True)
    assert not any(isinstance(call.args[0], dict) and "metadata_canary" in call.args[0]
                   for call in tokenized.call_args_list)
