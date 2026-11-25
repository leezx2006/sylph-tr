"""Pure synthetic ranking and pre-ranking isolation; no repository catalogs."""
from copy import deepcopy
import importlib
import importlib.util
import math
from unittest.mock import patch

import pytest

from sylph_tr.generation import semantic_action_rag
from sylph_tr.generation.benchmark_rag_isolation import (
    resolve_benchmark_rag_policy, validate_retrieval_for_task,
)
from sylph_tr.hashing import canonical_sha256


def ranking_api():
    assert importlib.util.find_spec("sylph_tr.rag.ranking"), "shared in-memory ranking API is absent"
    return importlib.import_module("sylph_tr.rag.ranking")


def ranked(**kwargs):
    assert hasattr(semantic_action_rag, "build_ranked_semantic_action_retrieval"), "ranked semantic-action boundary is absent"
    return semantic_action_rag.build_ranked_semantic_action_retrieval(**kwargs)


def snapshot():
    rows = [
        {"document_id": identifier, "pilot_id": identifier, "family_id": family,
         "source_ids": ["test:public"], "semantic_intent": text,
         "forbidden_oracle_material_present": False}
        for identifier, family, text in (
            ("a-common", "public-family", "nonce nonce nonce challenge"),
            ("b-specific", "other-public-family", "transcript binding signature"),
            ("target", "target-family", "hidden canary signature transcript binding"),
        )
    ]
    manifest = {"schema_version": "sylph-tr.benchmark-rag-policy/1.0", "policy_version": "ranking-fixture-1",
                "family_aliases": {}, "tasks": {"task": {"target_family_ids": ["target-family"]}},
                "documents": [{"document_id": row["document_id"], "kind": "protocol_unit",
                               "family_ids": [row["family_id"]], "source_ids": row["source_ids"],
                               "content_sha256": canonical_sha256(row), "derived_from": []} for row in rows]}
    return {"trusted_catalog": rows,
            "benchmark_policy": resolve_benchmark_rag_policy("task", host_manifest=manifest)}


def test_bm25_rewards_rare_terms_and_is_order_independent():
    rows = [{"id": "common-a", "text": "nonce nonce"},
            {"id": "common-b", "text": "nonce nonce"},
            {"id": "specific", "text": "transcript"}]
    api = ranking_api()
    first = api.rank_documents(query="nonce transcript", documents=rows, id_key="id", mode="bm25_rrf")
    second = api.rank_documents(query="nonce transcript", documents=list(reversed(rows)), id_key="id", mode="bm25_rrf")
    assert first == second
    assert first["ordered_ids"] == ["specific", "common-a", "common-b"]
    assert first["proof_authority"] == "none"
    assert first["candidates_sha256"] == canonical_sha256(sorted(rows, key=lambda row: row["id"]))
    assert all(math.isfinite(row["score"]) for row in first["ranked_candidates"])


def test_rrf_deduplicates_each_channel_and_deterministically_fuses_channels():
    api = ranking_api()
    actual = api.weighted_reciprocal_rank_fusion(
        {"lexical": ["alpha", "alpha", "beta"], "semantic": ["beta", "gamma"]},
        weights={"lexical": 1.0, "semantic": 2.0}, rrf_k=60,
    )
    assert [row["id"] for row in actual] == ["beta", "gamma", "alpha"]
    assert actual[0]["score"] == pytest.approx(1 / 62 + 2 / 61)
    assert actual[2]["score"] == pytest.approx(1 / 61)


@pytest.mark.parametrize("weights", [{"x": -1}, {"x": float("nan")}, {"x": float("inf")}, {}])
def test_rrf_rejects_invalid_or_missing_weight(weights):
    with pytest.raises(ValueError):
        ranking_api().weighted_reciprocal_rank_fusion({"x": ["one"]}, weights=weights)


@pytest.mark.parametrize("rows", [[{"id": "same"}, {"id": "same"}], [{"id": ""}], [{"text": "missing"}]])
def test_ranker_rejects_ambiguous_candidate_identity(rows):
    with pytest.raises(ValueError, match="identity|identifier"):
        ranking_api().rank_documents(query="signature", documents=rows, id_key="id", mode="bm25_rrf")


def test_isolation_precedes_every_ranking_channel_and_context_audit():
    inputs = snapshot()
    with patch.object(semantic_action_rag, "semantic_rag_catalog", side_effect=AssertionError("forbidden legacy load")), \
         patch.object(semantic_action_rag, "executable_operator_catalog", side_effect=AssertionError("forbidden legacy load")):
        result = ranked(natural_language="transcript binding signature", **inputs, max_units=1)
    evidence, audit = result["retrieval"], result["ranking"]
    assert evidence["retrieved_pilot_ids"] == ["b-specific"]
    assert evidence["isolation_audit"]["blocked_document_ids"] == ["target"]
    assert audit["collections"]["units"]["ordered_ids"] == ["b-specific", "a-common"]
    assert "hidden canary" not in __import__("json").dumps(audit)
    assert audit["retrieval_sha256"] == evidence["retrieval_sha256"]
    assert audit["ranking_sha256"] == canonical_sha256({k: v for k, v in audit.items() if k != "ranking_sha256"})
    assert validate_retrieval_for_task(evidence, inputs["benchmark_policy"])["isolation_status"] == "verified"
    assert all(type(score) is int for score in evidence["scores"])
    assert audit["legacy_score_semantics"] == "token_overlap_count_not_fused_score"


def test_legacy_wrapper_default_keeps_current_packet_identity():
    kwargs = {"natural_language": "Signature challenge transcript", "atomic_only": True, "max_atomic_operators": 3}
    old = semantic_action_rag.build_semantic_action_retrieval(**kwargs)
    assert old["retrieved_atomic_operator_ids"] == ["bind_context", "bind_identity", "construct_transcript"]
    assert old["retrieval_sha256"] == "e46e33a070d6e5e5875b741c98f782448dcf02e1ab2936f0b957c9679f3afb3b"
    assert ranked(**kwargs, ranking_mode="overlap")["retrieval"] == old


def test_ranking_rejects_unregistered_public_documents_and_unknown_mode():
    inputs = snapshot()
    inputs["trusted_catalog"][0]["semantic_intent"] = "changed"
    with pytest.raises(ValueError, match="content"):
        ranked(natural_language="signature", **inputs)
    with pytest.raises(ValueError, match="ranking|mode"):
        ranked(natural_language="signature", atomic_only=True, ranking_mode="model_self_report")


def test_ranked_query_ignores_hidden_goal_formula_and_kind():
    public = {"states": [], "values": [], "keys": [], "security_goals": [{"kind": "secrecy", "formula": "CANARY"}]}
    altered = deepcopy(public)
    altered["security_goals"] = [{"kind": "authentication", "formula": "OTHER_CANARY"}]
    kwargs = {"natural_language": "Sign a public challenge", "atomic_only": True}
    assert ranked(**kwargs, requirement_environment=public) == ranked(**kwargs, requirement_environment=altered)


def test_blocked_document_content_cannot_affect_subset_statistics():
    with_target = snapshot()
    without_target = {**with_target, "trusted_catalog": with_target["trusted_catalog"][:-1]}
    first = ranked(natural_language="nonce transcript", **with_target)
    second = ranked(natural_language="nonce transcript", **without_target)
    assert first["ranking"]["collections"] == second["ranking"]["collections"]


def in_memory_hybrid(monkeypatch):
    """Skip the real constructor, which eagerly opens repository indexes."""
    from pathlib import Path
    from types import SimpleNamespace
    from sylph_tr.rag import hybrid
    retriever = hybrid.HybridTamarinRetriever.__new__(hybrid.HybridTamarinRetriever)
    retriever._initialize_resource_lifecycle()
    retriever.active = Path("nonexistent-test-only")
    retriever.templates = Path("nonexistent-test-only")
    retriever.corpus_hash = "f" * 64
    retriever.vector = retriever.neural = SimpleNamespace(search=lambda *args, **kwargs: [])
    retriever.governance = SimpleNamespace(corpus_hash="g" * 64, govern_hit=lambda hit: dict(hit))
    retriever.model_level = SimpleNamespace(retrieve=lambda *args, **kwargs: {"hits": [
        {"chunk_id": "sample", "context_type": "code_example", "source_sha256": "a" * 64,
         "source_path": "test:memory", "title": "Public fixture", "text": "typed signature"}]})
    retriever.obligation = SimpleNamespace(retrieve=lambda **kwargs: {"hits": [], "routed": []})
    retriever.graph = SimpleNamespace(expand=lambda **kwargs: {"hits": kwargs["hits"], "graph": {"graph_hash": "b" * 64}})
    retriever._model_chunks = lambda *args: []
    for name in ("retrieve_property_templates", "retrieve_chunks", "retrieve_models"):
        monkeypatch.setattr(hybrid, name, lambda *args, **kwargs: [])
    return hybrid, retriever


def test_hybrid_channel_uses_same_rrf_value_without_opening_indexes(monkeypatch):
    _, retriever = in_memory_hybrid(monkeypatch)
    result = retriever.retrieve(query="signature", obligation_ids=[], graph_enabled=False)
    assert len(result["hits"]) == 1
    assert result["hits"][0]["score"] == round(2.25 / 61, 8)
    assert result["hits"][0]["fusion"]["channels"] == {
        "model_first": {"rank": 1, "contribution": round(2.25 / 61, 8)}}


def test_hybrid_rejects_nonfinite_rank_weight(monkeypatch):
    hybrid, retriever = in_memory_hybrid(monkeypatch)
    monkeypatch.setattr(hybrid, "CHANNEL_WEIGHTS", {**hybrid.CHANNEL_WEIGHTS, "model_first": float("nan")})
    with pytest.raises(ValueError, match="weight"):
        retriever.retrieve(query="signature", obligation_ids=[], graph_enabled=False)
