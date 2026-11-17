from __future__ import annotations

import json

from sylph_tr.generation.search import retrieval_search
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from unit.test_knowledge_claim_review import release_v2
from unit.test_layer1_retrieval import bundle


def test_host_delivery_byte_ceiling_omits_complete_cards_and_records_receipt(monkeypatch):
    monkeypatch.setattr(retrieval_search, "atomic_prompt_guidance", lambda *args, **kwargs: {})
    retrieval = {"retrieved_units": [
        {"document_id": "a", "text": "x" * 500},
        {"document_id": "b", "text": "y" * 500}],
        "retrieved_executable_operators": []}
    prompt, receipt = retrieval_search._prompt_projection(retrieval, enabled=True,
        dependencies=None, max_utf8_bytes=750)
    assert [row["document_id"] for row in prompt["retrieved_cross_family_semantics"]] == ["a"]
    assert receipt["omitted_document_ids"] == ["b"]
    assert receipt["actual_utf8_bytes"] == len(json.dumps(prompt, ensure_ascii=False, sort_keys=True).encode("utf-8"))
    assert receipt["actual_utf8_bytes"] <= receipt["max_utf8_bytes"] == 750


def test_six_module_delivery_budget_omits_whole_atomic_advice_before_failing():
    release = release_v2()
    policy = resolve_benchmark_rag_policy(
        "totp-development", host_manifest=release["manifest"])
    context = retrieval_search.prepare_retrieval_search_context(
        natural_language="JWS signature key validation", candidate_id="budget-fixture",
        phase="initial", rag_enabled=True, layer1_output=bundle(),
        layer1_query_strategy="A", benchmark_policy=policy,
        trusted_catalog=release["documents"], ranking_mode="bm25_rrf",
        delivery_token_budget=16000)
    guide = context["prompt_context"]["atomic_guidance"]
    assert guide["omitted_operator_ids"]
    assert all("contract" in row for row in guide["operators"])
    assert context["prompt_context"]["retrieved_cross_family_semantics"]
    assert context["delivery"]["actual_utf8_bytes"] <= 16000
