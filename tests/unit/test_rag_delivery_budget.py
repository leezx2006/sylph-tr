from __future__ import annotations

import json

from sylph_tr.generation.search import retrieval_search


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
