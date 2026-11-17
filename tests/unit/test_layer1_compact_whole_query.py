"""A whole-document baseline must retain explicit relations under the same budget."""

import json
from pathlib import Path

from sylph_tr.requirements.layer1_queries import preview_layer1_queries
from sylph_tr.requirements.layer1_schema import iter_facts


ROOT = Path(__file__).resolve().parents[2]
CASE = ROOT / "artifacts/layer1-handoff-20260923/real-source-review-v12"


def _case(identity):
    return [json.loads((CASE / f"{identity}-{kind}.json").read_text(encoding="utf8"))
            for kind in ("request", "proposal", "draft")]


def test_v17_whole_query_keeps_all_dpop_facts_relations_and_six_modules():
    request, proposal, draft = _case("rfc9449_fragment")
    preview = preview_layer1_queries(request, proposal, draft, strategy="A", query_revision="1.7")
    plan = preview["query_plan"]
    assert plan["schema_version"] == "sylph-tr.layer1-query-preview/1.5"
    assert len(plan["queries"]) == 1
    assert plan["queries"][0]["id"] == "whole"
    content = json.loads(plan["queries"][0]["text"])
    assert set(content["modules"]) == set(proposal["structure"]["modules"])
    assert {row["id"] for row in content["facts"]} == {
        fact["id"] for _, _, fact in iter_facts(proposal["structure"])}
    assert {row["id"] for row in content["relations"]} == {
        row["id"] for row in proposal["structure"]["relations"]}
    assert len({row["id"] for row in content["objects"]}) == len(content["objects"])
    assert plan["omitted_fact_ids"] == []
    assert plan["omitted_relation_ids"] == []
    assert len(plan["queries"][0]["text"]) <= 24000
    assert preview["normal_generation_eligible"] is False


def test_v17_b_and_c_keep_same_source_context_with_questions_only_in_c():
    request, proposal, draft = _case("rfc9449_fragment")
    b = preview_layer1_queries(request, proposal, draft, strategy="B", query_revision="1.7")["query_plan"]
    c = preview_layer1_queries(request, proposal, draft, strategy="C", query_revision="1.7")["query_plan"]
    assert b["schema_version"] == c["schema_version"] == "sylph-tr.layer1-query-preview/1.5"
    assert b["omitted_fact_ids"] == c["omitted_fact_ids"] == []
    assert b["omitted_relation_ids"] == c["omitted_relation_ids"] == []
    for before, after in zip(b["queries"], c["queries"]):
        left, right = json.loads(before["text"]), json.loads(after["text"])
        for key in ("modules", "objects", "facts", "relations", "sections"):
            assert left[key] == right[key]
        assert left["modeling_questions"] == []
    assert c["derived_questions"]
