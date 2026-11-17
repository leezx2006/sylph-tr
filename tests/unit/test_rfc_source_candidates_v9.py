"""Explicit RFC relations remain source-bound, reviewable, and non-admitted."""

import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_queries import preview_layer1_queries
from sylph_tr.requirements.layer1_schema import iter_facts


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "artifacts/layer1-handoff-20260923"


def _builder():
    script = ROOT / "tools/evaluation/prepare_rfc_source_candidates_v9.py"
    assert script.exists(), "the source-bound v9 relation builder is missing"
    spec = importlib.util.spec_from_file_location("rfc_source_candidates_v9", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v9_adds_only_explicitly_source_bound_relations_and_stays_unreviewed():
    cases = _builder().prepare_revision(ROOT)
    for identity, case in cases.items():
        for kind, value in case.items():
            saved = json.loads((BASE / "real-source-review-v9" / f"{identity}-{kind}.json")
                               .read_text(encoding="utf8"))
            assert value == saved
        old = json.loads((BASE / "real-source-review-v8" / f"{identity}-proposal.json")
                         .read_text(encoding="utf8"))
        proposal, draft, audit = case["proposal"], case["draft"], case["audit"]
        structure = proposal["structure"]
        assert structure["objects"] == old["structure"]["objects"]
        assert structure["modules"] == old["structure"]["modules"]
        assert structure["statements"] == old["structure"]["statements"]
        assert proposal["sections"] == old["sections"]
        assert audit["revision"] == 9
        assert audit["proposal_sha256"] == canonical_sha256(proposal)
        assert audit["draft_sha256"] == draft["draft_sha256"]
        assert audit["independent_semantic_review"] is False
        assert audit["runtime_admission_granted"] is False
        assert audit["normal_generation_eligible"] is False
        assert draft["accepted"] is False
        facts = {fact["id"]: module for module, _, fact in iter_facts(structure)}
        relations = structure["relations"]
        assert relations
        assert any(facts[row["from_id"]] != facts[row["to_id"]] for row in relations)
        assert {row["id"] for row in relations} == set(audit["new_relations"])
        source = case["request"]["natural_language"]
        for row in relations:
            assert row["kind"] == "depends_on"
            assert f"relation/{row['id']}" in audit["task_sufficiency"]["blocking_targets"]
            assert all(source[span["start"]:span["end"]] == span["quote"]
                       for span in row["source"]["spans"])
        preview = preview_layer1_queries(case["request"], proposal, draft,
                                         strategy="B", query_revision="1.6")
        query_text = " ".join(row["text"] for row in preview["query_plan"]["queries"])
        assert any(f'"id":"{row["id"]}"' in query_text for row in relations)
        assert not preview["query_plan"]["omitted_fact_ids"]
        assert not preview["query_plan"]["omitted_relation_ids"]
        added = preview_layer1_queries(case["request"], proposal, draft,
                                       strategy="C", query_revision="1.6")
        assert [json.loads(row["text"])["relations"] for row in added["query_plan"]["queries"]] == [
            json.loads(row["text"])["relations"] for row in preview["query_plan"]["queries"]]
        assert [row["fact_ids"] for row in added["query_plan"]["queries"]] == [
            row["fact_ids"] for row in preview["query_plan"]["queries"]]
        assert not added["query_plan"]["omitted_relation_ids"]
        whole = preview_layer1_queries(case["request"], proposal, draft,
                                       strategy="A", query_revision="1.6")
        assert not whole["query_plan"]["omitted_fact_ids"]
        assert set(whole["query_plan"]["omitted_relation_ids"]) <= {row["id"] for row in relations}
        for arm in (whole, preview, added):
            plan = arm["query_plan"]
            assert sum(len(row["text"]) for row in plan["queries"]) <= plan["budget"]["max_query_chars"]
