"""Public six-module queries and budgeted ranking; synthetic contract fixtures."""
from copy import deepcopy
import importlib
import importlib.util
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
from unit.test_layer1_outline import payload, proposal, response
from unit.test_unified_retrieval_ranking import snapshot


def bundle():
    draft = build_outline(payload(), proposal())
    return resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]


def query_api():
    name = "sylph_tr.requirements.layer1_queries"
    assert importlib.util.find_spec(name), "six-module retrieval query compiler is missing"
    return importlib.import_module(name)


def test_three_strategies_share_budget_and_bind_the_same_reviewed_input():
    api = query_api()
    source = bundle()
    plans = {s: api.build_layer1_queries(source, strategy=s) for s in ("A", "B", "C")}
    assert {p["layer1_output_sha256"] for p in plans.values()} == {source["content_sha256"]}
    assert len({canonical_sha256(p["budget"]) for p in plans.values()}) == 1
    assert len(plans["A"]["queries"]) == 1
    for p in plans.values():
        assert len(p["queries"]) <= p["budget"]["max_queries"]
        assert sum(len(q["text"]) for q in p["queries"]) <= p["budget"]["max_query_chars"]
        assert p["proof_authority"] == "none"
    assert any("sign_m" in q["linked_fact_ids"] for q in plans["B"]["queries"] if "initial_trust" in q["modules"])
    assert not plans["B"]["derived_questions"] and plans["C"]["derived_questions"]
    assert all(q["authority"] == "retrieval_question_not_source_fact" for q in plans["C"]["derived_questions"])
    assert "field_reviews" not in json.dumps(plans)
    assert source == bundle()


@pytest.mark.parametrize("strategy", ["A", "B", "C"])
def test_ranked_context_keeps_isolation_and_total_limits_for_every_strategy(strategy):
    api = query_api()
    source = bundle()
    data = snapshot()
    context = prepare_retrieval_search_context(natural_language="Do not use this unbound summary as the structured query.",
        layer1_output=source, layer1_query_strategy=strategy, candidate_id="case", phase="initial", rag_enabled=True, **data)
    assert context["binding"]["layer1_output_sha256"] == source["content_sha256"]
    assert context["query_context"]["layer1"]["strategy"] == strategy
    assert "hidden canary" not in json.dumps(context["ranking"])
    assert "target" in context["retrieval"]["isolation_audit"]["blocked_document_ids"]
    assert "unbound summary" not in json.dumps(context["ranking"]["public_query"])
    assert len(context["retrieval"]["retrieved_units"]) <= 3
    assert context["delivery"]["actual_chars"] <= context["delivery"]["max_chars"]
    validate_retrieval_search_context(context, benchmark_policy=data["benchmark_policy"])


def test_query_budget_reports_omitted_facts_without_truncating_the_generation_bundle():
    api = query_api()
    source = bundle()
    for obj in source["structure"]["objects"]:
        obj["aliases"] = ["oversized alias " * 100]
    source["content_sha256"] = canonical_sha256({k: v for k, v in source.items() if k != "content_sha256"})
    plan = api.build_layer1_queries(source, strategy="B", max_query_chars=1800)
    assert plan["omitted_fact_ids"]
    assert sum(len(q["text"]) for q in plan["queries"]) <= 1800
    assert len(source["structure"]["objects"][0]["aliases"][0]) > 1000


def test_rehashed_context_cannot_claim_a_different_structured_query_strategy():
    query_api()
    data = snapshot()
    context = prepare_retrieval_search_context(natural_language="public", layer1_output=bundle(),
        candidate_id="case", phase="initial", rag_enabled=True, **data)
    context["query_context"]["layer1"]["strategy"] = "C"
    context["context_sha256"] = canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"})
    with pytest.raises(ValueError, match="query"):
        validate_retrieval_search_context(context, benchmark_policy=data["benchmark_policy"])


def test_runtime_can_pin_relation_first_query_revision_without_changing_full_input():
    data = snapshot()
    source = bundle()
    common = dict(natural_language="public", layer1_output=source, candidate_id="case",
                  phase="initial", rag_enabled=True, **data)
    old = prepare_retrieval_search_context(**common)
    current = prepare_retrieval_search_context(**common, layer1_query_revision="1.6")
    assert old["query_context"]["layer1"]["schema_version"] == "sylph-tr.layer1-query-plan/1.5"
    assert current["query_context"]["layer1"]["schema_version"] == "sylph-tr.layer1-query-plan/1.6"
    assert current["binding"]["layer1_output_sha256"] == source["content_sha256"]
    assert current["binding"]["layer1_query_revision"] == "1.6"
    assert current["context_sha256"] != old["context_sha256"]
    validate_retrieval_search_context(current, benchmark_policy=data["benchmark_policy"])

    current["binding"]["layer1_query_revision"] = "1.5"
    current["context_sha256"] = canonical_sha256({k: v for k, v in current.items() if k != "context_sha256"})
    with pytest.raises(ValueError, match="query"):
        validate_retrieval_search_context(current, benchmark_policy=data["benchmark_policy"])


def test_runtime_can_pin_compact_whole_query_revision_and_reject_cross_version_binding():
    data = snapshot()
    source = bundle()
    context = prepare_retrieval_search_context(
        natural_language="public", layer1_output=source, candidate_id="compact-case",
        phase="initial", rag_enabled=True, layer1_query_revision="1.7", **data)
    plan = context["query_context"]["layer1"]
    assert plan["schema_version"] == "sylph-tr.layer1-query-plan/1.7"
    assert context["binding"]["layer1_query_revision"] == "1.7"
    assert plan["omitted_relation_ids"] == []
    validate_retrieval_search_context(context, benchmark_policy=data["benchmark_policy"])

    altered = deepcopy(context)
    altered["binding"]["layer1_query_revision"] = "1.6"
    altered["context_sha256"] = canonical_sha256({
        key: value for key, value in altered.items() if key != "context_sha256"})
    with pytest.raises(ValueError, match="query"):
        validate_retrieval_search_context(altered, benchmark_policy=data["benchmark_policy"])


def test_runtime_can_pin_clean_query_analysis_and_reject_rehashed_mode_switch():
    from sylph_tr.rag.crypto_lexical import project_layer1_query_text

    data = snapshot()
    context = prepare_retrieval_search_context(
        natural_language="public", layer1_output=bundle(), candidate_id="clean-case",
        phase="initial", rag_enabled=True, layer1_query_revision="1.7",
        query_analysis_revision="1.1", **data)
    assert context["binding"]["query_analysis_revision"] == "1.1"
    assert context["ranking"]["public_query"]["query_analysis_revision"] == "1.1"
    raw = context["query_context"]["layer1"]["queries"][0]["text"]
    audit = context["ranking"]["collections"]["units"]["query_channels"]["whole"]
    assert audit["query_sha256"] == canonical_sha256({
        "semantic_intent": project_layer1_query_text(raw), "query_analysis_revision": "1.1"})
    validate_retrieval_search_context(context, benchmark_policy=data["benchmark_policy"])

    altered = deepcopy(context)
    altered["binding"].pop("query_analysis_revision")
    altered["context_sha256"] = canonical_sha256({
        key: value for key, value in altered.items() if key != "context_sha256"})
    with pytest.raises(ValueError, match="query analysis"):
        validate_retrieval_search_context(altered, benchmark_policy=data["benchmark_policy"])


def test_clean_query_analysis_requires_the_compact_whole_query_shape():
    with pytest.raises(ValueError, match="query analysis.*1.7"):
        prepare_retrieval_search_context(
            natural_language="public", layer1_output=bundle(), candidate_id="wrong-shape",
            phase="initial", rag_enabled=True, layer1_query_revision="1.6",
            query_analysis_revision="1.1", **snapshot())


def test_multiple_queries_fuse_only_supplied_documents_and_zero_match_stays_zero():
    from sylph_tr.rag import ranking
    assert hasattr(ranking, "rank_query_channels"), "multi-query ranking is missing"
    rows = [{"id": "sign", "text": "signature transcript"}, {"id": "state", "text": "linear consume"}, {"id": "none", "text": "zzz"}]
    result = ranking.rank_query_channels(queries={"crypto": "signature", "state": "consume"}, documents=rows, id_key="id")
    assert set(result["ordered_ids"]) == {r["id"] for r in rows}
    assert next(r for r in result["ranked_candidates"] if r["id"] == "none")["score"] == 0
    assert result["candidate_count"] == 3
    assert result == ranking.rank_query_channels(queries={"state": "consume", "crypto": "signature"}, documents=list(reversed(rows)), id_key="id")


def test_section_provenance_is_kept_for_generation_without_repeating_it_in_queries():
    source = bundle(); text = source['source_documents'][0]['text']
    for row in source['sections'].values():
        row['proposed_text'] = text
        row['proposed_source_spans'] = [{'start':0,'end':len(text),'quote':text}]
    source['content_sha256'] = canonical_sha256({k:v for k,v in source.items() if k!='content_sha256'})
    plan = query_api().build_layer1_queries(source,strategy='A')
    delivered = json.loads(plan['queries'][0]['text'])
    assert delivered['sections'], 'fixture must deliver section text to exercise the projection'
    assert all('proposed_text' not in row and 'proposed_source_spans' not in row for row in delivered['sections'])
    assert source['sections']['cryptography']['proposed_source_spans']


def test_unreviewed_query_preview_keeps_source_and_admission_boundary():
    api = query_api()
    request, proposed = payload(), proposal()
    draft = build_outline(request, proposed)
    previews = {strategy: api.preview_layer1_queries(request, proposed, draft, strategy=strategy)
                for strategy in ("A", "B", "C")}
    assert {row["status"] for row in previews.values()} == {"unreviewed_retrieval_preview_only"}
    assert all(row["runtime_admission_granted"] is False and row["normal_generation_eligible"] is False
               for row in previews.values())
    assert {row["source_draft_sha256"] for row in previews.values()} == {draft["draft_sha256"]}
    assert len(previews["A"]["query_plan"]["queries"]) == 1
    assert len(previews["B"]["query_plan"]["queries"]) == 6
    assert previews["C"]["query_plan"]["derived_questions"]
    with pytest.raises(ValueError, match="query"):
        api.validate_layer1_query_plan(previews["A"]["query_plan"])
    assert {canonical_sha256(row["query_plan"]["budget"]) for row in previews.values()} == {
        canonical_sha256(previews["A"]["query_plan"]["budget"])}
    changed = deepcopy(proposed)
    changed["sections"]["cryptography"]["text"] += " invented"
    with pytest.raises(ValueError, match="draft|source|preview"):
        api.preview_layer1_queries(request, changed, draft, strategy="A")


def test_modeling_questions_do_not_displace_rfc_source_facts_under_shared_budget():
    from pathlib import Path

    case = Path(__file__).resolve().parents[2] / "artifacts/layer1-handoff-20260923/real-source-review-v5"
    rows = {kind: json.loads((case / f"rfc9449_fragment-{kind}.json").read_text(encoding="utf8"))
            for kind in ("request", "proposal", "draft")}
    api = query_api()
    b = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"], strategy="B")["query_plan"]
    c = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"], strategy="C")["query_plan"]
    assert b["omitted_fact_ids"] == c["omitted_fact_ids"]
    assert all(bq["fact_ids"] == cq["fact_ids"] and bq["linked_fact_ids"] == cq["linked_fact_ids"]
               for bq, cq in zip(b["queries"], c["queries"]))
    assert c["derived_questions"]
    assert c["omitted_question_fact_ids"]
    for query in c["queries"]:
        content = json.loads(query["text"])
        present = {row["id"] for row in content["facts"]}
        assert all(item["fact_id"] in present for item in content["modeling_questions"])


def test_query_plan_minor_revision_preserves_legacy_read_compatibility():
    api = query_api()
    current = api.build_layer1_queries(bundle(), strategy="C")
    assert current["schema_version"] == "sylph-tr.layer1-query-plan/1.5"
    assert isinstance(current["omitted_question_fact_ids"], list)
    api.validate_layer1_query_plan(current)
    for version in ("sylph-tr.layer1-query-plan/1.0", "sylph-tr.layer1-query-plan/1.1",
                    "sylph-tr.layer1-query-plan/1.2", "sylph-tr.layer1-query-plan/1.3",
                    "sylph-tr.layer1-query-plan/1.4"):
        historical = deepcopy(current)
        historical["schema_version"] = version
        if version.endswith("/1.0"):
            historical.pop("omitted_question_fact_ids")
        historical["query_plan_sha256"] = canonical_sha256({k: v for k, v in historical.items() if k != "query_plan_sha256"})
        api.validate_layer1_query_plan(historical)


def test_opt_in_relation_priority_query_version_is_validated_without_changing_default():
    api = query_api()
    source = bundle()
    plan = api.build_layer1_queries(source, strategy="B", query_revision="1.6")
    assert plan["schema_version"] == "sylph-tr.layer1-query-plan/1.6"
    assert plan["layer1_output_sha256"] == source["content_sha256"]
    assert plan["omitted_relation_ids"] == []
    api.validate_layer1_query_plan(plan)
    missing_ledger = deepcopy(plan)
    missing_ledger.pop("omitted_relation_ids")
    missing_ledger["query_plan_sha256"] = canonical_sha256({
        key: value for key, value in missing_ledger.items() if key != "query_plan_sha256"})
    with pytest.raises(ValueError, match="relation"):
        api.validate_layer1_query_plan(missing_ledger)


def test_rfc_query_projection_keeps_specified_values_and_reduces_omissions():
    from pathlib import Path

    case = Path(__file__).resolve().parents[2] / "artifacts/layer1-handoff-20260923/real-source-review-v5"
    rows = {kind: json.loads((case / f"rfc9449_fragment-{kind}.json").read_text(encoding="utf8"))
            for kind in ("request", "proposal", "draft")}
    facts = {fact["id"]: fact for buckets in rows["draft"]["structure"]["modules"].values()
             for members in buckets.values() for fact in members}
    api = query_api()
    b = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"], strategy="B")["query_plan"]
    c = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"], strategy="C")["query_plan"]
    assert not any(fid.startswith("dpop_check_") or fid == "jwt_signature_check"
                   for fid in b["omitted_fact_ids"])
    assert b["omitted_fact_ids"] == c["omitted_fact_ids"]
    expected_gates = {fid for fid in facts if fid.startswith("dpop_check_") or fid == "jwt_signature_check"}
    interaction = next(query for query in b["queries"] if query["id"] == "interaction")
    assert expected_gates <= set(interaction["fact_ids"])
    for query in b["queries"]:
        for projected in json.loads(query["text"])["facts"]:
            original = facts[projected["id"]]
            for name, cell in projected["fields"].items():
                assert cell["status"] == original["fields"][name]["status"]
                if cell["status"] == "specified":
                    assert cell["value"] == original["fields"][name]["value"]
                elif "cause" in original["fields"][name]:
                    assert cell["cause"] == original["fields"][name]["cause"]
                assert "question" not in cell


@pytest.mark.parametrize("case_id", ["rfc6238_fragment", "rfc9449_fragment"])
def test_c_uses_shared_remaining_budget_for_multiple_modeling_questions(case_id):
    from pathlib import Path

    folder = Path(__file__).resolve().parents[2] / "artifacts/layer1-handoff-20260923/real-source-review-v5"
    rows = {kind: json.loads((folder / f"{case_id}-{kind}.json").read_text(encoding="utf8"))
            for kind in ("request", "proposal", "draft")}
    api = query_api()
    b = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"], strategy="B")["query_plan"]
    c = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"], strategy="C")["query_plan"]
    assert c["schema_version"] == "sylph-tr.layer1-query-preview/1.3"
    assert len(c["derived_questions"]) >= 3
    assert b["omitted_fact_ids"] == c["omitted_fact_ids"] == []
    assert sum(len(row["text"]) for row in c["queries"]) <= 24000
    for bq, cq in zip(b["queries"], c["queries"]):
        assert bq["fact_ids"] == cq["fact_ids"]
        assert bq["linked_fact_ids"] == cq["linked_fact_ids"]
        b_content = json.loads(bq["text"])
        c_content = json.loads(cq["text"])
        c_content["modeling_questions"] = []
        assert b_content == c_content


def test_v14_source_first_budget_restores_dpop_binding_check_before_questions():
    from pathlib import Path

    folder = Path(__file__).resolve().parents[2] / "artifacts/layer1-handoff-20260923/real-source-review-v6"
    rows = {kind: json.loads((folder / f"rfc9449_fragment-{kind}.json").read_text(encoding="utf8"))
            for kind in ("request", "proposal", "draft")}
    api = query_api()
    previews = {arm: api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"],
                                                strategy=arm, query_revision="1.4")
                for arm in ("A", "B", "C")}
    plans = {arm: preview["query_plan"] for arm, preview in previews.items()}
    assert all(plan["omitted_fact_ids"] == [] for plan in plans.values())
    assert all(plan["schema_version"] == "sylph-tr.layer1-query-preview/1.2" for plan in plans.values())
    assert plans["B"]["budget"] == plans["C"]["budget"]
    assert all(bq["fact_ids"] == cq["fact_ids"] and bq["linked_fact_ids"] == cq["linked_fact_ids"]
               for bq, cq in zip(plans["B"]["queries"], plans["C"]["queries"]))
    assert "client_jti_generation_uniqueness" in {
        row["fact_id"] for row in plans["C"]["derived_questions"]}
    assert sum(len(query["text"]) for query in plans["C"]["queries"]) <= 24000
    legacy = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"],
                                        strategy="B", query_revision="1.3")["query_plan"]
    assert legacy["schema_version"] == "sylph-tr.layer1-query-preview/1.1"
    assert "dpop_check_12b" in legacy["omitted_fact_ids"]


def test_v15_deduplicated_objects_keep_v7_source_facts_within_shared_budget():
    from pathlib import Path

    folder = Path(__file__).resolve().parents[2] / "artifacts/layer1-handoff-20260923/real-source-review-v7"
    rows = {kind: json.loads((folder / f"rfc9449_fragment-{kind}.json").read_text(encoding="utf8"))
            for kind in ("request", "proposal", "draft")}
    api = query_api()
    plans = {arm: api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"],
                                              strategy=arm)["query_plan"] for arm in ("A", "B", "C")}
    assert all(plan["schema_version"] == "sylph-tr.layer1-query-preview/1.3" for plan in plans.values())
    assert all(not plan["omitted_fact_ids"] for plan in plans.values())
    assert all(sum(len(q["text"]) for q in plan["queries"]) <= 24000 for plan in plans.values())
    for bq, cq in zip(plans["B"]["queries"], plans["C"]["queries"]):
        assert bq["fact_ids"] == cq["fact_ids"]
        assert bq["linked_fact_ids"] == cq["linked_fact_ids"]
        b = json.loads(bq["text"])
        c = json.loads(cq["text"])
        assert len({obj["id"] for obj in b["objects"]}) == len(b["objects"])
        assert all(isinstance(fact["object_ids"], list) and "objects" not in fact for fact in b["facts"])
        c["modeling_questions"] = []
        assert b == c
    assert "client_dpop_authorization_scheme" in {
        q["fact_id"] for q in plans["C"]["derived_questions"]}
    legacy = api.preview_layer1_queries(rows["request"], rows["proposal"], rows["draft"],
                                        strategy="B", query_revision="1.4")["query_plan"]
    assert "dpop_check_12b" in legacy["omitted_fact_ids"]
