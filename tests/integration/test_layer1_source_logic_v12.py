"""A source disjunction must survive extraction, handoff, and public Layer 2 input."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import build_handoff, review_structure, validate_structure
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer2_input import (build_layer2_input, layer2_instructions,
                                                 validate_layer2_input)
from sylph_tr.requirements.layer1_queries import build_layer1_queries, validate_layer1_query_plan
from sylph_tr.requirements.requirement_outline import build_outline
from sylph_tr.requirements.layer1_gaps import (build_gap_view, require_reviewed_task_scope,
                                                 validate_source_interpretation_review)
from sylph_tr.requirements.layer2_outcome import RequirementInformationNeeded, require_consistent_input
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.rag.crypto_lexical import project_layer1_query_text


ROOT = Path(__file__).resolve().parents[2]
LEGACY_FIXTURE = ROOT / "tests/fixtures/rfc_v22_totp_analyst_candidate_v2"
FIXTURE = ROOT / "tests/fixtures/rfc_v25_totp_key_identity_candidate_v1"


def v23_case():
    request = json.loads((FIXTURE / "request.json").read_text(encoding="utf8"))
    proposal = json.loads((FIXTURE / "proposal.json").read_text(encoding="utf8"))
    return request, proposal


def draft_and_handoff(request, proposal):
    compiled, receipt = compile_anchored_extraction(proposal, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=receipt["section_source_spans"])
    documents = [{"id": "original", "kind": "original", "text": request["natural_language"]}]
    review = review_structure(draft["structure"], documents, decisions=[], supplements=[])
    sections = {key: {"text": row["text"], "retain_unknown": bool(row["question"]),
                      "origin": "confirmed_proposal"} for key, row in draft["sections"].items()}
    return draft, build_handoff(draft=draft, reviewed_sections=sections, review=review,
                                answers_sha256="0" * 64)


def test_v23_carries_unselected_source_alternatives_to_layer2():
    request, proposal = v23_case()
    draft, handoff = draft_and_handoff(request, proposal)
    logic = handoff["structure"]["logic_groups"][0]
    assert logic["operator"] == "at_least_one"
    assert [branch["id"] for branch in logic["alternatives"]] == ["shared_secret", "secret_transformation"]
    assert "data_secret_transformation_knowledge" in logic["alternatives"][1]["object_ids"]
    assert "key_unique_secret" not in {row["id"] for row in handoff["structure"]["objects"]}
    assert logic["source"]["spans"][0]["quote"].startswith("R2:")
    coverage = next(row for row in handoff["coverage"]["statements"]
                    if row["statement_id"] == "stmt_001")
    assert coverage["logic_group_ids"] == [logic["id"]]
    assert any(row["code"] == "logic.alternatives_unselected" for row in draft["consistency"]["diagnostics"])
    assert draft["consistency"]["status"] == "needs_review"
    packet = build_layer2_input(handoff, operation_contract={}, retrieval_context={})
    assert packet["layer1_output"]["structure"]["logic_groups"] == [logic]
    assert "unselected source alternatives" in layer2_instructions(packet)
    assert validate_layer2_input(packet) == handoff
    gaps = build_gap_view(handoff, candidate_id="r2", phase="initial", max_chars=50000)
    assert any(row["id"] == "logic/logic_r2_secret_acquisition" for row in gaps["items"])
    with pytest.raises(RequirementInformationNeeded) as caught:
        require_consistent_input(handoff)
    assert caught.value.status == "unsupported"
    assert any(item["target"] == {"kind": "statement", "id": "stmt_001", "field": None}
               and item["source"] == logic["source"] for item in caught.value.items)


@pytest.mark.parametrize("change", ["old_version", "missing_statement", "uncited_statement",
                                     "missing_object", "duplicate_branch", "injected_selection",
                                     "injected_branch"])
def test_v23_rejects_invalid_or_implicitly_selected_alternatives(change):
    request, proposal = v23_case()
    group = proposal["structure"]["logic_groups"][0]
    if change == "old_version":
        proposal["schema_version"] = "sylph-tr.layer1-extraction/2.2"
        proposal["structure"]["schema_version"] = "sylph-tr.layer1-structure/1.1"
    elif change == "missing_statement":
        group["statement_ids"] = ["stmt_missing"]
    elif change == "uncited_statement":
        group["statement_ids"] = ["stmt_002"]
    elif change == "missing_object":
        group["alternatives"][0]["object_ids"].append("missing_object")
    elif change == "duplicate_branch":
        group["alternatives"][1]["id"] = group["alternatives"][0]["id"]
    elif change == "injected_branch":
        group["alternatives"][1]["text"] = "a trusted hardware oracle chooses the branch"
    else:
        group["selected_branch_id"] = "shared_secret"
    with pytest.raises(ValueError):
        draft_and_handoff(request, proposal)


def test_legacy_v22_structure_remains_unchanged():
    request = json.loads((LEGACY_FIXTURE / "request.json").read_text(encoding="utf8"))
    proposal = json.loads((LEGACY_FIXTURE / "proposal.json").read_text(encoding="utf8"))
    compiled, _ = compile_anchored_extraction(proposal, source_text=request["natural_language"])
    checked = validate_structure(compiled["structure"], [{"id": "original", "kind": "original",
                                                           "text": request["natural_language"]}])
    assert checked["schema_version"] == "sylph-tr.layer1-structure/1.1"
    assert "logic_groups" not in checked


def accepted_source_review(bundle, *, with_logic=False):
    body = {"schema_version": "sylph-tr.source-interpretation-review/1.1" if with_logic
            else "sylph-tr.source-interpretation-review/1.0",
            "layer1_output_sha256": bundle["content_sha256"],
            "source_sha256": bundle["binding"]["source_sha256"], "reviewer_id": "test-reviewer",
            "statement_decisions": [{"statement_id": row["id"], "snapshot_sha256": canonical_sha256(row),
                                     "verdict": "accepted", "rationale": "test fixture only"}
                                    for row in bundle["structure"]["statements"]],
            "object_decisions": [{"object_id": row["id"], "snapshot_sha256": canonical_sha256(row),
                                  "verdict": "accepted", "rationale": "test fixture only"}
                                 for row in bundle["structure"]["objects"]],
            "field_decisions": [{"field_id": f"{fact['id']}/{name}",
                                 "snapshot_sha256": canonical_sha256({"fact": fact, "field": name,
                                                                        "field_source": fact["source"]}),
                                 "verdict": "accepted", "rationale": "test fixture only"}
                                for _, _, fact in iter_facts(bundle["structure"])
                                for name in fact["fields"]]}
    if with_logic:
        body["logic_decisions"] = [{"logic_id": row["id"], "snapshot_sha256": canonical_sha256(row),
                                    "verdict": "accepted", "rationale": "test fixture only"}
                                   for row in bundle["structure"]["logic_groups"]]
    return {**body, "review_sha256": canonical_sha256(body)}


def test_v12_source_logic_cannot_be_silently_approved_by_old_audit():
    request, proposal = v23_case()
    _, handoff = draft_and_handoff(request, proposal)
    with pytest.raises(ValueError, match="logic"):
        validate_source_interpretation_review(handoff, accepted_source_review(handoff))
    revised = validate_source_interpretation_review(handoff, accepted_source_review(handoff, with_logic=True))
    assert revised["unapproved_targets"] == []
    assert revised["semantic_fidelity_verified"] is False


def test_v12_required_statement_cannot_omit_its_source_disjunction_from_task_scope():
    request, proposal = v23_case()
    _, handoff = draft_and_handoff(request, proposal)
    required = ["statement/stmt_001"]
    scope = {"task_id": "totp_r2", "required_targets": required,
             "layer1_output_sha256": handoff["content_sha256"]}
    base = {"schema_version": "sylph-tr.task-scope-review/1.0",
            "layer1_output_sha256": handoff["content_sha256"],
            "source_sha256": handoff["binding"]["source_sha256"],
            "task_id": "totp_r2", "required_targets": required, "reviewer_id": "test-reviewer",
            "statement_decisions": [{"statement_id": row["id"],
                                     "disposition": "required" if row["id"] == "stmt_001" else "out_of_scope",
                                     "rationale": "test fixture only"}
                                    for row in handoff["structure"]["statements"]],
            "relation_decisions": [{"relation_id": row["id"], "disposition": "out_of_scope",
                                    "rationale": "test fixture only"}
                                   for row in handoff["structure"]["relations"]]}
    audit = {"source_interpretation_review": accepted_source_review(handoff, with_logic=True),
             "task_scope": scope, "task_scope_review": {**base, "review_sha256": canonical_sha256(base)}}
    with pytest.raises(ValueError, match="logic"):
        require_reviewed_task_scope(handoff, audit)

    revised = deepcopy(base)
    revised["schema_version"] = "sylph-tr.task-scope-review/1.1"
    revised["logical_decisions"] = [{"logic_id": "logic_r2_secret_acquisition",
                                     "disposition": "out_of_scope", "rationale": "test fixture only"}]
    audit["task_scope_review"] = {**revised, "review_sha256": canonical_sha256(revised)}
    with pytest.raises(ValueError, match="logic"):
        require_reviewed_task_scope(handoff, audit)


def test_v12_required_logic_cannot_mark_cited_statement_out_of_scope():
    request, proposal = v23_case()
    _, handoff = draft_and_handoff(request, proposal)
    required = ["logic/logic_r2_secret_acquisition"]
    scope = {"task_id": "totp_r2", "required_targets": required,
             "layer1_output_sha256": handoff["content_sha256"]}
    review = {"schema_version": "sylph-tr.task-scope-review/1.1",
              "layer1_output_sha256": handoff["content_sha256"],
              "source_sha256": handoff["binding"]["source_sha256"],
              "task_id": "totp_r2", "required_targets": required,
              "reviewer_id": "test-reviewer",
              "statement_decisions": [{"statement_id": row["id"], "disposition": "out_of_scope",
                                       "rationale": "test fixture only"}
                                      for row in handoff["structure"]["statements"]],
              "relation_decisions": [{"relation_id": row["id"], "disposition": "out_of_scope",
                                      "rationale": "test fixture only"}
                                     for row in handoff["structure"]["relations"]],
              "logical_decisions": [{"logic_id": "logic_r2_secret_acquisition",
                                     "disposition": "required", "rationale": "test fixture only"}]}
    audit = {"source_interpretation_review": accepted_source_review(handoff, with_logic=True),
             "task_scope": scope,
             "task_scope_review": {**review, "review_sha256": canonical_sha256(review)}}
    with pytest.raises(ValueError, match="required source support"):
        require_reviewed_task_scope(handoff, audit)


@pytest.mark.parametrize("strategy", ["A", "B", "C"])
def test_v18_retrieval_query_preserves_disjunction_and_lists_any_omission(strategy):
    request, proposal = v23_case()
    _, handoff = draft_and_handoff(request, proposal)
    with pytest.raises(ValueError, match="1.8"):
        build_layer1_queries(handoff, strategy=strategy, query_revision="1.7")
    plan = build_layer1_queries(handoff, strategy=strategy, query_revision="1.8")
    assert plan["schema_version"] == "sylph-tr.layer1-query-plan/1.8"
    assert plan["omitted_logic_group_ids"] == []
    assert any("logic_r2_secret_acquisition" in query["text"] for query in plan["queries"])
    semantic_text = [piece for query in plan["queries"]
                     for piece in project_layer1_query_text(query["text"])]
    assert any("share the same secret" in piece for piece in semantic_text)
    assert any("secret transformation" in piece for piece in semantic_text)
    assert validate_layer1_query_plan(plan) is None


def test_semantic_query_projection_reads_alternative_text_not_only_fact_text():
    query = {"modules": ["initial_trust"], "objects": [], "facts": [], "relations": [],
             "sections": [], "modeling_questions": [],
             "logic_groups": [{"id": "g1", "operator": "at_least_one",
                               "statement_ids": ["s1"],
                               "alternatives": [{"id": "a", "text": "shared secret",
                                                 "object_ids": ["key1"]},
                                                {"id": "b", "text": "secret transformation",
                                                 "object_ids": ["key1"]}]}]}
    pieces = project_layer1_query_text(json.dumps(query))
    assert "shared secret" in pieces
    assert "secret transformation" in pieces
    assert "at least one source alternative" in pieces


def test_v12_and_v23_static_schemas_match_runtime_shapes():
    from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
    from sylph_tr.requirements.layer1_schema import STRUCTURE_VERSION_12, structure_schema

    folder = ROOT / "docs/contracts"
    structure = json.loads((folder / "layer1-structure-1.2.schema.json").read_text(encoding="utf8"))
    assert structure == structure_schema(version=STRUCTURE_VERSION_12)
    extraction = json.loads((folder / "layer1-extraction-2.3.schema.json").read_text(encoding="utf8"))
    extraction.pop("$comment")
    extraction["$defs"]["citation_id"] = {"type": "string", "enum": ["source_0001"]}
    assert extraction == anchored_extraction_schema("sample source", revision="2.3")


def test_runtime_opt_in_v23_requests_logic_schema_and_returns_unconfirmed_draft(tmp_path):
    from integration.test_semantic_action_server_adapter import _runtime
    request, proposal = v23_case()
    schemas = []
    runtime = _runtime(tmp_path)
    try:
        def model(**kwargs):
            schemas.append(kwargs["response_schema"])
            return {"choices": [{"finish_reason": "stop",
                                 "message": {"content": json.dumps(proposal)}}],
                    "_sylph_structured_output": {"requested": "json_object", "used": "json_object",
                                                  "strict": False, "downgrade_reason": None}}

        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert len(schemas) == 1
        assert schemas[0]["properties"]["schema_version"]["const"] == "sylph-tr.layer1-extraction/2.3"
        assert draft["structure"]["logic_groups"][0]["operator"] == "at_least_one"
        assert draft["accepted"] is False
        assert draft["semantic_fidelity_passed"] is False
    finally:
        runtime.close()


def test_v18_offline_abc_keeps_common_logic_input_without_generation_authority():
    from sylph_tr.evaluation.layer1_rag_comparison import prepare_abc_comparison

    request, proposal = v23_case()
    _, handoff = draft_and_handoff(request, proposal)
    packet = build_layer2_input(handoff, operation_contract={}, retrieval_context={})
    comparison = prepare_abc_comparison(
        case_id="r2-logic-preview", model_input=packet,
        model_config={"provider": "deepseek", "model": "test", "revision": None, "temperature": 0},
        budget={"max_calls_per_arm": 1, "max_message_chars": 500000, "max_output_tokens": 1024},
        audit={"layer1_input_kind": "analyst_development", "annotation_status": "pending_review"},
        trusted_catalog=[], layer1_query_revision="1.8")
    assert comparison["query_projection_version"] == "sylph-tr.layer1-query-plan/1.8"
    assert comparison["generation_scope"] == "retrieval_only_fixed_model_generation_disallowed"
    assert comparison["runtime_admission_granted"] is False
    for arm in ("A", "B", "C"):
        record = comparison["arms"][arm]
        assert "unselected source alternatives" in record["messages"][0]["content"]
        assert "logic_r2_secret_acquisition" in record["messages"][1]["content"]
