"""Dataset contract fixtures, not independently reviewed protocol labels."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input
from sylph_tr.requirements.layer2_outcome import response_contract
from sylph_tr.generation.planning.semantic_action_plan import (
    semantic_action_plan_contract, semantic_action_plan_patch_contract, validate_requirement_environment,
)
from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
from sylph_tr.training import validate_dataset, export_sft_rows, export_preference_rows
from unit.test_layer1_outline import payload, proposal, response
from unit.test_semantic_action_plan import base_environment, base_plan


def sample(task="SemanticPlanGenerate", **extra):
    draft = build_outline(payload(), proposal())
    bundle = resolve_outline(draft, response(draft))["generation_input"]["layer1_output"]
    environment = validate_requirement_environment(base_environment())
    contract = semantic_action_plan_contract(environment)
    candidate = None
    output = base_plan()
    if task == "SemanticPlanRepair":
        bad = base_plan()
        step = next(s for s in bad["steps"] if any(o["kind"] == "sign_registered" for o in s["operations"]))
        original_step = deepcopy(step)
        next(o for o in step["operations"] if o["kind"] == "sign_registered")["key_ref"] = "alice_pk"
        contract = semantic_action_plan_patch_contract(environment, failed_step_id=step["step_id"], role=step["role"])
        candidate = {"candidate": bad, "public_diagnostics": [{"code": "key.kind", "path": "steps[1]"}],
                     "dependencies": {}, "modification_scope": {"kind": "replace_step_operations", "step_id": step["step_id"]}}
        output = {"schema_version": "sylph-tr.semantic-action-plan-patch/1.0", "protocol_id": bad["protocol_id"],
                  "step_id": step["step_id"], "operations": original_step["operations"]}
    if task == "SemanticPlanClarify":
        output = {"status": "needs_clarification", "items": [{"target": {"kind": "field", "id": "key_a", "field": "trust_basis"},
                                                              "reason": "What authenticates the key identity?"}]}
    packet = build_layer2_input(bundle, operation_contract=response_contract(contract), retrieval_context={"status": "no_match", "evidence": []},
                                candidate_context=candidate, environment_public=public_requirement_environment(environment),
                                task_context={"protocol_id": bundle["binding"]["protocol_id"],
                                              "instruction": f"Use the public {task} contract."})
    return {"id": task, "task": task, "split": "train", "protocol_family": "test-fixture-family",
            "source": {"uri": "fixture://public/requirements", "revision": "1", "license": "test-only", "sha256": bundle["binding"]["source_sha256"]},
            "instruction": "Use reviewed requirements and the host contract.", "input": packet, "output": output,
            "lineage": {"source_group": "test-source", "structure_group": "test-structure", "parent_ids": []},
            "audit": {"layer1_input_kind": "synthetic_fixture", "annotation_status": "test_fixture_only",
                      "validation_environment": base_environment(), "reference_answer": "AUDIT_SENTINEL_NOT_MODEL_INPUT"}, **extra}


@pytest.mark.parametrize("task", ["SemanticPlanGenerate", "SemanticPlanRepair", "SemanticPlanClarify"])
def test_three_tasks_export_exact_runtime_packet_and_only_assistant_target(task):
    row = sample(task)
    validation = validate_dataset([row])
    assert validation["passed"], validation["violations"]
    exported = export_sft_rows([row])[0]
    assert 'reviewed requirement context' not in exported['messages'][0]['content']
    assert 'supplied structured requirement context' in exported['messages'][0]['content']
    sent = json.loads(exported["messages"][1]["content"])
    assert sent["source_context"]["documents"][0]["text"].startswith("Alice and Bob")
    assert set(sent["layer1_output"]["structure"]["modules"]) == {"participants", "cryptography", "initial_trust", "interaction", "state_and_threat", "goals"}
    assert any(u["id"] == "key_a/trust_basis" for u in sent["layer1_output"]["unresolved_items"])
    retained = next(item for item in sent["layer1_output"]["unresolved_items"] if item["id"] == "section/participants")
    assert sent["layer1_output"]["sections"]["participants"]["proposed_question"] == retained["question"]
    assert sent == row["input"]
    assert sent["task_context"]["protocol_id"] == sent["layer1_output"]["binding"]["protocol_id"]
    assert sent["schema_version"] == "sylph-tr.layer2-input/1.1"
    assert all(not item["code"].startswith(("field.", "coverage."))
               for item in sent["layer1_output"]["host_consistency"]["diagnostics"])
    assert json.loads(exported["messages"][2]["content"]) == row["output"]
    assert "AUDIT_SENTINEL" not in json.dumps(exported["messages"])
    assert exported["semantic_fidelity_verified"] is False


def test_host_consistency_diagnostics_are_bound_and_legacy_packets_remain_readable():
    packet = sample()["input"]
    bundle = validate_layer2_input(packet)
    assert packet["layer1_output"]["host_consistency"]["diagnostics"] == [
        item for item in bundle["consistency"]["diagnostics"]
        if not item["code"].startswith(("field.", "coverage."))]
    assert "consistent" not in packet["layer1_output"]["host_consistency"]
    assert "semantic_fidelity_passed" not in packet["layer1_output"]["host_consistency"]
    altered = deepcopy(packet)
    altered["layer1_output"]["host_consistency"]["status"] = "no_structural_conflict_found"
    with pytest.raises(ValueError):
        validate_layer2_input(altered)

    legacy = deepcopy(packet)
    legacy["schema_version"] = "sylph-tr.layer2-input/1.0"
    legacy["layer1_output"].pop("host_consistency")
    assert validate_layer2_input(legacy) == bundle


@pytest.mark.parametrize("location", ["root", "retrieval", "candidate"])
def test_export_rejects_hidden_labels_at_model_input_boundaries(location):
    row = sample("SemanticPlanRepair")
    target = row["input"] if location == "root" else row["input"]["retrieval_context" if location == "retrieval" else "candidate_context"]
    target["reference_answer"] = "PRIVATE_TARGET_SENTINEL"
    assert not validate_dataset([row])["passed"]
    with pytest.raises(ValueError): export_sft_rows([row])


@pytest.mark.parametrize("leaked_metadata", [
    {"audit": {"layer1_input_kind": "reviewed_correct"}},
    {"annotation_status": "reviewed"},
    {"reviewed_correct_label_issued": True},
])
def test_review_metadata_cannot_enter_retrieval_context_or_sft_input(leaked_metadata):
    row = sample("SemanticPlanClarify")
    row["input"]["retrieval_context"].update(leaked_metadata)
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    assert not validate_dataset([row])["passed"]
    with pytest.raises(ValueError):
        export_sft_rows([row])


def test_modified_source_or_lost_module_is_not_exported():
    row = sample()
    del row["input"]["layer1_output"]["structure"]["modules"]["goals"]
    assert not validate_dataset([row])["passed"]
    row = sample(); row["input"]["source_context"]["documents"][0]["text"] += " changed"
    assert not validate_dataset([row])["passed"]


def test_host_task_context_is_checked_by_the_shared_runtime_training_builder():
    row = sample()
    bundle = validate_layer2_input(row["input"])
    kwargs = {"operation_contract": row["input"]["operation_contract"],
              "retrieval_context": row["input"]["retrieval_context"]}
    with pytest.raises(ValueError, match="layer2.private_input: property_ast"):
        build_layer2_input(bundle, task_context={"goal_interface": {"property_ast": "hidden"}}, **kwargs)
    with pytest.raises(ValueError, match="layer2.input: unknown task context"):
        build_layer2_input(bundle, task_context={"unreviewed_stage_hint": "guess"}, **kwargs)
    with pytest.raises(ValueError, match="task context protocol differs"):
        build_layer2_input(bundle, task_context={"protocol_id": "AnotherProtocol"}, **kwargs)
    packet = build_layer2_input(bundle, task_context={"protocol_id": bundle["binding"]["protocol_id"],
                                                       "instruction": "Use the public host contract."}, **kwargs)
    assert validate_layer2_input(packet) == bundle
    assert packet["task_context"]["instruction"] == "Use the public host contract."


def test_patch_cannot_escape_reviewed_local_scope_or_be_a_noop():
    row = sample("SemanticPlanRepair")
    row["input"]["candidate_context"]["modification_scope"]["step_id"] = "BobAccept"
    assert not validate_dataset([row])["passed"]
    row = sample("SemanticPlanRepair")
    current = row["input"]["candidate_context"]["candidate"]
    row["output"]["operations"] = next(s["operations"] for s in current["steps"] if s["step_id"] == row["output"]["step_id"])
    assert not validate_dataset([row])["passed"]


@pytest.mark.parametrize("group", ["protocol_family", "source_group", "structure_group", "parent_ids", "source_hash"])
def test_train_dev_test_and_derived_samples_share_one_group_partition(group):
    first = sample()
    second = sample("SemanticPlanClarify", id="other", split="dev", protocol_family="other-family")
    second["lineage"] = {"source_group": "other-source", "structure_group": "other-structure", "parent_ids": []}
    # Different public source so the selected linkage is the only overlapping group.
    second["source"]["sha256"] = "0" * 64
    if group == "protocol_family": second["protocol_family"] = first["protocol_family"]
    elif group == "source_hash": second["source"]["sha256"] = first["source"]["sha256"]
    elif group == "parent_ids":
        first["lineage"]["parent_ids"] = ["shared-parent"]
        second["lineage"]["parent_ids"] = ["shared-parent"]
    else: second["lineage"][group] = first["lineage"][group]
    report = validate_dataset([first, second])
    assert any(v["code"] == "data.group_leakage" for v in report["violations"]), report


def test_source_exposure_cannot_be_evaded_by_changing_the_label_text():
    row = sample("SemanticPlanClarify")
    row["output"]["items"][0]["reason"] += " revised wording"
    report = validate_dataset([row], benchmark_hashes=[row["source"]["sha256"]])
    assert any(v["code"] == "data.source_leakage" for v in report["violations"])


@pytest.mark.parametrize("overlap", ["family", "source"])
def test_structured_training_rejects_retrieved_evidence_from_its_own_case(overlap):
    from unit.test_layer1_rag_comparison import api, inputs

    row = sample()
    comparison = api().prepare_abc_comparison(**inputs())
    row["input"] = comparison["arms"]["B"]["input"]
    assert validate_dataset([row])["passed"]
    evidence = row["input"]["retrieval_context"]["retrieved_cross_family_semantics"][0]
    if overlap == "family":
        evidence["family_id"] = row["protocol_family"]
    else:
        evidence["source_ids"] = [row["source"]["uri"]]
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    report = validate_dataset([row])
    assert any(v["code"] == "data.layer2_contract" and "retrieval" in v["message"]
               for v in report["violations"]), report
    with pytest.raises(ValueError, match="retrieval"):
        export_sft_rows([row])


def test_generic_evidence_list_cannot_bypass_training_source_isolation():
    row = sample()
    row["input"]["retrieval_context"] = {"status": "found", "evidence": [{
        "document_id": "same-source-card", "family_id": "some-other-family",
        "source_ids": [row["source"]["uri"]], "semantic_intent": "Use the reference protocol."}]}
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    report = validate_dataset([row])
    assert any(v["code"] == "data.layer2_contract" and "retrieval" in v["message"]
               for v in report["violations"]), report


@pytest.mark.parametrize("overlap", ["family", "source"])
def test_retrieved_units_cannot_bypass_training_source_isolation(overlap):
    row = sample()
    unit = {"document_id": "retriever-native-card", "family_id": "unrelated-family",
            "source_ids": ["https://example.org/unrelated"], "semantic_intent": "An advisory pattern."}
    row["input"]["retrieval_context"] = {"retrieved_units": [unit]}
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    assert validate_dataset([row])["passed"]
    if overlap == "family":
        unit["family_id"] = row["protocol_family"]
    else:
        unit["source_ids"] = [row["source"]["uri"]]
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    report = validate_dataset([row])
    assert any(v["code"] == "data.layer2_contract" and "retrieval" in v["message"]
               for v in report["violations"]), report


def test_rfc_source_format_alias_cannot_bypass_training_source_isolation():
    row = sample()
    row["source"]["uri"] = "https://www.rfc-editor.org/rfc/rfc6238.txt"
    row["input"]["retrieval_context"] = {"retrieved_units": [{
        "document_id": "rfc-html-card", "family_id": "other-family",
        "source_ids": ["https://www.rfc-editor.org/rfc/rfc6238.html#section-5.2"]}]}
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    report = validate_dataset([row])
    assert any(v["code"] == "data.layer2_contract" and "retrieval" in v["message"]
               for v in report["violations"]), report


def test_nested_retrieval_packet_cannot_bypass_training_source_isolation():
    row = sample()
    row["input"]["retrieval_context"] = {"retrieval": {"retrieved_units": [{
        "document_id": "same-family-nested", "family_id": row["protocol_family"],
        "source_ids": ["https://example.org/unrelated"]}]}}
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    report = validate_dataset([row])
    assert any(v["code"] == "data.layer2_contract" and "retrieval" in v["message"]
               for v in report["violations"]), report


def test_missing_environment_is_allowed_for_first_input_and_clarification():
    row = sample("SemanticPlanClarify")
    row["input"].pop("environment_public")
    row["audit"].pop("validation_environment")
    report = validate_dataset([row])
    assert report["passed"], report["violations"]


def test_clarification_must_not_carry_an_unchecked_public_environment():
    row = sample("SemanticPlanClarify")
    row["input"]["environment_public"]["security_goals"] = [{"id": "PRIVATE_EVALUATOR_GOAL"}]
    assert not validate_dataset([row])["passed"]


def test_first_generation_input_does_not_require_an_environment_in_the_prompt():
    row = sample()
    row["input"].pop("environment_public")
    assert validate_dataset([row])["passed"]


def test_a_changed_public_diagnostic_cannot_disguise_a_cross_partition_derivative():
    rows = [sample(), sample("SemanticPlanRepair", id="repair", split="dev")]
    rows[1]["lineage"]["parent_ids"] = [rows[0]["id"]]
    rows[1]["input"]["candidate_context"]["public_diagnostics"] = [{"code": "another_public_failure", "path": "steps[1]"}]
    report = validate_dataset(rows)
    assert any(v["code"] == "data.group_leakage" for v in report["violations"])
    with pytest.raises(ValueError): export_sft_rows(rows)


def test_invalid_action_label_is_rejected_by_host_semantics_not_only_json_shape():
    row = sample()
    step = next(s for s in row["output"]["steps"] if any(o["kind"] == "sign_registered" for o in s["operations"]))
    next(o for o in step["operations"] if o["kind"] == "sign_registered")["key_ref"] = "alice_pk"
    assert not validate_dataset([row])["passed"]


def test_structured_preference_export_uses_the_same_public_packet_without_row_instruction():
    row = sample()
    row["rejected_output"] = {"status": "invalid_candidate"}
    row["instruction"] = "PRIVATE_EVALUATOR_GOAL_SENTINEL"

    exported = export_preference_rows([row])[0]
    assert json.loads(exported["prompt"]) == row["input"]
    assert "PRIVATE_EVALUATOR_GOAL_SENTINEL" not in exported["prompt"]
    assert exported["semantic_fidelity_verified"] is False
    assert exported["layer1_input_kind"] == "synthetic_fixture"


def test_preference_export_rejects_leaked_structured_input_and_cross_split_derivatives():
    row = sample()
    row["rejected_output"] = {"status": "invalid_candidate"}
    row["input"]["retrieval_context"]["reference_answer"] = "PRIVATE_LABEL"
    row["input"]["retrieval_context_sha256"] = canonical_sha256(row["input"]["retrieval_context"])
    with pytest.raises(ValueError, match="dataset validation failed"):
        export_preference_rows([row])

    first = sample()
    first["rejected_output"] = {"status": "invalid_candidate"}
    sibling = sample("SemanticPlanClarify", id="sibling", split="dev")
    sibling["lineage"]["parent_ids"] = [first["id"]]
    with pytest.raises(ValueError, match="dataset validation failed"):
        export_preference_rows([first, sibling])


def test_preference_export_rejects_private_or_identical_negative_labels():
    row = sample()
    row["rejected_output"] = {"reference_answer": "PRIVATE_LABEL"}
    with pytest.raises(ValueError, match="dataset validation failed"):
        export_preference_rows([row])

    row = sample()
    row["rejected_output"] = deepcopy(row["output"])
    with pytest.raises(ValueError, match="dataset validation failed"):
        export_preference_rows([row])


@pytest.mark.parametrize("exporter,excluded_set", [
    (export_sft_rows, "benchmark_hashes"),
    (export_preference_rows, "rag_hashes"),
])
def test_training_exports_apply_the_supplied_source_exclusion_sets(exporter, excluded_set):
    row = sample()
    row["rejected_output"] = {"status": "invalid_candidate"}
    assert exporter([row], **{excluded_set: ["0" * 64]})
    with pytest.raises(ValueError, match="data.source_leakage"):
        exporter([row], **{excluded_set: [row["source"]["sha256"]]})


@pytest.mark.parametrize("input_kind,annotation_status", [
    ("reviewed_correct", "pending_review"),
    ("reviewed_correct", "test_fixture_only"),
    ("synthetic_fixture", "reviewed"),
    ("synthetic_fixture", "pending_review"),
])
def test_contradictory_input_review_labels_cannot_enter_sft_export(input_kind, annotation_status):
    row = sample("SemanticPlanClarify")
    row["audit"].update(layer1_input_kind=input_kind, annotation_status=annotation_status)
    report = validate_dataset([row])
    assert not report["passed"]
    assert any(v["code"] == "data.layer2_contract" and "layer2.audit" in v["message"] for v in report["violations"])
    with pytest.raises(ValueError, match="dataset validation failed"):
        export_sft_rows([row])


@pytest.mark.parametrize("input_kind,annotation_status", [
    ("reviewed_correct", "reviewed"),
    ("observed_layer1", "pending_review"),
    ("observed_layer1", "reviewed"),
])
def test_consistent_host_annotations_remain_metadata_without_fidelity_authority(input_kind, annotation_status):
    row = sample("SemanticPlanClarify")
    row["audit"].update(layer1_input_kind=input_kind, annotation_status=annotation_status)
    if input_kind == 'reviewed_correct':
        from unit.test_requirement_gaps import _source_review
        row['audit']['source_interpretation_review'] = _source_review(validate_layer2_input(row['input']))
    exported = export_sft_rows([row])[0]
    assert exported["layer1_input_kind"] == input_kind
    assert exported["annotation_status"] == annotation_status
    assert exported["semantic_fidelity_verified"] is False
    assert json.loads(exported["messages"][1]["content"]) == row["input"]


def test_reviewed_correct_clarification_cannot_skip_source_interpretation_review():
    from sylph_tr.training.layer2 import validate_layer2_sample

    row = sample('SemanticPlanClarify')
    row['audit'].update(layer1_input_kind='reviewed_correct', annotation_status='reviewed')
    with pytest.raises(ValueError, match='source.interpretation_review'):
        validate_layer2_sample(row)
