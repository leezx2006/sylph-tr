"""A human-discovered omission can become a new, independently reviewed candidate."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_source_repair import inspect_candidate


def _screen(query):
    from unit.test_layer1_source_agreement import _response
    return _completion(_response(query, findings=[]))


def test_manual_revision_restores_explicit_unknown_field_as_new_unreviewed_candidate(tmp_path):
    request, complete = valid_case()
    request["source_agreement_gate"] = True
    incomplete = deepcopy(complete)
    target = incomplete["structure"]["modules"]["interaction"]["facts"][1]
    assert target["id"] == "fact_local_check_otp_reuse"
    original_cell = deepcopy(target["fields"]["predicate"])
    target["fields"]["predicate"] = {"status": "not_stated", "value": None,
                                      "question": "What is the repeat rejection rule?"}
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        body = json.loads(kwargs["messages"][1]["content"])
        if "source_agreement_request" in body:
            return _screen(body["source_agreement_request"])
        return _completion(incomplete)

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            parent = runtime.prepare_requirement_clarification(request)
            parent_id = parent["clarification_id"]
            editor = runtime.get_requirement_clarification(parent_id)["revision_editor"]
            assert editor["candidate"] == incomplete
            assert editor["candidate_sha256"] == canonical_sha256(incomplete)
            assert editor["source_segments"]
            corrected = deepcopy(incomplete)
            corrected["structure"]["modules"]["interaction"]["facts"][1]["fields"]["predicate"] = original_cell
            submission = {"action": "submit_revision", "parent_draft_sha256": parent["draft_sha256"],
                          "parent_candidate_sha256": canonical_sha256(incomplete),
                          "parent_review_sha256": parent["source_review"]["review_sha256"],
                          "candidate": corrected, "confirm_model_calls": True,
                          "change_evidence": [{"kind": "fact", "id": target["id"],
                              "source_segment_ids": target["source"]["citation_ids"],
                              "reason": "The cited text explicitly requires repeat OTP rejection"}]}
            with pytest.raises(ValueError, match="binding"):
                runtime.resolve_requirement_clarification(parent_id, {
                    **submission, "parent_candidate_sha256": "0" * 64})
            with pytest.raises(ValueError, match="scope"):
                runtime.resolve_requirement_clarification(parent_id, {
                    **submission, "change_evidence": []})
            with pytest.raises(ValueError, match="source"):
                runtime.resolve_requirement_clarification(parent_id, {
                    **submission, "change_evidence": [{**submission["change_evidence"][0],
                        "source_segment_ids": ["source_nonexistent"]}]})
            child = runtime.resolve_requirement_clarification(parent_id, submission)
        assert child["clarification_id"] != parent_id
        assert child["extraction"]["authority"] == "manual_revision"
        assert child["source_review"]["revision"] == 0
        assert not child["source_review"]["handoff_ready"]
        with pytest.raises(ValueError, match="binding"):
            runtime.resolve_requirement_clarification(child["clarification_id"], {
                "action": "review_source", "review_sha256": parent["source_review"]["review_sha256"],
                "source_assessment": "reviewed", "decisions": []})
        reviewed_child = runtime.resolve_requirement_clarification(child["clarification_id"], {
            "action": "review_source", "review_sha256": child["source_review"]["review_sha256"],
            "source_assessment": "reviewed", "decisions": []})
        assert reviewed_child["handoff_ready"]
        assert runtime.get_requirement_clarification(parent_id)["structure"] == parent["structure"]
        assert runtime.get_requirement_clarification(parent_id)["manual_revision_child_id"] == child["clarification_id"]
        assert runtime._contract_store.load_clarification(parent_id, "manual-revision-1")["child_clarification_id"] == child["clarification_id"]
        assert len(calls) == 3  # extraction, initial screen, revised screen
        assert runtime.resolve_requirement_clarification(parent_id, submission) == child
    finally:
        runtime.close()


def test_manual_revision_can_restore_an_entire_omitted_fact_and_its_statement_mapping(tmp_path):
    request, complete = valid_case()
    request["source_agreement_gate"] = True
    incomplete = deepcopy(complete)
    facts = incomplete["structure"]["modules"]["interaction"]["facts"]
    omitted = next(row for row in facts if row["id"] == "fact_local_check_otp_reuse")
    facts.remove(omitted)
    statement = next(row for row in incomplete["structure"]["statements"]
                     if omitted["id"] in row["fact_ids"])
    statement["fact_ids"].remove(omitted["id"])
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        body = json.loads(kwargs["messages"][1]["content"])
        if "source_agreement_request" not in body:
            return _completion(incomplete)
        query = body["source_agreement_request"]
        response = _screen(query)
        if len(calls) == 2:
            parsed = json.loads(response["choices"][0]["message"]["content"])
            parsed["coverage_findings"] = [{"source_segment_id": "source_0008",
                "candidate_gap": "Repeat OTP check missing", "source_interpretation": "Reject replay",
                "reason": "No interaction fact maps this behavior"}]
            return _completion(parsed)
        return response

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            parent = runtime.prepare_requirement_clarification(request)
            assert parent["source_review"]["findings"][0]["id"].startswith("coverage_")
            review = runtime.resolve_requirement_clarification(parent["clarification_id"], {
                "action": "review_source", "review_sha256": parent["source_review"]["review_sha256"],
                "source_assessment": "not_reviewed", "decisions": [{
                    "id": parent["source_review"]["findings"][0]["id"],
                    "state": "confirmed_error", "reason": "The cited rejection behavior is missing",
                    "source_segment_ids": ["source_0008"]}]})
            with pytest.raises(ValueError, match="no confirmed field error"):
                runtime.resolve_requirement_clarification(parent["clarification_id"], {
                    "action": "repair_source", "review_sha256": review["review_sha256"],
                    "confirm_model_calls": True})
            child = runtime.resolve_requirement_clarification(parent["clarification_id"], {
                "action": "submit_revision", "parent_draft_sha256": parent["draft_sha256"],
                "parent_candidate_sha256": canonical_sha256(incomplete),
                "parent_review_sha256": review["review_sha256"],
                "candidate": complete, "confirm_model_calls": True,
                "change_evidence": [
                    {"kind": "fact", "id": omitted["id"],
                     "source_segment_ids": omitted["source"]["citation_ids"],
                     "reason": "Restore the explicitly required duplicate OTP check"},
                    {"kind": "statement", "id": statement["id"],
                     "source_segment_ids": statement["source"]["citation_ids"],
                     "reason": "Map the restored behavior to its source statement"}]})
        assert child["extraction"]["authority"] == "manual_revision"
        assert not child["source_review"]["handoff_ready"]
        record = runtime._contract_store.load_clarification(parent["clarification_id"], "manual-revision-1")
        assert {row["kind"] for row in record["changed_entities"]} == {"fact", "statement"}
        assert len(calls) == 3
    finally:
        runtime.close()


def test_manual_revision_adds_cited_object_and_relation_as_one_new_version(tmp_path):
    request, parent_candidate = valid_case()
    request['source_agreement_gate'] = True
    revised = deepcopy(parent_candidate)
    new_object = {'id': 'data_otp_reuse_rule', 'kind': 'data', 'name': 'OTP reuse rule',
        'aliases': [], 'scope': {'status': 'specified', 'value': 'protocol', 'question': ''},
        'source': {'kind': 'original_explicit', 'citation_ids': ['source_0008']}}
    new_relation = {'id': 'relation_otp_rule_depends_on_check', 'kind': 'depends_on',
        'from_id': new_object['id'], 'to_id': 'fact_local_check_otp_reuse',
        'source': {'kind': 'original_explicit', 'citation_ids': ['source_0008']}}
    revised['structure']['objects'].append(new_object)
    revised['structure']['relations'].append(new_relation)
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'source_agreement_request' in body:
            return _screen(body['source_agreement_request'])
        return _completion(parent_candidate)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            parent = runtime.prepare_requirement_clarification(request)
            payload = {'action': 'submit_revision',
                'parent_draft_sha256': parent['draft_sha256'],
                'parent_candidate_sha256': canonical_sha256(parent_candidate),
                'parent_review_sha256': parent['source_review']['review_sha256'],
                'candidate': revised, 'confirm_model_calls': True,
                'change_evidence': [
                    {'kind': 'object', 'id': new_object['id'],
                     'source_segment_ids': ['source_0008'], 'reason': 'Reviewer adds cited data'},
                    {'kind': 'relation', 'id': new_relation['id'],
                     'source_segment_ids': ['source_0008'], 'reason': 'Reviewer adds cited relation'}]}
            missing = deepcopy(payload)
            missing['change_evidence'] = missing['change_evidence'][:1]
            with pytest.raises(ValueError, match='scope'):
                runtime.resolve_requirement_clarification(parent['clarification_id'], missing)
            assert len(calls) == 2
            child = runtime.resolve_requirement_clarification(parent['clarification_id'], payload)
        assert child['clarification_id'] != parent['clarification_id']
        assert child['structure']['objects'][-1]['id'] == new_object['id']
        assert child['structure']['relations'][-1]['id'] == new_relation['id']
        assert not child['source_review']['handoff_ready']
        assert not child['semantic_fidelity_passed']
        record = runtime._contract_store.load_clarification(parent['clarification_id'], 'manual-revision-1')
        assert {row['kind'] for row in record['changed_entities']} == {'object', 'relation'}
        assert len(calls) == 3
    finally:
        runtime.close()


def test_manual_deletion_updates_relation_and_statement_without_semantic_approval(tmp_path):
    request, parent_candidate = valid_case()
    request['source_agreement_gate'] = True
    fact_id = 'fact_local_check_otp_reuse'
    fact = next(row for row in parent_candidate['structure']['modules']['interaction']['facts']
                if row['id'] == fact_id)
    statement = next(row for row in parent_candidate['structure']['statements']
                     if fact_id in row['fact_ids'])
    relation = {'id': 'relation_extra_otp_dependency', 'kind': 'depends_on',
                'from_id': fact_id, 'to_id': 'data_otp',
                'source': {'kind': 'model_interpretation', 'citation_ids': ['source_0008']}}
    parent_candidate['structure']['relations'].append(relation)
    revised = deepcopy(parent_candidate)
    revised['structure']['modules']['interaction']['facts'] = [
        row for row in revised['structure']['modules']['interaction']['facts']
        if row['id'] != fact_id]
    revised['structure']['relations'] = [
        row for row in revised['structure']['relations'] if row['id'] != relation['id']]
    revised_statement = next(row for row in revised['structure']['statements']
                             if row['id'] == statement['id'])
    revised_statement['fact_ids'].remove(fact_id)
    dangling_relation = deepcopy(revised)
    dangling_relation['structure']['relations'].append(relation)
    assert any(row['code'] == 'reference.missing' and row['path'].endswith('/from_id')
               for row in inspect_candidate(dangling_relation, source_text=request['natural_language'])['diagnostics'])
    dangling_mapping = deepcopy(revised)
    next(row for row in dangling_mapping['structure']['statements']
         if row['id'] == statement['id'])['fact_ids'].append(fact_id)
    assert any(row['code'] == 'coverage.fact_missing'
               for row in inspect_candidate(dangling_mapping, source_text=request['natural_language'])['diagnostics'])
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'source_agreement_request' in body:
            return _screen(body['source_agreement_request'])
        return _completion(parent_candidate)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            parent = runtime.prepare_requirement_clarification(request)
            payload = {'action': 'submit_revision',
                'parent_draft_sha256': parent['draft_sha256'],
                'parent_candidate_sha256': canonical_sha256(parent_candidate),
                'parent_review_sha256': parent['source_review']['review_sha256'],
                'candidate': revised, 'confirm_model_calls': True,
                'change_evidence': [
                    {'kind': 'fact', 'id': fact_id,
                     'source_segment_ids': fact['source']['citation_ids'],
                     'reason': 'Reviewer proposes removing this modeled fact'},
                    {'kind': 'relation', 'id': relation['id'],
                     'source_segment_ids': relation['source']['citation_ids'],
                     'reason': 'Remove relation with deleted endpoint'},
                    {'kind': 'statement', 'id': statement['id'],
                     'source_segment_ids': statement['source']['citation_ids'],
                     'reason': 'Update mapping affected by the deletion'}]}
            missing_evidence = deepcopy(payload)
            missing_evidence['change_evidence'] = missing_evidence['change_evidence'][:-1]
            with pytest.raises(ValueError, match='scope'):
                runtime.resolve_requirement_clarification(parent['clarification_id'], missing_evidence)
            child = runtime.resolve_requirement_clarification(parent['clarification_id'], payload)
        assert child['clarification_id'] != parent['clarification_id']
        assert child['extraction']['authority'] == 'manual_revision'
        assert not child['source_review']['handoff_ready']
        assert not child['semantic_fidelity_passed']
        assert all(row['id'] != fact_id for row in child['structure']['modules']['interaction']['facts'])
        assert all(row['id'] != relation['id'] for row in child['structure']['relations'])
        record = runtime._contract_store.load_clarification(parent['clarification_id'], 'manual-revision-1')
        assert {row['kind'] for row in record['changed_entities']} == {'fact', 'relation', 'statement'}
        assert runtime.get_requirement_clarification(parent['clarification_id'])['structure'] == parent['structure']
        assert len(calls) == 3
    finally:
        runtime.close()
