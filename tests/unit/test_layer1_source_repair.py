"""Replay the two frozen failed Layer 1 outputs without reclassifying them as successes."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.requirement_outline import build_outline
from sylph_tr.requirements.layer1_source_repair import (
    apply_repair_patch, build_repair_context, inspect_candidate,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.source_agreement import build_source_agreement_request, validate_source_agreement_response
from sylph_tr.requirements.source_review import create_review, transition_review


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/layer1_repair_v23"


def original(case):
    request = json.loads((FIXTURES / f"{case}_request.json").read_text(encoding="utf8"))
    response = json.loads((FIXTURES / f"{case}_original_response.json").read_text(encoding="utf8"))
    proposal = json.loads((FIXTURES / f"{case}_original_proposal.json").read_text(encoding="utf8"))
    return request, response, proposal


def test_missing_section_questions_can_be_repaired_without_changing_section_evidence():
    request, response, proposal = original('totp')
    prior = reviewed_context('totp', request, response, proposal)
    valid, _ = apply_repair_patch(proposal, patch_for('totp', prior, proposal), prior,
                                  source_text=request['natural_language'], original_response=response)
    broken = deepcopy(valid)
    for section in broken['sections'].values():
        del section['question']
    before = inspect_candidate(broken, source_text=request['natural_language'])
    assert not before['schema_passed']
    assert len(before['allowed']['section_question_paths']) == 6
    context = build_repair_context(request, response, broken, before, round_index=1)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Restore only the six omitted clarification-question fields',
             'edits': [{'op': 'replace_section_question', 'path': f'/sections/{name}/question',
                        'value': '', 'source_segment_ids': row['citation_ids'],
                        'reason': 'No additional clarification question is proposed'}
                       for name, row in broken['sections'].items()]}
    repaired, receipt = apply_repair_patch(
        broken, patch, context, source_text=request['natural_language'], original_response=response)
    assert receipt['candidate_status'] == 'structurally_valid'
    assert inspect_candidate(repaired, source_text=request['natural_language'])['schema_passed']
    for name, row in broken['sections'].items():
        assert repaired['sections'][name] == {**row, 'question': ''}
    legacy = {**patch, 'schema_version': 'sylph-tr.layer1-repair-patch/1.0'}
    with pytest.raises(ValueError, match='outside diagnosed path'):
        apply_repair_patch(broken, legacy, context,
                           source_text=request['natural_language'], original_response=response)
    beyond_scope = deepcopy(patch)
    beyond_scope['edits'][0]['path'] = '/sections/participants/text'
    with pytest.raises(ValueError, match='outside diagnosed path'):
        apply_repair_patch(broken, beyond_scope, context,
                           source_text=request['natural_language'], original_response=response)


def test_reference_without_any_declared_compatible_object_needs_information():
    request, _, proposal = original('totp')
    report = inspect_candidate(proposal, source_text=request['natural_language'])
    state_path = '/structure/modules/state_and_threat/state_facts/0/fields/state'
    diagnostic = next(row for row in report['diagnostics']
                      if row['path'] == state_path and row['code'] == 'reference.missing')
    assert diagnostic['repairable'] is False
    assert diagnostic['resolution'] == 'information_needed'
    assert state_path not in report['allowed']['cell_paths']


def edit(kind, **kwargs):
    return {"op": kind, "reason": "Repair the diagnosed source interpretation only", **kwargs}


def reviewed_context(case, request, response, proposal):
    """Fixture-only confirmed source finding; raw structural errors grant no deletion."""
    if case == "totp":
        finding = {"fact_id": "fact_state_otp_reuse",
                   "path": "/structure/modules/state_and_threat/state_facts/0/fields/state",
                   "verdict": "insufficient", "source_segment_ids": ["source_0008"],
                   "candidate_interpretation": "An OTP reuse storage state exists",
                   "source_interpretation": "The source requires rejection but leaves storage unspecified",
                   "reason": "The storage mechanism is not stated"}
    else:
        finding = {"fact_id": "fact_key_dpop_nonce",
                   "path": "/structure/modules/interaction/facts/15/fields/key_kind",
                   "verdict": "contradicted", "source_segment_ids": ["source_0021"],
                   "candidate_interpretation": "The server nonce is a key",
                   "source_interpretation": "The server nonce is protocol data",
                   "reason": "The source does not define a nonce key"}
    source = request["natural_language"]
    query = build_source_agreement_request(proposal, source)
    agreement = validate_source_agreement_response(query, {
        "schema_version": "sylph-tr.layer1-source-agreement/1.0",
        "request_sha256": query["request_sha256"],
        "reviewed_fact_ids": [p["fact_id"] for p in query["probes"]],
        "findings": [finding]})
    review = create_review(proposal, source, agreement)
    review = transition_review(review, {
        "review_sha256": review["review_sha256"], "source_assessment": "not_reviewed",
        "decisions": [{"id": review["findings"][0]["id"], "state": "confirmed_error",
                       "reason": "Fixture-confirmed source finding for deletion test",
                       "source_segment_ids": finding["source_segment_ids"]}]}, proposal, source)
    inspected = inspect_candidate(proposal, source_text=source, source_agreement=agreement, source_review=review)
    return build_repair_context(request, response, proposal, inspected, round_index=1,
                                source_agreement=agreement, source_review=review)


def test_confirmed_source_cell_noop_reports_bound_outcome_diagnostic():
    request, response, proposal = original('dpop')
    context = reviewed_context('dpop', request, response, proposal)
    path = '/structure/modules/interaction/facts/15/fields/key_kind'
    assert path in context['allowed']['cell_paths']
    original_cell = proposal['structure']['modules']['interaction']['facts'][15]['fields']['key_kind']
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Fixture no-op', 'edits': [edit('replace_cell', path=path,
            value=deepcopy(original_cell),
            source_segment_ids=proposal['structure']['modules']['interaction'][
                'facts'][15]['source']['citation_ids'])]}
    with pytest.raises(ValueError, match='layer1.repair.no_change') as failure:
        apply_repair_patch(proposal, patch, context,
            source_text=request['natural_language'], original_response=response)
    diagnostic = failure.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-repair-outcome-diagnostic/1.0'
    assert diagnostic['stage'] == 'no_change'
    assert diagnostic['candidate_changed'] is False
    assert diagnostic['parent_candidate_sha256'] == canonical_sha256(proposal)
    assert diagnostic['proposed_candidate_sha256'] == canonical_sha256(proposal)
    assert diagnostic['patch_sha256'] == canonical_sha256(patch)
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == path
    assert diagnostic['current_value'] == original_cell
    assert diagnostic['attempted_value'] == original_cell
    assert diagnostic['expected_kind'] == 'text'
    assert diagnostic['constraints'][0]['code'] == 'repair.no_change'


def patch_for(case, context, proposal):
    structure = proposal["structure"]
    def remove(fact):
        return edit("remove_fact", fact_id=fact["id"],
                    affected_relation_ids=[row["id"] for row in structure["relations"]
                                           if fact["id"] in (row["from_id"], row["to_id"])],
                    source_segment_ids=fact["source"]["citation_ids"])
    if case == "totp":
        message = next(f for f in structure["modules"]["interaction"]["facts"] if f["id"] == "fact_message_otp")
        state = next(f for f in structure["modules"]["state_and_threat"]["state_facts"] if f["id"] == "fact_state_otp_reuse")
        edits = [
            remove(state),
            edit("add_object", for_fact_id=message["id"], source_segment_ids=message["source"]["citation_ids"],
                 object={"id": "message_otp", "kind": "message", "name": "OTP", "aliases": [],
                         "scope": {"status": "specified", "value": "protocol", "question": ""},
                         "source": deepcopy(message["source"])}),
            edit("replace_cell", path="/structure/modules/interaction/facts/0/fields/message",
                 source_segment_ids=message["source"]["citation_ids"],
                 value={"status": "specified", "value": "message_otp", "question": ""}),
        ]
    else:
        message = next(f for f in structure["modules"]["interaction"]["facts"] if f["id"] == "fact_message_dpop_proof")
        key = next(f for f in structure["modules"]["interaction"]["facts"] if f["id"] == "fact_key_dpop_nonce")
        edits = [
            remove(key),
            edit("add_object", for_fact_id=message["id"], source_segment_ids=message["source"]["citation_ids"],
                 object={"id": "message_dpop_proof", "kind": "message", "name": "DPoP proof", "aliases": [],
                         "scope": {"status": "specified", "value": "protocol", "question": ""},
                         "source": deepcopy(message["source"])}),
            edit("replace_cell", path="/structure/modules/interaction/facts/0/fields/message",
                 source_segment_ids=message["source"]["citation_ids"],
                 value={"status": "specified", "value": "message_dpop_proof", "question": ""}),
        ]
    return {"schema_version": "sylph-tr.layer1-repair-patch/1.0",
            "context_sha256": context["context_sha256"], "decision": "patch", "edits": edits,
            "reason": "Use the cited source and preserve its unresolved claims"}


@pytest.mark.parametrize('mutation,expected_path,expected_index', [
    (('decision', []), '/decision', None),
    (('edits', 0, 'op', []), '/edits/0/op', 0),
    (('edits', 0, 'source_segment_ids', 0, []),
     '/edits/0/source_segment_ids/0', 0),
    (('edits', 2, 'path', None), '/edits/2/path', 2),
    (('edits', 2, 'value', 'value', '__delete__'), '/edits/2/value/value', 2),
])
def test_malformed_patch_field_returns_bound_shape_diagnostic(
        mutation, expected_path, expected_index):
    request, response, proposal = original('totp')
    context = reviewed_context('totp', request, response, proposal)
    malformed = deepcopy(patch_for('totp', context, proposal))
    target = malformed
    for part in mutation[:-2]:
        target = target[part]
    field, value = mutation[-2:]
    if value == '__delete__':
        del target[field]
    else:
        target[field] = value
    with pytest.raises(ValueError) as caught:
        apply_repair_patch(proposal, malformed, context,
            source_text=request['natural_language'], original_response=response)
    diagnostic = caught.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-repair-patch-shape-diagnostic/1.0'
    assert diagnostic['path'] == expected_path
    assert diagnostic['edit_index'] == expected_index
    assert diagnostic['constraints']


def test_wrong_key_reference_cannot_authorize_deleting_its_operation():
    request, response, proposal = original("totp")
    proposal = deepcopy(proposal)
    operation = next(f for module in proposal["structure"]["modules"].values()
                     for facts in module.values() if isinstance(facts, list)
                     for f in facts if isinstance(f, dict) and f.get("id") == "fact_operation_totp")
    operation["fields"]["key"]["value"] = "missing_key_typo"
    report = inspect_candidate(proposal, source_text=request["natural_language"])
    assert any(d["code"] == "reference.missing" and d["fact_id"] == operation["id"]
               for d in report["diagnostics"])
    assert operation["id"] not in report["allowed"]["remove_fact_ids"]
    context = build_repair_context(request, response, proposal, report, round_index=1)
    patch = {"schema_version": "sylph-tr.layer1-repair-patch/1.0",
             "context_sha256": context["context_sha256"], "decision": "patch",
             "reason": "Try to delete the operation", "edits": [edit("remove_fact", fact_id=operation["id"],
                 affected_relation_ids=[r["id"] for r in proposal["structure"]["relations"]
                                        if operation["id"] in (r["from_id"], r["to_id"])],
                 source_segment_ids=operation["source"]["citation_ids"])]}
    with pytest.raises(ValueError, match="scope"):
        apply_repair_patch(proposal, patch, context, source_text=request["natural_language"],
                           original_response=response)


@pytest.mark.parametrize("path", [
    ("structure", "modules"), ("structure", "objects"),
    ("structure", "statements"), ("sections", "participants"),
])
def test_malformed_container_is_a_nonlocal_diagnostic_not_a_checker_exception(path):
    request, _, proposal = original("totp")
    proposal = deepcopy(proposal)
    proposal[path[0]][path[1]] = None
    inspection = inspect_candidate(proposal, source_text=request["natural_language"])
    assert inspection["json_passed"] is True
    assert inspection["schema_passed"] is False
    assert inspection["nonlocal_error_paths"]
    assert inspection["allowed"]["cell_paths"] == []
    assert any(row["code"].startswith("schema.") for row in inspection["diagnostics"])


def test_wrong_key_reference_can_be_replaced_without_deleting_operation():
    request, response, proposal = original("totp")
    initial = reviewed_context("totp", request, response, proposal)
    candidate, _ = apply_repair_patch(proposal, patch_for("totp", initial, proposal), initial,
                                       source_text=request["natural_language"], original_response=response)
    operation = next(f for module in candidate["structure"]["modules"].values()
                     for facts in module.values() if isinstance(facts, list)
                     for f in facts if isinstance(f, dict) and f.get("id") == "fact_operation_totp")
    operation["fields"]["key"]["value"] = "missing_key_typo"
    inspection = inspect_candidate(candidate, source_text=request["natural_language"])
    diagnostic = next(d for d in inspection["diagnostics"] if d["fact_id"] == operation["id"]
                      and d["path"].endswith("/key") and d["code"] == "reference.missing")
    assert diagnostic["path"] in inspection["allowed"]["cell_paths"]
    assert operation["id"] not in inspection["allowed"]["remove_fact_ids"]
    context = build_repair_context(request, response, candidate, inspection, round_index=1)
    patch = {"schema_version": "sylph-tr.layer1-repair-patch/1.0",
             "context_sha256": context["context_sha256"], "decision": "patch",
             "reason": "Correct only the mistyped key reference",
             "edits": [edit("replace_cell", path=diagnostic["path"],
                            value={**operation["fields"]["key"], "value": "key_shared_secret"},
                            source_segment_ids=operation["source"]["citation_ids"])]}
    revised, receipt = apply_repair_patch(candidate, patch, context,
                                          source_text=request["natural_language"], original_response=response)
    assert receipt["schema_passed"] is True
    assert any(f["id"] == operation["id"] and f["fields"]["key"]["value"] == "key_shared_secret"
               for module in revised["structure"]["modules"].values()
               for facts in module.values() if isinstance(facts, list)
               for f in facts if isinstance(f, dict) and f.get("kind") == "operation")


@pytest.mark.parametrize("case", ["totp", "dpop"])
def test_frozen_originals_need_confirmed_source_review_for_fact_deletion(case):
    request, response, proposal = original(case)
    before = inspect_candidate(proposal, source_text=request["natural_language"])
    assert not before["schema_passed"] and before["structural_conflicts"]
    assert before["json_passed"] is True
    assert all("related_objects" in row and row["source_positions"] for row in before["diagnostics"])
    assert before["unmapped_statement_ids"]
    assert not before["allowed"]["remove_fact_ids"]
    context = reviewed_context(case, request, response, proposal)
    revised, receipt = apply_repair_patch(proposal, patch_for(case, context, proposal), context,
                                         source_text=request["natural_language"], original_response=response)
    after = inspect_candidate(revised, source_text=request["natural_language"])
    assert after["schema_passed"] and not after["structural_conflicts"]
    compiled, transport = compile_anchored_extraction(revised, source_text=request["natural_language"])
    draft = build_outline(request, compiled, section_source_spans=transport["section_source_spans"])
    assert draft["consistency"]["consistent"] is True
    assert draft["semantic_fidelity_passed"] is False
    assert receipt["parent_candidate_sha256"] == context["parent_candidate_sha256"]
    if case == "totp":
        repeat = next(row for row in revised["structure"]["statements"] if row["id"] == "statement_8")
        assert repeat["status"] == "unresolved"
        assert "fact_local_check_otp_reuse" in repeat["fact_ids"]
        assert "storage mechanism remains unresolved" in repeat["note"]
        assert revised["structure"]["modules"]["state_and_threat"]["state_facts"] == []
    assert proposal == original(case)[2]


def test_stale_context_and_out_of_scope_fabrication_are_rejected():
    request, response, proposal = original("dpop")
    report = inspect_candidate(proposal, source_text=request["natural_language"])
    context = build_repair_context(request, response, proposal, report, round_index=1)
    good = patch_for("dpop", context, proposal)
    stale = deepcopy(good)
    stale["context_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="binding"):
        apply_repair_patch(proposal, stale, context, source_text=request["natural_language"], original_response=response)
    with pytest.raises(ValueError, match="binding"):
        apply_repair_patch(proposal, good, context, source_text=request["natural_language"] + " altered",
                           original_response=response)
    with pytest.raises(ValueError, match="binding"):
        apply_repair_patch(proposal, good, context, source_text=request["natural_language"],
                           original_response={**response, "changed": True})
    old_checker_context = deepcopy(context)
    old_checker_context["checker_revision"] = "review-registry-2"
    old_checker_context["context_sha256"] = canonical_sha256({k: v for k, v in old_checker_context.items()
                                                                if k != "context_sha256"})
    old_checker_patch = deepcopy(good)
    old_checker_patch["context_sha256"] = old_checker_context["context_sha256"]
    with pytest.raises(ValueError, match="binding"):
        apply_repair_patch(proposal, old_checker_patch, old_checker_context,
                           source_text=request["natural_language"], original_response=response)
    forged_context = deepcopy(context)
    forged_context["allowed"]["remove_fact_ids"].append("unrelated_fact")
    forged_context["allowed_scope_sha256"] = canonical_sha256(forged_context["allowed"])
    forged_context["context_sha256"] = canonical_sha256({k: v for k, v in forged_context.items()
                                                          if k != "context_sha256"})
    forged_patch = deepcopy(good)
    forged_patch["context_sha256"] = forged_context["context_sha256"]
    with pytest.raises(ValueError, match="binding"):
        apply_repair_patch(proposal, forged_patch, forged_context,
                           source_text=request["natural_language"], original_response=response)
    invented = deepcopy(good)
    invented["edits"][1]["object"]["kind"] = "key"
    with pytest.raises(ValueError, match="scope|type"):
        apply_repair_patch(proposal, invented, context, source_text=request["natural_language"],
                           original_response=response)
    alias = deepcopy(good)
    alias["edits"][1]["object"]["aliases"] = ["unstated alternate name"]
    with pytest.raises(ValueError, match="aliases"):
        apply_repair_patch(proposal, alias, context, source_text=request["natural_language"],
                           original_response=response)


def test_information_needed_retains_original_candidate():
    request, response, proposal = original("totp")
    report = inspect_candidate(proposal, source_text=request["natural_language"])
    context = build_repair_context(request, response, proposal, report, round_index=1)
    patch = {"schema_version": "sylph-tr.layer1-repair-patch/1.0",
             "context_sha256": context["context_sha256"], "decision": "information_needed",
             "edits": [], "reason": "The source does not specify a storage mechanism"}
    revised, receipt = apply_repair_patch(proposal, patch, context,
                                          source_text=request["natural_language"], original_response=response)
    assert revised == proposal
    assert receipt["decision"] == "information_needed"


def test_atomic_patch_handles_reordered_addition_and_cited_linked_relation():
    request, response, proposal = original("totp")
    proposal = deepcopy(proposal)
    proposal["structure"]["relations"].append({
        "id": "relation_state_repair_probe", "kind": "depends_on",
        "from_id": "fact_local_check_otp_reuse", "to_id": "fact_state_otp_reuse",
        "source": {"kind": "original_explicit", "citation_ids": ["source_0008"]}})
    report = inspect_candidate(proposal, source_text=request["natural_language"])
    context = reviewed_context("totp", request, response, proposal)
    patch = patch_for("totp", context, proposal)
    patch["edits"] = list(reversed(patch["edits"]))
    revised, receipt = apply_repair_patch(proposal, patch, context,
        source_text=request["natural_language"], original_response=response)
    assert all(row["id"] != "relation_state_repair_probe" for row in revised["structure"]["relations"])
    assert {row.get("removed_relation_id") for row in receipt["derived_changes"]} >= {
        "relation_state_repair_probe"}
    compiled, transport = compile_anchored_extraction(revised, source_text=request["natural_language"])
    assert build_outline(request, compiled, section_source_spans=transport["section_source_spans"])[
        "consistency"]["consistent"]


def test_wrong_kind_existing_data_id_can_be_replaced_by_source_bound_message():
    request, response, proposal = original("dpop")
    proposal = deepcopy(proposal)
    proposal["structure"]["modules"]["interaction"]["facts"][0]["fields"]["message"][
        "value"] = "data_dpop_proof_jwt"
    report = inspect_candidate(proposal, source_text=request["natural_language"])
    assert any(row["code"] == "reference.kind" and row["expected_kind"] == "message"
               for row in report["diagnostics"])
    assert "fact_message_dpop_proof" in report["allowed"]["add_message_for_fact_ids"]
    context = reviewed_context("dpop", request, response, proposal)
    revised, _ = apply_repair_patch(proposal, patch_for("dpop", context, proposal), context,
                                    source_text=request["natural_language"], original_response=response)
    assert inspect_candidate(revised, source_text=request["natural_language"])["schema_passed"]
    assert not inspect_candidate(revised, source_text=request["natural_language"])["structural_conflicts"]


def test_source_supported_compound_message_name_need_not_be_contiguous_quote():
    request, response, proposal = original("dpop")
    report = inspect_candidate(proposal, source_text=request["natural_language"])
    context = reviewed_context("dpop", request, response, proposal)
    patch = patch_for("dpop", context, proposal)
    patch["edits"][1]["object"]["name"] = "DPoP proof JWT"
    revised, _ = apply_repair_patch(proposal, patch, context,
                                    source_text=request["natural_language"], original_response=response)
    assert inspect_candidate(revised, source_text=request["natural_language"])["schema_passed"]
