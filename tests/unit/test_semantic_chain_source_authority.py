"""Source-backed edits versus unknown requirements and explicit design holes."""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_plan import (
    compile_semantic_action_plan, validate_requirement_environment, SemanticActionError,
)
from sylph_tr.generation.repair.semantic_repair_authority import (
    build_repair_authority, validate_repair_candidate, validate_design_repair, RepairAuthorityError,
)
from unit.test_semantic_repair_authority import stage_job
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_protocol_document_contract import document_contract, SOURCE
from sylph_tr.hashing import text_sha256


def binding_fixture():
    raw = base_environment()
    raw['semantic_relations'] = {'transcripts': {'auth_transcript': ['alice_id', 'bob_id', 'challenge']},
        'authentications': {}, 'dh_exchanges': {}, 'hash_bindings': {}}
    env = validate_requirement_environment(raw)
    good = base_plan()
    parent = deepcopy(good)
    parent['steps'][1]['operations'][1]['components'] = ['alice_id', 'challenge']
    with pytest.raises(SemanticActionError) as caught:
        compile_semantic_action_plan(parent, env)
    assert caught.value.code == 'requirement.transcript_component_mismatch'
    job = stage_job()
    source = SOURCE + ' The signed transcript explicitly contains Alice, Bob, and the challenge in that order.'
    job.task_mode, job.natural_language = 'model_existing', source
    job.document_contract = document_contract()
    job.document_contract['task_mode'] = 'model_existing'
    job.document_contract['source']['sha256'] = text_sha256(source)
    job.document_contract['obligations'].append({
        'id': 'explicit-bindings', 'category': 'cryptographic_structure',
        'source_spans': [{'start': 0, 'end': len(source), 'quote': source}],
        'target': {'artifact': 'semantic_action_plan', 'pointer': '/steps/1/operations/1/components'},
        'expected': ['alice_id', 'bob_id', 'challenge'],
    })
    return env, parent, good, job, caught.value.to_data()


def test_declared_identity_binding_omission_can_be_corrected_without_changing_contract():
    env, parent, candidate, job, diagnostic = binding_fixture()
    unchanged = deepcopy(job.document_contract)
    scope = build_repair_authority(parent, env, diagnostic, job=job, candidate_id='parent')
    assert scope['repair_allowed'] is True
    checked = validate_repair_candidate(scope, parent, candidate, env, diagnostic, job=job, candidate_id='parent')
    assert checked['requires_complete_reverification'] is True
    assert checked['semantic_preservation_proved'] is False
    assert compile_semantic_action_plan(candidate, env)['compiled_protocol']['local_derivability']['passed'] is True
    assert job.document_contract == unchanged


def test_unknown_source_binding_is_not_permission_to_choose_a_secure_binding():
    env, parent, candidate, job, diagnostic = binding_fixture()
    job.document_contract['ambiguities'] = [{'id': 'binding-unknown', 'description': 'Which identities are signed is unspecified.',
        'source_spans': [{'start': 0, 'end': len(SOURCE), 'quote': SOURCE}]}]
    scope = build_repair_authority(parent, env, diagnostic, job=job, candidate_id='parent')
    with pytest.raises(RepairAuthorityError, match='clarification'):
        validate_repair_candidate(scope, parent, candidate, env, diagnostic, job=job, candidate_id='parent')


def test_explicit_design_hole_allows_only_named_message_fields_not_security_goals():
    env = validate_requirement_environment(base_environment())
    job = stage_job()
    job.natural_language, job.document_contract = SOURCE, document_contract()
    job.document_contract['holes'] = [{'id': 'challenge-envelope',
        'source_spans': [{'start': 0, 'end': len(SOURCE), 'quote': SOURCE}],
        'allowed_values': [['challenge'], ['challenge', 'alice_id']],
        'target': {'artifact': 'requirement_environment', 'pointer': '/messages/0/fields'}}]
    changed = deepcopy(env.normalized)
    changed['messages'][0]['fields'].append('alice_id')
    updated = validate_requirement_environment(changed)
    audit = validate_design_repair(base_plan(), base_plan(), env, updated, job=job)
    assert audit['requires_complete_reverification'] is True
    with pytest.raises(RepairAuthorityError, match='authorized_revision'):
        validate_design_repair(base_plan(), base_plan(), env, updated, job=job, host_contract={'task_id': 'frozen'})
    changed['security_goals'][0]['id'] = 'ReplacementGoal'
    with pytest.raises(RepairAuthorityError, match='outside_design_hole'):
        validate_design_repair(base_plan(), base_plan(), env, validate_requirement_environment(changed), job=job)
