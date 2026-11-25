"""Explicit key dataflow and joint guards; no protocol-security qualification."""
from copy import deepcopy
import json
from pathlib import Path

import pytest
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.atomic_behavior import operation_identity
from sylph_tr.requirements.requirement_semantic_plan import (
    elaborate_requirement_semantic_plan, requirement_semantic_plan_contract,
)
from sylph_tr.requirements.review_dependencies import dependency_model, dependency_digest
from sylph_tr.requirements.source_semantics import validate_source_semantics
import sylph_tr.requirements.structured_requirement_review as review

FIXTURE = Path(__file__).resolve().parents[1] / 'fixtures/carried_public_key'


def request(name='request.json'):
    return json.loads((FIXTURE / name).read_text(encoding='utf8'))


def environment(value):
    return elaborate_requirement_semantic_plan(value['requirement_semantic_plan'],
        source_text=value['source_text'])['requirement_environment']


def rebuild_atomic(value):
    plan = value['requirement_semantic_plan']
    comparisons = [c for c in plan['behavior_constraints'] if c['kind'] == 'compare']
    plan['atomic_groups'] = [dict(group_id=s['step_id']+'Atomic', role=s['role'],
        operations=[dict(zip(('kind', 'ref'), operation_identity(o, s['role'], comparisons)))
                    for o in s['operations'] if o['kind'] != 'terminate'])
        for s in value['semantic_action_plan']['steps']]


def test_carried_public_key_uses_actual_owner_derivation_wire_binding_and_registry_pin():
    value = request(); env = environment(value)
    key = next(v for v in env['values'] if v['id'] == 'CarriedClientKey')
    assert key['type'] == dict(kind='VerificationKey', owner='Client', key_ref='ClientKeySigningPrivateKey')
    assert key['source'] == 'derived' and key['public'] is False and key['creator'] is None
    assert all('CarriedClientKey' not in r['initial_values'] for r in env['roles'])
    code = compile_semantic_action_plan(value['semantic_action_plan'], env)['compiled_protocol']['model_spthy']
    assert code.encode('utf8') == (FIXTURE / 'model.spthy').read_bytes()
    assert 'CarriedClientKey = pk(ltk_ClientKeySigningPrivateKey)' in code
    assert 'ProofVerified = verify(ProofSig, ProofExpected, CarriedClientKey)' in code
    assert 'Eq(CarriedClientKey, registered_key_ProofVerified)' in code
    assert 'Eq(TokenVerified, true)' in code and 'Eq(ProofVerified, true)' in code
    subjects = {c['goal_id']: c['subject_verified_ref'] for c in env['source_semantics']['goal_contexts']}
    assert subjects == dict(IssuerAuthorization='TokenVerified', RequestAgreement='ProofVerified', ProofSingleAcceptance='ProofVerified')
    assert all(e['guard_verified'] == ['TokenVerified', 'ProofVerified']
               for e in env['events'] if e['kind'] == 'commit')


@pytest.mark.parametrize('fault', ['undeclared_pair', 'duplicate_output', 'collision', 'forged_owner',
    'unknown_trust', 'non_array', 'non_object', 'legacy_version'])
def test_public_key_declaration_cannot_supply_implicit_identity_or_trust(fault):
    value = request(); plan = value['requirement_semantic_plan']; row = plan['public_key_values'][0]
    if fault == 'undeclared_pair': row['key_pair_id'] = 'UndeclaredPair'
    elif fault == 'duplicate_output': plan['public_key_values'].append(deepcopy(row))
    elif fault == 'collision': row['output_ref'] = 'method'
    elif fault == 'forged_owner': row['owner'] = 'ResourceServer'
    elif fault == 'unknown_trust': row['trusted'] = True
    elif fault == 'non_array': plan['public_key_values'] = {}
    elif fault == 'non_object': plan['public_key_values'] = ['CarriedClientKey']
    elif fault == 'legacy_version': plan['schema_version'] = 'sylph-tr.requirement-semantic-plan/2.0'
    with pytest.raises(SemanticActionError): environment(value)


@pytest.mark.parametrize('fault', ['wrong_private_key', 'wrong_private_owner', 'missing_derivation',
    'missing_wire', 'missing_continuation'])
def test_source_declaration_does_not_replace_local_availability(fault):
    value = request('outbox.json' if fault == 'missing_continuation' else 'request.json')
    if fault == 'missing_continuation':
        next(s for s in value['requirement_semantic_plan']['states'] if s['state_id'] == 'ClientProofOutbox')['fields'].remove('CarriedClientKey')
    elif fault == 'missing_wire':
        plan = value['requirement_semantic_plan']
        next(m for m in plan['messages'] if m['message_id'] == 'ProofAccess')['fields'].remove('CarriedClientKey')
        next(c for c in plan['behavior_constraints'] if c['kind'] == 'message_occurrence'
             and c['message_id'] == 'ProofAccess' and c['direction'] == 'receive_message')['receive_fields'].remove('CarriedClientKey')
    else:
        step = next(s for s in value['semantic_action_plan']['steps'] if any(o['kind'] == 'derive_public_key' for o in s['operations']))
        operation = next(o for o in step['operations'] if o['kind'] == 'derive_public_key')
        if fault == 'wrong_private_key': operation['key_ref'] = 'IssuerKeySigningPrivateKey'
        elif fault == 'wrong_private_owner': step['role'] = 'ResourceServer'
        else: step['operations'].remove(operation)
    with pytest.raises(SemanticActionError):
        if fault not in {'missing_continuation', 'missing_wire'}:
            rebuild_atomic(value)
        compile_semantic_action_plan(value['semantic_action_plan'], environment(value))


@pytest.mark.parametrize('fault', ['missing_subject', 'wrong_party', 'not_required', 'null_subject',
    'array_subject', 'legacy_semantics', 'foreign_verifier'])
def test_joint_acceptance_cannot_guess_primary_or_drop_other_parties_checks(fault):
    env = environment(request()); source = deepcopy(env['source_semantics'])
    context = next(c for c in source['goal_contexts'] if c['goal_id'] == 'RequestAgreement')
    if fault == 'missing_subject': del context['subject_verified_ref']
    elif fault == 'wrong_party': context['subject_verified_ref'] = 'TokenVerified'
    elif fault == 'not_required': context['subject_verified_ref'] = 'UnlistedWitness'
    elif fault == 'null_subject': context['subject_verified_ref'] = None
    elif fault == 'array_subject': context['subject_verified_ref'] = []
    elif fault == 'legacy_semantics': source['schema_version'] = 'sylph-tr.source-semantics/2.0'
    else: env['semantic_relations']['authentications']['TokenVerified']['verifier_role'] = 'Client'
    with pytest.raises(SemanticActionError): validate_source_semantics(source, env)


@pytest.mark.parametrize('which', ['TokenVerified', 'ProofVerified'])
def test_each_joint_guard_must_actually_be_executed(which):
    value = request(); plan = value['semantic_action_plan']
    last = next(s for s in plan['steps'] if s['step_id'] == 'ResourceAccept')
    last['operations'] = [o for o in last['operations'] if not (
        o['kind'] == 'verify_registered_signature' and o['output_ref'] == which)]
    with pytest.raises(SemanticActionError): compile_semantic_action_plan(plan, environment(value))


def test_key_declaration_dependency_tracks_real_signing_pair_and_all_consumers():
    plan = request()['requirement_semantic_plan']; model = dependency_model(plan)
    key = 'public_key_values/CarriedClientKey'
    assert any(e['source'] == 'key_pairs/signature/ClientKey' and e['target'] == key
               and e['kind'] == 'public_key_identity' for e in model['edges'])
    assert any(e['source'] == key and e['target'] == 'messages/ProofAccess' for e in model['edges'])
    before = dependency_digest(plan, 'messages/ProofAccess')
    changed = deepcopy(plan); changed['public_key_values'][0]['key_pair_id'] = 'IssuerKey'
    assert before != dependency_digest(changed, 'messages/ProofAccess')
    invalid = deepcopy(plan); invalid['public_key_values'][0]['key_pair_id'] = 'UnknownKey'
    assert any(r['target'] == key and r['ref'] == 'signature:UnknownKey'
               for r in dependency_model(invalid)['unresolved'])


def test_model_cannot_supply_internal_subject_field_or_claim_final_authority():
    plan = request()['requirement_semantic_plan']
    plan['security_intents'][0]['subject_verified_ref'] = 'ProofVerified'
    assert not validate_json_schema(plan, requirement_semantic_plan_contract(plan['protocol_id']))['passed']


def test_carried_key_compilation_cannot_close_the_unsupported_refinement_profile():
    from sylph_tr.verification.canonical_kernel_bridge import BridgeRejected, lower_candidate
    value = request(); env = environment(value)
    projection = compile_semantic_action_plan(value['semantic_action_plan'], env)
    with pytest.raises(BridgeRejected) as rejected:
        lower_candidate(env, value['semantic_action_plan'], projection=projection)
    assert rejected.value.unsupported and rejected.value.code == 'profile.semantic_relation'


def test_legacy_fixture_keeps_environment_without_subject_and_identical_target():
    path = FIXTURE.parent / 'encrypted_sign_and_mac'
    value = json.loads((path / 'request.json').read_text(encoding='utf8')); env = environment(value)
    assert all('subject_verified_ref' not in c for c in env['source_semantics']['goal_contexts'])
    code = compile_semantic_action_plan(value['semantic_action_plan'], env)['compiled_protocol']['model_spthy']
    assert code.encode('utf8') == (path / 'model.spthy').read_bytes()
