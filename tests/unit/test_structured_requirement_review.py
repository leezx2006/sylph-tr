"""Independent public fixtures; no models, hidden tasks or historical records."""
from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan

SOURCE = "Bob creates a fresh challenge and sends it to Alice. Alice signs both identities and the challenge, returning that transcript and its signature. Bob stores the challenge in linear session state and consumes it when verifying before accepting. Both identities are public. Bob trusts Alice's registered key. AliceAuthentication identifies the signing key pair; key registration is repeatable. Require injective agreement. Use a Dolev-Yao network without key compromise and symbolic signatures."
REVIEW_VERSION = "sylph-tr.structured-requirement-review/1.0"


def review_request():
    return dict(intent="extract_protocol_requirements", natural_language=SOURCE,
                protocol_id="SignedChallenge", task_mode="synthesize_new", provider="codex_app_cli",
                confirm_model_calls=True)


def semantic_proposal():
    plan = signed_challenge_requirement_plan()
    # Current review contract requires semantic initialization to be explicit.
    plan['authentications'][0].update(key_pair_id='AliceAuthentication', key_initialization='repeatable')
    plan['messages'][1]['fields'] = ['auth_transcript', 'alice_signature']
    next(r for r in plan['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
         and r.get('direction') == 'receive_message')['receive_fields'] = ['auth_transcript', 'alice_signature']
    # This fixture receives the transcript and verifies that input. A local
    # reconstruction/comparison is a separate source declaration (see the
    # existing-review handoff fixture), never an automatic strengthening.
    plan['atomic_groups'][-1]['operations']=[o for o in plan['atomic_groups'][-1]['operations'] if o['kind']!='build_transcript']
    # Relations use existing IDs, not JSON array offsets or a new protocol DSL.
    identities = {'roles': 'role_id', 'base_values': 'value_id', 'transcripts': 'transcript_id',
                  'authentications': 'authentication_id', 'messages': 'message_id',
                  'states': 'state_id', 'security_intents': 'goal_id', 'shared_keys': 'key_id', 'behavior_constraints': 'constraint_id','atomic_groups':'group_id'}
    provenance = [{'target': f'{group}/{row[key]}', 'quotes': [SOURCE]}
                  for group, key in identities.items() for row in plan[group]]
    provenance += [{'target': group, 'quotes': [SOURCE]} for group in ('threat_assumptions', 'modeling_abstractions')]
    return {'review_version': REVIEW_VERSION, 'semantic_plan': plan, 'provenance': provenance, 'issues': []}


def confirm(draft, patches=None):
    return resolve_outline(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
                                  'patches': patches or []})


def test_candidate_must_preserve_confirmed_messages_and_state():
    from sylph_tr.requirements.structured_requirement_review import check_candidate_relations
    result = confirm(build_outline(review_request(), semantic_proposal()))
    environment = result['generation_input']['requirement_environment']
    assert check_candidate_relations(environment, environment)['passed']
    for field, change in [('messages', lambda x: x[0]['fields'].append('alice_id')),
                          ('states', lambda x: x[0].update(persistent=True)),
                          ('values', lambda x: x[2].update(creator='Alice')),
                          ('security_goals', lambda x: x.clear())]:
        altered = deepcopy(environment)
        change(altered[field])
        with pytest.raises(ValueError, match='confirmed_relation'):
            check_candidate_relations(environment, altered)


def test_unknown_list_member_is_a_clarification_not_an_internal_failure():
    proposal = semantic_proposal()
    proposal['semantic_plan']['transcripts'][0]['components'][1] = None
    result = confirm(build_outline(review_request(), proposal))
    assert result['status'] == 'needs_clarification'
    hole = next(i for i in result['issues'] if i['target'].endswith('/components'))
    assert hole['expected_type'] == 'declared value references'
    assert hole['blocking'] is True
    assert hole['dependent_stage'] == 'requirement_elaboration'


def test_unmodelled_byte_lengths_are_not_required_for_symbolic_review():
    result = confirm(build_outline(review_request(), semantic_proposal()))
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert not any('length' in i['target'] for i in result['issues'])


def test_conversion_report_is_candidate_bound_not_a_source_certificate():
    result = confirm(build_outline(review_request(), semantic_proposal()))
    report = result['relation_mapping']
    assert report['semantic_plan_sha256'] == result['semantic_plan_sha256']
    assert report['requirement_environment_sha256'] == result['elaboration']['requirement_environment_sha256']
    assert report['source_entailment_proved'] is False
    assert {row['category'] for row in report['checks']} >= {'roles', 'base_values', 'messages', 'transcripts', 'authentications', 'states', 'security_intents'}


def test_mac_certificate_trust_is_not_silently_dropped_by_legacy_elaborator():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0].update(kind='mac', verification_trust_source='certificate')
    proposal['semantic_plan']['authentications'][0].pop('key_initialization', None)
    proposal['semantic_plan']['authentications'][0].pop('key_pair_id', None)
    draft = build_outline(review_request(), proposal)
    assert draft['status'] == 'unsupported_semantics'
    assert draft['ready_to_resolve'] is False
    with pytest.raises(ValueError, match='unsupported_semantics'):
        confirm(draft)


def test_existing_protocol_requires_document_contract_not_design_search():
    result = confirm(build_outline({**review_request(), 'task_mode': 'model_existing'}, semantic_proposal()))
    # Explicitly supported handoff now creates the source-bound contract. This
    # is still modeling an existing protocol, never permission for design search.
    assert result['status'] == 'resolved_requires_fidelity_review'
    wire = result['generation_input']
    assert wire['task_mode'] == 'model_existing' and wire['document_contract']
    assert wire['executable_operator_mode'] is False and wire['operator_cegis_enabled'] is False
    assert not result['accepted'] and not result['semantic_fidelity_passed']


def test_confirmed_structure_elaborates_without_reinterpreting_text():
    draft = build_outline(review_request(), semantic_proposal())
    result = confirm(draft)
    assert result['status'] == 'resolved_requires_fidelity_review'
    wire = result['generation_input']
    assert wire['natural_language'] == SOURCE
    assert wire['signature_goal_mode'] is False
    assert wire['signature_goal'] is None
    env = wire['requirement_environment']
    assert env['roles'][1]['initial_values'] == []
    challenge = next(v for v in env['values'] if v['id'] == 'challenge')
    assert challenge['type']['kind'] == 'Nonce' or challenge['type']['kind'] == 'Challenge'
    assert challenge['creator'] == 'Bob'
    assert result['semantic_plan']['base_values'][2]['source'] == 'fresh'
    assert env['semantic_relations']['transcripts']['auth_transcript'] == ['alice_id', 'bob_id', 'challenge']
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert result['sections']['participants']['text'] != SOURCE


def test_missing_trust_is_a_typed_hole_and_cannot_become_initial():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    draft = build_outline(review_request(), proposal)
    result = confirm(draft)
    assert result['status'] == 'needs_clarification'
    assert result['generation_input'] is None
    assert any(h['target'] == 'authentications/AliceAuthentication/verification_trust_source'
               and h['blocking'] for h in result['issues'])
    assert result['semantic_plan']['authentications'][0]['verification_trust_source'] is None


def test_explicit_local_edit_keeps_every_other_relation_and_has_separate_origin():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    draft = build_outline(review_request(), proposal)
    target = 'authentications/AliceAuthentication/verification_trust_source'
    patch = {'target': target, 'before_sha256': canonical_sha256(None), 'value': 'registered'}
    result = confirm(draft, [patch])
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert result['semantic_plan']['base_values'] == proposal['semantic_plan']['base_values']
    assert result['semantic_plan']['messages'] == proposal['semantic_plan']['messages']
    assert result['edits'][0]['origin'] == 'user_supplement'
    assert result['edits'][0]['target'] == target
    assert result['semantic_plan']['authentications'][0]['verification_trust_source'] == 'registered'


@pytest.mark.parametrize('change', ['owner', 'reference', 'quote', 'role_value', 'schema'])
def test_invalid_extractions_are_not_confirmable(change):
    proposal = semantic_proposal()
    if change == 'owner': proposal['semantic_plan']['base_values'][2]['source_role'] = 'Mallory'
    if change == 'reference': proposal['semantic_plan']['transcripts'][0]['components'].append('missing')
    if change == 'quote': proposal['provenance'][0]['quotes'] = ['not in source']
    if change == 'role_value': proposal['semantic_plan']['base_values'][2]['value_id'] = 'Bob'
    if change == 'schema': proposal['semantic_plan']['schema_version'] = 'unknown'
    draft = build_outline(review_request(), proposal)
    assert draft['status'] == 'extraction_invalid'
    with pytest.raises(ValueError): confirm(draft)


def test_model_reported_conflict_and_out_of_scope_need_independent_review():
    for kind in ('requirement_conflict', 'unsupported_semantics'):
        proposal = semantic_proposal()
        proposal['issues'] = [{'target': 'authentications/AliceAuthentication', 'kind': kind,
                              'question': 'Explicit pre-verification acceptance is not represented.', 'quotes': [SOURCE]}]
        result = confirm(build_outline(review_request(), proposal))
        assert result['status'] == 'needs_clarification' and result['generation_input'] is None
        assert result['issues'][0]['authority'] == 'model_proposal'
        assert result['issues'][0]['reported_kind'] == kind


def test_stale_patch_and_removal_cannot_overwrite_other_requirements():
    draft = build_outline(review_request(), semantic_proposal())
    with pytest.raises(ValueError):
        confirm(draft, [{'target': 'roles', 'before_sha256': '0' * 64, 'value': []}])
    with pytest.raises(ValueError):
        confirm(draft, [{'target': 'security_intents', 'before_sha256': canonical_sha256(draft['semantic_plan']['security_intents']), 'value': []}])


def test_empty_goals_and_threat_model_are_missing_not_defaulted():
    proposal = semantic_proposal()
    proposal['semantic_plan']['security_intents'] = []
    proposal['semantic_plan']['threat_assumptions'] = []
    proposal['provenance'] = [p for p in proposal['provenance'] if not p['target'].startswith('security_intents/')]
    result = confirm(build_outline(review_request(), proposal))
    assert result['status'] == 'needs_clarification'
    assert {'security_intents', 'threat_assumptions'} <= {i['target'] for i in result['issues']}


def test_noop_roundtrip_and_role_renaming_preserve_semantics():
    proposal = semantic_proposal()
    import json
    renamed = json.loads(json.dumps(proposal).replace('Alice', 'Signer').replace('Bob', 'Verifier'))
    request = review_request()
    request['natural_language'] = SOURCE.replace('Alice', 'Signer').replace('Bob', 'Verifier')
    result = confirm(build_outline(request, renamed))
    assert result['semantic_plan'] == renamed['semantic_plan']
    assert result['generation_input']['requirement_environment']['roles'][1]['id'] == 'Verifier'


def test_incomplete_trust_does_not_hide_an_invalid_reference():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    proposal['semantic_plan']['transcripts'][0]['components'].append('missing')
    draft = build_outline(review_request(), proposal)
    assert draft['status'] == 'extraction_invalid'


def test_editable_fields_bind_old_values_and_cannot_edit_stable_ids():
    draft = build_outline(review_request(), semantic_proposal())
    fields = {row['target']: row for row in draft['editable_fields']}
    assert 'roles/Alice/role_id' not in fields
    assert fields['base_values/challenge/source']['before_sha256'] == canonical_sha256('fresh')
    assert fields['base_values/challenge/source_role']['allowed_values'] == ['Alice', 'Bob']
