"""Known-field diagnostics and citation signals cannot certify source fidelity."""
from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import build_review, resolve_review
from unit.test_structured_requirement_review import SOURCE, semantic_proposal, review_request


def confirm(draft, patches=()):
    return resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=list(patches)))


def declare_initial_challenge(proposal):
    """Explicit fixture policy, independent of the field citation under test."""
    plan=proposal['semantic_plan']
    plan['base_values'][2]['initialization']=dict(policy='at_most_once',instance_scope='global',holders=['Bob'])
    for group in plan['atomic_groups']:
        group['operations']=[o for o in group['operations'] if not(o['kind']=='fresh_value' and o['ref']=='challenge')]


@pytest.mark.parametrize('hole', ['none', 'model_question', 'trust', 'transcript_component', 'state_owner'])
def test_independent_fresh_kind_failure_survives_questions_and_typed_holes(hole):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['base_values'][2]['kind'] = 'payload'
    if hole == 'model_question':
        proposal['issues'] = [dict(target='states', kind='unsupported_semantics',
            question='Please review state failure behavior.', quotes=[SOURCE])]
    if hole == 'trust':
        plan['authentications'][0]['verification_trust_source'] = None
    if hole == 'transcript_component':
        plan['transcripts'][0]['components'][0] = None
    if hole == 'state_owner':
        plan['states'][0]['owner'] = None
    before = deepcopy(proposal)
    draft = build_review(review_request(), proposal)
    assert any(i['code'] == 'requirement_plan.invalid_fresh_kind' for i in draft['issues'])
    assert not draft['ready_to_resolve'] and not draft['accepted']
    assert proposal == before
    with pytest.raises(ValueError, match='correct the proposal'):
        confirm(draft)


def test_multiple_independent_relation_type_and_reference_errors_are_collected():
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['authentications'][0]['verification_trust_source'] = None
    plan['authentications'][0]['verifier_role'] = 'Alice'
    plan['base_values'][2]['kind'] = 'payload'
    plan['messages'][0]['fields'] = ['verified_auth', 'not_declared']
    plan['security_intents'][0]['verified_ref'] = 'challenge'
    draft = build_review(review_request(), proposal)
    assert {i['code'] for i in draft['issues']} >= {
        'requirement_plan.invalid_fresh_kind', 'requirement_plan.authentication_roles',
        'requirement_plan.local_evidence_on_wire', 'requirement_plan.goal_guard', 'review.reference_unknown'}
    assert not draft['ready_to_resolve']


def test_unknown_row_identity_does_not_hide_other_known_type_or_relation_failures():
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['roles'][0]['role_id'] = None
    plan['base_values'][2]['kind'] = 'payload'
    plan['messages'][0]['fields'] = ['verified_auth']
    draft = build_review(review_request(), proposal)
    assert {i['code'] for i in draft['issues']} >= {
        'review.invalid_id', 'requirement_plan.invalid_fresh_kind', 'requirement_plan.local_evidence_on_wire'}
    # The unknown role ID might be Alice; uncertainty is not proof of a typo.
    assert not any(i['code'] == 'review.reference_unknown' and 'Alice' in i['question'] for i in draft['issues'])
    assert not draft['ready_to_resolve']


def test_unknown_pair_operand_blocks_only_its_type_check():
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['pair_projections'] = [dict(output_ref='projected', pair_ref=None, index=0)]
    plan['base_values'][2]['kind'] = 'payload'
    proposal['provenance'].append(dict(target='pair_projections/projected', quotes=[SOURCE]))
    draft = build_review(review_request(), proposal)
    assert not any(i['code'] == 'type.pair_operand' for i in draft['issues'])
    assert any(i['code'] == 'requirement_plan.invalid_fresh_kind' for i in draft['issues'])
    # The same operator's known incompatible operand still fails when another
    # field elsewhere remains unknown.
    plan['pair_projections'][0]['pair_ref'] = 'auth_transcript'
    plan['authentications'][0]['verification_trust_source'] = None
    draft = build_review(review_request(), proposal)
    assert any(i['code'] == 'type.pair_operand' for i in draft['issues'])


def test_unknown_source_does_not_claim_an_invalid_fresh_type():
    proposal = semantic_proposal()
    proposal['semantic_plan']['base_values'][2].update(kind='payload', source=None)
    draft = build_review(review_request(), proposal)
    assert not any(i['code'] == 'requirement_plan.invalid_fresh_kind' for i in draft['issues'])
    result = confirm(draft)
    assert result['status'] == 'needs_clarification' and result['generation_input'] is None


def test_known_dependency_cycle_is_reported_despite_an_unrelated_unknown():
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['authentications'][0]['verification_trust_source'] = None
    plan['pairs'] = [dict(output_ref='cyclic_pair', left_ref='cyclic_hash', right_ref='challenge')]
    plan['hash_bindings'] = [dict(binding_id='CyclicHash', output_ref='cyclic_hash', input_ref='cyclic_pair')]
    proposal['provenance'] += [dict(target='pairs/cyclic_pair', quotes=[SOURCE]),
                               dict(target='hash_bindings/cyclic_hash', quotes=[SOURCE])]
    draft = build_review(review_request(), proposal)
    assert any(i['code'] == 'requirement_plan.derived_dependency' for i in draft['issues'])
    assert not draft['ready_to_resolve']


def test_one_word_citation_for_every_relation_is_not_sufficient_for_confirmation():
    proposal = semantic_proposal()
    for row in proposal['provenance']:
        row['quotes'] = ['Bob']
    draft = build_review(review_request(), proposal)
    issues = [i for i in draft['issues'] if i['code'] == 'review.source_evidence_insufficient']
    assert {i['target'] for i in issues} >= {
        'roles/Alice', 'transcripts/auth_transcript', 'authentications/AliceAuthentication',
        'messages/ChallengeMessage', 'security_intents/InjectiveAgreement'}
    assert any(i['target'].startswith('states/') for i in issues)
    assert all(i['review_status'] == 'pending_human_review' for i in issues)
    assert any(i['blocking'] and i['kind']=='needs_clarification' for i in issues)
    assert any(not i['blocking'] and i['kind']=='review_hint' for i in issues)
    result = confirm(draft)
    assert result['status'] == 'needs_clarification' and result['generation_input'] is None
    assert result['semantic_fidelity_passed'] is False
    assert result['provenance']['authentications/AliceAuthentication']['evidence_review']['review_status'] == 'pending_human_review'


def test_relation_coverage_retains_exact_source_locations_and_human_review_state():
    proposal = semantic_proposal()
    quote = 'Bob creates a fresh challenge and sends it to Alice.'
    row = next(p for p in proposal['provenance'] if p['target'] == 'messages/ChallengeMessage')
    row['quotes'] = [quote]
    draft = build_review(review_request(), proposal)
    evidence = draft['provenance'][row['target']]
    assert evidence['source_spans'] == [dict(start=SOURCE.index(quote), end=SOURCE.index(quote) + len(quote), quote=quote)]
    assert evidence['evidence_review']['status'] == 'lexically_plausible'
    assert evidence['evidence_review']['review_status'] == 'pending_human_review'
    assert evidence['evidence_review']['source_entailment_proved'] is False
    confirmed = confirm(draft)
    review = confirmed['provenance'][row['target']]['evidence_review']
    assert review['review_status'] == 'user_confirmed_interpretation'
    assert review['independent_fidelity_review_required']
    assert confirmed['semantic_fidelity_passed'] is False


def test_related_subject_without_relation_semantics_remains_insufficient():
    proposal = semantic_proposal()
    target = 'authentications/AliceAuthentication'
    next(p for p in proposal['provenance'] if p['target'] == target)['quotes'] = ['Both identities are public.']
    draft = build_review(review_request(), proposal)
    assert any(i['target'] == target and i['code'] == 'review.source_evidence_insufficient' for i in draft['issues'])


def test_failed_whole_draft_confirmation_does_not_inherit_as_completed_human_review():
    from sylph_tr.requirements.structured_requirement_review import inherit_name_resolutions
    proposal = semantic_proposal()
    target = 'authentications/AliceAuthentication'
    next(p for p in proposal['provenance'] if p['target'] == target)['quotes'] = ['Bob']
    unresolved = confirm(build_review(review_request(), proposal))
    assert unresolved['status'] == 'needs_clarification'
    child = build_review(review_request(), unresolved['proposal'])
    inherit_name_resolutions(unresolved, child)
    assert target not in child['confirmation_records']
    row = next(r for r in child['sections']['cryptography']['rows'] if r['id'] == target)
    assert row['review_status'] != 'user_confirmed_unchanged'


def test_bound_user_supplement_retains_its_origin_without_claiming_source_support():
    proposal = semantic_proposal()
    target = 'transcripts/auth_transcript'
    next(p for p in proposal['provenance'] if p['target'] == target)['quotes'] = ['Bob']
    text = 'I explicitly require the transcript to bind these three values.'
    supplements = [dict(target=target, supplement_text=text, quotes=[text])]
    draft = build_review(review_request(), proposal, supplement_proposals=supplements)
    assert draft['provenance'][target]['origin'] == 'user_supplement_proposal'
    result = confirm(draft)
    assert result['status'] == 'resolved_requires_fidelity_review'
    evidence = result['provenance'][target]
    assert evidence['source_spans'] == [] and evidence['supplement_spans'][0]['quote'] == text
    assert evidence['evidence_review']['status'] == 'explicit_user_interpretation'
    assert evidence['evidence_review']['source_entailment_proved'] is False
    assert result['supplement_proposals'] == supplements


def test_source_field_clarification_supports_its_parent_concept_and_retains_exact_history():
    proposal, request = semantic_proposal(), review_request()
    declare_initial_challenge(proposal)
    source = SOURCE.replace('Bob creates a fresh challenge', 'Bob has a challenge')
    request['natural_language'] = source
    for row in proposal['provenance']:
        row['quotes'] = [source]
    proposal['semantic_plan']['base_values'][2]['source'] = None
    target = 'base_values/challenge/source'
    # Keep the original uncertain field citation as prior evidence when the
    # user's new text supplies the missing source semantics.
    proposal['provenance'].append(dict(target=target, quotes=[source]))
    text = 'The challenge is initially held by Bob.'
    supplements = [dict(target=target, supplement_text=text, quotes=[text])]
    original = deepcopy(proposal)
    draft = build_review(request, proposal, supplement_proposals=supplements)
    result = confirm(draft, [dict(target=target, before_sha256=canonical_sha256(None), value='initial')])
    assert result['status'] == 'resolved_requires_fidelity_review'
    field = result['provenance'][target]
    assert field['origin'] == 'user_supplement' and field['source_spans'] == []
    assert field['supplement_spans'] == [dict(start=0, end=len(text), quote=text)]
    assert field['prior_source_spans'] == [dict(start=0, end=len(source), quote=source)]
    from sylph_tr.hashing import text_sha256
    assert field['supplement_sha256'] == text_sha256(text)
    coverage = result['provenance']['base_values/challenge']['evidence_review']
    matched = next(row for row in coverage['matched_concepts'] if row['concept'] == 'value_source')
    assert matched['field_target'] == target and matched['basis'] == 'field_quote'
    assert matched['origin'] == 'user_supplement_proposal' and matched['source_entailment_proved'] is False
    assert result['edits'][0]['before_value'] is None and result['edits'][0]['value'] == 'initial'
    assert result['supplement_proposals'] == supplements and proposal == original
    assert result['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('fault', ['unrelated_field', 'irrelevant_quote', 'other_parent_concept'])
def test_field_supplement_cannot_excuse_unrelated_relation_evidence(fault):
    proposal, request = semantic_proposal(), review_request()
    declare_initial_challenge(proposal)
    source = SOURCE.replace('Bob creates a fresh challenge', 'Bob has a challenge')
    request['natural_language'] = source
    for row in proposal['provenance']:
        row['quotes'] = [source]
    proposal['semantic_plan']['base_values'][2]['source'] = 'initial'
    target, text = 'base_values/challenge/source', 'The challenge is initially held by Bob.'
    if fault == 'unrelated_field':
        target = 'base_values/challenge/source_role'
    if fault == 'irrelevant_quote':
        text = 'Bob'
    if fault == 'other_parent_concept':
        next(row for row in proposal['provenance'] if row['target'] == 'base_values/challenge')['quotes'] = ['Bob']
    draft = build_review(request, proposal, supplement_proposals=[dict(target=target, supplement_text=text, quotes=[text])])
    result = confirm(draft)
    # Policy 3.0: valid citations with lexical gaps enter explicit human review;
    # the field supplement still cannot manufacture a different concept match.
    assert result['status'] == 'resolved_requires_fidelity_review' and result['generation_input']
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    coverage = result['provenance']['base_values/challenge']['evidence_review']
    expected_missing = ['value_subject'] if fault == 'other_parent_concept' else ['value_source']
    assert coverage['missing_concepts'] == expected_missing
    assert any(i['code'] == 'review.source_evidence_insufficient' and i['target'] == 'base_values/challenge'
               for i in result['issues'])


@pytest.mark.parametrize('description,expected', [
    ('Dolev-Yao network', 'needs_clarification'),
    ('Allow session key reveal by an adaptive attacker.', 'unsupported_semantics'),
])
def test_threat_diagnostics_keep_their_semantic_disposition(description, expected):
    proposal = semantic_proposal()
    proposal['semantic_plan'].pop('threat_model', None)
    proposal['semantic_plan']['threat_assumptions'] = [description]
    draft = build_review(review_request(), proposal)
    if expected == 'unsupported_semantics':
        assert draft['status'] == expected and draft['ready_to_resolve'] is False
        with pytest.raises(ValueError, match='unsupported_semantics'):
            confirm(draft)
    else:
        result = confirm(draft)
        assert result['status'] == expected and result['generation_input'] is None


def test_structured_threat_contract_is_visible_editable_and_source_bound():
    proposal = semantic_proposal()
    proposal['semantic_plan']['threat_model'] = dict(network='active_dolev_yao', compromises=[])
    draft = build_review(review_request(), proposal)
    assert 'threat_model' in {f['target'] for f in draft['editable_fields']}
    assert 'threat_model' in {r['id'] for r in draft['sections']['state_and_threat']['rows']}
    assert draft['provenance']['threat_model']['evidence_inherited_from'] == 'threat_assumptions'
    assert draft['provenance']['threat_model']['source_spans'] == draft['provenance']['threat_assumptions']['source_spans']
    result = confirm(draft, [dict(target='threat_model', before_sha256=canonical_sha256(proposal['semantic_plan']['threat_model']),
        value=deepcopy(proposal['semantic_plan']['threat_model']))])
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert result['edits'][0]['target'] == 'threat_model'


def test_absent_optional_threat_contract_can_be_filled_by_a_bound_human_edit():
    proposal = semantic_proposal()
    proposal['semantic_plan'].pop('threat_model', None)
    proposal['semantic_plan']['threat_assumptions'] = ['Dolev-Yao network.']
    draft = build_review(review_request(), proposal)
    field = next(f for f in draft['editable_fields'] if f['target'] == 'threat_model')
    assert field['value'] is None and field['format'] == 'json'
    result = confirm(draft, [dict(target='threat_model', before_sha256=field['before_sha256'],
        value=dict(network='active_dolev_yao', compromises=[]))])
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert result['provenance']['threat_model']['origin'] == 'user_supplement'
    assert result['edits'][0]['before_value'] is None


def test_conflicting_threat_assumptions_remain_blocking_after_user_confirmation():
    proposal = semantic_proposal()
    proposal['semantic_plan']['threat_model'] = dict(network='active_dolev_yao', compromises=[
        dict(authentication_id='AliceAuthentication', timing='any_time', goal_id=None)])
    result = confirm(build_review(review_request(), proposal))
    assert result['status'] == 'requirement_conflict' and result['generation_input'] is None
    assert any(i['code'] == 'requirement_plan.threat_conflict' for i in result['issues'])


@pytest.mark.parametrize('timing', ['any_time', 'after_commit'])
def test_review_keeps_the_selected_executable_compromise_and_binding(timing):
    from sylph_tr.requirements.structured_requirement_review import check_candidate_relations
    proposal, request = semantic_proposal(), review_request()
    source = SOURCE.replace('without key compromise', 'with declared signing-key reveal')
    request['natural_language'] = source
    for row in proposal['provenance']:
        row['quotes'] = [source]
    proposal['semantic_plan']['threat_assumptions'] = ['Dolev-Yao network with declared signing-key reveal.']
    proposal['semantic_plan']['threat_model'] = dict(network='active_dolev_yao', compromises=[dict(
        authentication_id='AliceAuthentication', timing=timing,
        goal_id='InjectiveAgreement' if timing == 'after_commit' else None)])
    result = confirm(build_review(request, proposal))
    assert result['status'] == 'resolved_requires_fidelity_review'
    environment = result['generation_input']['requirement_environment']
    assert environment['threat_model']['compromises'][0]['timing'] == timing
    assert any(row['category'] == 'threat_model' and row['passed'] for row in result['relation_mapping']['checks'])
    weaker = deepcopy(environment)
    weaker['threat_model']['compromises'] = []
    with pytest.raises(ValueError, match='confirmed_relation'):
        check_candidate_relations(environment, weaker)


@pytest.mark.parametrize('field', ['network', 'authentication_id', 'timing', 'goal_id'])
def test_nested_threat_holes_are_clarifications_not_success_or_unsupported(field):
    proposal = semantic_proposal()
    request = review_request()
    source = SOURCE.replace('without key compromise', 'with declared signing-key reveal')
    request['natural_language'] = source
    for row in proposal['provenance']:
        row['quotes'] = [source]
    proposal['semantic_plan']['threat_assumptions'] = ['Active network and signing key reveal after commit.']
    threat = dict(network='active_dolev_yao', compromises=[dict(
        authentication_id='AliceAuthentication', timing='after_commit', goal_id='InjectiveAgreement')])
    if field == 'network':
        threat['network'] = None
    else:
        threat['compromises'][0][field] = None
    proposal['semantic_plan']['threat_model'] = threat
    result = confirm(build_review(request, proposal))
    assert result['status'] == 'needs_clarification' and result['generation_input'] is None
    assert any(i['code'] == 'requirement_plan.threat_unknown' for i in result['issues'])


def test_source_protection_conflict_is_not_hidden_by_a_threat_schema_hole():
    proposal=semantic_proposal()
    proposal['semantic_plan']['threat_assumptions']=['Active network and signing key reveal after commit.']
    proposal['semantic_plan']['threat_model']=dict(network=None,compromises=[dict(
        authentication_id='AliceAuthentication',timing='after_commit',goal_id='InjectiveAgreement')])
    result=confirm(build_review(review_request(),proposal))
    assert result['status']=='requirement_conflict' and result['generation_input'] is None
    assert any(i['code']=='requirement_plan.threat_unknown' for i in result['issues'])
    assert any(i['code']=='requirement_plan.threat_conflict' for i in result['issues'])


@pytest.mark.parametrize('field,value', [('network', 'passive_only'), ('timing', 'after_all_sessions')])
def test_schema_rejected_threat_enumerations_are_explicitly_unsupported(field, value):
    proposal = semantic_proposal()
    threat = dict(network='active_dolev_yao', compromises=[dict(
        authentication_id='AliceAuthentication', timing='any_time', goal_id=None)])
    if field == 'network':
        threat['network'] = value
    else:
        threat['compromises'][0][field] = value
    proposal['semantic_plan']['threat_model'] = threat
    draft = build_review(review_request(), proposal)
    assert draft['status'] == 'unsupported_semantics' and draft['ready_to_resolve'] is False
    assert draft['semantic_plan']['threat_model'] == threat
    assert any(i['code'] == 'requirement_plan.threat_unsupported' for i in draft['issues'])
    with pytest.raises(ValueError, match='unsupported_semantics'):
        confirm(draft)


@pytest.mark.parametrize('fault', ['network_type', 'timing_type', 'private_field'])
def test_threat_schema_types_and_unrecognized_fields_remain_invalid(fault):
    proposal = semantic_proposal()
    threat = dict(network='active_dolev_yao', compromises=[dict(
        authentication_id='AliceAuthentication', timing='any_time', goal_id=None)])
    if fault == 'network_type':
        threat['network'] = 42
    if fault == 'timing_type':
        threat['compromises'][0]['timing'] = 42
    if fault == 'private_field':
        threat['private_evaluator_hint'] = 'Never an accepted public attacker capability.'
    proposal['semantic_plan']['threat_model'] = threat
    draft = build_review(review_request(), proposal)
    assert draft['status'] == 'extraction_invalid' and not draft['ready_to_resolve']
    assert any(i['code'] == 'review.schema_invalid' for i in draft['issues'])
    with pytest.raises(ValueError, match='correct the proposal'):
        confirm(draft)
