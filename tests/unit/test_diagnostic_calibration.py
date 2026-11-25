"""Hand-labelled offline diagnostics, not a model extraction benchmark."""
from copy import deepcopy
import json
from pathlib import Path
import pytest
from sylph_tr.requirements.structured_requirement_review import build_review, resolve_review, _locate_diagnostics
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.requirements.review_source_evidence import relation_evidence_review
from sylph_tr.runtime.providers.failure_diagnostics import provider_failure
from sylph_tr.hashing import canonical_sha256
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE


@pytest.mark.parametrize('text,code', [
    ('Additionally, the attacker can forge signatures.', 'unsupported'),
    ('In this protocol, the attacker can forge signatures.', 'unsupported'),
    ('Signatures can be forged by the attacker.', 'unsupported'),
    ('Alice signs a challenge, and the attacker can forge signatures.', 'unsupported'),
    ('The attacker controls the network and can forge signatures.', 'unsupported'),
    ('The attacker controls the network and generates valid signatures.', 'unsupported'),
    ('The attacker controls the network, generates valid signatures.', 'unsupported'),
    ('The attacker controls the network and performs an unknown operation.', 'unknown'),
    ('If Bob accepts, the attacker can obtain the signing key.', 'unknown'),
    ('The attacker may obtain only some private keys.', 'unknown'),
    ('The attacker can invert every hash.', 'unknown'),
])
@pytest.mark.parametrize('entry', ['plan','canonical_environment'])
def test_adversary_scope_is_not_lost_before_actual_compilation(text, code, entry):
    request=json.loads(Path('examples/lora-v7/request.json').read_text(encoding='utf-8'))
    source=request['source_text']+'\n'+text
    with pytest.raises(ValueError, match='threat_'+code):
        if entry=='plan': elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=source)
        else:
            env=elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=request['source_text'])['requirement_environment']
            env['provenance']['natural_language_sha256']=canonical_sha256(source.strip())
            validate_canonical_requirement_environment(env,source_text=source)


@pytest.mark.parametrize('text', ['Additionally, the attacker cannot forge signatures.',
    'Signatures cannot be forged by the attacker.',
    'Alice signs a challenge, and the attacker controls the network.'])
def test_honest_signing_and_explicit_negative_are_not_forgery(text):
    p=semantic_proposal()['semantic_plan']
    assert elaborate_requirement_semantic_plan(p,source_text=SOURCE+' '+text)['requirement_environment']['threat_model']['compromises']==[]


@pytest.mark.parametrize('text', ['The attacker controls the network and Alice generates a valid signature.',
    'The attacker controls the network, Bob creates a fresh challenge.',
    'Alice signs a challenge for the attacker and Bob creates a fresh challenge.'])
def test_declared_honest_subject_stops_adversary_clause_inheritance(text):
    assert elaborate_requirement_semantic_plan(semantic_proposal()['semantic_plan'],source_text=SOURCE+' '+text)['requirement_environment']['threat_model']['compromises']==[]


@pytest.mark.parametrize('state_failure',['permission','read_policy'])
@pytest.mark.parametrize('extra', ['bad_message','empty_atomic','unknown','wrong_atomic_role'])
def test_independent_state_conflict_survives_unrelated_invalid_nodes(extra,state_failure):
    p=semantic_proposal();plan=p['semantic_plan']
    if state_failure=='permission':plan['states'][0]['access_roles']=[]
    else:next(r for r in plan['behavior_constraints']if r['kind']=='accept')['state_access']='read_persistent_state'
    if extra=='bad_message': plan['messages'][0]['receiver']=plan['messages'][0]['sender']
    if extra=='empty_atomic': plan['atomic_groups'][0]['operations']=[]
    if extra=='unknown': plan['base_values'][0]['kind']=None
    if extra=='wrong_atomic_role':plan['atomic_groups'][0]['role']='Alice'
    d=build_review(review_request(),p)
    assert any(i['code']=='requirement_plan.behavior_conflict' and i['target']=='behavior_constraints/BobAcceptance' for i in d['issues'])
    assert d['elaboration'] is None and not d['accepted']


@pytest.mark.parametrize('quote',['Bob --> Alice: challenge','1. Bob -> Alice: <challenge, data>','Bob sends challenge to Alice.'])
def test_english_notation_and_narration_are_reviewable(quote):
    result=relation_evidence_review('messages/M',dict(sender='Bob',receiver='Alice'),[dict(quote=quote)],source_text=quote)
    assert result['status']=='lexically_plausible'
    assert not result['source_entailment_proved']


@pytest.mark.parametrize('text,expected', [('Alice signs a challenge.','lexically_plausible'),
    ('Alice assigns a task.','insufficient'),('Alice signals a task.','insufficient'),('Alice does not sign a challenge.','contradicted'),
    ('Alice signs a challenge only if Bob accepts.','scope_requires_review')])
def test_signature_word_boundaries_and_finite_polarity(text,expected):
    r=relation_evidence_review('authentications/A',dict(kind='signature',producer_role='Alice'),[dict(quote=text)],source_text=text)
    assert r['status']==expected and not r['source_entailment_proved']


def test_lexical_gap_is_advisory_but_invalid_quote_and_negative_remain_blocking():
    p=semantic_proposal();extra=' Bob creates a token.';req={**review_request(),'natural_language':SOURCE+extra}
    target='base_values/challenge'
    next(r for r in p['provenance'] if r['target']==target)['quotes']=[extra.strip()]
    d=build_review(req,p)
    i=next(i for i in d['issues'] if i['target']==target)
    assert i['kind']=='review_hint' and not i['blocking']
    r=resolve_review(d,dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[]))
    assert r['status']=='resolved_requires_fidelity_review' and r['generation_input']
    assert not r['accepted'] and not r['semantic_fidelity_passed']
    assert r['provenance'][target]['evidence_review']['observed_missing_concepts']==['value_subject']
    next(x for x in p['provenance'] if x['target']==target)['quotes']=['not in source']
    bad=build_review(req,p)
    assert any(i['code']=='review.source_quote_invalid' and i['blocking'] for i in bad['issues'])
    p=semantic_proposal();req={**review_request(),'natural_language':SOURCE+' Alice does not sign a challenge.'}
    next(x for x in p['provenance'] if x['target'].startswith('authentications/'))['quotes']=['Alice does not sign a challenge.']
    bad=build_review(req,p)
    assert any(i['kind']=='requirement_conflict' and i['blocking'] for i in bad['issues'])


def test_schema_display_limit_cannot_hide_support_and_details():
    p=semantic_proposal();p['semantic_plan'].update({f'extra{i}':True for i in range(13)})
    p['semantic_plan']['threat_model']['network']='passive_only'
    d=build_review(review_request(),p)
    assert any(i['kind']=='unsupported_semantics' for i in d['issues'])
    s=d['diagnostic_summary'];assert s['total']==len(d['issues']) and s['truncated'] and s['remaining_targets']
    assert s['categories']['structure_error']['blocking'] and s['categories']['unsupported_semantics']['blocking']
    assert not s['can_generate']


@pytest.mark.parametrize('value,reason', [({},'schema.type'),('made_up_kind','schema.enum')])
def test_schema_leaf_reasons_survive_nullable_branches(value,reason):
    p=semantic_proposal();p['semantic_plan']['base_values'][0]['kind']=value
    d=build_review(review_request(),p)
    item=next(i for i in d['issues'] if i['code']=='review.schema_invalid' and i.get('schema_reason_code')==reason)
    assert item['schema_causes'] and item['schema_original'] and item['expected_type']!='declared requirement'


def test_undefined_value_group_preserves_each_use_and_namespace():
    p=semantic_proposal();p['semantic_plan']['messages'][0]['fields']=['MissingValue'];p['semantic_plan']['states'][0]['fields']=['MissingValue']
    d=build_review(review_request(),p)
    g=next(g for g in d['diagnostic_groups'] if g['cause']==dict(namespace='values',reference='MissingValue'))
    assert len(g['uses'])==2 and len({u['target'] for u in g['uses']})==2
    assert 'not_proved_root_cause' in g['authority']


@pytest.mark.parametrize('exc,code', [(RuntimeError('capacity exhausted secret=DO_NOT_SHOW'),'capacity_exhausted'),
    (ConnectionError('secret token'),'connection_failed'),(TimeoutError('token'),'timeout'),
    (RuntimeError('model route failed'),'route_failed'),(ValueError('invalid JSON secret'),'output_format_error')])
def test_provider_safe_failure_code_and_compatibility_chain(exc,code):
    wrapper=RuntimeError('legacy DeepSeekIntegrationError');wrapper.__cause__=exc
    r=provider_failure(wrapper)
    assert r['reason_code']=='provider.'+code and 'secret' not in json.dumps(r) and 'DeepSeek' not in r['message']
    assert not r['automatic_retry']


def test_key_conflict_and_array_coordinate_bind_the_same_stable_object():
    p=semantic_proposal();row=deepcopy(p['semantic_plan']['authentications'][0]);row.update(authentication_id='Other',producer_role='Bob',verifier_role='Alice',evidence_ref='other_sig',verified_ref='other_verified')
    p['semantic_plan']['authentications'].append(row);p['provenance'].append(dict(target='authentications/Other',quotes=[SOURCE]))
    d=build_review(review_request(),p)
    assert any(i['code']=='requirement_plan.key_pair_conflict' and i['kind']=='requirement_conflict' for i in d['issues'])
    i=next(i for i in d['issues'] if i['code']=='requirement_plan.signing_key_identity')
    assert i['target']=='authentications/Other' and i['source_path']=='authentications[1]' and i['relation_context']['focus']
    item=next(i for i in d['semantic_audit']['plan_to_source'] if i['target']=='authentications/Other')
    assert item['structure']['status']=='contradicted'
    if d['ready_to_resolve']:
        resolved=resolve_review(d,dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[]))
        assert all('[' not in i['target'] for i in resolved['issues'])


def test_ambiguous_coordinate_never_guesses_an_object():
    p=semantic_proposal()['semantic_plan'];p['messages'].append(deepcopy(p['messages'][0]))
    issues=[dict(target='messages[0].fields',path='messages[0].fields')]
    _locate_diagnostics(issues,p)
    assert issues[0]['target']=='messages/0/fields' and issues[0]['location_status']=='ambiguous_or_missing_identity'


def test_hand_labelled_diagnostic_pairs_are_executable_controls():
    import runpy
    checker=runpy.run_path('tools/evaluation/check_diagnostic_calibration.py')['evaluate']
    result=checker(json.loads(Path('examples/requirements-contract-v3/diagnostic-pairs.json').read_text(encoding='utf-8')))
    assert result['passed'] and result['case_count']==24
    assert all(not r['source_entailment_proved'] for r in result['results'])
