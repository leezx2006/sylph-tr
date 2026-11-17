"""Actual pending v2 cards over synthetic local tasks and six-module handoffs.

Literal branches and counts are hand specified. A bad mapping, missed compiler
failure or residual-condition promotion must fail; these are not protocol proofs.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from sylph_tr.hashing import canonical_sha256
from unit.test_rag_parameterized_premises import task,native_policy
from unit.test_rag_source_card_task_cases import source_task
from unit.test_semantic_action_plan import base_environment,staged_binding_fixture,SEMANTIC_ACTION_PLAN_VERSION

ROOT=Path(__file__).resolve().parents[2]
CATALOG=ROOT/'knowledge_base/rag_cards/development/candidate-53-host-checked-premises-v2-20261001.json'
CASES=[
 ('knowledge-jws-key-trust','verify_registered_signature',4),
 ('knowledge-hotp-attempt-window','consume_state',2),
 ('knowledge-dpop-nonce-downgrade','compare_bound_field',3),
 ('knowledge-tls13-ordered-transcript','build_transcript',1),
 ('knowledge-tamarin-state-resources','consume_state',2),
 ('knowledge-hotp-counter-transition','consume_state',2),
 ('knowledge-totp-one-use','consume_state',2),
 ('knowledge-dpop-proof-claims','verify_registered_signature',4),
 ('knowledge-tls13-certificate-verify','verify_registered_signature',4),
 ('knowledge-tamarin-existence-vacuity','emit_running',1),
 ('knowledge-totp-unique-prover-secret','read_persistent_state',2),
 ('knowledge-totp-time-step-parameters','read_persistent_state',2),
 ('knowledge-totp-delay-window','read_persistent_state',2),
 ('knowledge-tamarin-public-constants','bind_identity',3),
 ('knowledge-tamarin-fresh-values','fresh_value',1),
 ('knowledge-tamarin-universal-lemma-guard','emit_running',1),
 ('knowledge-tamarin-existential-lemma-guard','emit_running',1),
 ('knowledge-tls13-certificate-verify-position','verify_registered_signature',4),
 ('knowledge-tls13-certverify-role-context','sign_registered',3),
 ('knowledge-jws-trust-header-integrity','verify_registered_signature',4),
 ('knowledge-dpop-asymmetric-alg-policy','verify_registered_signature',4),
 ('knowledge-dpop-public-jwk-only','verify_registered_signature',4),
 ('knowledge-dpop-issued-nonce-match','compare_bound_field',3),
 ('knowledge-dpop-jti-uniqueness','read_persistent_state',2),
 ('knowledge-dpop-access-token-binding','compare_bound_field',3),
 ('knowledge-tls13-hello-retry-transcript','build_transcript',1),
 ('knowledge-tls13-transcript-header-boundary','build_transcript',1),
 ('knowledge-dpop-htu-normalization','compare_bound_field',3),
 ('knowledge-totp-current-time-source','read_persistent_state',2),
 ('knowledge-tamarin-fact-name-consistency','read_persistent_state',2),
 ('knowledge-tamarin-secrecy-action','emit_secret',1),
 ('knowledge-tamarin-message-authentication','emit_running',1),
 ('knowledge-tamarin-untrusted-network-io','receive_message',1),
 ('knowledge-tamarin-keypair-origin-state','derive_public_key',2),
 ('knowledge-tamarin-session-progress-handle','consume_state',2),
 ('knowledge-tamarin-signing-equation','verify_registered_signature',4),
 ('knowledge-tamarin-authentication-event-role-tuple','emit_running',1),
 ('knowledge-tamarin-weak-agreement','emit_running',1),
 ('knowledge-tamarin-noninjective-agreement','emit_running',1),
 ('knowledge-tamarin-injective-agreement','emit_running',1),
 ('knowledge-jws-protected-signing-input','sign_registered',3),
 ('knowledge-jws-algorithm-acceptance','verify_registered_signature',4),
 ('knowledge-jws-json-string-comparison','compare_bound_field',3),
 ('knowledge-dpop-explicit-proof-type','compare_bound_field',3),
 ('knowledge-hotp-bounded-lookahead-resync','read_persistent_state',2),
 ('knowledge-totp-recorded-clock-drift','read_persistent_state',2),
 ('knowledge-jws-algorithm-substitution-protection','verify_registered_signature',4),
 ('knowledge-dpop-request-binding-scope','bind_context',3),
 ('knowledge-dpop-nonce-challenge-retry','receive_message',1),
 ('knowledge-dpop-jti-replay-ledger','read_persistent_state',2),
]
OPERATORS=['verify_signature','sign','derive_public_key','create_state','consume_state','load_state',
    'check_equality','construct_transcript','reconstruct_transcript','bind_identity','bind_context',
    'fresh','send','receive','emit_running','emit_commit','emit_secret','terminate']


def source_card(identifier):
    return deepcopy(next(c for c in json.loads(CATALOG.read_text(encoding='utf-8'))['documents']
        if c['document_id']==identifier))


def local_task(kind,variant='available'):
    if kind=='verify_registered_signature':return task(message_initial=variant!='missing_input')
    if kind=='sign_registered':return source_task('knowledge-jws-protected-signing-input')
    if kind=='derive_public_key':return source_task('knowledge-tamarin-keypair-origin-state')
    if kind=='consume_state':
        return source_task('knowledge-tamarin-state-resources','persistent_state' if variant=='lifecycle_conflict' else 'available')
    env=base_environment();env['security_goals']=[]
    role='Bob';prefix=[]
    if kind=='read_persistent_state':
        env['states'][0].update(initial=True,persistent=variant!='lifecycle_conflict',fields=['bob_id'])
        operation={'kind':kind,'state_id':'PendingChallenge'}
    elif kind=='compare_bound_field':
        operation={'kind':kind,'left_ref':'auth_transcript' if variant=='missing_input' else 'alice_id','right_ref':'bob_id'}
    elif kind=='build_transcript':
        env['roles'][1]['initial_values']=['challenge']
        env['semantic_relations']={'transcripts':{'auth_transcript':['alice_id','bob_id','challenge']},
            'hash_bindings':{},'authentications':{},'dh_exchanges':{}}
        operation={'kind':kind,'output_ref':'auth_transcript','components':
            ['bob_id','alice_id','challenge'] if variant=='wrong_order' else ['alice_id','bob_id','challenge']}
    elif kind=='emit_running':
        role='Bob' if variant=='wrong_role' else 'Alice'
        env['roles'][0]['initial_values']=['challenge','auth_transcript']
        env['events'][0]['emitter_roles']=['Alice']
        operation={'kind':kind,'event_id':'AliceRunning'}
    elif kind=='emit_secret':
        env['roles'][1]['initial_values']=['challenge']
        env['events'].append({'id':'LocalSecret','kind':'secret','arguments':['challenge'],
            'guard_verified':[],'emitter_roles':['Bob']})
        operation={'kind':kind,'event_id':'LocalSecret'}
    elif kind=='fresh_value':
        role='Alice' if variant=='wrong_role' else 'Bob'
        operation={'kind':kind,'value_ref':'challenge'}
    elif kind=='receive_message':
        env['roles'][1]['initial_values']=['challenge'];role='Alice'
        if variant!='unsent':prefix=[{'step_id':'Sent','role':'Bob','operations':[
            {'kind':'send_message','message_id':'ChallengeMessage'},{'kind':'terminate'}]}]
        operation={'kind':kind,'message_id':'ChallengeMessage'}
    elif kind in {'bind_identity','bind_context'}:
        env,_=staged_binding_fixture();env['security_goals']=[];role='Alice'
        if kind=='bind_identity':
            env['roles'][0]['initial_values']=['prefix']
            operation={'kind':kind,'transcript_ref':'prefix','identity_ref':'bob_id','output_ref':'identity_bound'}
        else:
            env['roles'][0]['initial_values']=['identity_bound']
            operation={'kind':kind,'transcript_ref':'identity_bound','context_ref':'context','output_ref':'auth_transcript'}
    else:raise AssertionError(kind)
    plan={'schema_version':SEMANTIC_ACTION_PLAN_VERSION,'protocol_id':env['protocol_id'],
        'steps':prefix+[{'step_id':'Target','role':role,'operations':[operation,{'kind':'terminate'}]}]}
    return env,plan


def decision(identifier,kind,variant='available',step='Target'):
    card=source_card(identifier);env,plan=local_task(kind,variant)
    deps=dependency_context(env,plan=plan,candidate_id='synthetic-v2-source-case',
        failed_step_id=step,include_operation_bindings=True)
    result=knowledge_eligibility(card,env,phase='repair',operator_ids=OPERATORS,dependency_context=deps)
    return card,env,plan,deps,result


def native_inputs(identifier,kind):
    from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
    from sylph_tr.requirements.requirement_outline import build_outline,resolve_outline
    from unit.test_layer1_outline import payload,proposal,response
    card=source_card(identifier);env,plan=local_task(kind)
    manifest={'schema_version':'sylph-tr.benchmark-rag-policy/1.0',
        'policy_version':'synthetic-host-check-h6-boundary-fixture','family_aliases':{},
        'tasks':{'fixture':{'target_family_ids':['withheld-family']}},
        'documents':[{'document_id':identifier,'kind':'protocol_unit','family_ids':[card['family_id']],
            'source_ids':card['source_ids'],'content_sha256':canonical_sha256(card),'derived_from':[]}]}
    policy=resolve_benchmark_rag_policy('fixture',host_manifest=manifest)
    request=payload();query='Synthetic reference lookup: '+', '.join(card['knowledge']['retrieval_anchors'])+'.'
    request['natural_language']+='\n'+query
    proposed=proposal();proposed['sections']['cryptography']['text']=request['natural_language']
    proposed['sections']['cryptography']['quotes'].append(query)
    draft=build_outline(request,proposed)
    handoff=resolve_outline(draft,response(draft))['generation_input']['layer1_output']
    return card,env,plan,manifest,policy,handoff


def native_context(identifier,kind):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    card,env,plan,manifest,policy,handoff=native_inputs(identifier,kind)
    context=prepare_retrieval_search_context(natural_language='unbound summary',
        candidate_id='synthetic-v2-source-case',phase='repair',failed_step_id='Target',rag_enabled=True,
        requirement_environment=env,plan=plan,trusted_catalog=[card],benchmark_policy=policy,layer1_output=handoff)
    return card,env,plan,manifest,policy,handoff,context


@pytest.mark.parametrize('identifier,kind,count',CASES)
def test_actual_source_card_matches_its_checked_local_branch_but_keeps_source_conditions_unknown(identifier,kind,count):
    card,_,_,deps,result=decision(identifier,kind)
    assert deps['candidate_status']=='complete_locally_checked'
    check=result['applicability']
    assert result['status']=='conditional' and check['state']=='unknown'
    assert check['reason']=='unresolved_source_conditions'
    assert len(check['premises'])==count and all(p['state']=='ready' for p in check['premises'])
    assert check['premises'][0]['bindings']['operation']['kind']==kind
    assert check['unresolved_conditions']==card['knowledge']['unresolved_conditions']
    assert check['execution_authorized'] is False and check['proof_authority']=='none'


@pytest.mark.parametrize('identifier,kind,count',CASES)
def test_actual_source_card_without_a_selected_current_operation_stays_unknown(identifier,kind,count):
    _,_,_,_,result=decision(identifier,kind,step=None)
    assert result['applicability']['state']=='unknown'
    assert len(result['applicability']['premises'])==count
    assert all(p['state']=='unknown' for p in result['applicability']['premises'])


@pytest.mark.parametrize('identifier,kind,count',CASES)
def test_actual_source_card_crosses_native_six_module_boundary_with_local_checks_and_residuals(identifier,kind,count):
    from sylph_tr.generation.search.retrieval_search import validate_retrieval_search_context
    card,_,_,_,policy,_,context=native_context(identifier,kind)
    check=context['prompt_context']['knowledge_applicability'][identifier]
    assert check['state']=='unknown' and check['reason']=='unresolved_source_conditions'
    assert len(check['premises'])==count and all(p['state']=='ready' for p in check['premises'])
    assert check['premises'][0]['bindings']['operation']['kind']==kind
    assert check['unresolved_conditions']==card['knowledge']['unresolved_conditions']
    assert check['execution_authorized'] is False and check['proof_authority']=='none'
    validate_retrieval_search_context(context,benchmark_policy=policy)


@pytest.mark.parametrize('identifier,kind,variant,state,status',[
    ('knowledge-tls13-certificate-verify-position','verify_registered_signature','missing_input','unknown','conditional'),
    ('knowledge-hotp-counter-transition','consume_state','lifecycle_conflict','conflict','excluded'),
    ('knowledge-dpop-jti-replay-ledger','read_persistent_state','lifecycle_conflict','conflict','excluded'),
    ('knowledge-dpop-explicit-proof-type','compare_bound_field','missing_input','unknown','conditional'),
    ('knowledge-tls13-ordered-transcript','build_transcript','wrong_order','unknown','conditional'),
    ('knowledge-tamarin-weak-agreement','emit_running','wrong_role','unknown','conditional'),
    ('knowledge-tamarin-fresh-values','fresh_value','wrong_role','unknown','conditional'),
    ('knowledge-tamarin-untrusted-network-io','receive_message','unsent','unknown','conditional')])
def test_failed_current_source_branch_preserves_unknown_or_explicit_lifecycle_conflict(identifier,kind,variant,state,status):
    _,_,_,deps,result=decision(identifier,kind,variant)
    assert deps['candidate_status']=='failed_candidate'
    assert result['status']==status and result['applicability']['state']==state
    assert result['applicability']['premises'][0]['state']=='unknown'
    assert result['applicability']['execution_authorized'] is False
