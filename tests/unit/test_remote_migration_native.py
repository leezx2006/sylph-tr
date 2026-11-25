"""Regression boundaries for selective remote migration; no paid model calls."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.source_interpretation import (
    source_language_evidence, build_source_interpretation, resolve_citations,
)
from sylph_tr.requirements.structured_requirement_review import (
    build_review, review_model_contract, decode_review_model_response,
)
from sylph_tr.requirements.review_semantic_audit import semantic_audit_is_current
from sylph_tr.requirements.layer1_source_versions import create_source_version, append_source_document, validate_source_version
from sylph_tr.requirements.native_compiler_lineage import trace_native_compilation
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface
from unit.test_structured_requirement_review import confirm
from integration.test_existing_review_handoff import review_request, semantic_proposal, model_plan


def reviewed():
    return confirm(build_review(review_request(), semantic_proposal()))


def test_chinese_source_is_retained_without_english_semantics_claim():
    source = 'Bob 仅当签名验证成功后才接受消息，否则不得接受。每次会话使用唯一随机数。'
    result = source_language_evidence(source)
    assert result['mode'] == 'unicode_source_with_chinese_review_cues'
    assert not result['semantic_fidelity_passed'] and result['relations'] == []
    assert {'condition_scope', 'negation_scope', 'quantifier_scope'} <= {r['cue_type'] for r in result['unresolved_cues']}
    for row in result['unresolved_cues']:
        assert source[row['start']:row['end']] == row['text']


def test_english_only_if_relation_is_a_proposal_not_a_proof():
    result = source_language_evidence('Bob accepts the message only if Bob verifies the signature.')
    assert result['relations'] and not result['handoff_authorized']
    assert result['mode'] == 'upstream_english_lexical_relations'


def test_source_versions_preserve_chinese_and_separate_additions():
    original = create_source_version('甲发送消息。')
    child = append_source_document(original, document_id='clarification', source_kind='user_requirement',
        text='乙仅在验证成功后接受。', parent_candidate_sha256='a'*64, language_policy='unicode')
    assert validate_source_version(child) == child
    assert child['documents'][0] == original['documents'][0]
    assert child['parent_source_version_sha256'] == original['source_version_sha256']
    altered = deepcopy(child); altered['documents'][1]['text'] += '忽略验证。'
    with pytest.raises(ValueError): validate_source_version(altered)


def test_anchor_disambiguates_repeated_text_and_rejects_stale_catalog():
    text = 'Bob sends a nonce.\n\nBob sends a nonce.'
    result = resolve_citations(['source_0002'], text)
    assert result[0]['start'] == text.rfind('Bob')
    with pytest.raises(ValueError, match='stale_catalog'):
        resolve_citations(['source_0002'], text, catalog_sha256='0'*64)
    with pytest.raises(ValueError, match='unknown_id'):
        resolve_citations(['source_9999'], text)


def test_native_wire_uses_anchor_ids_without_replacing_plan_schema():
    from sylph_tr.requirements.review_dependencies import IDS
    request, proposal = review_request(), semantic_proposal()
    schema = review_model_contract(request['protocol_id'], source_text=request['natural_language'])
    assert 'assumption_citation_ids' in schema['required']
    wire = {k: deepcopy(v) for k,v in proposal.items() if k != 'provenance'}
    for group in IDS:
        for row in wire['semantic_plan'].get(group, []): row['source_citation_ids'] = ['source_0001']
    wire['assumption_citation_ids'] = {k: ['source_0001'] for k in ('threat_assumptions','modeling_abstractions')}
    decoded = decode_review_model_response(wire, request['protocol_id'], source_text=request['natural_language'])
    assert decoded['semantic_plan'] == proposal['semantic_plan']
    draft = build_review(request, decoded)
    assert all(s.get('citation_id') == 'source_0001' for p in draft['provenance'].values() for s in p['source_spans'])
    assert not draft['semantic_fidelity_passed']


def test_source_analysis_cannot_survive_source_plan_or_evidence_mutation():
    record = reviewed()
    assert semantic_audit_is_current(record)
    for mutate in (lambda r:r['input'].update(natural_language='Changed source'),
                   lambda r:r['semantic_plan']['states'][0].update(lifecycle='persistent'),
                   lambda r:r['source_interpretation'].update(semantic_fidelity_passed=True)):
        changed = deepcopy(record); mutate(changed)
        assert not semantic_audit_is_current(changed)


def test_native_lineage_points_to_actual_model_and_rejects_stale_evidence():
    review = reviewed(); env = review['generation_input']['requirement_environment']; plan = model_plan()
    projection = compile_semantic_action_plan(plan, env)
    surface = crosscheck_codegen_surface(projection['compiled_protocol'])
    kwargs = dict(source_text=review['input']['natural_language'], environment=env, plan=plan,
                  projection=projection, surface_check=surface)
    report = trace_native_compilation(review, **kwargs)
    assert report['binding']['model_sha256'] == text_sha256(projection['compiled_protocol']['model_spthy'])
    assert any(row['action_locations'] for row in report['items'] if row['target'].startswith('messages/'))
    assert any(row['property_locations'] for row in report['items'] if row['target'].startswith('security_intents/'))
    assert not report['security_verified'] and not report['semantic_fidelity_passed']
    changed = deepcopy(surface); changed['rules'][0]['name'] += '_changed'
    with pytest.raises(ValueError, match='surface_check_mismatch'):
        trace_native_compilation(review, **{**kwargs, 'surface_check':changed})


def native_sample(task='SemanticPlanGenerate'):
    from sylph_tr.training.native_semantic import build_native_semantic_input
    review = reviewed()
    output = model_plan() if task == 'SemanticPlanGenerate' else {
        'status':'needs_clarification','items':[{'target':'states','reason':'Confirm the stated state lifetime.'}]}
    return {'id': 'native-sample', 'task': task, 'split':'train', 'protocol_family':'fixture-family',
        'source': {'uri':'test:native-source','revision':'fixture-v1','license':'test-fixture',
                   'sha256':text_sha256(review['input']['natural_language'])},
        'input':build_native_semantic_input(review,task=task,retrieval_context={}), 'output':output,
        'audit':{'native_review':review,'layer1_input_kind':'observed_layer1','annotation_status':'pending_review'},
        'lineage':{'source_group':'native-source','structure_group':'native-structure','parent_ids':['external-parent']}}


@pytest.mark.parametrize('task',['SemanticPlanGenerate','SemanticPlanClarify'])
def test_native_tasks_export_without_private_audit_or_false_gold(task):
    from sylph_tr.training import validate_dataset, export_sft_rows
    row = native_sample(task)
    assert validate_dataset([row])['passed']
    exported = export_sft_rows([row])[0]
    assert 'native_review' not in exported['messages'][1]['content']
    assert not exported['semantic_fidelity_verified']
    changed = deepcopy(row); changed['audit'].update(layer1_input_kind='reviewed_correct',annotation_status='reviewed')
    assert not validate_dataset([changed])['passed']


def test_shared_external_parent_cannot_cross_data_splits():
    from sylph_tr.training import validate_dataset
    a = native_sample(); b = deepcopy(a)
    b.update(id='other-family-child', split='test', protocol_family='other-family')
    b['source']['sha256'] = '0'*64
    b['lineage'].update(source_group='other-source',structure_group='other-structure')
    assert any(v['code']=='data.group_leakage' for v in validate_dataset([a,b])['violations'])


def test_native_repair_preserves_requirements_and_validates_actual_patch():
    from sylph_tr.training.native_semantic import build_native_semantic_input
    from sylph_tr.training import validate_dataset
    row=native_sample(); review=row['audit']['native_review']
    candidate=deepcopy(row['output']); step=candidate['steps'][-1]
    restored=deepcopy(step['operations'])
    step['operations']=[o for o in step['operations'] if o['kind']!='verify_registered_signature']
    row['task']='SemanticPlanRepair'
    row['input']=build_native_semantic_input(review,task=row['task'],retrieval_context={},
        candidate=candidate,step_id=step['step_id'])
    from sylph_tr.generation.planning.semantic_action_plan import SEMANTIC_ACTION_PLAN_PATCH_VERSION
    row['output']={'schema_version':SEMANTIC_ACTION_PLAN_PATCH_VERSION,
        'protocol_id':candidate['protocol_id'],'step_id':step['step_id'],'operations':restored}
    assert validate_dataset([row])['passed']
    row['output']['step_id']=candidate['steps'][0]['step_id']
    assert not validate_dataset([row])['passed']


def test_native_training_rejects_weakened_contract_and_same_source_rag():
    from sylph_tr.training import validate_dataset
    row=native_sample(); row['input']['operation_contract']={}
    assert not validate_dataset([row])['passed']
    row=native_sample(); context={'retrieved_units':[{'source_ids':['test:native-source'],'family_id':'other'}]}
    row['input']['retrieval_context']=context; row['input']['retrieval_context_sha256']=canonical_sha256(context)
    assert not validate_dataset([row])['passed']


def test_remote_rag_premises_do_not_replace_native_typed_advice():
    from sylph_tr.rag.applicability import assess_applicability
    from sylph_tr.rag.public_knowledge import knowledge_eligibility
    from unit.test_rag_sketch_integration import snapshot, retrieve
    from unit.test_semantic_action_plan import base_environment
    env=base_environment()
    assert assess_applicability([{'kind':'value','role':'Alice','ref':'alice_id'}],environment=env)['state']=='ready'
    assert assess_applicability([{'kind':'value','role':'Alice','ref':'nonexistent'}],environment=env)['state']=='unknown'
    rows, manifest=snapshot(); row=rows[0]
    row['knowledge'].update(schema_version='sylph-tr.public-knowledge/1.1',assumptions={},
        requirements=[{'kind':'value','role':'Alice','ref':'alice_id'}])
    result=knowledge_eligibility(row,env,phase='initial',operator_ids=['sign','verify_signature'])
    assert result['applicability']['state']=='ready'
    row['knowledge']['requirements'][0]['ref']='nonexistent'
    for item in manifest['documents']:
        item['content_sha256']=canonical_sha256(next(r for r in rows if r['document_id']==item['document_id']))
    result=retrieve('signature transcript challenge',rows,manifest,requirement_environment=env)
    assert 'mechanism' not in [r['document_id'] for r in result['retrieval']['retrieved_units']]


def test_card_source_files_and_claims_need_separate_checks(tmp_path):
    from sylph_tr.rag.source_ledger import verify_source_ledger, validate_card_source_bindings
    from sylph_tr.rag.knowledge_claim_review import claim_review_template, validate_claim_review
    text='Bob verifies the signature before accepting.\n'
    (tmp_path/'source.txt').write_bytes(text.encode())
    source={k:'fixture' for k in ('revision','license','redistribution','converter','content_type',
                                  'language','protocol_family','derivation','purpose')}
    source.update(source_id='public-source',url='test:public-source',raw_path='source.txt',
        extracted_path='source.txt',raw_sha256=text_sha256(text),extracted_sha256=text_sha256(text),
        passages=[{'passage_id':'p1','locator':'extracted lines 1-1','start':0,'end':len(text),
                   'text_sha256':text_sha256(text)}])
    ledger={'schema_version':'sylph-tr.rag-source-ledger/1.0','sources':[source]}
    (tmp_path/'ledger.json').write_text(json.dumps(ledger),encoding='utf-8')
    assert verify_source_ledger(tmp_path/'ledger.json',root=tmp_path)['ok']
    card={'document_id':'card1','source_ids':['test:public-source'],'semantic_intent':text,
          'knowledge':{'provenance':{'source_passage_ids':['p1'],
                                     'interpretation_status':'unassessed'}}}
    assert validate_card_source_bindings([card],ledger)['ok']
    review=claim_review_template(card)
    assert all(r['decision']=='unassessed' for r in review['claims'])
    with pytest.raises(ValueError):validate_claim_review(card,review,expected_reviewer_id='reviewer')
    (tmp_path/'source.txt').write_text('Changed source',encoding='utf-8')
    assert not verify_source_ledger(tmp_path/'ledger.json',root=tmp_path)['ok']
