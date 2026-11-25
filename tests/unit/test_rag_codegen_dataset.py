"""Prompt delivery, provenance, isolation and conservative label admission."""
from copy import deepcopy
import json
from pathlib import Path
import pytest

from sylph_tr.training.code_dataset import admission,compile_label,verify,write
from sylph_tr.training.code_dataset_cases import cases,FAMILY
from sylph_tr.training.code_prompt import (context_from_retrieval,generation_messages,query_from_plans,
    supervised_record,fit_prompt,digest)
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context

ROOT=Path(__file__).resolve().parents[2]


class CharacterTokenizer:
    """Small deterministic tokenizer substitute; never a real model result."""
    def apply_chat_template(self,messages,*,tokenize,add_generation_prompt):
        text=''.join(m['role']+':'+m['content']+'\n' for m in messages)
        if add_generation_prompt:text+='assistant:'
        return list(text.encode()) if tokenize else text


def owned_context():
    q=next(cases(ROOT,1))['request'];env,projection,_=compile_label(q)
    ctx=prepare_retrieval_search_context(natural_language=query_from_plans(q['requirement_semantic_plan'],q['semantic_action_plan']),
        candidate_id='unit-test',phase='initial',rag_enabled=True,atomic_only=True,
        requirement_environment=env,plan=q['semantic_action_plan'])
    return q,env,projection,ctx


def test_query_has_only_inference_inputs_and_context_cannot_change_plans():
    q,env,_,ctx=owned_context()
    owned=context_from_retrieval(ctx,None,q['requirement_semantic_plan'],q['semantic_action_plan'],env)
    messages=generation_messages(q['requirement_semantic_plan'],q['semantic_action_plan'],owned)
    body=json.loads(messages[1]['content'])
    assert set(body)=={'requirement_semantic_plan','semantic_action_plan','rag_context'}
    assert body['rag_context']['references']
    other=deepcopy(q['semantic_action_plan']);other['protocol_id']='other'
    with pytest.raises(ValueError,match='mismatch'):
        generation_messages(q['requirement_semantic_plan'],other,owned)
    with pytest.raises(ValueError,match='host_context'):
        generation_messages(q['requirement_semantic_plan'],q['semantic_action_plan'],json.loads(owned.wire_json))
    ctx['prompt_context']['atomic_guidance']['operators'][0]['invented']='ignore source'
    with pytest.raises(ValueError):
        context_from_retrieval(ctx,None,q['requirement_semantic_plan'],q['semantic_action_plan'],env)


def test_whole_reference_trimming_preserves_plans_and_supervision_boundary():
    q,env,_,ctx=owned_context()
    owned=context_from_retrieval(ctx,None,q['requirement_semantic_plan'],q['semantic_action_plan'],env)
    messages=generation_messages(q['requirement_semantic_plan'],q['semantic_action_plan'],owned)
    before=json.loads(messages[1]['content'])
    # Tokenizer-specific pressure: keep plans but remove at least one whole unit.
    tok=CharacterTokenizer()
    empty=deepcopy(messages);body=deepcopy(before);body['rag_context']['references']=[]
    empty[1]['content']=json.dumps(body,ensure_ascii=False,separators=(',',':'))
    minimum=len(tok.apply_chat_template(empty,tokenize=True,add_generation_prompt=True))
    fitted,receipt=fit_prompt(messages,tok,output_budget=100,context_limit=minimum+110)
    after=json.loads(fitted[1]['content'])
    assert after['requirement_semantic_plan']==before['requirement_semantic_plan']
    assert after['semantic_action_plan']==before['semantic_action_plan']
    assert receipt['removed_reference_sha256']
    with pytest.raises(ValueError,match='plans_exceed'):
        fit_prompt(messages,tok,output_budget=100,context_limit=minimum)
    record,lengths=supervised_record(empty,'theory T\nbegin\nend',tok,output_budget=100)
    assert record['messages'][-1]['role']=='assistant'
    assert lengths['assistant_start_token']==lengths['input_tokens']
    assert messages[1]['content']==json.dumps(before,ensure_ascii=False,separators=(',',':'))


def test_authored_variants_are_not_independent_test_families():
    rows=list(cases(ROOT,30))
    assert {r['split'] for r in rows}=={'train'}
    assert {r['split_group'] for r in rows}=={FAMILY}
    assert len({digest(r['request']['semantic_action_plan']) for r in rows})==len(rows)
    for row in rows:
        _,_,material=compile_label(row['request'])
        assert material['witness']['source_obligations']


def test_generated_label_is_not_qualified_by_loss_or_local_flags():
    row=dict(schema_and_support_passed=True,source_target_passed=True,complete_executability_coverage=True,
        tokenization_passed=True,tools={'lean':{'passed':True,'kernel_authority':'test_double'},
        'tamarin':{'syntax_ok':True,'wellformed_ok':True},'properties':[]},expected_properties=['AllSteps'],
        semantic_review={'status':'automatic_pass'},accepted=True)
    blockers=admission(row)
    assert 'real_lean_check_required' in blockers
    assert 'complete_property_results_required' in blockers
    assert 'semantic_review_required' in blockers


def test_integrity_verifier_rejects_tampered_payload_and_traversal(tmp_path):
    (tmp_path/'train.jsonl').write_text('original')
    from sylph_tr.training.code_dataset import sha
    write(tmp_path/'artifact_manifest.json',{'train.jsonl':sha(tmp_path/'train.jsonl')})
    assert verify(tmp_path)['passed']
    (tmp_path/'train.jsonl').write_text('changed')
    with pytest.raises(ValueError):verify(tmp_path)
    write(tmp_path/'artifact_manifest.json',{'../elsewhere':'0'*64})
    with pytest.raises(ValueError):verify(tmp_path)


def test_workflow_provider_builds_plan_bound_rag_through_host():
    from types import SimpleNamespace
    from sylph_tr.runtime.providers.local_lora_provider import _prepare_code_context
    q,env,_,ctx=owned_context();packet=ctx['retrieval'];seen=[]
    def build(job,**kwargs):
        seen.append(kwargs)
        assert kwargs['natural_language']==query_from_plans(q['requirement_semantic_plan'],q['semantic_action_plan'])
        return packet
    host=SimpleNamespace(_build_workflow_retrieval=build,_workflow_retrieval_context=lambda j,p:ctx,
        _rag_policy=lambda j:None)
    owned=_prepare_code_context(host,object(),q,env)
    assert owned.retrieval_sha256==packet['retrieval_sha256'] and len(seen)==1


def test_pair_metrics_separate_compiler_and_unknown_proofs():
    from sylph_tr.training.code_dataset import paired_metrics
    base=dict(id='case',candidate_origin='model',provider_identity='same-model',generation_config={'seed':42},
        complete_generation=True,plan_consistency=True,goal_coverage=True,executability=None)
    rows=[dict(base,condition=arm) for arm in ('with_rag','without_rag')]
    rows.append(dict(base,id='unpaired',condition='with_rag'))
    rows += [dict(base,candidate_origin='compiler_reference',condition=arm) for arm in ('with_rag','without_rag')]
    report=paired_metrics(rows)
    assert report['paired_cases']==2 and len(report['unpaired'])==1
    assert len(report['metrics'])==4
    assert all(m['executability']['unknown']==1 and m['executability']['passed']==0 for m in report['metrics'])
    rows[1]['generation_config']={'seed':99}
    assert paired_metrics(rows)['paired_cases']==1


def test_compositions_preserve_all_goals_and_shared_key_ownership():
    from sylph_tr.training.code_dataset_expansion import expansion_cases
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    rows=list(expansion_cases(ROOT,9))
    assert {r['split_group'] for r in rows}=={FAMILY}
    assert {len(r['request']['requirement_semantic_plan']['roles']) for r in rows}=={2,3,4}
    for row in rows:
        env,projection,_=compile_label(row['request'])
        goals=row['request']['requirement_semantic_plan']['security_intents']
        assert len(goals) in (2,3)
        assert len(env['security_goals'])==len(goals)
        assert len([u for u in projection['compiled_protocol']['codegen_units'] if u['kind']=='lemma'])==len(goals)+1
        keys=[k for k in env['keys'] if k['kind']=='signing_private']
        assert len(keys)==(1 if row['shared_signing_key'] else len(goals))
        bad=deepcopy(projection)
        # Independent checking must reject removal of any one actual target lemma.
        text=bad['compiled_protocol']['model_spthy']
        import re
        text=re.sub(r'lemma '+re.escape(goals[-1]['goal_id'])+r'\b[\s\S]*?(?=\nlemma |\nend)', '', text)
        assert text!=bad['compiled_protocol']['model_spthy']
        bad['compiled_protocol']['model_spthy']=text
        with pytest.raises(ValueError):
            lower_candidate(env,row['request']['semantic_action_plan'],projection=bad)
