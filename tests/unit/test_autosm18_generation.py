from sylph_tr.evaluation.autosm18_generation import EXPECTED_IDS, messages, summarize


def test_all_official_cases_retained():
    assert len(EXPECTED_IDS)==18
    assert {'edhoc','kemtls','ssh','naxos','lake'} <= EXPECTED_IDS


def test_direct_packet_does_not_contain_reference_or_canonical_naming():
    msg,schema=messages('Alice sends n.','AutoSM_test','direct')
    assert 'Alice sends n.' in msg[1]['content']
    assert 'SetupLtk_' not in str(msg) and 'reference_model' not in str(msg)
    assert set(schema['properties'])=={'model_spthy'}


def test_failed_and_unstarted_rows_stay_in_registered_denominator():
    result={'rows':[{'case_id':cid,'arm':arm,'status':'not_started'} for cid in EXPECTED_IDS for arm in ('structured','direct')],
            'calls':[],'budget':{}}
    summary=summarize(result)
    assert all(r['registered']==18 and r['recorded']==18 and r['models_emitted']==0 for r in summary['arms'])
    assert all(r['security_verified'] is None for r in summary['arms'])


def test_failed_compiler_does_not_turn_model_output_into_acceptance():
    result={'rows':[{'case_id':'example','arm':'structured','status':'candidate_rejected','model_emitted':True}],
            'calls':[{'stage':'requirements','host_model_calls':1,'usage':{'total_tokens':100}}], 'budget':{}}
    arm=summarize(result)['arms'][0]
    assert arm['models_emitted']==1 and arm['kernel_checked']==0 and arm['host_model_calls']==1
    assert arm['registered']==18 and arm['source_fidelity_verified'] is None


def test_rejected_requirement_stops_actions_but_keeps_direct_arm(monkeypatch,tmp_path):
    from types import SimpleNamespace
    from sylph_tr.evaluation import autosm18_generation as module
    monkeypatch.setattr(module,'CodexCliProvider',lambda *a,**kw: SimpleNamespace())
    monkeypatch.setattr(module.shutil,'which',lambda name:'codex')
    case={'case_id':'example','source':'C sends key.','source_sha256':'frozen','protocol_id':'AutoSM_example','arm_order':['structured','direct']}
    manifest={'manifest_sha256':'test','requested_model':'test','budgets':{'max_wall_seconds':60,'max_model_calls':3,'max_tamarin_calls':0,'max_observed_tokens':100}}
    runner=module.Runner(tmp_path,tmp_path/'out',manifest,[case]); stages=[]
    def call(provider,case,stage,environment=None):
        stages.append(stage)
        target=tmp_path/'out'/'cases'/'example'/stage; target.mkdir(parents=True,exist_ok=True)
        return {} if stage=='requirements' else {'model_spthy':'theory T\nbegin\nend\n'}
    monkeypatch.setattr(runner,'call',call)
    runner.run_case(case)
    assert stages==['requirements','direct']
    structured,direct=runner.result['rows']
    assert structured['failed_stage']=='requirement_elaboration'
    assert direct['model_emitted'] is True
    assert all(r['accepted'] is False for r in runner.result['rows'])
