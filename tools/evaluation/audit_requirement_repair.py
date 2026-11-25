"""Offline evidence probes for requirement repair. Never calls a real provider."""
from copy import deepcopy
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/requirement-repair-audit-20261020'
OLD=ROOT/'artifacts/autosm18-case-repair-20261020-run02'
MERGED=ROOT/'artifacts/autosm18-case-repair-20261020-supplement01'
sys.path[:0]=[str(ROOT),str(ROOT/'src'),str(ROOT/'tests')]


def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def save(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2),encoding='utf8')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    OUT.mkdir(exist_ok=True)
    from unit.test_requirement_auto_repair import broken,request,TARGET
    from unit.test_requirement_case_repair import scripted
    from unit.test_review_correction_flow import runtime_with_parent,patch_row
    from unit.test_structured_requirement_review import semantic_proposal
    from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification,get_requirement_clarification
    from sylph_tr.requirements.review_auto_repair import validate_transition
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    from sylph_tr.requirements.repair_cases import feedback_context,retrieve_case
    files=['src/sylph_tr/requirements/review_auto_repair.py','src/sylph_tr/requirements/repair_cases.py',
        'src/sylph_tr/requirements/requirement_review_correction.py','src/sylph_tr/runtime/api/runtime_requirement_repair.py',
        'src/sylph_tr/runtime/api/runtime_clarification.py','src/sylph_tr/verification/model_call_evidence.py']
    manifest={p:dict(current_sha256=sha(ROOT/p),experiment_sha256=sha(OLD/'source-snapshot'/p),
        identical=sha(ROOT/p)==sha(OLD/'source-snapshot'/p)) for p in files}
    assert all(v['identical'] for v in manifest.values())
    probes=[]
    for field in ('message_ref','evidence_ref'):
        runtime,parent=runtime_with_parent();seen=[];target='authentications/AliceAuthentication/'+field
        scripted(runtime,[{'patches':[patch_row(target,None)]}],seen)
        try:
            job=prepare_requirement_clarification(runtime,request(parent,strategy='case_guided',allowed_targets=[target],max_rounds=1,max_model_calls=1))
            child=get_requirement_clarification(runtime,job['current_clarification_id'])
            published=child['clarification_id']!=parent['clarification_id']
            assert published==(field=='message_ref')
            probes.append(dict(name='clear_known_'+field,observed_publication=published,
                target=target,before=parent['semantic_plan']['authentications'][0][field],
                after=child['semantic_plan']['authentications'][0][field],
                round_outcomes=[r['outcome'] for r in job['rounds']],
                interpretation='Confirmed nulling loophole' if published else 'Output dependency guard held; do not report all nulling paths as bypasses.'))
        finally:runtime._task_executor.close()
    runtime,parent=broken();seen=[]
    scripted(runtime,[{'patches':[patch_row(TARGET,['still_not_declared'])]}],seen)
    try:
        job=prepare_requirement_clarification(runtime,request(parent,strategy='case_guided',max_rounds=1,max_model_calls=1))
        assert job['rounds'][0]['outcome']=='preservation_or_progress_rejected'
        probes.append(dict(name='replace_unknown_by_another_unknown',published=False,
            reason=job['rounds'][0]['reason_code'],interpretation='Ruled out: common_cause distinguishes unknown references.'))
    finally:runtime._task_executor.close()
    p=semantic_proposal();p['semantic_plan'].pop('encryptions',None)
    runtime,parent=runtime_with_parent(p)
    try:without='encryptions' in {r['target'] for r in correction_fields(parent)}
    finally:runtime._task_executor.close()
    p['semantic_plan']['encryptions']=[];runtime,parent=runtime_with_parent(p)
    try:
        with_empty='encryptions' in {r['target'] for r in correction_fields(parent)}
        assert not without and with_empty
        probes.append(dict(name='missing_empty_collection_slot',advertised_when_absent=without,advertised_when_empty=with_empty))
        irrelevant=dict(case_id='zero-match',protocol_family='Unrelated',format='requirement_semantic_plan',
            errors=[],groups=[],primitives=[],roles=0,guidance='irrelevant',example={},quality='authored_advisory_example')
        result=retrieve_case(parent,[TARGET],[irrelevant]);assert result['ranking'][0]['score']==0
        probes.append(dict(name='zero_similarity_case_still_selected',selected=result['selected']['case_id'],score=0))
    finally:runtime._task_executor.close()
    j=read(OLD/'trials/ssh-r02-S/case_guided/repair-result.json')
    noops=[r['target'] for r in j['rounds'][0]['attempted_candidate']['correction_audit'] if r.get('value')==r.get('before_value')]
    assert noops and all(t in j['completed_proposal_targets'] and t not in j['rounds'][1]['targets'] for t in noops)
    probes.append(dict(name='noops_marked_completed',targets=noops,removed_from_next_round=True,
        evidence='artifacts/autosm18-case-repair-20261020-run02/trials/ssh-r02-S/case_guided/repair-result.json'))
    j=read(OLD/'trials/example-r02-S/case_guided/repair-result.json');attempt=j['rounds'][0]
    feedback=feedback_context([attempt]);assert feedback['rejected_patch'] is None
    assert not any(i['code']=='requirement_plan.duplicate_value' for i in feedback['diagnostics'])
    assert any(i.get('code')=='requirement_plan.duplicate_value' for i in attempt['attempted_candidate']['issues'])
    probes.append(dict(name='typed_failure_feedback_omits_patch_and_actual_conflict',rejected_patch=None,
        delivered_diagnostic_codes=[i['code'] for i in feedback['diagnostics']],
        omitted_rejection_code='requirement_plan.duplicate_value',
        evidence='artifacts/autosm18-case-repair-20261020-run02/trials/example-r02-S/case_guided/repair-result.json'))
    transitions=[]
    for row in read(MERGED/'merged-results.json'):
        if not row['semantic_plan_changed']:continue
        base=Path(row['data_root']);parent=read(OLD/'inputs'/row['trial_id']/'prepared-draft.json')
        job=read(base/'trials'/row['trial_id']/row['arm']/'repair-result.json')
        for rnd in job['rounds']:
            if rnd['outcome']!='proposed':continue
            child=rnd['attempted_candidate']
            if parent['semantic_plan']!=child['semantic_plan']:
                checks=validate_transition(parent,child,rnd['targets'],strategy='case_guided')
                transitions.append(dict(trial_id=row['trial_id'],round=rnd['round_index'],current_gate_accepts=True,
                    progress_kind=checks['progress_kind'],retained=rnd.get('retention',{}).get('retained',False)))
            parent=child
    observed_bad=[('yahalom-r03-S',2),('otway_rees-r01-S',3),('sigfox-r02-S',1),('x509_1-r03-S',1),('otway_rees-r03-S',1)]
    for trial,round_index in observed_bad:
        assert any(t['trial_id']==trial and t['round']==round_index and t['retained'] for t in transitions)
    save(OUT/'offline-probes.json',dict(date=datetime.now(timezone.utc).isoformat(),
        real_provider_calls=0,scripted_provider_transport_only=True,production_sources_modified=False,
        code_manifest=manifest,probes=probes,accepted_plan_changing_transitions=transitions,
        content_problem_transitions_retained=[dict(trial_id=t,round=r) for t,r in observed_bad],
        content_assessment_authority='Source-reading observations, not human approval or formal fidelity.'))
    save(OUT/'existing-tests.json',dict(command='.venv-vector/Scripts/python.exe -X utf8 -m pytest -q tests/unit/test_requirement_auto_repair.py tests/unit/test_requirement_case_repair.py tests/integration/test_requirement_auto_repair_lifecycle.py',
        outcome='60 passed in 42.03s',real_model_calls=0,source='Actual terminal result during this audit.'))
    print(json.dumps(dict(probes=len(probes),replayed_plan_transitions=len(transitions),confirmed_problem_cases_retained=len(observed_bad),real_model_calls=0),ensure_ascii=False))


if __name__=='__main__':main()
