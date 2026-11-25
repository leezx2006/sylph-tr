"""First replacement run for tasks stopped by a recorded HTTP 402; no old writes."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from copy import deepcopy
from datetime import datetime, timezone
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
import threading
import time
import uuid

ROOT=Path(__file__).resolve().parents[2]
OLD=ROOT/'artifacts/autosm18-case-repair-20261020-run02'


def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def now():return datetime.now(timezone.utc).isoformat()
def save(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    t=p.with_name(p.name+'.tmp');t.write_text(json.dumps(v,ensure_ascii=False,indent=2),encoding='utf8');t.replace(p)


def run(out):
    oldrows=read(OLD/'results.json');oldreg=read(OLD/'registration.json')
    failed=[r for r in oldrows if r['stop_reason']=='execution_failure']
    assert len(failed)==13
    originals={}
    for row in failed:
        d=OLD/'trials'/row['trial_id']/row['arm']
        j=read(d/'repair-result.json')
        assert not row['published_candidates'] and not row['semantic_plan_changed']
        last=j['rounds'][-1]['attempted_candidate']['extraction']['model_call_records'][-1]
        wire=OLD/'trials'/row['trial_id']/'backend/model-calls'/last['workflow_id']/last['call_id']/'response.json'
        assert read(wire)['http_status']==402 and 'Insufficient Balance' in read(wire)['detail']
        originals[(row['trial_id'],row['arm'])]=row
    out.mkdir(parents=True,exist_ok=False)
    manifest=oldreg['source_manifest']
    for name,digest in manifest.items():
        src=OLD/'source-snapshot'/name;assert sha(src)==digest
        dest=out/'source-snapshot'/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dest)
    selected=[e for e in oldreg['inputs'] if any(t==e['trial_id'] for t,a in originals)]
    for entry in selected:shutil.copytree(OLD/'inputs'/entry['trial_id'],out/'inputs'/entry['trial_id'])
    shutil.copyfile(__file__,out/'replacement-runner.py')
    registration=dict(version='autosm18-case-repair-http402-replacement/1',registered_utc=now(),
        original_run=str(OLD),original_results_sha256=sha(OLD/'results.json'),
        original_archive_validation_sha256=sha(OLD/'archive-validation.json'),
        source_manifest=manifest,inputs=selected,tasks=[dict(trial_id=t,arm=a,
            old_result_sha256=sha(OLD/'trials'/t/a/'result.json'),old_rounds=originals[(t,a)]['rounds']) for t,a in originals],
        tasks_count=13,workers=2,per_task=oldreg['per_arm'],max_new_requests=39,
        replacement_policy='First new full task from identical prepared draft, same selected targets and frozen runtime. Replace HTTP-402-stopped tasks regardless of result; keep all old calls/costs. Not an in-place resume.',
        prior_normal_rounds_repeated=sum(r['model_calls']-1 for r in failed),
        retained_normal_tasks=95,manual_review_filled=False,runner_sha256=sha(out/'replacement-runner.py'))
    save(out/'registration.json',registration);save(out/'results.json',[])
    assert not any(k.startswith('sylph_tr') for k in sys.modules)
    sys.path.insert(0,str(out/'source-snapshot/src'))
    from sylph_tr.runtime.api.server import BenchmarkApiRuntime,_load_env_file
    from sylph_tr.runtime.api.runtime_clarification import get_requirement_clarification
    from sylph_tr.runtime.api.runtime_requirement_repair import _provider_binding
    from sylph_tr.execution.budget import ExecutionBudget,execution_budget_scope
    helper=runpy.run_path(str(out/'source-snapshot/tools/evaluation/run_autosm18_case_repair.py'))
    for name in ('.env','.env.local'):_load_env_file(ROOT/name)
    os.environ['SYLPH_TR_RAG_RELEASE']=''
    assert os.environ.get('DEEPSEEK_API_KEY')
    results=[];lock=threading.Lock();stop=threading.Event();started=time.monotonic()
    state=dict(status='running',registered_tasks=13,completed_tasks=0,started_utc=now())
    save(out/'status.json',state)

    def trial(entry):
        identity=entry['trial_id'];root=out/'trials'/identity;snapshot=out/'source-snapshot'
        if stop.is_set():return
        parent=read(out/'inputs'/identity/'prepared-draft.json')
        scope=read(out/'inputs'/identity/'selected-targets.json')
        runtime=BenchmarkApiRuntime(repository_root=snapshot,cases_path=snapshot/'benchmarks/sylph_tr_legacy/cases',
            artifacts_root=root/'backend',console_token=uuid.uuid4().hex+uuid.uuid4().hex,
            max_model_calls_per_workflow=3,rate_limit_per_minute=600,heavy_rate_limit_per_minute=60,
            public_rag_manifest={},benchmark_rag_manifest={},trusted_public_rag_catalog=[])
        runtime._contract_store.save_clarification(parent['clarification_id'],'draft',parent)
        order=['diagnostic_only','case_guided']
        if entry['repeat']%2==0:order.reverse()
        try:
            for arm in order:
                if (identity,arm) not in originals or stop.is_set():continue
                d=root/arm;before=time.monotonic()
                prior=read(OLD/'trials'/identity/arm/'repair-request.json')
                req={**prior,'request_id':uuid.uuid4().hex[:24]}
                assert req['allowed_targets']==scope
                assert _provider_binding(runtime,req)==read(OLD/'trials'/identity/arm/'repair-result.json')['provider_binding']
                save(d/'draft-initial.json',parent);save(d/'repair-request.json',req)
                budget=ExecutionBudget('replacement-'+req['request_id'],600,3,0)
                with execution_budget_scope(budget):job=runtime.prepare_requirement_clarification(req)
                save(d/'repair-result.json',job)
                final=get_requirement_clarification(runtime,job['current_clarification_id'])
                diff=helper['changes_between'](parent['semantic_plan'],final['semantic_plan'])
                row=dict(trial_id=identity,case_id=entry['case_id'],repeat=entry['repeat'],arm=arm,
                    status='finished',stop_reason=job['stop_reason'],rounds=len(job['rounds']),
                    model_calls=job['budget']['host_model_calls'],observed_tokens=job['budget']['observed_provider_tokens'],
                    published_candidates=sum(r['outcome']=='proposed' for r in job['rounds']),
                    rejected_candidates=sum(r['outcome']!='proposed' for r in job['rounds']),
                    semantic_plan_changed=parent['semantic_plan']!=final['semantic_plan'],changed_objects=len(diff),
                    diagnostics_before=len(parent['issues']),diagnostics_after=len(final['issues']),
                    parent_draft_sha256=parent['draft_sha256'],final_draft_sha256=final['draft_sha256'],
                    accepted=False,semantic_fidelity=None,human_decision=None,independent_review=None,
                    frozen_source_root=str(snapshot),seconds=round(time.monotonic()-before,3),
                    replaces_original_result=str(OLD/'trials'/identity/arm/'result.json'))
                save(d/'draft-final.json',final);save(d/'semantic-diff.json',diff);save(d/'result.json',row)
                if row['stop_reason']=='execution_failure':stop.set()
                with lock:
                    results.append(row);state.update(completed_tasks=len(results),elapsed_seconds=round(time.monotonic()-started,1))
                    save(out/'results.json',results);save(out/'status.json',state)
                    print(json.dumps({k:row[k] for k in ('trial_id','arm','stop_reason','model_calls','semantic_plan_changed')},ensure_ascii=False),flush=True)
        finally:runtime.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(trial,e) for e in selected]
        for f in as_completed(futures):f.result()
    imports={n:str(m.__file__) for n,m in sys.modules.items() if n.startswith('sylph_tr') and getattr(m,'__file__',None)}
    assert all(Path(p).resolve().is_relative_to((out/'source-snapshot').resolve()) for p in imports.values())
    save(out/'loaded-module-paths.json',imports)
    assert sha(OLD/'results.json')==registration['original_results_sha256']
    assert all(sha(out/'source-snapshot'/p)==s for p,s in manifest.items())
    state.update(status='finished_review_pending' if len(results)==13 and not stop.is_set() else 'provider_blocked_partial',
        finished_utc=now(),elapsed_seconds=round(time.monotonic()-started,1),actual_usage=helper['census'](out),
        original_results_unchanged=True,source_snapshot_unchanged=True)
    save(out/'status.json',state);print(json.dumps(state,ensure_ascii=False),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args().output.resolve())
