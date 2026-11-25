"""Paired real-provider repair of retained first drafts, with frozen source and isolated cases."""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import random
import shutil
import sys
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
OLD = ROOT/'artifacts/autosm18-deepseek-project-20261019-run02'
REVIEW = ROOT/'artifacts/autosm18-deepseek-review-20261020'
VERSION = 'sylph-tr.autosm18-paired-case-repair/1.0'
ARMS = ('diagnostic_only', 'case_guided')


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def save(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name+'.'+uuid.uuid4().hex+'.tmp')
    temp.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')
    temp.replace(path)


def register(output):
    output.mkdir(parents=True, exist_ok=False)
    paths = [*ROOT.glob('src/**/*.py'), *ROOT.glob('formal/**/*.lean'),
             *ROOT.glob('benchmarks/sylph_tr_legacy/cases/**/*'), ROOT/'pyproject.toml',
             ROOT/'README.md', Path(__file__)]
    manifest = {}
    for path in sorted(set(p for p in paths if p.is_file() and '.lake' not in p.parts and '__pycache__' not in p.parts)):
        relative = path.relative_to(ROOT).as_posix()
        target = output/'source-snapshot'/relative
        target.parent.mkdir(parents=True, exist_ok=True)
        before = sha(path)
        shutil.copyfile(path, target)
        assert before == sha(target) == sha(path), relative
        manifest[relative] = before
    assert all(sha(ROOT/p)==digest for p,digest in manifest.items())
    inputs = []
    evidence = read(REVIEW/'review-evidence.json')
    context = {c['trial_id']:c for c in read(REVIEW/'reader-response-context.json')}
    for entry in evidence:
        trial = entry['trial_id']
        directory = output/'inputs'/trial
        directory.mkdir(parents=True)
        paths = {'historical_draft':OLD/'trials'/trial/'draft-initial.json',
                 'original_response':ROOT/entry['response_path'], 'source':ROOT/entry['source_path']}
        hashes = {}
        for kind, path in paths.items():
            target = directory/(kind+'.json' if kind!='source' else 'source.txt')
            shutil.copyfile(path, target)
            hashes[kind] = dict(original_path=path.relative_to(ROOT).as_posix(), sha256=sha(path))
        save(directory/'forensic-proposal.json', entry['proposal'])
        save(directory/'complete-questions.json', context[trial])
        inputs.append(dict(trial_id=trial, case_id=entry['case_id'], repeat=entry['repeat'],
                           parse_mode=entry['parse_mode'], historical_finish_reason=entry['finish_reason'], originals=hashes))
    random.Random(20261020).shuffle(inputs)
    registration = dict(version=VERSION, created_utc=now(), inputs=inputs, source_manifest=manifest,
        arms=list(ARMS), registered_tasks=108, inputs_count=54, protocol_count=18,
        workers=2, order_seed=20261020, per_arm=dict(max_rounds=3,max_model_calls=3,max_wall_seconds=600),
        total_model_call_ceiling=324, max_scope_fields=16,
        initial_extraction='reuse retained first responses; no new extraction calls',
        preparation='Same preparation for both arms; recover complete JSON fragments/questions, fill empty quotation metadata, rebuild current unconfirmed review.',
        comparison='Current diagnostic-only controller versus current case-guided controller, same prepared draft and scope.',
        source_exposure='Public AutoSM suite previously used in development; not blind generalization.',
        case_base='Each input has an isolated backend store. Generic eight-case seed; retention is recorded, not transferred between inputs.',
        semantic_evaluation='Post-run source-based review; manual findings and expected corrections are never supplied to repair prompts.',
        human_confirmation='No human review, fidelity decision, source-gap classification or proof outcome is fabricated.')
    save(output/'registration.json', registration)
    save(output/'results.json', [])
    render(output, [], dict(status='registered', completed_tasks=0, registered_tasks=108))
    return registration


def prepare_input(output, entry):
    from sylph_tr.requirements.structured_requirement_review import build_review, decode_review_model_response, REVIEW_VERSION, IDS, review_contract
    from sylph_tr.runtime.api.runtime_clarification import _rehash_review
    directory = output/'inputs'/entry['trial_id']
    old = read(directory/'historical_draft.json')
    changes = []
    if old.get('proposal') and old.get('semantic_plan'):
        proposal = deepcopy(old['proposal'])
        mode = 'historical_typed_proposal'
    else:
        wire = read(directory/'forensic-proposal.json')
        mode = entry['parse_mode']
        if 'review_version' not in wire:
            raw = read(directory/'original_response.json')['choices'][0]['message']['content']
            assert '"'+REVIEW_VERSION+'"' in raw
            wire['review_version'] = REVIEW_VERSION
            changes.append('restore_declared_review_version_from_original_response')
        if mode == 'complete_plan_subtree_of_truncated_response':
            questions = [q for a in read(directory/'complete-questions.json')['question_arrays'] for q in a['complete_items']]
            wire['issues'] = questions
            changes.append('restore_complete_questions_before_truncation_only')
        wire.setdefault('issues', [])
        if 'assumption_quotes' not in wire:
            assert not wire['semantic_plan'].get('threat_assumptions') and not wire['semantic_plan'].get('modeling_abstractions')
            wire['assumption_quotes'] = {'threat_assumptions':[], 'modeling_abstractions':[]}
            changes.append('add_empty_quote_metadata_for_empty_assumption_collections')
        proposal = decode_review_model_response(wire, old['input']['protocol_id'])
    collections = review_contract(old['input']['protocol_id'])['properties']['semantic_plan']['properties']
    for group in IDS:
        if group in collections and group not in proposal['semantic_plan']:
            proposal['semantic_plan'][group] = []
            changes.append('expose_empty_existing_collection:'+group)
    draft = build_review(old['input'], proposal)
    draft['clarification_id'] = uuid.uuid4().hex[:24]
    _rehash_review(draft)
    save(directory/'prepared-draft.json', draft)
    save(directory/'preparation.json', dict(mode=mode, operations=changes, historical_status=old['status'],
        prepared_status=draft['status'], source_unchanged=draft['input']==old['input'],
        source_entailment_proved=False, original_production_success_reclassified=False,
        historical_semantic_plan_changed=(old.get('semantic_plan') != draft['semantic_plan']) if old.get('semantic_plan') else None))
    return draft


def select_targets(draft):
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    from sylph_tr.requirements.review_auto_repair import repair_assessment
    fields = {f['target']:f for f in correction_fields(draft)}
    legacy = repair_assessment(draft)['eligible_targets']
    def score(target):
        group, _, field = (target.split('/')+['',''])[:3]
        if group=='messages' and field=='fields': return 0
        if group=='transcripts' and field=='components': return 1
        if group=='authentications' and field=='message_ref': return 2
        if group=='hash_bindings' and field in ('input_ref','output_ref'): return 3
        if group=='behavior_constraints' and field in ('left_ref','right_ref'): return 4
        if target in ('encryptions','hash_bindings','transcripts'): return 5
        if group=='authentications' and field=='kind': return 6
        if target in legacy: return 7
        return 50
    semantic = sorted((t for t in fields if score(t)<7), key=lambda t:(score(t),t))
    selected = semantic[:12]
    selected += [t for t in legacy if t not in selected][:4]
    for t in semantic[12:]:
        if len(selected)==16: break
        selected.append(t)
    if not selected:
        selected = sorted(legacy)[:16]
    return selected


def changes_between(before, after):
    from sylph_tr.requirements.review_dependencies import IDS
    changes = []
    for group in IDS:
        old = {r[IDS[group]]:r for r in before.get(group,[]) if isinstance(r,dict) and isinstance(r.get(IDS[group]),str)}
        new = {r[IDS[group]]:r for r in after.get(group,[]) if isinstance(r,dict) and isinstance(r.get(IDS[group]),str)}
        for identity in sorted(set(old)|set(new)):
            if old.get(identity) != new.get(identity):
                changes.append(dict(group=group, identity=identity, before=old.get(identity), after=new.get(identity)))
    return changes


def census(output):
    result = Counter()
    models = Counter()
    for path in output.glob('trials/*/backend/model-calls/*/*/response.json'):
        response = read(path)
        result['provider_attempts'] += 1
        usage = response.get('usage', {}) if isinstance(response,dict) else {}
        if isinstance(usage.get('total_tokens'), int): result['observed_tokens'] += usage['total_tokens']
        else: result['missing_usage'] += 1
        models[str(response.get('model'))] += 1
    return {**dict(result), 'returned_models':dict(models)}


def render(output, rows, state):
    save(output/'results.json', rows)
    save(output/'status.json', state)
    esc = lambda v:html.escape(str(v))
    counts = {arm:dict(tasks=sum(r['arm']==arm for r in rows),
        semantic_changes=sum(bool(r.get('semantic_plan_changed')) for r in rows if r['arm']==arm),
        published=sum(bool(r.get('published_candidates')) for r in rows if r['arm']==arm),
        calls=sum(r.get('model_calls',0) for r in rows if r['arm']==arm)) for arm in ARMS}
    body = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>AutoSM 18：新版修复实验</title>', '<meta http-equiv="refresh" content="40">' if state['status']=='running' else '',
        '<style>body{max-width:1250px;margin:30px auto;padding:18px;font:16px/1.85 system-ui;color:#24374b}table{border-collapse:collapse;width:100%;margin:20px 0}th,td{border:1px solid #d4dfe7;padding:10px;text-align:left;vertical-align:top}th{background:#eef4f8}pre{white-space:pre-wrap;overflow-wrap:anywhere}.lead{background:#edf7f2;padding:18px}a{color:#1b6587}details{padding:12px;border:1px solid #d4dfe7;margin:15px 0}</style>',
        '<h1>AutoSM 18 × DeepSeek：修复机制对照实验</h1>',
        '<p class="lead">同一批 54 份首次草稿，比较旧诊断修复与新版案例引导修复。所有新调用、补丁、失败反馈及修改前后草稿保留。结构变化和诊断减少分别统计，待审候选不直接记作语义正确。</p>',
        '<p><a href="registration.json">实验注册</a> · <a href="results.json">完整结果</a> · <a href="call-index.json">模型输入输出索引</a> · <a href="review.html">留空的人工审阅表</a></p>',
        '<p>进度：'+esc(state['status'])+'，完成 '+str(state['completed_tasks'])+'/108 项。</p>',
        '<table><tr><th>组别</th><th>已完成</th><th>有待审修改</th><th>协议结构有变化</th><th>模型调用</th></tr>']
    for arm in ARMS:
        c = counts[arm]
        body.append('<tr><td>'+('旧诊断修复' if arm=='diagnostic_only' else '新版案例引导')+'</td><td>'+str(c['tasks'])+'</td><td>'+str(c['published'])+'</td><td>'+str(c['semantic_changes'])+'</td><td>'+str(c['calls'])+'</td></tr>')
    body += ['</table><p>草稿整理对两组相同，不计为修复成果；不重新生成初稿，不导入参考协议模型或人工正确答案。每个样本独立案例库，本轮不评估跨样本回存的累积收益。</p>',
        '<h2>逐项结果</h2><table><tr><th>输入</th><th>组别</th><th>停止原因</th><th>轮数 / 调用</th><th>结构变化</th><th>记录</th></tr>']
    for r in sorted(rows,key=lambda x:(x['trial_id'],x['arm'])):
        prefix='trials/'+r['trial_id']+'/'+r['arm']+'/'
        body.append('<tr><td>'+esc(r['trial_id'])+'</td><td>'+esc(r['arm'])+'</td><td>'+esc(r.get('stop_reason',r['status']))+'</td><td>'+str(r.get('rounds',0))+' / '+str(r.get('model_calls',0))+'</td><td>'+esc(r.get('semantic_plan_changed',False))+'</td><td><a href="'+prefix+'result.json">结果</a> · <a href="'+prefix+'draft-final.json">最终草稿</a> · <a href="'+prefix+'semantic-diff.json">修改对照</a></td></tr>')
    body += ['</table><details><summary>执行状态</summary><pre>'+esc(json.dumps(state,ensure_ascii=False,indent=2))+'</pre></details>',
        '<p>人工确认、独立忠实性评审与正式验证结果继续留空。本轮不自动将待审草稿送入证明流程。</p></html>']
    (output/'report.html').write_text('\n'.join(body),encoding='utf-8')


def execute(output, prepare_only=False):
    reg = read(output/'registration.json')
    snapshot = output/'source-snapshot'
    assert not any(k.startswith('sylph_tr') for k in sys.modules)
    assert all(sha(snapshot/p)==s for p,s in reg['source_manifest'].items())
    sys.path.insert(0,str(snapshot/'src'))
    from sylph_tr.runtime.api.server import BenchmarkApiRuntime, _load_env_file
    from sylph_tr.runtime.api.runtime_clarification import get_requirement_clarification
    from sylph_tr.execution.budget import ExecutionBudget, execution_budget_scope
    from sylph_tr.hashing import canonical_sha256
    for name in ('.env','.env.local'): _load_env_file(ROOT/name)
    os.environ['SYLPH_TR_RAG_RELEASE']=''
    parents = {}
    scopes = {}
    for entry in reg['inputs']:
        directory=output/'inputs'/entry['trial_id']
        if (directory/'prepared-draft.json').exists(): parent=read(directory/'prepared-draft.json')
        else: parent=prepare_input(output,entry)
        parents[entry['trial_id']]=parent
        targets=select_targets(parent)
        save(directory/'selected-targets.json',targets)
        scopes[entry['trial_id']]=targets
    save(output/'preparation-summary.json',dict(inputs=len(parents), editable=sum(bool(v) for v in scopes.values()),
        modes=dict(Counter(read(output/'inputs'/e['trial_id']/'preparation.json')['mode'] for e in reg['inputs'])),
        no_new_extraction_calls=True, no_human_answers_filled=True))
    if prepare_only:
        print(json.dumps(read(output/'preparation-summary.json')),flush=True)
        return
    assert os.environ.get('DEEPSEEK_API_KEY'), 'Configured DeepSeek key is missing'
    assert not read(output/'results.json'), 'Use a fresh run; completed tasks are never resampled'
    started=time.monotonic()
    rows=[]; lock=threading.Lock()
    state=dict(status='running',started_utc=now(),completed_tasks=0,registered_tasks=108,
        proof_calls=0,source_snapshot_unchanged=True)
    render(output,rows,state)

    def trial(entry):
        identity=entry['trial_id'];parent=parents[identity];targets=scopes[identity]
        root=output/'trials'/identity
        runtime=BenchmarkApiRuntime(repository_root=snapshot, cases_path=snapshot/'benchmarks/sylph_tr_legacy/cases',
            artifacts_root=root/'backend', console_token=uuid.uuid4().hex+uuid.uuid4().hex,
            max_model_calls_per_workflow=3,rate_limit_per_minute=600,heavy_rate_limit_per_minute=60,
            public_rag_manifest={},benchmark_rag_manifest={},trusted_public_rag_catalog=[])
        save(root/'backend-identity.json',dict(pid=os.getpid(),model_requested=runtime.deepseek_model,
            base_url=runtime.deepseek_base_url,key_configured=bool(runtime.deepseek_api_key),source_root=str(snapshot)))
        runtime._contract_store.save_clarification(parent['clarification_id'],'draft',parent)
        order=list(ARMS)
        if entry['repeat']%2==0: order.reverse()
        try:
            for arm in order:
                directory=root/arm
                save(directory/'draft-initial.json',parent)
                req=dict(intent='start_requirement_auto_repair',request_id=uuid.uuid4().hex[:24],
                    clarification_id=parent['clarification_id'],draft_sha256=parent['draft_sha256'],
                    source_sha256=parent['source_sha256'],allowed_targets=targets,strategy=arm,
                    provider='deepseek',model=runtime.deepseek_model,reasoning_effort='low',confirm_model_calls=True,
                    **reg['per_arm'])
                save(directory/'repair-request.json',req)
                before=time.monotonic()
                try:
                    if not targets: raise ValueError('no_editable_targets')
                    budget=ExecutionBudget('case-repair-'+req['request_id'],600,3,0)
                    with execution_budget_scope(budget): job=runtime.prepare_requirement_clarification(req)
                    save(directory/'repair-result.json',job)
                    final=get_requirement_clarification(runtime,job['current_clarification_id'])
                    diff=changes_between(parent['semantic_plan'],final['semantic_plan'])
                    result=dict(trial_id=identity,case_id=entry['case_id'],repeat=entry['repeat'],arm=arm,
                        status='finished',stop_reason=job['stop_reason'],rounds=len(job['rounds']),
                        model_calls=job['budget']['host_model_calls'],observed_tokens=job['budget']['observed_provider_tokens'],
                        published_candidates=sum(a.get('outcome')=='proposed' for a in job['rounds']),
                        rejected_candidates=sum(a.get('outcome')!='proposed' for a in job['rounds']),
                        semantic_plan_changed=parent['semantic_plan']!=final['semantic_plan'],
                        changed_objects=len(diff),diagnostics_before=len(parent.get('issues',[])),
                        diagnostics_after=len(final.get('issues',[])),
                        parent_draft_sha256=parent['draft_sha256'],final_draft_sha256=final['draft_sha256'],
                        accepted=False,semantic_fidelity=None,human_decision=None,independent_review=None,
                        frozen_source_root=str(snapshot))
                except Exception as exc:
                    final=parent;diff=[]
                    result=dict(trial_id=identity,case_id=entry['case_id'],repeat=entry['repeat'],arm=arm,
                        status='execution_error',error_type=type(exc).__name__,error=str(exc)[:1200],accepted=False)
                result['seconds']=round(time.monotonic()-before,3)
                save(directory/'draft-final.json',final)
                save(directory/'semantic-diff.json',diff)
                save(directory/'result.json',result)
                with lock:
                    rows.append(result);state['completed_tasks']=len(rows);state['elapsed_seconds']=round(time.monotonic()-started,1)
                    render(output,rows,state)
                    print(json.dumps({k:result.get(k) for k in ('trial_id','arm','stop_reason','model_calls','semantic_plan_changed')},ensure_ascii=False),flush=True)
        finally:
            runtime.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(trial,e) for e in reg['inputs']]
        for future in as_completed(futures): future.result()
    imported={name:str(m.__file__) for name,m in sys.modules.items() if name.startswith('sylph_tr') and getattr(m,'__file__',None)}
    assert all(Path(p).resolve().is_relative_to(snapshot.resolve()) for p in imported.values())
    save(output/'loaded-module-paths.json',imported)
    unchanged=all(sha(snapshot/p)==s for p,s in reg['source_manifest'].items())
    state.update(status='finished_review_pending',finished_utc=now(),source_snapshot_unchanged=unchanged,
        actual_usage=census(output),elapsed_seconds=round(time.monotonic()-started,1))
    render(output,rows,state)
    print(json.dumps(state,ensure_ascii=False),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=['register','prepare','run'])
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve()
    if args.command=='register':
        reg=register(output);print(json.dumps(dict(inputs=54,tasks=108,source_files=len(reg['source_manifest']))))
    else: execute(output,prepare_only=args.command=='prepare')
