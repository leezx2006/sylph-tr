"""Merge the first HTTP-402 replacement, preserving original outcomes and costs."""
from collections import Counter
from copy import deepcopy
import hashlib
import html
import json
import os
from pathlib import Path
import runpy
import shutil
import sys

ROOT=Path(__file__).resolve().parents[2]
OLD=ROOT/'artifacts/autosm18-case-repair-20261020-run02'
ARMS=('diagnostic_only','case_guided')


def read(p):return json.loads(p.read_text(encoding='utf-8-sig'))
def save(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2),encoding='utf8')
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def rel(p,out):return os.path.relpath(p,out).replace(os.sep,'/')


def analyze(out):
    reg=read(out/'registration.json');state=read(out/'status.json')
    assert state['status']=='finished_review_pending' and state['completed_tasks']==13
    oldrows=read(OLD/'results.json');newrows=read(out/'results.json')
    assert len(newrows)==13 and len({(r['trial_id'],r['arm']) for r in newrows})==13
    expected={(r['trial_id'],r['arm']) for r in oldrows if r['stop_reason']=='execution_failure'}
    assert {(r['trial_id'],r['arm']) for r in newrows}==expected
    assert all(r['stop_reason']!='execution_failure' for r in newrows)
    assert sha(OLD/'results.json')==reg['original_results_sha256']
    assert sha(OLD/'archive-validation.json')==reg['original_archive_validation_sha256']
    assert all(sha(out/'source-snapshot'/p)==s and sha(OLD/'source-snapshot'/p)==s for p,s in reg['source_manifest'].items())
    original_manifest=read(OLD/'shareable-manifest.json')
    for r in oldrows:
        for name in ('result.json','repair-request.json','repair-result.json','draft-initial.json','draft-final.json','semantic-diff.json'):
            p=OLD/'trials'/r['trial_id']/r['arm']/name
            assert sha(p)==original_manifest[p.relative_to(OLD).as_posix()]
    for r in newrows:
        initial=read(out/'trials'/r['trial_id']/r['arm']/'draft-initial.json')
        original=read(OLD/'inputs'/r['trial_id']/'prepared-draft.json')
        final=read(out/'trials'/r['trial_id']/r['arm']/'draft-final.json')
        assert initial==original and final['input']==original['input']
        assert not final.get('accepted') and not final.get('semantic_fidelity_passed') and not final.get('confirmation_records')
        assert read(out/'inputs'/r['trial_id']/'selected-targets.json')==read(OLD/'inputs'/r['trial_id']/'selected-targets.json')
    sys.path.insert(0,str(out/'source-snapshot/src'))
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.verification.model_call_evidence import verify_model_call_directory
    api=runpy.run_path(str(OLD/'analysis-sources/analyze_autosm18_case_repair.py'))
    replacement={(r['trial_id'],r['arm']):r for r in newrows}
    merged=[];roots={}
    for r in oldrows:
        key=(r['trial_id'],r['arm']);s=deepcopy(replacement.get(key,r));base=out if key in replacement else OLD
        s['data_root']=str(base);s['outcome_origin']='replacement' if key in replacement else 'original'
        roots[key]=base;merged.append(s)
    save(out/'merged-results.json',merged)
    workflow_map={};selected_workflows=set()
    for base,rows in ((OLD,oldrows),(out,newrows)):
        for row in rows:
            job=read(base/'trials'/row['trial_id']/row['arm']/'repair-result.json')
            workflow='repair-'+job['clarification_id'];workflow_map[workflow]=(row['trial_id'],row['arm'],base)
            if roots[(row['trial_id'],row['arm'])]==base:selected_workflows.add(workflow)
    calls=[];checks=[];oldmanifest=read(OLD/'shareable-manifest.json')
    for base in (OLD,out):
        for p in sorted(base.glob('trials/*/backend/model-calls/*/*/evidence.json')):
            d=p.parent;workflow=d.parent.name;trial,arm,_=workflow_map[workflow]
            request=read(d/'request.json');response=read(d/'response.json');retrieval=read(d/'retrieval.json')
            verification=verify_model_call_directory(d)
            assert all(v for k,v in verification['checks'].items() if k=='record_chain' or k.endswith('_sha256'))
            if base==OLD:
                for name in ('evidence.json','request.json','response.json','source.json','context.json','retrieval.json'):
                    f=d/name;assert sha(f)==oldmanifest[f.relative_to(OLD).as_posix()]
            parent=read(OLD/'inputs'/trial/'prepared-draft.json')
            payloads=[]
            for message in request['messages']:
                try:body=json.loads(message['content'])
                except (json.JSONDecodeError,TypeError):continue
                if isinstance(body,dict) and 'natural_language_requirement' in body:payloads.append(body)
            assert len(payloads)==1
            body=payloads[0];assert body['natural_language_requirement']==parent['input']['natural_language']
            assert set(body['allowed_targets'])<=set(read(OLD/'inputs'/trial/'selected-targets.json'))
            guidance=body.get('case_guidance')
            if arm=='case_guided':assert guidance is not None and canonical_sha256(guidance)==canonical_sha256(retrieval)
            choices=response.get('choices') or [];content=choices[0].get('message',{}).get('content') if choices else None
            if base==out and isinstance(content,str):(d/'output.txt').write_text(content,encoding='utf8')
            calls.append(dict(trial_id=trial,arm=arm,workflow_id=workflow,directory=rel(d,out),
                attempt_origin='replacement' if base==out else 'original',selected_for_outcome=workflow in selected_workflows,
                model_requested=request.get('model'),model_returned=response.get('model'),usage=response.get('usage'),
                http_status=response.get('http_status'),provider_succeeded=bool(choices),
                previous_failure_delivered=bool(guidance and guidance.get('previous_failure')),
                record_sha256=sha(p)))
            checks.append(dict(path=rel(p,out),**verification))
    assert len([c for c in calls if c['attempt_origin']=='original'])==188
    assert len([c for c in calls if c['attempt_origin']=='replacement'])==sum(r['model_calls'] for r in newrows)
    assert len([c for c in calls if c['selected_for_outcome']])==sum(r['model_calls'] for r in merged)
    save(out/'call-index.json',calls);save(out/'model-call-validation.json',checks)
    summaries={}
    for arm in ARMS:
        rows=[r for r in merged if r['arm']==arm]
        selected=[c for c in calls if c['arm']==arm and c['selected_for_outcome']]
        summaries[arm]=dict(inputs=len(rows),published_inputs=sum(r['published_candidates']>0 for r in rows),
            published_rounds=sum(r['published_candidates'] for r in rows),plan_changed_inputs=sum(r['semantic_plan_changed'] for r in rows),
            calls=sum(r['model_calls'] for r in rows),normal_responses=sum(c['provider_succeeded'] for c in selected),
            observed_tokens=sum((c.get('usage') or {}).get('total_tokens',0) for c in selected),
            stop_reasons=dict(Counter(r['stop_reason'] for r in rows)),
            diagnostics_reduced_inputs=sum(r['diagnostics_after']<r['diagnostics_before'] for r in rows))
    def raw_totals(subset):
        return dict(requests=len(subset),normal_responses=sum(c['provider_succeeded'] for c in subset),
            rejected_requests=sum(not c['provider_succeeded'] for c in subset),
            observed_tokens=sum((c.get('usage') or {}).get('total_tokens',0) for c in subset))
    summary=dict(version='autosm18-first-replacement-merged-analysis/1',original_run=str(OLD),supplement_run=str(out),
        inputs=54,tasks=108,operationally_complete_pairs=54,arms=summaries,
        original_attempts=raw_totals([c for c in calls if c['attempt_origin']=='original']),
        new_attempts=raw_totals([c for c in calls if c['attempt_origin']=='replacement']),
        all_attempts=raw_totals(calls),selected_outcome_attempts=raw_totals([c for c in calls if c['selected_for_outcome']]),
        source_version_identical=True,manual_review_filled=False,independent_semantic_success_rate=None,proof_calls=0,cost=None,
        production_evidence_check_failures=dict(Counter(k for v in checks for k,ok in v['checks'].items() if not ok)),
        replacement_policy=reg['replacement_policy'],limitations=[
            '95 original tasks retained, first replacement outcomes used for 13 HTTP-402-stopped tasks regardless of outcome.',
            'Two stopped tasks had one normal rejected round before HTTP 402; full replacement starts from the initial draft again.',
            'Original failed calls and the two repeated normal rounds stay in total usage; no independent sample is added.',
            'Same public development protocols; generic cold-start case catalogue; package comparison, not component ablation.',
            'Registered scopes do not cover every known content problem; no compiler or formal proof was run.'])
    # Resolve existing review/form code against the selected immutable roots.
    def view_read(p):
        try:parts=p.relative_to(out).parts
        except ValueError:return read(p)
        if len(parts)>3 and parts[0]=='trials' and parts[2] in ARMS:
            return read(roots[(parts[1],parts[2])]/Path(*parts))
        if len(parts)>2 and parts[0]=='inputs':return read(OLD/Path(*parts))
        return read(p)
    def bind(name):
        fn=api[name];fn.__globals__['read']=view_read;return fn
    failure=bind('failure_details')(out,merged)
    summary['failure_analysis']=failure['arms']
    entries=read(OLD/'registration.json')['inputs']
    bind('review_form')(out,entries,merged)
    page=(out/'review.html').read_text(encoding='utf8')
    for e in entries:
        trial=e['trial_id']
        page=page.replace('href="inputs/'+trial+'/', 'href="'+rel(OLD/'inputs'/trial,out)+'/')
        for arm in ARMS:
            base=roots[(trial,arm)]
            page=page.replace('href="trials/'+trial+'/'+arm+'/', 'href="'+rel(base/'trials'/trial/arm,out)+'/')
    (out/'review.html').write_text(page,encoding='utf8')
    api['render_calls'](out,calls)
    notes=deepcopy(read(OLD/'source-reading-notes.json')['observations'])
    newnotes=read(out/'supplement-source-reading-notes.json')
    changed={(r['trial_id'],r['arm']) for r in newrows if r['semantic_plan_changed']}
    assert {(n['trial_id'],n['arm']) for n in newnotes}==changed
    notes.extend(newnotes)
    for n in notes:
        trial,arm=n['trial_id'],n['arm'];base=roots[(trial,arm)]
        n['source_path']=rel(OLD/'inputs'/trial/'source.txt',out)
        n['diff_path']=rel(base/'trials'/trial/arm/'semantic-diff.json',out)
    save(out/'source-reading-notes.json',dict(reviewer='Codex (AI)',human_review_filled=False,observations=notes,
        independent_fidelity_decision=None,coverage='All final plan-changing candidates in the selected 108-task matrix.'))
    summary['source_reading_counts']=dict(Counter(n['assessment'] for n in notes))
    summary['ai_content_summary']=dict(useful_local_repair=1,partial_materialization=3,content_problems_or_regressions=7,
        entire_protocol_correctness_not_established=True)
    assert len(notes)==11
    save(out/'analysis.json',summary)
    render_report(out,summary,merged,notes)
    validation=dict(status='passed_for_copy_hashes_and_direct_wire_checks',original_results_unchanged=True,
        original_trial_artifacts_unchanged=108,identical_replacement_inputs=13,
        frozen_source_files=len(reg['source_manifest']),all_call_hash_chains_valid=True,
        complete_pairs=54,all_402_failures_retained=13,original_attempts_preserved=188,
        manual_decisions_blank=True,production_evidence_check_failures=summary['production_evidence_check_failures'])
    save(out/'artifact-validation.json',validation)
    api['validate_reports'](out)
    (out/'analysis-sources').mkdir(exist_ok=True);shutil.copyfile(__file__,out/'analysis-sources'/Path(__file__).name)
    print(json.dumps({k:summary[k] for k in ('arms','original_attempts','new_attempts','all_attempts','source_reading_counts')},ensure_ascii=False))


def render_report(out,s,rows,notes):
    esc=lambda x:html.escape(str(x));names={'diagnostic_only':'旧诊断修复','case_guided':'新版案例修复'}
    body=['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        '<title>AutoSM 18 修复实验：充值后补跑汇总</title><style>body{max-width:1200px;margin:30px auto;padding:18px;font:16px/1.85 system-ui;color:#24384a}table{border-collapse:collapse;width:100%;margin:20px 0}td,th{border:1px solid #d7e1e8;padding:12px;text-align:left;vertical-align:top}th,.lead{background:#eef5f8}.lead{padding:18px}details{padding:12px;border:1px solid #d7e1e8;margin:15px 0}a{color:#236b8b}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style>',
        '<h1>AutoSM 18 修复实验：充值后补跑汇总</h1>',
        '<p class="lead">13 项余额不足任务全部完成补跑；保留其余 95 项结果，恢复完整 54 组配对。原来的 13 次 HTTP 402 与两轮已返回但被拒绝的输出仍保留，补跑从相同初稿重新开始，不是原任务断点续跑。</p>',
        '<p class="lead">原文对照结论：新版的 11 份结构变化中，1 份有明确的局部修复，3 份属于部分补全，7 份仍有内容错误或回退。KEMTLS 的 Finished 消息与一处验证引用得到改善；整份协议模型的忠实性与可验证性仍未确认。</p>',
        '<p><a href="calls.html">全部新旧模型输入输出</a> · <a href="review.html">54 份待审表</a> · <a href="analysis.json">统计 JSON</a> · <a href="merged-results.json">逐项选择结果</a> · <a href="artifact-validation.json">数据检查</a> · <a href="REPRODUCE.txt">复核说明</a></p>',
        '<table><tr><th>观察</th><th>旧诊断修复</th><th>新版案例修复</th></tr>']
    for key,label in [('inputs','初稿数'),('published_inputs','有待审修改的初稿'),('published_rounds','待审修改轮次'),('plan_changed_inputs','协议结构变化的初稿'),('calls','所选结果中的模型请求'),('observed_tokens','所选结果观察到的 token'),('diagnostics_reduced_inputs','总诊断数减少的初稿')]:
        body.append('<tr><td>'+label+'</td>'+''.join('<td>'+str(s['arms'][a][key])+'</td>' for a in ARMS)+'</tr>')
    body+=['</table><h2>调用与消耗全部记账</h2><p>本次补跑 '+str(s['new_attempts']['requests'])+' 次请求，正常响应 '+str(s['new_attempts']['normal_responses'])+' 次，观察到 '+str(s['new_attempts']['observed_tokens'])+' tokens。连同原运行共 '+str(s['all_attempts']['requests'])+' 次请求、'+str(s['all_attempts']['observed_tokens'])+' 个观察到的 tokens；保留原来 13 次余额拒绝，费用没有账单确认。</p>',
        '<p>用于结果比较的调用数和真实累计消耗分别列出：旧失败任务的调用不参与新的结果计数，但仍计入累计消耗。每份初稿只贡献一个旧策略结果和一个新版结果，不能将补跑当成新增独立样本。</p>',
        '<h2>按原文看，内容有没有修好</h2><p>下面是 AI 对所有结构变化的逐项评阅，人工与独立评审继续留空。结构变化及减少诊断都不能直接当作内容正确率。<a href="source-reading-notes.json">评阅记录</a></p>']
    for n in notes:
        body+=['<details><summary>'+esc(n['trial_id'])+' · '+esc(n['interpretation'])+'</summary><p>'+esc(n.get('improvement',''))+'</p><p>'+esc(n.get('remaining',''))+'</p>',
               '<p><a href="'+n['source_path']+'">原文</a> · <a href="'+n['diff_path']+'">修改对照</a></p></details>']
    body+=['<h2>实验边界与检查结果</h2><p>沿用原 580 个文件的冻结代码、原始初稿、相同修改范围、相同模型请求标识和提供方配置，每项最多 3 轮、3 次请求、600 秒；不同初稿的案例库隔离，仍为八类通用模板。未把先前评阅或参考模型加入提示。</p>',
        '<p>通用生产证据检查未通过的项仍保留：'+esc(json.dumps(s['production_evidence_check_failures'],ensure_ascii=False))+'。通用提取器未识别 case_guidance，因此额外直接核对实际请求内原文、案例及失败反馈与保存记录一致；这不表示模型采用内容或协议已经忠实。</p>',
        '<p>未做编译、Lean 或 Tamarin 证明；未补写人工确认。完整实验尚不能证明案例修复已稳定有效。已有的内容回退也没有因补跑被隐藏。</p>',
        '<h2>108 项所选结果</h2><table><tr><th>输入</th><th>组别 / 来源</th><th>停止原因</th><th>结果与对照</th></tr>']
    for r in sorted(rows,key=lambda x:(x['trial_id'],x['arm'])):
        d=Path(r['data_root'])/'trials'/r['trial_id']/r['arm']
        body.append('<tr><td>'+esc(r['trial_id'])+'</td><td>'+names[r['arm']]+' / '+('本次补跑' if r['outcome_origin']=='replacement' else '原结果')+'</td><td>'+esc(r['stop_reason'])+'</td><td><a href="'+rel(d/'draft-final.json',out)+'">最终草稿</a> · <a href="'+rel(d/'semantic-diff.json',out)+'">修改对照</a> · <a href="'+rel(d/'repair-result.json',out)+'">全部轮次</a></td></tr>')
    body+=['</table></html>'];page='\n'.join(body)
    (out/'analysis.html').write_text(page,encoding='utf8');(out/'report.html').write_text(page,encoding='utf8')


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);p.add_argument('--package',action='store_true')
    a=p.parse_args();out=a.output.resolve();analyze(out)
    if a.package:runpy.run_path(str(OLD/'analysis-sources/analyze_autosm18_case_repair.py'))['package'](out)
