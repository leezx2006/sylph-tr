"""Phased G0/G1 entry. Default prepare is offline; execution needs approval.

The authoritative host store and attempt budget live under a fixed plan hash,
not the export directory. Review answers are only used for scoring/ordering,
never inserted into provider prompts or production review authority.
"""
import argparse
from copy import deepcopy
import hashlib
import html
import json
import os
from pathlib import Path
import sys
from urllib.request import urlopen

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'src'),str(Path(__file__).resolve().parent)]
from sylph_tr.hashing import canonical_sha256
from layer1_controlled_execution import read,write_once,AttemptBudgetTransport,execute_first,execute_repairs
from layer1_controlled_evaluation import validate_plan,blank_runs,audit_template,summarize,summarize_repairs
from layer1_semantic_evaluation import validate_rows


def check_versions(plan,root):
    validate_plan(plan)
    if not plan['code_versions']:raise ValueError('comparison.version: executable plan needs code snapshots')
    for name,expected in plan['code_versions'].items():
        path=(root/name).resolve()
        if not path.is_relative_to(root.resolve()) or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=expected:
            raise ValueError('comparison.version: changed or missing control '+name)


def persist_first_assessment(plan,run,assessment,path):
    case=next(c for c in plan['cases'] if c['case_id']==run['case_id'])
    if assessment.get('sample_id')!=run['sample_id']:
        raise ValueError('comparison.assessment: wrong sample')
    validate_rows(case['units'],assessment['rows'],case['request']['natural_language'],run['candidate'])
    return write_once(path,assessment)


def render_results(plan,runs,audits,path):
    lookup={(a['sample_id'],a.get('stage_id','extraction-0')):a['rows'] for a in audits}
    esc=lambda x:html.escape(str(x))
    parts=['<!doctype html><html lang="zh"><meta charset="utf-8"><title>六模块来源对照审核</title>',
        '<style>body{font:16px system-ui;margin:30px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #aaa;padding:10px;vertical-align:top}pre{white-space:pre-wrap;overflow-wrap:anywhere}textarea{width:95%;height:80px}</style>',
        '<h1>来源、候选及逐陈述审核</h1><p>模型辅助参考不属于独立答案；空白人工栏不签发审核。尚未执行的项目没有语义评分。网页输入不会自动保存。</p>']
    for run in runs:
        case=next(c for c in plan['cases'] if c['case_id']==run['case_id'])
        stages=[('extraction-0',run.get('candidate'))]
        for repair in run.get('repairs',[]):
            if repair.get('candidate') is not None:stages.append((repair['stage_id'],repair['candidate']))
        parts.append('<details><summary>'+esc(run['sample_id']+' / '+run['status'])+'</summary><h2>English source</h2><pre>'+esc(case['request']['natural_language'])+'</pre>')
        for stage,candidate in stages:
            rows={r['unit_id']:r for r in lookup.get((run['sample_id'],stage),[])}
            parts.append('<h3>'+esc(stage)+'</h3><details><summary>完整六模块候选</summary><pre>'+esc(json.dumps(candidate,ensure_ascii=False,indent=2))+'</pre></details><table><tr><th>原文及参考含义</th><th>候选字段、初审及未保留含义</th><th>独立人工判定</th></tr>')
            for unit in case['units']:
                row=rows.get(unit['unit_id'])
                from layer1_experiment_metrics import pointer
                values=[]
                if row:
                    for location in row.get('evidence_paths',[]):
                        values.append({'path':location,'value':pointer(candidate,location)})
                parts.append('<tr><td><b>'+esc(unit['unit_id'])+'</b><pre>'+esc(json.dumps(unit,ensure_ascii=False,indent=2))+'</pre></td><td><pre>'+esc(json.dumps({'assessment':row,'candidate_values':values},ensure_ascii=False,indent=2))+'</pre></td><td><textarea aria-label="独立人工判定"></textarea></td></tr>')
            parts.append('</table>')
        parts.append('<h3>修正失败与选择记录</h3><pre>'+esc(json.dumps({'errors':run.get('repair_errors'),
            'selection':run.get('repair_selection'),'host_error':run.get('host_error')},ensure_ascii=False,indent=2))+'</pre></details>')
    path.write_text(''.join(parts)+'</html>',encoding='utf-8')


def run_phase(plan,phase,output,*,authorization=None,assessments=None,repository_root=ROOT):
    root=Path(repository_root);check_versions(plan,root)
    if phase not in {'prepare','first','repair','score'}:raise ValueError('comparison.phase: unknown phase')
    # No credential lookup or runtime construction before an explicit budget.
    if phase in {'first','repair'} and (not isinstance(authorization,dict)
            or authorization.get('authorization')!='operator_asserts_user_approval'
            or not authorization.get('approval_reference')):
        raise ValueError('comparison.authorization: explicit user budget approval and reference required')
    # Short on-disk identity avoids Windows path overflow. The full immutable
    # plan below rejects any shortened-name collision; exports cannot reset it.
    workspace=root/'artifacts/l1c'/plan['plan_sha256'][:16]
    write_once(workspace/'plan.json',plan)
    records=workspace/'records';runs=blank_runs(plan)
    for index,run in enumerate(runs):
        base=records/run['sample_id']
        for name in ('first.json','repaired.json'):
            if (base/name).is_file():runs[index]=read(base/name)
    audits=deepcopy(assessments or [])
    if phase in {'first','repair'}:
        key=os.environ.get('DEEPSEEK_API_KEY')
        if not key:raise ValueError('comparison.configuration: DEEPSEEK_API_KEY is not configured')
        endpoint=authorization.get('endpoint','')
        if not endpoint.endswith('/chat/completions'):
            raise ValueError('comparison.configuration: approved chat completion endpoint required')
        from sylph_tr.benchmark.server import BenchmarkApiRuntime
        runtime=BenchmarkApiRuntime(repository_root=root,
            cases_path=root/'benchmarks/sylph_tr_legacy/cases/smoke_executable',
            artifacts_root=workspace/'private-host',deepseek_api_key=key,
            deepseek_base_url=endpoint.removesuffix('/chat/completions'),
            strict_json_schema_decoding=False,
            max_model_calls_per_workflow=3,
            host_task_registry={'schema_version':'sylph-tr.host-task-registry/1.0','tasks':{}},
            benchmark_rag_manifest={},public_rag_manifest={},trusted_public_rag_catalog=[])
        try:
            transport=AttemptBudgetTransport(urlopen,workspace/'provider-budget',authorization,plan['plan_sha256'],
                lambda:dict(vars(runtime._model_call_context)))
            for index,run in enumerate(runs):
                base=records/run['sample_id']
                if phase=='first':
                    if (base/'first.json').exists():continue
                    generated=execute_first(plan,run['sample_id'],runtime,transport=transport)
                    write_once(base/'first.json',generated);runs[index]=generated
                else:
                    if (base/'repaired.json').exists():continue
                    if run['status'] not in {'executed_candidate','executed_no_candidate'}:continue
                    first=next((a for a in audits if a['sample_id']==run['sample_id']
                        and a.get('stage_id','extraction-0')=='extraction-0'),None)
                    if first is None:raise ValueError('comparison.assessment: persist a complete first assessment before repair')
                    # The executed host also validates all rows before a call.
                    persist_first_assessment(plan,run,first,base/'first-assessment.json')
                    updated=execute_repairs(plan,run,first['rows'],runtime,transport=transport)
                    write_once(base/'repaired.json',updated);runs[index]=updated
        finally:runtime.close()
    first_audits=[a for a in audits if a.get('stage_id','extraction-0')=='extraction-0']
    summary=summarize(plan,runs,first_audits)
    repair_summary=summarize_repairs(plan,runs,[{**a,'stage_id':a.get('stage_id','extraction-0')} for a in audits])
    summary['automatic_repair_gain']=repair_summary['automatic_repair_gain']
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    templates=[]
    for run in runs:
        templates.append({'sample_id':run['sample_id'],'stage_id':'extraction-0',
            'rows':audit_template(plan,run)})
        for pair in repair_summary['pairs']:
            if pair['sample_id']==run['sample_id']:
                child={**run,'candidate':pair['child_candidate'],'candidate_sha256':pair['child_candidate_sha256']}
                templates.append({'sample_id':run['sample_id'],'stage_id':pair['child_stage_id'],
                    'rows':audit_template(plan,child)})
    write_once(output/'runs.json',runs);write_once(output/'summary.json',summary)
    write_once(output/'paired-repairs.json',repair_summary)
    write_once(output/'assessment-templates.json',templates)
    write_once(output/'submitted-assessments.json',audits)
    write_once(output/'execution-location.json',{'plan_sha256':plan['plan_sha256'],
        'authoritative_workspace':str(workspace),'phase':phase,'new_authority_granted':False,
        'private_host_store_exported':False,'actual_fee_cny':summary['cost_cny']})
    render_results(plan,runs,audits,output/'review.html')
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--phase',choices=('prepare','first','repair','score'),default='prepare')
    parser.add_argument('--authorization',type=Path);parser.add_argument('--assessments',type=Path)
    args=parser.parse_args()
    try:
        summary=run_phase(read(args.plan),args.phase,args.output,
            authorization=read(args.authorization) if args.authorization else None,
            assessments=read(args.assessments) if args.assessments else None)
    except (ValueError,OSError) as exc:parser.exit(2,str(exc)+'\n')
    print(json.dumps({'output':str(args.output),'executed':summary['executed_first_outputs'],
        'external_provider_calls':summary['external_provider_calls']},ensure_ascii=False))


if __name__=='__main__':main()
