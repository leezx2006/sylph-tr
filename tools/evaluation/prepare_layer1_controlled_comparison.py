"""Freeze the eight-family G0/G1 experiment before obtaining new outputs.

Only host-boundary captures are performed. No model, prover or Layer 2 call is
made. Historical object identities are shared controls, not semantic gold.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import html
import json
from pathlib import Path
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'src'),str(Path(__file__).resolve().parent)]
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.object_registry import validate_registry
from layer1_controlled_evaluation import freeze_plan, blank_runs, audit_template, summarize
from layer1_controlled_runtime import capture_requests, compare_requests

AUDIT=ROOT/'artifacts/layer1-semantic-audit-20261002'
PRIOR=ROOT/'artifacts/layer1-statement-generation-20261002-v1'


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def shared_registry(inv,case,source):
    seen=set(); examined=[]
    # Inventory order is fixed before the new experiment. We choose the latest
    # accepted object registry in the first historical host lineage that has one.
    for stage in inv['stages']:
        if stage['case_id']!=case['case_id']:
            continue
        folder=(ROOT/stage['original_file']).parent
        if folder in seen:
            continue
        seen.add(folder); accepted=[]
        for name in ['object-registry.json','object-registry-repair-1.json','object-registry-repair-2.json']:
            path=folder/name
            if not path.exists():
                continue
            record=read(path).get('record',{})
            registry=record.get('registry')
            if registry is None:
                examined.append({'file':str(path.relative_to(ROOT)), 'status':'no_accepted_registry',
                    'file_sha256':sha(path)})
                continue
            try:
                validate_registry(registry,source)
            except (ValueError,TypeError,KeyError) as exc:
                examined.append({'file':str(path.relative_to(ROOT)), 'status':'invalid_registry',
                    'reason':str(exc),'file_sha256':sha(path)})
                continue
            accepted.append((path,registry))
        if accepted:
            path,registry=accepted[-1]
            return registry,{'status':'frozen_historical_unreviewed',
                'selection':'First inventory host lineage with a validated accepted registry; latest accepted stage in that lineage.',
                'original_file':str(path.relative_to(ROOT)),'original_file_sha256':sha(path),
                'registry_sha256':registry['registry_sha256'],
                'authority':'Shared experimental control; hashes checked, no new independent source review or authentication claim.',
                'earlier_missing_or_invalid':examined}
    return None,{'status':'missing','examined':examined,'reason':'No source-bound registry found; keep both planned trials.'}


def prepare_inputs(audit):
    inv=read(audit/'inventory.json');units=read(audit/'source-units.json')
    contexts=read(audit/'source-context-ledger.json');coverage=read(audit/'source-coverage.json')
    coverage={x['case_id']:x for x in coverage}
    cases=[]
    for case in inv['cases']:
        cid=case['case_id'];request=read(audit/'evidence/cases'/cid/'request.json')
        if text_sha256(request['natural_language'])!=case['source_sha256']:
            raise ValueError('comparison.source: frozen inventory/source mismatch '+cid)
        registry,provenance=shared_registry(inv,case,request['natural_language'])
        cases.append({'case_id':cid,'protocol':case['protocol'],'source_sha256':case['source_sha256'],
            'request':request,'original_request_sha256':canonical_sha256(request),
            'registry':registry,'registry_provenance':provenance,'units':units[cid],
            'context':contexts[cid],'source_coverage_preliminary':coverage[cid],
            'historical_source_metadata':case})
    return cases


def render_review(plan,runs,destination):
    by_case={c['case_id']:c for c in plan['cases']}
    parts=['<!doctype html><html lang="zh"><meta charset="utf-8"><title>G0/G1 来源对照评审</title>',
        '<style>body{font:16px system-ui;margin:32px;max-width:1500px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:10px;vertical-align:top}pre{white-space:pre-wrap;overflow-wrap:anywhere}details{margin:16px 0}textarea{width:95%;height:90px}</style>',
        '<h1>G0/G1 来源对照评审准备</h1><p>本包未运行真实模型。参考解释来自模型辅助初审，未经独立确认。输入单位、重要性和规则已冻结；人工空栏仅供记录，不产生生产审核状态。</p>']
    for c in plan['cases']:
        parts.append('<details><summary>'+html.escape(c['case_id']+' / '+c['protocol'])+'</summary><h2>Frozen English source</h2><pre>'+
            html.escape(c['request']['natural_language'])+'</pre><table><tr><th>原文与预期含义</th><th>G0：候选及初审</th><th>G1：候选及初审</th><th>独立人工判定</th></tr>')
        for u in c['units']:
            quotes='\n'.join(x['quote'] for x in u['source_evidence'])
            facets=json.dumps(u.get('semantic_facets',{}),ensure_ascii=False,indent=2)
            parts.append('<tr><td><b>'+html.escape(u['unit_id'])+'</b><pre>'+html.escape(quotes)+
                '</pre><p>'+html.escape(u['assertion'])+'</p><pre>'+html.escape(facets)+'</pre><p>重要性提案：'+str(u['important'])+
                '</p></td><td>尚未执行；无新候选，无候选语义判定。</td><td>尚未执行；无新候选，无候选语义判定。</td><td><textarea aria-label="独立人工判定"></textarea></td></tr>')
        parts.append('</table><h3>跨句与背景上下文</h3><pre>'+html.escape(json.dumps(c['context'],ensure_ascii=False,indent=2))+'</pre></details>')
    parts.append('<p>网页空栏不会自动持久化或签名。正式判定请提交带来源、候选版本与证据的独立审核记录。</p></html>')
    destination.write_text(''.join(parts),encoding='utf-8')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir',type=Path,default=AUDIT)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output;out.mkdir(parents=True,exist_ok=False)
    cases=prepare_inputs(args.audit_dir)
    old_version=read(PRIOR/'version-manifest.json')
    code_names={r['path'] for r in old_version['files'] if r['path'].startswith(('src/','schemas/'))}
    code_names.update(['tools/evaluation/layer1_controlled_evaluation.py',
        'tools/evaluation/layer1_controlled_runtime.py','tools/evaluation/prepare_layer1_controlled_comparison.py',
        'tools/evaluation/layer1_controlled_execution.py','tools/evaluation/run_layer1_controlled_comparison.py',
        'tools/evaluation/layer1_semantic_evaluation.py','tools/evaluation/layer1_experiment_metrics.py'])
    versions={name:sha(ROOT/name) for name in sorted(code_names)}
    plan=freeze_plan(cases,code_versions=versions)
    write(out/'plan.json',plan)
    write(out/'run-order.json',plan['schedule'])
    write(out/'scoring-rules.json',plan['rules'])
    write(out/'source-units.json',{c['case_id']:c['units'] for c in plan['cases']})
    write(out/'source-context.json',{c['case_id']:c['context'] for c in plan['cases']})
    runs=blank_runs(plan);write(out/'runs.json',runs)
    write(out/'assessment-templates.json',[{'sample_id':r['sample_id'],'status':'not_executed',
        'rows':audit_template(plan,r)} for r in runs])
    render_review(plan,runs,out/'review.html')
    from sylph_tr.benchmark.server import BenchmarkApiRuntime
    with tempfile.TemporaryDirectory(prefix='sylph-layer1-comparison-capture-') as folder:
        runtime=BenchmarkApiRuntime(repository_root=ROOT,
            cases_path=ROOT/'benchmarks/sylph_tr_legacy/cases/smoke_executable',
            artifacts_root=Path(folder),deepseek_api_key='offline-capture-only',
            strict_json_schema_decoding=False,
            max_model_calls_per_workflow=3,
            host_task_registry={'schema_version':'sylph-tr.host-task-registry/1.0','tasks':{}},
            benchmark_rag_manifest={},public_rag_manifest={},trusted_public_rag_catalog=[])
        try:
            captures=capture_requests(plan,runtime)
        finally:
            runtime.close()
    write(out/'captured-requests.json',captures)
    pairs=[]
    for c in plan['cases']:
        pair=[r for r in captures if r['case_id']==c['case_id']]
        pairs.append(compare_requests(*pair))
    write(out/'request-differences.json',pairs)
    summary=summarize(plan,runs,[])
    summary.update(capture_statuses=dict(Counter(r['status'] for r in captures)),
        joint_treatment_pairs_verified=sum(p['joint_treatment_only'] is True for p in pairs),
        created_utc=datetime.now(timezone.utc).isoformat())
    write(out/'summary.json',summary)
    write(out/'budget-proposal.json',{'plan_sha256':plan['plan_sha256'],
        'case_ids':[c['case_id'] for c in plan['cases']],'provider_model':plan['provider_model'],
        'first_outputs':plan['planned_first_outputs'],'maximum_new_provider_attempts':plan['max_provider_attempts_proposed'],
        'call_breakdown':plan['call_breakdown_proposed'],'maximum_requested_output_tokens':
            plan['planned_first_outputs']*32000+plan['planned_first_outputs']*2*12000,
        'proposed_fee_ceiling_cny':30,'estimated_fee_cny':None,
        'authorized_provider_attempts':0,'authorized_fee_cny':0,
        'pricing_status':'Not supplied or verified; actual experiment requires separately approved pricing and total budget.',
        'historical_object_calls_counted_as_new':False,
        'cost_limit_scope':'CNY30 is a proposal, not authorization or a claim about provider billing.',
        'extra_retry_policy':'No extra transport retries; every actual attempt counts.'})
    print(json.dumps({'cases':len(plan['cases']),'protocols':len({c['protocol'] for c in plan['cases']}),
        'planned_outputs':len(runs),'evaluation_units_per_arm':plan['evaluation_unit_denominator_per_arm'],
        'captured_requests':sum(r['status']=='captured_not_executed' for r in captures),
        'paired_controls_verified':summary['joint_treatment_pairs_verified'],'external_provider_calls':0},ensure_ascii=False))


if __name__=='__main__':
    main()
