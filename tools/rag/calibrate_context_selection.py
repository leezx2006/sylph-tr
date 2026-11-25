"""Prespecified fixed-budget context ablations; no generation or proof calls."""
import argparse
import hashlib
from collections import Counter
import json
import os
from pathlib import Path
import runpy
import statistics
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.hybrid import HybridTamarinRetriever

CONFIGURATIONS={
    'legacy':('legacy_guardrail','legacy'),
    'ranked_complete':('legacy_guardrail','complete_ranked'),
    'cost_complete':('legacy_guardrail','complete_cost'),
    'independent':('independent_hypotheses','legacy'),
    'independent_complete':('independent_hypotheses','complete_cost'),
    'raw_complete':('raw_only','complete_cost'),
}


def summarize(conditions):
    out={}
    for mode,result in conditions.items():
        attempted=[r for r in result['rows'] if r['status']!='not_run']
        packages=[p for r in attempted for p in r.get('packages',[])]
        out[mode]={**{k:v for k,v in result.items() if k!='rows'},
            'candidate_recall_at_5':statistics.mean(r.get('candidate_recall_at_5') or 0 for r in attempted) if attempted else None,
            'candidate_pool_recall':statistics.mean(r.get('candidate_pool_recall') or 0 for r in attempted) if attempted else None,
            'queries_with_code_context':sum(bool(r.get('packages')) for r in attempted),
            'package_occurrences':len(packages),'catalog_complete_packages':sum(p.get('catalog_dependency_complete') is True for p in packages),
            'omitted_unit_occurrences':sum(p.get('omitted_units',0) for p in packages),
            'shared_unit_occurrences':sum(p.get('shared_units',0) for p in packages),
            'unresolved_occurrences':sum(len(p.get('unresolved_symbols',[])) for p in packages),
            'mechanism_adoption_approved':sum(p.get('mechanism_adoption_eligible') is True for p in packages),
            'rejection_reasons':dict(Counter(d['reason'] for r in attempted for d in r.get('selection_trace',{}).get('decisions',[]) if d['decision']=='rejected'))}
    return out


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--channel',choices=('bm25_only','hybrid_no_graph'),required=True)
    parser.add_argument('--configurations',nargs='+',choices=tuple(CONFIGURATIONS),default=list(CONFIGURATIONS))
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    os.environ['HF_HUB_OFFLINE']='1'
    os.environ['SYLPH_TR_RAG_RELEASE']=str(args.release.resolve())
    benchmark=json.loads((ROOT/'benchmarks/retrieval/graphrag-semantic-dev-v1.json').read_text(encoding='utf-8'))
    source_paths=[ROOT/'src/sylph_tr/rag'/name for name in
        ('hybrid.py','context_packages.py','context_selection.py','advisory_binding.py','public_knowledge.py')]
    source_paths += [Path(__file__),ROOT/'tools/rag/evaluate_rag_upgrade.py']
    source_hashes=lambda:{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in source_paths}
    frozen_sources=source_hashes()
    plan={'benchmark_sha256':canonical_sha256(benchmark),
        'release_file_sha256':hashlib.sha256(args.release.read_bytes()).hexdigest(),
        'runtime_source_sha256':frozen_sources,
        'configurations':{k:CONFIGURATIONS[k] for k in args.configurations},
        'channel':args.channel,'hits':8,'lexical_context_budget':6000,'query_count':len(benchmark['queries']),
        'weights':'unchanged release defaults','graph_enabled':False,
        'decision_rule':'no automatic default change; check final recall/MRR, code coverage, complete dependencies and Chinese development regression',
        'scope':'development ablation; no blind, semantic-completeness or generation claim'}
    (args.output/'plan.json').write_text(json.dumps(plan,indent=2)+'\n',encoding='utf-8')
    evaluate=runpy.run_path(str(ROOT/'tools/rag/evaluate_rag_upgrade.py'))['evaluate']
    summaries={}
    with HybridTamarinRetriever.from_repository(ROOT) as retriever:
        for name in args.configurations:
            template,selection=CONFIGURATIONS[name]
            report={'plan_sha256':canonical_sha256(plan),'configuration':name,
                'release_sha256':(retriever._deployment or {}).get('release_sha256'),'model_calls':0,'proof_calls':0}
            def checkpoint(conditions):
                report['conditions']=conditions
                pending=args.output/(name+'.next.json')
                pending.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
                pending.replace(args.output/(name+'.json'))
            conditions=evaluate(retriever,benchmark['queries'],[args.channel],template,
                checkpoint=checkpoint,context_selection=selection)
            summaries[name]=summarize(conditions)
            (args.output/'summary.json').write_text(json.dumps({'plan':plan,'metrics':summaries,
                'default_changed':False,'generation_benefit':'unverified',
                'sources_unchanged_during_run':source_hashes()==frozen_sources},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
            print(json.dumps({'configuration':name,'metrics':summaries[name]},ensure_ascii=False),flush=True)


if __name__=='__main__':
    main()
