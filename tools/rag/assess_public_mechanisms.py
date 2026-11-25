"""Build a source-bound qualification backlog, without granting review status."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy, filter_public_documents
from sylph_tr.rag.context_packages import ContextPackager
from sylph_tr.rag.deployment import load_release, assert_release_unchanged
from sylph_tr.rag.recovered_sources import RecoveredSources


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--release',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():
        raise ValueError('preserve old qualification reports; choose a new output')
    os.environ['SYLPH_TR_RAG_RELEASE']=str(args.release.resolve())
    release=load_release(ROOT)
    paths=release['paths']
    catalog=json.loads(paths['public_catalog'].read_text(encoding='utf-8'))
    manifest=json.loads(paths['public_manifest'].read_text(encoding='utf-8'))
    rows,blocked=filter_public_documents(catalog,resolve_public_rag_policy(host_manifest=manifest))
    recovered=RecoveredSources(ROOT,paths.get('recovered_manifest')) if paths.get('recovered_manifest') else None
    packager=ContextPackager(ROOT,release['release_sha256'],data_root=paths.get('data_root'),
        recovered_manifest=paths.get('recovered_manifest'))
    records=[]
    for row in rows:
        metadata=row.get('knowledge',{})
        provenance=metadata.get('provenance',{})
        source=recovered.read(provenance.get('source_path'),provenance.get('source_sha256')) if recovered else None
        context=metadata.get('source_context',{})
        span=context.get('fragment_span',{})
        replay=False
        if source and all(type(span.get(k)) is int for k in ('start_char','end_char')):
            replay=source['text'][span['start_char']:span['end_char']]==metadata.get('reference_fragment')
        package=packager.package({'context_type':'code_example','chunk_id':provenance.get('chunk_id'),
            'source_path':provenance.get('source_path'),'source_sha256':provenance.get('source_sha256')},
            token_budget=10**12,require_complete=True).get('context_package',{})
        blockers=['source_modeling_purpose_requires_host_semantic_review',
                  'target_key_role_session_event_bindings_not_supplied',
                  'target_host_plan_and_goal_compatibility_not_attested']
        if metadata.get('reference_role')=='counterexample':
            blockers=['counterexample_prohibited_for_generation_and_repair']
        if not replay:
            blockers.append('exact_fragment_replay_unavailable')
        if not package.get('catalog_dependency_complete'):
            blockers.append('catalog_dependency_closure_incomplete')
        records.append({'document_id':row['document_id'],'source_identity':{k:provenance.get(k) for k in
            ('source_path','source_sha256','source_revision','governance_document_id','license')},
            'fragment_sha256':text_sha256(metadata.get('reference_fragment','')),
            'source_context_sha256':canonical_sha256(context),'exact_fragment_replayed':replay,
            'reference_role':metadata.get('reference_role'),'allowed_uses':metadata.get('allowed_uses'),
            'catalog_dependency_complete':package.get('catalog_dependency_complete',False),
            'dependency_unit_count':len(package.get('units',[])),
            'unresolved_symbols':package.get('unresolved_symbols',[]),
            'blockers':blockers,'mechanism_adoption_approved':False,
            'required_review_evidence':['fixed source and commentary; modeling purpose and prohibited transfers',
                'exact target bindings and unchanged host contract checks',
                'dependency interface assessment and explicit remaining unknowns']})
    assert_release_unchanged(ROOT,release)
    body={'schema_version':'sylph-tr.public-qualification-backlog/1.0',
        'release_sha256':release['release_sha256'],'catalog_sha256':canonical_sha256(catalog),
        'records':records,'blocked_by_source_policy':blocked,
        'blocker_counts':dict(Counter(b for row in records for b in row['blockers'])),
        'mechanism_adoption_approved':0,'human_review_claimed':False,
        'scope':'offline backlog only; not a policy, authority, target acceptance or proof receipt',
        'model_calls':0,'proof_calls':0}
    body['content_sha256']=canonical_sha256(body)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(body,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'records':len(records),'exact_source_replays':sum(r['exact_fragment_replayed'] for r in records),
        'catalog_complete':sum(r['catalog_dependency_complete'] for r in records),'approved':0},ensure_ascii=False))


if __name__=='__main__':
    main()
