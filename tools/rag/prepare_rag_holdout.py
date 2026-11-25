"""Audit whether family/source/near-duplicate groups permit an honest split."""
import argparse
from collections import Counter, defaultdict
import json
import hashlib
import re
from collections.abc import Mapping
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.hashing import canonical_sha256


def validate_task_bundle(bundle, *, host_manifest, catalog, development_queries):
    """Validate declared isolation with the existing host policy, not authorship."""
    from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy, filter_public_documents
    if (not isinstance(bundle,Mapping) or bundle.get('schema_version')!='sylph-tr.independent-rag-task-bundle/1.0'
            or not isinstance(bundle.get('tasks'),list) or any(not isinstance(t,Mapping) for t in bundle['tasks'])):
        raise ValueError('invalid independent task bundle structure')
    seen, results = set(), []
    known = {' '.join(q.lower().split()) for q in development_queries}
    for task in bundle.get('tasks', []):
        identity=task.get('task_id')
        blockers=[]
        query=task.get('public_requirement')
        if not isinstance(identity,str) or not identity or identity in seen:
            blockers.append('missing_or_duplicate_task_identity')
        if isinstance(identity,str):
            seen.add(identity)
        if not isinstance(query,str) or not query.strip():
            blockers.append('missing_public_requirement')
        elif ' '.join(query.lower().split()) in known:
            blockers.append('existing_development_query')
        if any(not isinstance(task.get(k),str) or not re.fullmatch('[0-9a-f]{64}',task[k]) for k in
               ('private_annotation_sha256','independence_review_evidence_sha256','public_contract_sha256')):
            blockers.append('external_annotations_or_independence_review_missing')
        allowed=blocked=[]
        try:
            policy=resolve_benchmark_rag_policy(identity,host_manifest=host_manifest)
            allowed,blocked=filter_public_documents(catalog,policy)
        except (ValueError,KeyError,TypeError):
            blockers.append('frozen_host_benchmark_policy_missing_or_invalid')
        results.append({'task_id':identity,'input_sha256':canonical_sha256(task),'blockers':blockers,
            'permitted_public_documents':len(allowed),'excluded_public_documents':len(blocked),
            'status':'blocked' if blockers else 'structure_and_declared_isolation_checked',
            'blind_independence_attested':False})
    return {'records':results,'scope':'existing host source/family/hash/peer policy only; hashes do not establish independent authorship',
            'blind_evaluation_authorized':False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--task-template", type=Path)
    parser.add_argument("--tasks", type=Path)
    parser.add_argument("--host-manifest", type=Path)
    args = parser.parse_args()
    release=None
    data_root=ROOT
    if args.release:
        from sylph_tr.rag.deployment import load_release
        release=load_release(ROOT,filename=str(args.release.resolve()))
        data_root=release['paths'].get('data_root',ROOT)
    documents_path=data_root/'knowledge_base/governance/documents.jsonl'
    documents = [json.loads(line) for line in documents_path.read_text(encoding="utf-8").splitlines()]
    group_fields=("protocol_family", "source_repository", "content_sha256", "normalized_sha256", "normalized_ast_sha256", "semantic_fingerprint")
    parent = {row["document_id"]: row["document_id"] for row in documents}
    def find(key):
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key
    def union(a, b):
        a, b = find(a), find(b)
        parent[max(a, b)] = min(a, b)
    groups = defaultdict(list)
    for row in documents:
        for kind in group_fields:
            if row.get(kind):
                groups[(kind, row[kind])].append(row["document_id"])
    for ids in groups.values():
        for identifier in ids[1:]:
            union(ids[0], identifier)
    components = defaultdict(list)
    for row in documents:
        components[find(row["document_id"])].append(row["document_id"])
    ordered = sorted(components.values(), key=lambda ids: (-len(ids), ids[0]))
    # Do not split a connected group just to manufacture independent examples.
    assignments, sizes = {}, Counter()
    for ids in ordered:
        split = min(("train", "dev", "test"), key=lambda s: sizes[s] / {"train": .7, "dev": .15, "test": .15}[s])
        for identifier in ids:
            assignments[identifier] = split
        sizes[split] += len(ids)
    largest = len(ordered[0]) if ordered else 0
    adequate = len(ordered) >= 3 and largest < len(documents) * .8 and all(sizes[x] for x in ("train", "dev", "test"))
    report = {"schema_version": "sylph-tr.rag-split-audit/2.0", "grouping": list(group_fields),
              "governance_file_sha256":hashlib.sha256(documents_path.read_bytes()).hexdigest(),
              "release_sha256":release['release_sha256'] if release else None,
              "document_count": len(documents), "connected_components": len(ordered), "largest_component": largest,
              "split_sizes": dict(sizes), "assignments": assignments,
              "status": "candidate_split_requires_independent_task_annotation" if adequate else "blocked_by_group_connectivity",
              "blind_queries_available": False, "heldout_generation_claim_permitted": False,
              "next_requirement": "independently authored/annotated tasks with family/source/duplicate exclusions frozen before tuning"}
    if args.task_template:
        if args.task_template.exists():
            raise ValueError('choose a new task template destination')
        template={'schema_version':'sylph-tr.independent-rag-task-bundle/1.0','tasks':[
            {'task_id':None,'public_requirement':None,'host_public_contract_path':None,
             'public_contract_sha256':None,'private_annotation_sha256':None,
             'independence_review_evidence_sha256':None}],
            'status':'awaiting_independent_authorship_and_annotations',
            'private_annotation_requirements':['protocol/property/mechanism relevance separately',
                'role/key/session/state/message/event/leakage/equation/goal obligations',
                'semantic fidelity witnesses and non-vacuous execution acceptance',
                'source, family and near-duplicate exclusions frozen before tuning'],
            'host_policy':'use the existing benchmark-rag-policy schema; ordinary policy is insufficient',
            'oracle_boundary':'private annotations and reference protocols stay outside all retrieval and generation inputs',
            'blind_independence_attested':False}
        args.task_template.parent.mkdir(parents=True,exist_ok=True)
        args.task_template.write_text(json.dumps(template,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    if args.tasks:
        host=json.loads(args.host_manifest.read_text(encoding='utf-8')) if args.host_manifest else {}
        catalog=json.loads(release['paths']['public_catalog'].read_text(encoding='utf-8')) if release else []
        development=json.loads((ROOT/'benchmarks/retrieval/graphrag-semantic-dev-v1.json').read_text(encoding='utf-8'))
        report['task_bundle_validation']=validate_task_bundle(json.loads(args.tasks.read_text(encoding='utf-8')),
            host_manifest=host,catalog=catalog,development_queries=[r['query'] for r in development['queries']])
    report["content_sha256"] = canonical_sha256(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "assignments"}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
