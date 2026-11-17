"""Re-evaluate historical source suspicions without new model calls or review approvals."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.acceptance.host_contracts import HostContractStore
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from sylph_tr.requirements.layer1_dependencies import build_dependency_graph
from sylph_tr.runtime.api.runtime_clarification import _accept_v23_candidate


def save(path, value):
    with path.open('x', encoding='utf8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def replay(run_dir, output_dir):
    started = time.perf_counter()
    request = json.loads((run_dir/'request.json').read_text(encoding='utf8'))
    host_root = run_dir/'runtime/host-trust-v1'
    if not (host_root/'.host-evidence-key').is_file():
        raise ValueError('Historical host key unavailable; cannot authenticate replay records')
    store = HostContractStore(host_root, {'schema_version':'sylph-tr.host-task-registry/1.0','tasks':{}})
    output_dir.mkdir(parents=True, exist_ok=False)
    rows = []
    for folder in sorted((host_root/'clarifications').iterdir()):
        for index in (0,1,2):
            record = store.load_extraction_attempt(folder.name,index)
            if not record or not record.get('candidate'):
                continue
            candidate = record['candidate']; agreement = record.get('source_agreement')
            source_hash = record.get('source_sha256') or record.get('context',{}).get('source_sha256')
            if source_hash != text_sha256(request['natural_language']):
                raise ValueError('Historical source hash mismatch')
            checked = inspect_candidate(candidate,source_text=request['natural_language'],source_agreement=agreement)
            _,_,_,draft = _accept_v23_candidate(request,candidate,agreement)
            stem = folder.name + '-' + str(index)
            save(output_dir/(stem+'-inspection.json'),checked)
            save(output_dir/(stem+'-dependencies.json'),build_dependency_graph(candidate))
            if draft: save(output_dir/(stem+'-draft.json'),draft)
            rows.append({'historical_clarification_id':folder.name,'historical_round':index,'historical_role':record['role'],
                'historical_attempt_sha256':record['attempt_sha256'],
                'original_response_sha256':record['original_response_sha256'],
                'candidate_sha256':canonical_sha256(candidate), 'candidate_modified':False,
                'historical_draft_created':record['draft_created'],
                'structural_draft_saveable':draft is not None,
                'source_screen_available':agreement is not None,
                'runtime_draft_saveable':draft is not None and agreement is not None and not record.get('source_agreement_error'),
                'pending_suspicions':len(checked['semantic_suspicions']),
                'authorized_source_edits':sum(d['code'].startswith('source.') for d in checked['diagnostics']),
                'unmapped_statements':checked['unmapped_statements'],
                'source_review':draft.get('source_review') if draft else None})
    report = {'schema_version':'sylph-tr.review-state-replay/1.0', 'run_dir':str(run_dir),
        'source_sha256':text_sha256(request['natural_language']), 'historical_records_authenticated':True,
        'model_calls':0,'automatic_model_repairs':0,'human_reviews':0,
        'semantic_fidelity_passed':False,'security_verified':False,'correct_layer1_label_issued':False,
        'rows':rows,'elapsed_seconds':time.perf_counter()-started}
    report['report_sha256'] = canonical_sha256(report)
    save(output_dir/'report.json', report)
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir',required=True,type=Path)
    parser.add_argument('--output-dir',required=True,type=Path)
    args=parser.parse_args()
    report=replay(args.run_dir,args.output_dir)
    print(json.dumps({'records':len(report['rows']),'model_calls':0,'output':str(args.output_dir)},ensure_ascii=False))
