"""Replay saved outputs against only the registered Python source snapshot.

Post-hoc deterministic check; no model or prover calls and no source repair.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys


def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--run',required=True,type=Path)
    args=ap.parse_args(); root=args.run.resolve(); snapshot=root/'source-snapshot'
    sys.dont_write_bytecode=True; sys.path.insert(0,str(snapshot/'src'))
    read=lambda path:json.loads(path.read_text(encoding='utf-8'))
    manifest=read(root/'frozen-manifest.json'); parent=read(root/'results.json')
    assert parent['status']=='finished'
    assert all(hashlib.sha256((snapshot/f).read_bytes()).hexdigest()==h for f,h in manifest['source_manifest'].items())
    output=root/'frozen-replay'; output.mkdir(exist_ok=False)
    (output/'runner.py').write_bytes(Path(__file__).read_bytes())
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.runtime.providers.structured_plan_transport import validate_structured_plan_response
    from sylph_tr.hashing import canonical_sha256
    registered={'kind':'post_hoc_frozen_output_replay','registered_utc':datetime.now(timezone.utc).isoformat(),
        'parent_manifest_sha256':manifest['manifest_sha256'],
        'parent_results_sha256':hashlib.sha256((root/'results.json').read_bytes()).hexdigest(),
        'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'scope':'all available requirement outputs including host-schema rejection; timeouts retain missing outcome',
        'model_calls':0,'tamarin_calls':0,'lean_calls':0}
    (output/'manifest.json').write_text(json.dumps(registered,indent=2),encoding='utf-8')
    rows=[]
    for case in manifest['cases']:
        cid=case['case_id']; original=next(r for r in parent['rows'] if r['case_id']==cid and r['arm']=='structured')
        row={'case_id':cid,'original_status':original['status'],'original_error':original.get('error')}
        response=root/'cases'/cid/'requirements/response.json'
        stage='requirements'
        try:
            if response.is_file():
                value=read(response); stage='requirement_elaboration'
            else:
                raw=list((root/'model-calls'/cid/(cid+'-requirements')).glob('*/last-message.json'))
                if not raw or not raw[0].stat().st_size:
                    row.update(status='not_replayable',reason='no returned candidate; timeout not re-executed')
                    rows.append(row); continue
                assert len(raw)==1
                req=read(root/'cases'/cid/'requirements/request.json')
                value=validate_structured_plan_response(req['response_schema'],read(raw[0].parent/'output-schema.json'),read(raw[0]))
                stage='requirement_elaboration'
            row['response_sha256']=canonical_sha256(value)
            source=(root/'inputs'/'benchmark'/case['description_file']).read_text(encoding='utf-8-sig')
            elaborate_requirement_semantic_plan(value,source_text=source)
            row.update(status='elaborated',matches_original=original.get('requirement_admitted') is True)
        except Exception as exc:
            observed={'type':type(exc).__name__,'code':getattr(exc,'code',None),'message':str(exc)[:4000]}
            row.update(status='rejected',replayed_stage=stage,replayed_error=observed,
                       matches_original=observed==original.get('error') and stage==original.get('failed_stage'))
        rows.append(row)
    modules={name:str(Path(mod.__file__).resolve()) for name,mod in list(sys.modules.items())
             if name.startswith('sylph_tr') and getattr(mod,'__file__',None)}
    assert modules and all(Path(path).is_relative_to(snapshot/'src') for path in modules.values())
    report={**registered,'finished_utc':datetime.now(timezone.utc).isoformat(),'rows':rows,
        'registered_tasks':18,'replayed':sum(r['status']!='not_replayable' for r in rows),
        'matches':sum(r.get('matches_original') is True for r in rows),
        'loaded_modules':modules,'only_frozen_sylph_modules_loaded':True,
        'frozen_files_unchanged':all(hashlib.sha256((snapshot/f).read_bytes()).hexdigest()==h for f,h in manifest['source_manifest'].items()),
        'parent_results_unchanged':hashlib.sha256((root/'results.json').read_bytes()).hexdigest()==registered['parent_results_sha256']}
    (output/'results.json').write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k not in {'loaded_modules','rows'}},ensure_ascii=False,indent=2))


if __name__=='__main__': main()
