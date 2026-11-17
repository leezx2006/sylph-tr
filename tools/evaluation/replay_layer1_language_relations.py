"""Replay source relations against 32 selected, authenticated first outputs.

This diagnostic replay never calls a model and does not alter historical
runtime records. It cannot measure semantic precision without an independent
source gold standard.
"""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record


def _load(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def _attempt(run):
    base = run / 'runtime/host-trust-v1'
    paths = list((base / 'clarifications').glob('*/extraction-0.json'))
    if len(paths) != 1:
        raise ValueError(f'language_replay.attempt: expected one first output in {run.name}')
    envelope = _load(paths[0])
    body = {key: value for key, value in envelope.items() if key != 'authentication'}
    key_path = base / '.host-evidence-key'
    key = key_path.read_bytes()
    expected_auth = hmac.new(key, canonical_sha256(body).encode('ascii'), hashlib.sha256).hexdigest()
    if len(key) != 32 or not hmac.compare_digest(str(envelope.get('authentication', '')), expected_auth):
        raise ValueError(f'language_replay.authentication: first output changed in {run.name}')
    attempt = body.get('record')
    if (not isinstance(attempt, dict) or
            attempt.get('attempt_sha256') != canonical_sha256({
                k: v for k, v in attempt.items() if k != 'attempt_sha256'}) or
            attempt.get('candidate_sha256') != (
                canonical_sha256(attempt['candidate']) if attempt.get('candidate') is not None else None)):
        raise ValueError(f'language_replay.binding: first output changed in {run.name}')
    return attempt, _sha(paths[0])


def replay(experiment_root, output_dir):
    if output_dir.exists():
        raise ValueError('language_replay.output: output directory already exists')
    results_path = experiment_root / 'experiment-results.json'
    manifest_path = experiment_root / 'dataset-manifest.json'
    results = _load(results_path)
    manifest = _load(manifest_path)
    selected = results['bindings']
    if results.get('planned_trials') != 32 or len(selected) != 32:
        raise ValueError('language_replay.cohort: expected the 32 pinned selected trials')
    cases = {row['case_id']: row for row in manifest['cases']}
    rows = []
    segment_count = recorded_count = statement_count = 0
    for binding in selected:
        run_id = binding['run_id']
        run = experiment_root / 'runs' / run_id
        case_id = run_id.split('_r', 1)[0]
        case = cases[case_id]
        request_path = run / 'request.json'
        request = _load(request_path)
        source = request['natural_language']
        if text_sha256(source) != case['source_sha256']:
            raise ValueError('language_replay.source.binding: frozen case changed: ' + run_id)
        attempt, attempt_file_sha256 = _attempt(run)
        saved_request = attempt.get('request')
        if (attempt.get('source_sha256') != text_sha256(source)
                or isinstance(saved_request, dict)
                and saved_request.get('natural_language') != source):
            raise ValueError('language_replay.source.binding: first response source changed: ' + run_id)
        record = build_language_relation_record(source)
        out = output_dir / run_id
        _save(out / 'relations.json', record)
        segment_count += len(source_catalog(source, granularity='sentence')['segments'])
        recorded_count += len({s['source_segment_id'] for s in record['statements']})
        statement_count += len(record['statements'])
        candidate = attempt.get('candidate')
        alignment = None
        status = 'no_candidate' if candidate is None else 'alignment_unavailable'
        error = None
        if candidate is not None:
            try:
                alignment = check_language_alignment(record, candidate, source=source)
                _save(out / 'alignment.json', alignment)
                status = 'needs_review'
            except (ValueError, KeyError, TypeError) as exc:
                error = str(exc)
        rows.append({'run_id': run_id, 'case_id': case_id, 'status': status,
            'source_sha256': text_sha256(source), 'request_file_sha256': _sha(request_path),
            'attempt_file_sha256': attempt_file_sha256,
            'first_attempt_sha256': attempt['attempt_sha256'],
            'candidate_sha256': attempt.get('candidate_sha256'),
            'relation_record_sha256': record['record_sha256'],
            'alignment_sha256': alignment['report_sha256'] if alignment else None,
            'alignment_error': error,
            'source_statements': len(record['statements']),
            'context_bindings': len(record.get('context_bindings', [])),
            'relation_proposals': len(record['relations']),
            'modal_proposals': len(record['requirements']),
            'unresolved_cues': len(record['unresolved_cues']),
            'unmapped_source_statements': (len(alignment['coverage']['unmapped_source_statement_ids'])
                                           if alignment else None)})
    summary = {'schema_version': 'sylph-tr.layer1-language-replay/1.1',
        'experiment_results_sha256': _sha(results_path),
        'dataset_manifest_sha256': _sha(manifest_path),
        'selected_trials': len(rows), 'model_calls': 0,
        'source_coverage': {'catalog_segments': segment_count,
                            'recorded_segments': recorded_count,
                            'recorded_statements': statement_count},
        'independent_semantic_approval': False, 'security_verified': False,
        'historical_records_modified': False,
        'authority': 'authenticated_first_output_replay_and_source_lexical_proposals_only',
        'runs': rows}
    _save(output_dir / 'summary.json', summary)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment-root', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        summary = replay(args.experiment_root, args.output_dir)
        print(json.dumps({'status': 'replayed', 'selected_trials': summary['selected_trials'],
            'recorded_segments': summary['source_coverage']['recorded_segments'],
            'model_calls': 0, 'independent_semantic_approval': False,
            'output': str(args.output_dir)}, ensure_ascii=False))
        return 0
    except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({'status': 'input_error', 'message': str(exc)}, ensure_ascii=False),
              file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
