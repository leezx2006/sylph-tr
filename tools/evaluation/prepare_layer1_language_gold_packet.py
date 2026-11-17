"""Prepare a source-only annotation packet from the frozen development cohort.

No model candidate, lexical proposal, alignment diagnostic, or predicted label is
included. Independent reviewers must supply annotations in a separate copy.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements import layer1_extraction


VERSION = 'sylph-tr.layer1-language-gold-packet/1.0'


def _read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def _inside(root, relative):
    if not isinstance(relative, str):
        raise ValueError('language_gold.path: request file must be relative')
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError('language_gold.path: request file escapes cohort root')
    return path


def prepare_packet(experiment_root):
    root = Path(experiment_root)
    manifest_path = root / 'dataset-manifest.json'
    results_path = root / 'experiment-results.json'
    manifest, results = _read(manifest_path), _read(results_path)
    cases = {row['case_id']: row for row in manifest['cases']}
    selected = {row['run_id'].split('_r', 1)[0] for row in results['bindings']}
    if not selected or selected - cases.keys():
        raise ValueError('language_gold.cohort: selected trial has no manifest case')
    items = []
    for case_id in sorted(selected):
        case = cases[case_id]
        request = _read(_inside(root, case['request_file']))
        source = request.get('natural_language')
        if not isinstance(source, str) or text_sha256(source) != case['source_sha256']:
            raise ValueError('language_gold.source: frozen source hash mismatch')
        catalog = source_catalog(source, granularity='sentence')
        segments = [{'segment_id': row['id'], 'start': row['start'],
                     'end': row['end'], 'text': row['text'], 'annotation': None}
                    for row in catalog['segments']]
        items.append({'case_id': case_id, 'protocol': case['protocol'],
            'cohort_group': case.get('group'), 'source_sha256': case['source_sha256'],
            'source_url': case.get('source_url'), 'source_text': source,
            'segments': segments})
    body = {'schema_version': VERSION,
        'packet_builder_code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'source_catalog_code_sha256': hashlib.sha256(
            Path(layer1_extraction.__file__).read_bytes()).hexdigest(),
        'dataset_manifest_file_sha256': hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        'experiment_results_file_sha256': hashlib.sha256(results_path.read_bytes()).hexdigest(),
        'source_only': True, 'independent_gold_complete': False,
        'blind_protocol_family': False,
        'authority': 'development_source_annotation_blank_not_semantic_gold',
        'cases': items}
    return {**body, 'packet_sha256': canonical_sha256(body)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--experiment-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.output.exists():
            raise ValueError('language_gold.output: refusing to overwrite an existing packet')
        packet = prepare_packet(args.experiment_root)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(packet, ensure_ascii=False, indent=2) + '\n',
                               encoding='utf-8')
        print(json.dumps({'status': 'prepared', 'cases': len(packet['cases']),
            'segments': sum(len(row['segments']) for row in packet['cases']),
            'independent_gold_complete': False, 'output': str(args.output)},
            ensure_ascii=False))
        return 0
    except (ValueError, KeyError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({'status': 'input_error', 'message': str(exc)}, ensure_ascii=False))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
