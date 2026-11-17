"""Offline source-compiler preflight on the immutable bounded TOTP first pass."""

import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_source_repair import inspect_candidate


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def main():
    directory = ROOT / 'artifacts/layer1-backend-repair-20260925/live-totp-post-english-20260926'
    report = read(directory / 'report.json')
    attempts = directory / 'runtime/host-trust-v1/clarifications'
    identities = [path for path in attempts.iterdir() if path.is_dir() and (path / 'extraction-0.json').exists()]
    if len(identities) != 1:
        raise ValueError('expected exactly one saved first-pass candidate')
    first = read(identities[0] / 'extraction-0.json')['record']
    source = first['request']['natural_language']
    if (text_sha256(source) != report['source_sha256']
            or canonical_sha256(first['candidate']) != first['candidate_sha256']
            or canonical_sha256(first['original_response']) != first['original_response_sha256']):
        raise ValueError('saved original response, source or candidate changed')
    inspection = inspect_candidate(first['candidate'], source_text=source)
    body = {'schema_version': 'sylph-tr.layer1-live-offline-preflight/1.0',
        'scope': 'same immutable real first response; current host checks only',
        'clarification_id': identities[0].name,
        'source_sha256': report['source_sha256'],
        'original_response_sha256': first['original_response_sha256'],
        'candidate_sha256': first['candidate_sha256'],
        'checker_source_sha256': hashlib.sha256((ROOT /
            'src/sylph_tr/requirements/layer1_source_repair.py').read_bytes()).hexdigest(),
        'schema_passed': inspection['schema_passed'],
        'structural_conflicts': len(inspection['structural_conflicts']),
        'nonlocal_error_paths': inspection['nonlocal_error_paths'],
        'source_compiler_diagnostics': [row for row in inspection['diagnostics']
                                        if row.get('stage') == 'source_compilation'],
        'new_provider_calls': 0, 'semantic_fidelity_passed': False,
        'security_verified': False}
    output = directory / 'offline-source-preflight-current.json'
    if output.exists():
        raise ValueError('offline preflight record already exists; do not overwrite')
    output.write_text(json.dumps({**body, 'record_sha256': canonical_sha256(body)},
        ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(output)


if __name__ == '__main__':
    main()
