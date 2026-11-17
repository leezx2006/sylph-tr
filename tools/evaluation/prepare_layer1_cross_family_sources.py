"""Freeze three distinct English protocol excerpts for Layer 1 preflight.

This prepares inputs only. It does not call a model or certify source fidelity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_outline import validate_outline_request


UPSTREAM = ROOT / 'benchmark/reproduction/upstream/AutoSM-c0fd243/benchmark'
CASES = {
    'sigfox': ('sigfox.txt', 'SigfoxPublicExcerpt',
               'signature_and_asymmetric_encryption_with_conflicting_inner_field'),
    'edhoc': ('EDHOC.txt', 'EDHOCExcerpt',
              'dh_authentication_with_documented_missing_context'),
    'kemtls': ('KEMTLS.txt', 'KEMTLSExcerpt',
               'multi_phase_kem_key_schedule_and_handshake_state'),
}


def freeze_case(case_id: str) -> tuple[dict, dict]:
    filename, protocol_id, stressor = CASES[case_id]
    path = UPSTREAM / filename
    raw = path.read_bytes()
    decoded = raw.decode('utf8')
    if not decoded.startswith('/*') or '*/' not in decoded:
        raise ValueError(f'{case_id}: expected upstream attribution header')
    source = decoded.split('*/', 1)[1].strip()
    request = {'intent': 'extract_protocol_requirements',
               'natural_language': source, 'protocol_id': protocol_id,
               'task_mode': 'model_existing', 'provider': 'deepseek',
               'model': 'deepseek-chat', 'confirm_model_calls': True}
    validate_outline_request({**request, 'outline_format': 'structured_v2_3'})
    row = {'case_id': case_id, 'protocol_id': protocol_id,
           'source_path': str(path.relative_to(ROOT)).replace('\\', '/'),
           'source_file_sha256': hashlib.sha256(raw).hexdigest(),
           'source_transform': 'remove_initial_attribution_comment_then_strip_outer_whitespace',
           'source_sha256': text_sha256(source),
           'request_sha256': canonical_sha256(request),
           'stressor': stressor,
           'first_pass_observed': False, 'independent_source_review': False,
           'semantic_fidelity_passed': False,
           'authority': 'development_input_only_not_cross_family_success'}
    return request, row


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    prepared = {name: freeze_case(name) for name in CASES}
    args.output_dir.mkdir(parents=True, exist_ok=False)
    for name, (request, _) in prepared.items():
        (args.output_dir / f'{name}-request.json').write_text(
            json.dumps(request, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
    body = {'schema_version': 'sylph-tr.layer1-cross-family-inputs/1.0',
            'cases': [row for _, row in prepared.values()],
            'model_calls': 0, 'correct_layer1_labels': 0,
            'authority': 'source_intake_preflight_not_extraction_evaluation'}
    body['manifest_sha256'] = canonical_sha256(body)
    (args.output_dir / 'manifest.json').write_text(
        json.dumps(body, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
    print(json.dumps({'output': str(args.output_dir), 'cases': len(CASES),
                      'model_calls': 0}, ensure_ascii=False))


if __name__ == '__main__':
    main()
