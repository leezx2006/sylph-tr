"""Shared local review I/O; admission stays in the existing source/card loaders."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Callable
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_index_admission import load_card_snapshot
from sylph_tr.rag.knowledge_hierarchy import _reject_constant, _strict_pairs
from sylph_tr.rag.knowledge_hierarchy_review import AUTHORITY


def add_development_arguments(parser):
    parser.add_argument('--catalog', type=Path, required=True)
    parser.add_argument('--expected-catalog-sha256', required=True)
    parser.add_argument('--source-ledger', type=Path, required=True)
    parser.add_argument('--expected-source-ledger-sha256', required=True)
    parser.add_argument('--hierarchy', type=Path, required=True)
    parser.add_argument('--expected-hierarchy-sha256', required=True)
    parser.add_argument('--repository-root', type=Path, default=ROOT)
    parser.add_argument('--forbidden-source-id', action='append', default=[])
    parser.add_argument('--revoked-hierarchy-sha256', action='append', default=[])
    parser.add_argument('--output-dir', type=Path, required=True)


def read_pinned(path: Path, expected: str, *, kind: str, label: str, inputs: dict):
    raw = path.read_bytes()
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=_strict_pairs, parse_constant=_reject_constant)
    if not isinstance(value, dict):
        raise ValueError(f'{label} requires a JSON object')
    raw_digest = hashlib.sha256(raw).hexdigest()
    canonical_digest = canonical_sha256(value)
    if kind not in {'bytes', 'canonical', 'release_body'}:
        raise ValueError('unknown input SHA-256 contract')
    actual = raw_digest if kind == 'bytes' else canonical_digest
    if kind == 'release_body':
        if not isinstance(value, dict) or 'release_sha256' not in value:
            raise ValueError('release requires the existing release-body SHA-256')
        actual = canonical_sha256({key: item for key, item in value.items() if key != 'release_sha256'})
    if (not isinstance(expected, str) or re.fullmatch(r'[0-9a-f]{64}', expected) is None or actual != expected):
        raise ValueError(f'{label} differs from external {kind} SHA-256 pin')
    inputs[label] = {'path': str(path.resolve()), 'sha256': raw_digest,
                     'canonical_sha256': canonical_digest, 'expected_kind': kind, 'expected_sha256': expected}
    return value


def load_development(args, inputs):
    catalog = read_pinned(args.catalog, args.expected_catalog_sha256, kind='canonical', label='catalog', inputs=inputs)
    read_pinned(args.source_ledger, args.expected_source_ledger_sha256, kind='canonical', label='source_ledger', inputs=inputs)
    hierarchy = read_pinned(args.hierarchy, args.expected_hierarchy_sha256, kind='canonical', label='hierarchy', inputs=inputs)
    snapshot = load_card_snapshot(namespace='development', catalog_path=args.catalog,
        source_ledger=args.source_ledger, expected_source_ledger_sha256=args.expected_source_ledger_sha256,
        repository_root=args.repository_root)
    if snapshot.catalog != catalog:
        raise ValueError('catalog changed during existing source-bound card loading')
    check_inputs(inputs)
    return snapshot, hierarchy


def load_formal(args, inputs):
    read_pinned(args.release, args.expected_release_sha256, kind='release_body', label='release', inputs=inputs)
    revocations = read_pinned(args.revocations, args.expected_revocations_sha256,
                             kind='bytes', label='revocations', inputs=inputs)
    if (not isinstance(revocations, dict) or set(revocations) != {'schema_version', 'revoked_release_sha256'}
            or revocations['schema_version'] != 'sylph-tr.rag-revocations/1.0'
            or not isinstance(revocations['revoked_release_sha256'], list)
            or any(not isinstance(digest, str) or re.fullmatch(r'[0-9a-f]{64}', digest) is None
                   for digest in revocations['revoked_release_sha256'])
            or len(set(revocations['revoked_release_sha256'])) != len(revocations['revoked_release_sha256'])):
        raise ValueError('host release revocation schema is invalid')
    snapshot = load_card_snapshot(namespace='formal', release_path=args.release,
        expected_release_sha256=args.expected_release_sha256, source_ledger=args.source_ledger,
        expected_source_ledger_sha256=args.expected_source_ledger_sha256,
        revoked_release_sha256=tuple(revocations['revoked_release_sha256']), repository_root=args.repository_root)
    check_inputs(inputs)
    return snapshot


def check_inputs(inputs):
    for label, row in inputs.items():
        if hashlib.sha256(Path(row['path']).read_bytes()).hexdigest() != row['sha256']:
            raise ValueError(f'{label} changed while preparing review output')


def json_text(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + '\n'


def publish_bundle(output: Path, files: dict[str, str], inputs: dict, revalidate: Callable[[], None]):
    """Write an immutable fresh bundle, and check current inputs before publication."""
    if output.exists():
        raise ValueError('review output directory already exists')
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = output.parent / f'.{output.name}.review-staging-{uuid.uuid4().hex}'
    stage.mkdir(exist_ok=False)
    for relative, text in files.items():
        path = stage / relative
        if Path(relative).is_absolute() or not path.resolve().is_relative_to(stage.resolve()):
            raise ValueError('review output file leaves its bundle')
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
    revalidate()
    check_inputs(inputs)
    manifest = {'schema_version': 'sylph-tr.knowledge-hierarchy-review-files/1.0',
        'authority': AUTHORITY, 'human_identity_authenticated': False, 'runtime_activated': False,
        'inputs': inputs, 'files_sha256': {relative: hashlib.sha256((stage / relative).read_bytes()).hexdigest()
                                         for relative in sorted(files)}}
    with (stage / 'manifest.json').open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json_text(manifest))
        stream.flush()
        os.fsync(stream.fileno())
    check_inputs(inputs)
    if output.exists():
        raise ValueError('review output appeared during preparation; staging is preserved')
    stage.rename(output)
    return hashlib.sha256((output / 'manifest.json').read_bytes()).hexdigest()
