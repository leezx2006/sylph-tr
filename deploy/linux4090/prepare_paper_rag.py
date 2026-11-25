"""Validate portable paper references; optionally build native neural windows."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import sys

ROOT = Path(__file__).resolve().parents[2]
SEED = '.local/deployment-rag/paper-seed.json'
MODES = ('bm25_only', 'neural_only', 'hybrid')
UNITS = ('file', 'mechanism')


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def confined(root, relative):
    if (not isinstance(relative, str) or not relative or '\\' in relative or ':' in relative
            or PurePosixPath(relative).is_absolute()
            or any(p in ('', '.', '..') for p in relative.split('/'))):
        raise ValueError('Expected a portable relative path')
    path = root / relative
    current = path
    while current != root:
        if current.is_symlink():
            raise ValueError('Linked RAG paths are not supported')
        current = current.parent
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError('RAG path escapes the bundle')
    return path


def read_seed(root):
    seed = json.loads(confined(root, SEED).read_text(encoding='utf-8'))
    if seed.get('schema_version') != 'sylph-tr.deployment-paper-seed/1':
        raise ValueError('Unsupported paper seed')
    for name in ('collection', 'mechanisms'):
        row = seed[name]
        directory = confined(root, row['index'])
        if sha256(directory / 'manifest.json') != row['manifest_sha256']:
            raise ValueError('Paper seed manifest mismatch: ' + name)
    return seed


def probe(root, config):
    sys.path.insert(0, str(root / 'src'))
    from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
    index = PaperReferenceIndex(root, config_path=config)
    try:
        query = 'signature verification state Commit'
        if index.context_unit == 'mechanism':
            # As in the host selection path, rank eligible complete closures.
            # The diagnostic view also includes unresolved candidates; its top
            # results may correctly have no packable context.
            ranking = index.ranked(query, set(index.public_rows), top_k=8)
            result = index.mechanisms.pack([row['id'] for row in ranking['hits']],
                max_chars=24000, token_budget=6000, max_hits=8, max_per_parent=1)
        else:
            result = index.diagnostic(query, top_k=5)
            ranking = result['ranking']
        if not ranking['hits'] or not result['hits']:
            raise ValueError('Paper RAG probe produced no usable context')
        index.assert_unchanged()
        return {'ranked': len(ranking['hits']), 'packed': len(result['hits']),
                'documents': len(index.documents), 'context_unit': index.context_unit,
                'retrieval_mode': index.mode, 'authority': 'explanation_only',
                'probe_scope': 'eligible complete closures' if index.context_unit == 'mechanism' else 'complete files'}
    finally:
        index.close()


def prepare(root, *, mode='bm25_only', context_unit='file', plan=False):
    root = root.resolve()
    if mode not in MODES or context_unit not in UNITS:
        raise ValueError('Unsupported paper RAG profile')
    seed = read_seed(root)
    if plan:
        return {'plan_only': True, 'retrieval_mode': mode, 'context_unit': context_unit,
                'native_paper_encoding_required': mode != 'bm25_only',
                'seed': seed, 'paid_model_calls': 0}
    for name in ('OPENBLAS_NUM_THREADS', 'OMP_NUM_THREADS', 'MKL_NUM_THREADS', 'NUMEXPR_NUM_THREADS'):
        os.environ[name] = '2'
    os.environ.update(HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1', TOKENIZERS_PARALLELISM='false')
    state = root / '.local/server-deployment'
    work = state / 'paper-rag'
    # Check the destination before any writes; do not follow a pre-existing link.
    confined(root, work.relative_to(root).as_posix())
    work.mkdir(parents=True, exist_ok=True)
    config = {'schema_version': 'sylph-tr.paper-reference-runtime/1',
              'authority': 'explanation_only', 'context_unit': context_unit,
              'retrieval_mode': mode, 'index': seed['collection']['index'],
              'index_manifest_sha256': seed['collection']['manifest_sha256']}
    if context_unit == 'mechanism':
        config['mechanisms'] = seed['mechanisms']
    if mode != 'bm25_only':
        # Build against this platform's actual encoder contract. A Windows store
        # is never renamed or rehashed into a Linux store.
        sys.path.insert(0, str(root / 'src'))
        from sylph_tr.rag.deployment import load_release
        from sylph_tr.rag.paper_neural import build_paper_neural, paper_contract
        pointer = json.loads((state / 'rag-pointer.json').read_text(encoding='utf-8'))
        release_path = confined(root, pointer['release'])
        if not release_path.resolve().is_relative_to(state.resolve()):
            raise ValueError('Native encoder release must stay in the deployment directory')
        release = load_release(root, filename=str(release_path))
        cache = release['paths']['model_cache']
        contract, _ = paper_contract(cache)
        native = work / ('native-' + seed['collection']['manifest_sha256'][:16] + '-' + contract['sha256'][:16])
        if not native.exists():
            print('Building paper neural windows locally; no language model calls.', flush=True)
            build_paper_neural(root=root, collection=root / config['index'], output=native,
                               model_cache=cache, threads=2, batch_size=64, resume=True)
        config['neural'] = {'index': native.relative_to(root).as_posix(),
                            'manifest_sha256': sha256(native / 'manifest.json'),
                            'model_cache': cache.relative_to(root).as_posix()}
    payload = (json.dumps(config, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode('utf-8')
    digest = hashlib.sha256(payload).hexdigest()
    target = work / (context_unit + '-' + mode + '-' + digest + '.json')
    if target.exists():
        if target.read_bytes() != payload:
            raise ValueError('Immutable paper configuration changed')
    else:
        with target.open('xb') as stream:
            stream.write(payload)
    checked = probe(root, target)
    # Recheck inputs immediately before publishing. A failed check leaves the
    # previously selected configuration intact.
    if read_seed(root) != seed or sha256(target) != digest:
        raise ValueError('Paper RAG inputs changed during preparation')
    pointer = state / 'paper-rag-pointer.json'
    pending = state / ('paper-rag-pointer-' + secrets.token_hex(8) + '.next')
    try:
        with pending.open('x', encoding='utf-8') as stream:
            json.dump({'config': target.relative_to(root).as_posix(), 'sha256': digest}, stream)
            stream.write('\n')
        pending.replace(pointer)
    finally:
        pending.unlink(missing_ok=True)
    return {**checked, 'config': target.relative_to(root).as_posix(),
            'config_sha256': digest, 'paid_model_calls': 0, 'language_model_inference': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=MODES, default='bm25_only')
    parser.add_argument('--context-unit', choices=UNITS, default='file')
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args()
    print(json.dumps(prepare(ROOT, mode=args.mode, context_unit=args.context_unit, plan=args.plan),
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
