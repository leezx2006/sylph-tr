"""Build real vectors for this platform and publish a new validated RAG cohort."""
from __future__ import annotations
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import secrets
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.deployment import load_release, validation_identity
from sylph_tr.rag.encoding_windows import encoding_contract
from sylph_tr.rag.hybrid import HybridTamarinRetriever, _validate_local_neural_store
from sylph_tr.rag.index_integrity import validate_index_file
from sylph_tr.rag.neural_vector import _sha256_file
from sylph_tr.rag.windowed_vector import build_windowed_store

SEED = ROOT / '.local/rag-remediation-20261017/release-C-final.json'


def relocate_data(root, manifest, source_data, destination):
    """Keep every native cohort's static inputs and encoder under one owner."""
    body = deepcopy(manifest)
    body.pop('release_sha256', None)
    body['paths']['data_root'] = destination.relative_to(root).as_posix()
    body['paths']['model_cache'] = (destination / 'encoder-cache').relative_to(root).as_posix()
    for name, row in body['artifacts'].items():
        if name.startswith('encoder:'):
            continue
        source = root / row['path']
        if source.is_relative_to(source_data):
            target = destination / source.relative_to(source_data)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            if _sha256_file(target) != row['sha256']:
                raise ValueError('RAG static input changed while copying: ' + name)
            row['path'] = target.relative_to(root).as_posix()
    return body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', action='store_true')
    args = parser.parse_args()
    source_release = load_release(ROOT, filename=str(SEED))
    source_manifest = json.loads(SEED.read_text(encoding='utf-8'))
    seed_cache = source_release['paths']['model_cache']
    contract, _ = encoding_contract(seed_cache)
    original = json.loads((source_release['paths']['vector_store'] / 'manifest.json').read_text(encoding='utf-8'))
    if args.plan:
        print(json.dumps({'rebuild_required': original['encoding_contract'] != contract,
                          'source_documents': original['document_count'],
                          'target_platform': contract.get('execution_platform'),
                          'contract_sha256': contract['contract_sha256'],
                          'paid_model_calls': 0, 'plan_only': True}, indent=2))
        return
    work = ROOT / '.local/server-deployment/rag-native' / contract['contract_sha256'][:16]
    store, release_path = work / 'vectors', work / 'release.json'
    native_data = work / 'data'
    build_cache, runtime_cache = work / 'build-cache', native_data / 'encoder-cache'
    work.mkdir(parents=True, exist_ok=True)
    if store.exists() and not (store / 'manifest.json').is_file():
        store = work / ('vectors-retry-' + secrets.token_hex(4))
    # Build with a writable cache, then freeze only the exact bound snapshot files.
    encoder_rows = [(name, row) for name, row in source_manifest['artifacts'].items() if name.startswith('encoder:')]
    for name, row in encoder_rows:
        relative = (ROOT / row['path']).relative_to(seed_cache)
        target = build_cache / relative
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / row['path'], target)
    if not release_path.exists():
        if not (store / 'manifest.json').is_file():
            print('Building Linux RAG vectors from the bundled source documents. This step can take a long time.', flush=True)
            build_windowed_store(repository=source_release['paths']['data_root'], output=store,
                                 model_cache=build_cache, batch_size=128, threads=4, workers=3)
        for name, row in encoder_rows:
            relative = (ROOT / row['path']).relative_to(seed_cache)
            target = runtime_cache / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(build_cache / relative, target)
        body = relocate_data(ROOT, source_manifest, source_release['paths']['data_root'], native_data)
        data_root = native_data
        _validate_local_neural_store(data_root, store, model_cache=runtime_cache)
        vector_manifest = json.loads((store / 'manifest.json').read_text(encoding='utf-8'))
        numerical = validate_index_file(store, vector_manifest)
        body['paths']['vector_store'] = store.relative_to(ROOT).as_posix()
        body['paths']['model_cache'] = runtime_cache.relative_to(ROOT).as_posix()
        body['artifacts'] = {name: row for name, row in body['artifacts'].items() if not name.startswith('encoder:')}
        for name in ('manifest.json', 'metadata.sqlite3', 'vectors.faiss'):
            path = store / name
            body['artifacts']['neural:' + name] = {'path': path.relative_to(ROOT).as_posix(), 'sha256': _sha256_file(path)}
        for path in sorted(runtime_cache.rglob('*')):
            if path.is_file():
                body['artifacts']['encoder:' + path.relative_to(runtime_cache).as_posix()] = {
                    'path': path.relative_to(ROOT).as_posix(), 'sha256': _sha256_file(path)}
        body['encoding_contract_sha256'] = contract['contract_sha256']
        body['offline_validation'] = {'validator_sha256': validation_identity(),
            'vector_manifest_sha256': _sha256_file(store / 'manifest.json'), 'index_integrity': numerical,
            'scope': 'fresh local embeddings; source metadata, every window, index layout and norms checked; no independent embedding attestation',
            'passed': True}
        body['authority'] = 'deployment consistency only; no human-review or proof authority'
        manifest = dict(body, release_sha256=canonical_sha256(body))
        pending = release_path.with_suffix('.next')
        pending.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        load_release(ROOT, filename=str(pending))
        pending.replace(release_path)
    selected = load_release(ROOT, filename=str(release_path))
    _validate_local_neural_store(selected['paths']['data_root'], selected['paths']['vector_store'],
                                 model_cache=selected['paths']['model_cache'])
    os.environ['SYLPH_TR_RAG_RELEASE'] = str(release_path)
    retriever = HybridTamarinRetriever.from_repository(ROOT)
    try:
        probe = retriever.retrieve(query='Tamarin executable trace', obligation_ids=['O_proof'],
                                   top_k_per_obligation=1, max_total_hits=2, graph_enabled=False)
        if not probe.get('hits'):
            raise ValueError('Fresh RAG runtime probe returned no results')
    finally:
        retriever.close()
    pointer = ROOT / '.local/server-deployment/rag-pointer.json'
    temporary = pointer.with_suffix('.next')
    temporary.write_text(json.dumps({'release': release_path.relative_to(ROOT).as_posix()}) + '\n', encoding='utf-8')
    temporary.replace(pointer)
    print(json.dumps({'rag_ready': True, 'release_sha256': selected['release_sha256'],
                      'probe_hits': len(probe['hits']), 'paid_model_calls': 0}, indent=2))


if __name__ == '__main__':
    main()
