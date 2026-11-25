"""Freeze reviewed sources and explicitly selected local assets into a Linux bundle."""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools/reproducibility'))
from release_support import confined_file, inspect, safe_relative, sha256_file, tree_digest


def transient_index(relative):
    return any(part.endswith('.building') or '.building-' in part for part in Path(relative).parts)


def freeze_sources(stage):
    if stage.exists():
        raise ValueError('A source stage must be a new directory')
    report = inspect(ROOT)
    report['files'] = [row for row in report['files'] if not transient_index(row['path'])]
    report['errors'] = [row for row in report['errors'] if not transient_index(row.get('path', ''))]
    if report['errors']:
        raise ValueError('Source preflight failed: ' + json.dumps(report['errors']))
    report['ok'] = True
    report['file_count'] = len(report['files'])
    report['bytes'] = sum(row['bytes'] for row in report['files'])
    report['source_tree_sha256'] = tree_digest(report['files'])
    report['deployment_excludes'] = 'Unfinished index.building directories; validated RAG cohort is attached separately'
    stage.mkdir(parents=True)
    for row in report['files']:
        source = confined_file(ROOT, row['path'])
        destination = stage / row['path']
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        if destination.stat().st_size != row['bytes'] or sha256_file(destination) != row['sha256']:
            raise RuntimeError('Source changed while freezing: ' + row['path'])
    (stage / 'release-snapshot.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    return report


def paper_assets(root):
    """Select only licensed source bytes, their licenses and published indices."""
    collection = 'knowledge_base/paper_artifacts/20261019-v4/index'
    mechanisms = 'knowledge_base/paper_artifacts/20261019-mechanisms-v5/index'
    selected = {}

    def record(relative, expected=None):
        path = confined_file(root, relative)
        actual = sha256_file(path)
        if expected and actual != expected:
            raise ValueError('Paper asset identity mismatch: ' + relative)
        if relative in selected and selected[relative] != actual:
            raise ValueError('Conflicting paper source identity')
        selected[relative] = actual

    for directory in (collection, mechanisms):
        manifest_path = directory + '/manifest.json'
        record(manifest_path)
        manifest = json.loads((root / manifest_path).read_text(encoding='utf-8'))
        for name, expected in manifest['artifacts'].items():
            record(directory + '/' + name, expected)
    sources = json.loads((root / collection / 'sources.json').read_text(encoding='utf-8'))
    for source in sources['sources']:
        if source['status'] == 'licensed_reference':
            for row in [*source['files'], *source['license_evidence']]:
                record(row['local_path'], row['sha256'])
    seed = {'schema_version': 'sylph-tr.deployment-paper-seed/1',
            'authority': 'explanation_only', 'default': {'context_unit': 'file', 'retrieval_mode': 'bm25_only'},
            'collection': {'index': collection, 'manifest_sha256': selected[collection + '/manifest.json']},
            'mechanisms': {'index': mechanisms, 'manifest_sha256': selected[mechanisms + '/manifest.json']},
            'neural': 'Build on the target platform with the bundled encoder; Windows neural indices omitted'}
    return seed, selected


def stage_bundle(stage):
    export_result = freeze_sources(stage)
    snapshot = json.loads((stage / 'release-snapshot.json').read_text(encoding='utf-8'))
    selected = {row['path']: dict(row, group='source') for row in snapshot['files']}
    selected['release-snapshot.json'] = {'path': 'release-snapshot.json',
        'bytes': (stage / 'release-snapshot.json').stat().st_size,
        'sha256': sha256_file(stage / 'release-snapshot.json'), 'group': 'source'}

    def add(relative, group, expected=None):
        if not safe_relative(relative) or relative in selected:
            raise ValueError('Duplicate or unsafe asset: ' + relative)
        source = ROOT / relative
        if source.is_symlink() or not source.resolve().is_relative_to(ROOT) or not source.is_file():
            raise ValueError('Asset must be a confined regular file: ' + relative)
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        # The stage shares immutable large inputs without duplicating 20+ GB locally.
        # No service is installed or run against these linked staging inputs.
        if source.stat().st_size > 64 * 1024 * 1024:
            try:
                destination.hardlink_to(source)
            except OSError:
                shutil.copy2(source, destination)
        else:
            shutil.copy2(source, destination)
        selected[relative] = {'path': relative, 'bytes': source.stat().st_size,
                              'sha256': expected or sha256_file(source), 'group': group}

    base = '.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3'
    identity = json.loads((ROOT / '.local/lora/base/base-identity.json').read_text(encoding='utf-8'))
    expected_base = {row['path']: row for row in identity['files']}
    for path in sorted((ROOT / base).iterdir()):
        if path.is_file():
            add(path.relative_to(ROOT).as_posix(), 'base_model', expected_base.get(path.name, {}).get('sha256'))
    add('.local/lora/base/base-identity.json', 'base_model')
    receipt_path = '.local/lora/v7/import-receipt.json'
    receipt = json.loads((ROOT / receipt_path).read_text(encoding='utf-8'))
    for row in receipt['files']:
        add('.local/lora/v7/' + row['path'], 'v7_release', row['sha256'])
    for relative in (receipt_path, '.local/lora/v7/backup_manifest.json'):
        if relative not in selected:
            add(relative, 'v7_release')
    release_path = '.local/rag-remediation-20261017/release-C-final.json'
    release = json.loads((ROOT / release_path).read_text(encoding='utf-8'))
    for row in release['artifacts'].values():
        if row['path'] not in selected:
            add(row['path'], 'rag_release', row['sha256'])
    add(release_path, 'rag_release')
    paper_seed, paper_files = paper_assets(ROOT)
    for relative, expected in paper_files.items():
        if relative in selected:
            if selected[relative]['sha256'] != expected:
                raise ValueError('Source and paper asset identities differ: ' + relative)
        else:
            add(relative, 'paper_rag', expected)
    seed_path = '.local/deployment-rag/paper-seed.json'
    destination = stage / seed_path
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(paper_seed, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    selected[seed_path] = {'path': seed_path, 'bytes': destination.stat().st_size,
                           'sha256': sha256_file(destination), 'group': 'paper_rag'}
    toolchains = {'tamarin-prover-1.12.0-linux64-ubuntu.tar.gz': '201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6',
                  'Maude-3.2.1-linux.zip': '515fe65bc4b9c4fdb86b8323409deeb90f3114c2bd53d641f30205eb3eece6c1',
                  'lean-4.33.0-linux.tar.zst': '4b3fb03c29a1e0a253fb1d11f9bae3725f19a0dc6fc09b3ea16d2c9df3349e2c'}
    for name, digest in toolchains.items():
        destination = stage / '.local/deployment-toolchains' / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.hardlink_to(ROOT / '.cache/toolchains' / name)
        selected[destination.relative_to(stage).as_posix()] = {
            'path': destination.relative_to(stage).as_posix(), 'bytes': destination.stat().st_size,
            'sha256': digest, 'group': 'proof_toolchain'}
    manifest = {'schema_version': 'sylph-tr.linux-deployment-bundle/1',
                'target': 'Ubuntu 24.04 x86_64, NVIDIA CUDA/BF16, single RTX 4090 inference',
                'source_tree_sha256': export_result['source_tree_sha256'],
                'files': sorted(selected.values(), key=lambda row: row['path']),
                'original_credentials_copied': False, 'gpu_inference_verified_on_target': False,
                'proof_or_acceptance_authority': False}
    (stage / 'BUNDLE-MANIFEST.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps({'stage': str(stage), 'files': len(selected), 'uncompressed_bytes': sum(row['bytes'] for row in selected.values())}), flush=True)


class HashWriter:
    def __init__(self, stream):
        self.stream, self.digest = stream, hashlib.sha256()

    def write(self, data):
        self.digest.update(data)
        return self.stream.write(data)

    def flush(self):
        self.stream.flush()


class HashReader:
    def __init__(self, stream):
        self.stream, self.digest = stream, hashlib.sha256()

    def read(self, count=-1):
        block = self.stream.read(count)
        self.digest.update(block)
        return block


class ParallelGzipWriter:
    """Independent standard gzip members preserve one continuous tar stream."""
    def __init__(self, stream, block_size=16 * 1024 * 1024):
        self.stream, self.block_size = stream, block_size
        self.buffer, self.pending = bytearray(), deque()
        self.pool = ThreadPoolExecutor(max_workers=4)

    def drain(self):
        self.stream.write(self.pending.popleft().result())

    def write(self, data):
        self.buffer.extend(data)
        while len(self.buffer) >= self.block_size:
            block = bytes(self.buffer[:self.block_size])
            del self.buffer[:self.block_size]
            self.pending.append(self.pool.submit(gzip.compress, block, compresslevel=1, mtime=0))
            if len(self.pending) >= 8:
                self.drain()
        return len(data)

    def close(self):
        try:
            if self.buffer:
                self.pending.append(self.pool.submit(gzip.compress, bytes(self.buffer), compresslevel=1, mtime=0))
                self.buffer.clear()
            while self.pending:
                self.drain()
            self.stream.flush()
        finally:
            self.pool.shutdown(wait=True, cancel_futures=True)


def archive_bundle(stage, output):
    manifest = json.loads((stage / 'BUNDLE-MANIFEST.json').read_text(encoding='utf-8'))
    rows = manifest['files'] + [{'path': 'BUNDLE-MANIFEST.json', 'bytes': (stage / 'BUNDLE-MANIFEST.json').stat().st_size,
                                'sha256': sha256_file(stage / 'BUNDLE-MANIFEST.json')}]
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('xb') as stream:
        writer = HashWriter(stream)
        compressed = ParallelGzipWriter(writer)
        try:
            with tarfile.open(fileobj=compressed, mode='w|', bufsize=1024 * 1024,
                              copybufsize=1024 * 1024) as archive:
                for row in rows:
                    path = stage / row['path']
                    if path.is_symlink() or not path.resolve().is_relative_to(stage.resolve()):
                        raise ValueError('Unsafe staged asset')
                    info = tarfile.TarInfo(stage.name + '/' + row['path'])
                    info.size = row['bytes']
                    info.mode = 0o755 if path.suffix == '.sh' else 0o644
                    info.mtime = 0
                    if row['bytes'] > 100_000_000:
                        print('Packing and verifying: ' + row['path'], flush=True)
                    with path.open('rb') as source:
                        reader = HashReader(source)
                        archive.addfile(info, reader)
                    if reader.digest.hexdigest() != row['sha256']:
                        raise ValueError('Asset changed or hash mismatch while archiving: ' + row['path'])
        finally:
            compressed.close()
        digest = writer.digest.hexdigest()
    output.chmod(0o600)
    output.with_name(output.name + '.sha256').write_text(digest + '  ' + output.name + '\n', encoding='ascii', newline='\n')
    report = {'archive': str(output), 'sha256': digest, 'bytes': output.stat().st_size,
              'files_verified_while_archiving': len(rows), 'target_gpu_inference_verified': False}
    output.with_name(output.name + '.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--archive-only', action='store_true')
    args = parser.parse_args()
    if not args.archive_only:
        stage_bundle(args.stage.resolve())
    if args.output:
        archive_bundle(args.stage.resolve(), args.output.resolve())


if __name__ == '__main__':
    main()
