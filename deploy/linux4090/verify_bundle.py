"""Verify bundle bytes with only the Python standard library."""
import hashlib
import json
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]


def verify(root=ROOT):
    manifest = json.loads((root / 'BUNDLE-MANIFEST.json').read_text(encoding='utf-8'))
    seen = set()
    for index, row in enumerate(manifest['files'], 1):
        relative = row['path']
        parts = PurePosixPath(relative)
        if parts.is_absolute() or '..' in parts.parts or '\\' in relative or ':' in relative or relative in seen:
            raise ValueError('Unsafe or duplicate manifest path')
        seen.add(relative)
        path = root / relative
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError('Linked or escaping bundle path: ' + relative)
        if path.stat().st_size != row['bytes']:
            raise ValueError('Bundle size mismatch: ' + relative)
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        if digest != row['sha256']:
            raise ValueError('Bundle hash mismatch: ' + relative)
        if row['bytes'] > 100_000_000:
            print('Verified: ' + relative, flush=True)
    result = {'verified': True, 'files': len(seen), 'inference_verified': False}
    print(json.dumps(result), flush=True)
    return result


if __name__ == '__main__':
    verify()
