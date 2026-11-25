"""Single-owner atomic experiment checkpoints, bound to a separate host key.

The local account/key and executable are trusted. This is integrity/authentication
of host records, not a mathematical proof or protection from the OS administrator.
"""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import hashlib
import hmac
import json
import os
import tempfile
import uuid

from sylph_tr.hashing import canonical_sha256
from .experiment_contract import read_json


def write_json(path, value):
    path = Path(path)
    if path.is_symlink():
        raise ValueError('experiment.symlink_output')
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.writing-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
            json.dump(value, f, ensure_ascii=False, indent=2, allow_nan=False)
            f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


@contextmanager
def exclusive_run(output):
    path = Path(output)/'.run.lock'
    if path.is_symlink():
        raise ValueError('experiment.symlink_lock')
    with path.open('a+b') as handle:
        if handle.tell() == 0:
            handle.write(b'\0'); handle.flush()
        handle.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise ValueError('experiment.run_busy') from exc
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


class ExperimentStore:
    def __init__(self, root, output, *, create=False):
        self.output = Path(output).resolve()
        if create:
            identity = uuid.uuid4().hex
            write_json(self.output/'owner.json', {'run_id': identity})
        else:
            identity = read_json(self.output/'owner.json').get('run_id')
        if not isinstance(identity, str) or len(identity) != 32 or any(c not in '0123456789abcdef' for c in identity):
            raise ValueError('experiment.invalid_owner')
        self.identity = identity
        key_dir = Path(root)/'.local/experiment-state'
        key_dir.mkdir(parents=True, exist_ok=True)
        key_path = key_dir/(identity+'.key')
        self.private_checkpoint = key_dir/(identity+'.checkpoint.json')
        self.private_owner = key_dir/(identity+'.owner.json')
        if key_path.is_symlink():
            raise ValueError('experiment.symlink_key')
        if create:
            fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(os.urandom(32))
            write_json(self.private_owner, {'run_id': identity, 'output': str(self.output)})
        if read_json(self.private_owner) != {'run_id': identity, 'output': str(self.output)}:
            raise ValueError('experiment.output_owner_mismatch')
        self.key = key_path.read_bytes()
        if len(self.key) != 32:
            raise ValueError('experiment.invalid_host_key')

    def save(self, relative, body):
        payload = {'run_id': self.identity, 'relative_path': relative, 'body': body}
        tag = hmac.new(self.key, canonical_sha256(payload).encode(), hashlib.sha256).hexdigest()
        sealed = {**payload, 'host_tag': tag}
        if relative == 'checkpoint.json':
            # Private high-water copy prevents replay of an older valid signed
            # checkpoint from replenishing budgets. Private-first is fail closed
            # if a crash occurs between the two atomic replacements.
            write_json(self.private_checkpoint, sealed)
        write_json(self.output/relative, sealed)

    def load(self, relative):
        data = read_json(self.output/relative)
        if relative == 'checkpoint.json' and data != read_json(self.private_checkpoint):
            raise ValueError('experiment.stale_checkpoint_requires_reconciliation')
        tag = data.pop('host_tag', None)
        expected = hmac.new(self.key, canonical_sha256(data).encode(), hashlib.sha256).hexdigest()
        if (not isinstance(tag, str) or not hmac.compare_digest(tag, expected)
                or data.get('run_id') != self.identity or data.get('relative_path') != relative):
            raise ValueError('experiment.unauthenticated_record')
        return data['body']

    def restore_checkpoint_copy(self):
        """Recover interrupted publication only; never erase an inflight call."""
        data = read_json(self.private_checkpoint)
        expected = hmac.new(self.key, canonical_sha256({k:v for k,v in data.items() if k != 'host_tag'}).encode(), hashlib.sha256).hexdigest()
        if not isinstance(data.get('host_tag'), str) or not hmac.compare_digest(data['host_tag'], expected):
            raise ValueError('experiment.invalid_private_checkpoint')
        write_json(self.output/'checkpoint.json', data)

    def claim_authorization(self, authorization):
        """One approved allowance belongs to exactly one host run, across resume."""
        digest = canonical_sha256(authorization)
        path = self.private_owner.parent/('authorization-'+digest+'.json')
        expected = {'authorization_sha256': digest, 'run_id': self.identity, 'output': str(self.output)}
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            if read_json(path) != expected:
                raise ValueError('experiment.authorization_already_consumed')
        else:
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                json.dump(expected, stream); stream.flush(); os.fsync(stream.fileno())
