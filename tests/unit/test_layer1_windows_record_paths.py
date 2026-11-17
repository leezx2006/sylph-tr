"""Long Windows record names retain authentication and exclusive publication."""
import json
import os
from pathlib import Path

import pytest

from sylph_tr.acceptance.host_contracts import HostContractStore


@pytest.mark.skipif(os.name != 'nt', reason='Exercises the Windows MAX_PATH failure observed in the live pilot.')
def test_long_clarification_record_is_readable_authenticated_and_immutable(tmp_path):
    root = tmp_path / 'record-path-fixture'
    while len(str(root.resolve())) < 180:
        root = root / ('nested-' + 'p' * 30)
    assert root.resolve().is_relative_to(tmp_path.resolve())
    store = HostContractStore(root, {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}})
    identity = 'b' * 24
    stage = 'repair-op-' + 'a' * 24 + '-generation-request'
    record = {'purpose': 'local test of durable generation request', 'candidate': 'unchanged'}
    path = store.root / 'clarifications' / identity / (stage + '.json')
    assert len(str(path)) > 260
    store.save_clarification(identity, stage, record)
    assert store.load_clarification(identity, stage) == record
    with pytest.raises(FileExistsError):
        store.save_clarification(identity, stage, {'candidate': 'replacement'})
    native = Path('\\\\?\\' + str(path.absolute()))
    envelope = json.loads(native.read_text(encoding='utf-8'))
    assert envelope['clarification_id'] == identity and envelope['stage'] == stage
    envelope['record']['candidate'] = 'tampered'
    native.write_text(json.dumps(envelope), encoding='utf-8')
    with pytest.raises(ValueError, match='authentication'):
        store.load_clarification(identity, stage)
