"""Exercise explicit field migration using the actual command and source loader."""
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from unit._knowledge_hierarchy_fixture import CATALOG, LEDGER, development_inputs, write
from unit.test_knowledge_hierarchy_cli import command


def arguments(tmp_path):
    _snapshot, value = development_inputs()
    path = tmp_path / 'before.json'
    write(path, value)
    target = tmp_path / 'after.json'
    args = ['--hierarchy', path, '--expected-hierarchy-sha256', canonical_sha256(value),
        '--target-layer1-structure-version', 'sylph-tr.layer1-structure/1.4',
        '--catalog', CATALOG, '--source-ledger', LEDGER, '--output', target]
    return value, path, target, args


def test_cli_migrates_to_new_file_and_rejects_second_write(tmp_path):
    original, path, target, args = arguments(tmp_path)
    before = path.read_bytes()
    result = command('migrate_knowledge_hierarchy.py', *args)
    assert result.returncode == 0, result.stderr
    migrated = json.loads(target.read_text(encoding='utf-8'))
    assert migrated['schema_version'] == 'sylph-tr.knowledge-hierarchy/1.1'
    assert migrated['layer1_structure_version'] == 'sylph-tr.layer1-structure/1.4'
    assert migrated['entries'] == original['entries']
    assert migrated['catalog_sha256'] == original['catalog_sha256']
    assert migrated['classification_status'] == 'pending_independent_review'
    validate = command('validate_knowledge_hierarchy.py', '--namespace', 'development',
        '--hierarchy', target, '--expected-hierarchy-sha256', canonical_sha256(migrated),
        '--catalog', CATALOG, '--source-ledger', LEDGER)
    assert validate.returncode == 0, validate.stderr
    saved = target.read_bytes()
    repeated = command('migrate_knowledge_hierarchy.py', *args)
    assert repeated.returncode == 2
    assert target.read_bytes() == saved and path.read_bytes() == before


@pytest.mark.parametrize('case', ['pin', 'unknown_target', 'revoked', 'forbidden_source', 'missing_pin'])
def test_cli_rejects_untrusted_migration_before_writing(tmp_path, case):
    value, path, target, args = arguments(tmp_path)
    before = path.read_bytes()
    if case == 'pin':
        args[3] = '0' * 64
    elif case == 'unknown_target':
        args[5] = 'sylph-tr.layer1-structure/99.0'
    elif case == 'revoked':
        args += ['--revoked-hierarchy-sha256', canonical_sha256(value)]
    elif case == 'forbidden_source':
        args += ['--forbidden-source-id', 'rfc7515']
    else:
        del args[2:4]
    result = command('migrate_knowledge_hierarchy.py', *args)
    assert result.returncode == 2
    assert not target.exists() and path.read_bytes() == before
