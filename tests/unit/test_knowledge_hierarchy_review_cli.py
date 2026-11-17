"""Real review commands must pin inputs, preserve outputs and feed existing loaders.

Completed decisions and formal content in these tests are synthetic fixtures.
"""
from copy import deepcopy
import hashlib
import json
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from unit._knowledge_hierarchy_fixture import CATALOG, LEDGER, ROOT, development_inputs, write
from unit.test_knowledge_hierarchy_review import api, completed_inputs


def command(script, *arguments):
    path = ROOT / 'tools/rag' / script
    assert path.is_file(), f'hierarchy review command is missing: {script}'
    return subprocess.run([sys.executable, str(path), *map(str, arguments)], cwd=ROOT,
                          capture_output=True, text=True, encoding='utf-8')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def preparation(tmp_path):
    development, hierarchy = development_inputs()
    path = tmp_path / 'hierarchy.json'
    write(path, hierarchy)
    return ['--catalog', CATALOG, '--expected-catalog-sha256', canonical_sha256(development.catalog),
        '--source-ledger', LEDGER, '--expected-source-ledger-sha256', development.source_ledger_sha256,
        '--hierarchy', path, '--expected-hierarchy-sha256', canonical_sha256(hierarchy),
        '--output-dir', tmp_path / 'packet-output']


def assembly_arguments(tmp_path):
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    values = {'hierarchy.json': hierarchy, 'packet.json': material, 'decisions.json': decisions,
        'revocations.json': {'schema_version': 'sylph-tr.rag-revocations/1.0', 'revoked_release_sha256': []}}
    for name, value in values.items(): write(tmp_path / name, value)
    args = ['--catalog', CATALOG, '--expected-catalog-sha256', canonical_sha256(development.catalog),
        '--hierarchy', tmp_path / 'hierarchy.json', '--expected-hierarchy-sha256', canonical_sha256(hierarchy),
        '--source-ledger', LEDGER, '--expected-source-ledger-sha256', development.source_ledger_sha256,
        '--release', tmp_path / 'synthetic-release.json', '--expected-release-sha256', reviewed.release.release_sha256,
        '--revocations', tmp_path / 'revocations.json', '--expected-revocations-sha256', sha(tmp_path / 'revocations.json'),
        '--packet', tmp_path / 'packet.json', '--expected-packet-sha256', sha(tmp_path / 'packet.json'),
        '--decisions', tmp_path / 'decisions.json', '--expected-decisions-sha256', sha(tmp_path / 'decisions.json'),
        '--output-dir', tmp_path / 'assembled-output']
    return args, values, reviewed


@pytest.mark.parametrize('script', ['prepare_knowledge_hierarchy_review.py', 'assemble_reviewed_knowledge_hierarchy.py'])
def test_review_help_is_a_real_command(script):
    result = command(script, '--help')
    assert result.returncode == 0 and '--source-ledger' in result.stdout


def test_actual_pending_export_contains_complete_pinned_material_and_cannot_overwrite_it(tmp_path):
    args = preparation(tmp_path)
    result = command('prepare_knowledge_hierarchy_review.py', *args)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    output = tmp_path / 'packet-output'
    packet = json.loads((output / 'review-packet.json').read_text(encoding='utf-8'))
    blank = json.loads((output / 'review-decisions-blank.json').read_text(encoding='utf-8'))
    manifest = json.loads((output / 'manifest.json').read_text(encoding='utf-8'))
    assert report['counts']['cards'] == 53
    assert packet['counts']['relations'] == 20 and len(blank['entries']) == 53
    assert packet['status'] == 'pending_independent_review'
    assert report['human_identity_authenticated'] is False and report['runtime_activated'] is False
    assert len(list((output / 'entries').glob('*.md'))) == 53
    for relative, digest in manifest['files_sha256'].items():
        assert sha(output / relative) == digest
    before = {path.relative_to(output): sha(path) for path in output.rglob('*') if path.is_file()}
    repeated = command('prepare_knowledge_hierarchy_review.py', *args)
    assert repeated.returncode == 2 and 'rejected' in repeated.stderr
    assert {path.relative_to(output): sha(path) for path in output.rglob('*') if path.is_file()} == before


@pytest.mark.parametrize('mutation', ['catalog_pin', 'hierarchy_pin', 'ledger_pin', 'formal', 'forbidden', 'revoked', 'duplicate_json'])
def test_review_export_rejects_invalid_current_inputs_without_publishing(tmp_path, mutation):
    args = preparation(tmp_path)
    if mutation in {'catalog_pin', 'hierarchy_pin', 'ledger_pin'}:
        flag = {'catalog_pin': '--expected-catalog-sha256', 'hierarchy_pin': '--expected-hierarchy-sha256',
                'ledger_pin': '--expected-source-ledger-sha256'}[mutation]
        args[args.index(flag) + 1] = '0' * 64
    elif mutation == 'formal':
        path = tmp_path / 'hierarchy.json'
        hierarchy = json.loads(path.read_text(encoding='utf-8'))
        hierarchy['namespace'] = 'formal'
        write(path, hierarchy)
        args[args.index('--expected-hierarchy-sha256') + 1] = canonical_sha256(hierarchy)
    elif mutation == 'forbidden': args += ['--forbidden-source-id', 'rfc7515']
    elif mutation == 'revoked': args += ['--revoked-hierarchy-sha256', args[args.index('--expected-hierarchy-sha256') + 1]]
    else:
        path = tmp_path / 'hierarchy.json'
        text = path.read_text(encoding='utf-8')
        path.write_text('{"namespace":"development",' + text[1:], encoding='utf-8')
    result = command('prepare_knowledge_hierarchy_review.py', *args)
    assert result.returncode == 2 and 'rejected' in result.stderr
    assert not (tmp_path / 'packet-output').exists()


def test_synthetic_assembly_cli_output_is_admitted_by_the_existing_hierarchy_cli(tmp_path):
    args, _values, reviewed = assembly_arguments(tmp_path)
    result = command('assemble_reviewed_knowledge_hierarchy.py', *args)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report['runtime_activated'] is False and report['human_identity_authenticated'] is False
    output = tmp_path / 'assembled-output'
    hierarchy = json.loads((output / 'reviewed-hierarchy.json').read_text(encoding='utf-8'))
    assert hierarchy['namespace'] == 'formal' and len(hierarchy['entries']) == 2
    checked = command('validate_knowledge_hierarchy.py', '--namespace', 'formal',
        '--hierarchy', output / 'reviewed-hierarchy.json', '--expected-hierarchy-sha256', canonical_sha256(hierarchy),
        '--release', tmp_path / 'synthetic-release.json', '--expected-release-sha256', reviewed.release.release_sha256,
        '--source-ledger', LEDGER, '--expected-source-ledger-sha256', reviewed.source_ledger_sha256,
        '--revocations', tmp_path / 'revocations.json')
    assert checked.returncode == 0, checked.stderr
    assert json.loads(checked.stdout)['formal_admission'] is True
    before = {path.relative_to(output): sha(path) for path in output.rglob('*') if path.is_file()}
    repeated = command('assemble_reviewed_knowledge_hierarchy.py', *args)
    assert repeated.returncode == 2 and 'rejected' in repeated.stderr
    assert {path.relative_to(output): sha(path) for path in output.rglob('*') if path.is_file()} == before


@pytest.mark.parametrize('mutation', ['packet_pin', 'decision_pin', 'revocation_pin', 'revoked_release',
                                    'missing_decision', 'blank_decisions', 'pending_content', 'self_review'])
def test_review_assembly_rejects_incomplete_or_revoked_review_without_publication(tmp_path, mutation):
    args, values, reviewed = assembly_arguments(tmp_path)
    if mutation in {'packet_pin', 'decision_pin', 'revocation_pin'}:
        flag = {'packet_pin': '--expected-packet-sha256', 'decision_pin': '--expected-decisions-sha256',
                'revocation_pin': '--expected-revocations-sha256'}[mutation]
        args[args.index(flag) + 1] = '0' * 64
    elif mutation == 'revoked_release':
        values['revocations.json']['revoked_release_sha256'] = [reviewed.release.release_sha256]
        write(tmp_path / 'revocations.json', values['revocations.json'])
        args[args.index('--expected-revocations-sha256') + 1] = sha(tmp_path / 'revocations.json')
    elif mutation == 'pending_content':
        args[args.index('--release') + 1] = CATALOG
    else:
        decision = values['decisions.json']
        if mutation == 'missing_decision': decision['entries'].pop()
        elif mutation == 'blank_decisions': decision = api().hierarchy_review_decisions_template(values['packet.json'])
        else: decision['entries'][0]['reviewer_id'] = values['hierarchy.json']['author_id']
        write(tmp_path / 'decisions.json', decision)
        args[args.index('--expected-decisions-sha256') + 1] = sha(tmp_path / 'decisions.json')
    result = command('assemble_reviewed_knowledge_hierarchy.py', *args)
    assert result.returncode == 2 and 'rejected' in result.stderr
    assert not (tmp_path / 'assembled-output').exists()


@pytest.mark.parametrize('name,value', [('catalog', []), ('catalog', None), ('source-ledger', []), ('source-ledger', None)])
def test_non_object_review_input_returns_explicit_failure_instead_of_crashing(tmp_path, name, value):
    args = preparation(tmp_path)
    path = tmp_path / f'non-object-{name}.json'
    write(path, value)
    args[args.index('--' + name) + 1] = path
    args[args.index('--expected-' + name + '-sha256') + 1] = canonical_sha256(value)
    result = command('prepare_knowledge_hierarchy_review.py', *args)
    assert result.returncode == 2, result.stderr
    assert 'rejected' in result.stderr and 'Traceback' not in result.stderr
    assert not (tmp_path / 'packet-output').exists()
