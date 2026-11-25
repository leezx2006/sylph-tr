"""Actual compiler bundles reconstruct; forged evidence never grants acceptance.

Lifecycle doubles below exercise only rejection paths. They are not real Lean
results and must never produce kernel_checked or final acceptance.
"""
from copy import deepcopy
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.source_stateful_v6 import export
from sylph_tr.verification.source_proof_bundle import (
    NAMES, audit_output, check_bundle, reconstruct_bundle)


@pytest.fixture
def bundle(tmp_path):
    environment, plan, projection = fixture()
    directory = tmp_path / 'candidate'
    exported = export(directory, environment, plan, projection)
    return directory, environment, plan, projection, exported


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')


def assert_no_authority(report):
    assert report['accepted'] is False
    assert report['kernel_checked'] is False
    assert report['proof_authority'] == 'none'
    assert report['discharged_blockers'] == []
    assert report['official_tamarin_refinement_proved'] is False
    assert report['protocol_security_proved'] is False
    assert report['saved_report_is_reusable_authority'] is False
    assert report['model_calls'] == report['tamarin_calls'] == 0


def test_actual_compiler_bundle_reconstructs_without_lean_or_authority(bundle):
    directory, environment, plan, projection, exported = bundle
    checked = reconstruct_bundle(directory, environment, plan, projection)
    assert checked['witness'] == exported['witness']
    assert checked['source'].encode() == (directory / NAMES[2]).read_bytes()
    assert checked['binding']['model_sha256'] == text_sha256(projection['compiled_protocol']['model_spthy'])
    assert checked['witness']['discharged_blockers'] == []
    assert checked['witness']['proof_authority'] == 'none'


def test_bundle_identity_binds_actual_development_execution_adapter(bundle):
    directory, environment, plan, projection, _ = bundle
    checked = reconstruct_bundle(directory, environment, plan, projection)
    adapter = 'src/sylph_tr/verification/lean_development.py'
    assert adapter in checked['binding']['checker_files']
    assert checked['binding']['checker_files'][adapter] == __import__('hashlib').sha256(
        (Path(__file__).resolve().parents[2] / adapter).read_bytes()).hexdigest()


def test_changed_development_adapter_invalidates_existing_bundle(bundle, monkeypatch):
    directory, environment, plan, projection, _ = bundle
    adapter = (Path(__file__).resolve().parents[2] /
               'src/sylph_tr/verification/lean_development.py').resolve()
    read_bytes = Path.read_bytes
    original = read_bytes(adapter)

    def changed_bytes(path):
        if path.resolve() == adapter:
            return original + b'\n# test-only changed execution adapter identity\n'
        return read_bytes(path)

    # Do not edit the shared checkout or run a real tool. Reconstructing must
    # observe the changed bytes and refuse the previously exported request.
    monkeypatch.setattr(Path, 'read_bytes', changed_bytes)
    with pytest.raises(ValueError) as error:
        reconstruct_bundle(directory, environment, plan, projection)
    assert error.value.code == 'v6.bundle_request'


@pytest.mark.real_lean
def test_actual_candidate_closed_instance_is_kernel_checked_but_not_accepted(bundle, tmp_path):
    directory, environment, plan, projection, _ = bundle
    report = check_bundle(directory, environment, plan, projection, output=tmp_path/'real-check', timeout=120)
    assert report['kernel_checked'] is True, report
    assert report['status'] == 'kernel_checked_scoped_instance'
    assert 'actualVerificationOrigin0' in report['axiom_audit']['declarations']
    assert 'actualOperationalExecutability' in report['axiom_audit']['declarations']
    assert report['accepted'] is False and report['discharged_blockers'] == []
    assert report['protocol_security_proved'] is False
    assert report['official_tamarin_refinement_proved'] is False
    assert report['saved_report_is_reusable_authority'] is False


@pytest.mark.parametrize('location', ['inputs', 'request'])
def test_json_boolean_cannot_be_replaced_by_equal_python_integer(bundle, location):
    directory, environment, plan, projection, _ = bundle
    path = directory / (NAMES[0] if location == 'inputs' else NAMES[1])
    value = read(path)
    if location == 'inputs':
        field = value['environment']['values'][0]
        field['public'] = int(field['public'])
    else:
        field = value['witness']['programs'][0]
        field['completion'] = int(field['completion'])
    write(path, value)
    with pytest.raises(ValueError):
        reconstruct_bundle(directory, environment, plan, projection)


@pytest.mark.parametrize('mutation', ['rehashed_witness', 'rehashed_source', 'authority', 'unknown_field',
                                     'duplicate_json_key', 'changed_model', 'changed_candidate'])
def test_rehashed_or_cross_candidate_evidence_is_rejected(bundle, mutation):
    directory, environment, plan, projection, _ = bundle
    request_path = directory / NAMES[1]
    request = read(request_path)
    if mutation == 'rehashed_witness':
        request['witness']['programs'][0]['operations'] = []
        request['witness_sha256'] = canonical_sha256(request['witness'])
    elif mutation == 'rehashed_source':
        source = (directory / NAMES[2]).read_text(encoding='utf-8') + '\ntheorem unrelated : True := trivial\n'
        (directory / NAMES[2]).write_text(source, encoding='utf-8')
        request['lean_source_sha256'] = text_sha256(source)
    elif mutation == 'authority':
        request.update(proof_status='passed', proof_authority='kernel', discharged_blockers=['all'])
    elif mutation == 'unknown_field':
        request['unchecked_precondition'] = True
    elif mutation == 'duplicate_json_key':
        request_path.write_text('{"proof_authority":"forged",' + json.dumps(request)[1:], encoding='utf-8')
    elif mutation == 'changed_model':
        (directory / NAMES[3]).write_text('theory Forged begin end', encoding='utf-8')
    else:
        plan = deepcopy(plan)
        plan['steps'][0]['role'] = 'Alice'
    if mutation != 'duplicate_json_key':
        write(request_path, request)
    with pytest.raises(ValueError):
        reconstruct_bundle(directory, environment, plan, projection)


def test_old_checker_identity_cannot_revalidate_after_rehash(bundle):
    directory, environment, plan, projection, _ = bundle
    path = directory / NAMES[1]
    request = read(path)
    name = next(iter(request['witness']['binding']['checker_files']))
    request['witness']['binding']['checker_files'][name] = '0' * 64
    request['witness_sha256'] = canonical_sha256(request['witness'])
    write(path, request)
    with pytest.raises(ValueError):
        reconstruct_bundle(directory, environment, plan, projection)


def test_duplicate_request_rejection_is_saved_and_never_discovers_lean(bundle, tmp_path, monkeypatch):
    directory, environment, plan, projection, _ = bundle
    path = directory / NAMES[1]
    path.write_text('{"x":1,"x":2}', encoding='utf-8')
    from sylph_tr.verification import lean_development
    def forbidden(*args, **kwargs):
        raise AssertionError('malformed bundle must not discover Lean')
    monkeypatch.setattr(lean_development, 'LeanDevelopmentTool', forbidden)
    report = check_bundle(directory, environment, plan, projection, output=tmp_path/'result')
    assert report['status'] == 'invalid_or_stale_bundle'
    assert report['code'] == 'proof_input.json_duplicate_key'
    assert_no_authority(report)
    assert read(tmp_path/'result/report.json') == report


def test_test_double_cannot_dispatch_or_grant_proof_qualification(bundle, tmp_path):
    directory, environment, plan, projection, _ = bundle
    class ForbiddenDouble:
        def run(self, *args, **kwargs):
            raise AssertionError('a supplied test double must not dispatch')
    report = check_bundle(directory, environment, plan, projection, output=tmp_path/'result', tool=ForbiddenDouble())
    assert report['status'] == 'test_double_rejected'
    assert_no_authority(report)


def test_cancellation_precedes_tool_discovery(bundle, tmp_path, monkeypatch):
    directory, environment, plan, projection, _ = bundle
    from sylph_tr.verification import lean_development
    def forbidden(*args, **kwargs):
        raise AssertionError('cancelled bundle must not discover Lean')
    monkeypatch.setattr(lean_development, 'LeanDevelopmentTool', forbidden)
    report = check_bundle(directory, environment, plan, projection, output=tmp_path/'result', cancelled=lambda:True)
    assert report['status'] == 'cancelled'
    assert_no_authority(report)


@pytest.mark.parametrize('timeout', [True, False, 0, -1, 301, float('nan'), float('inf'), '120'])
def test_invalid_timeout_never_creates_execution_output(bundle, tmp_path, timeout):
    directory, environment, plan, projection, _ = bundle
    output = tmp_path/'result'
    with pytest.raises(ValueError, match='proof timeout'):
        check_bundle(directory, environment, plan, projection, output=output, timeout=timeout)
    assert not output.exists()


def test_existing_report_directory_is_never_overwritten(bundle, tmp_path):
    directory, environment, plan, projection, _ = bundle
    output = tmp_path/'result'
    output.mkdir()
    sentinel = output/'report.json'
    sentinel.write_text('historic result', encoding='utf-8')
    with pytest.raises(FileExistsError):
        check_bundle(directory, environment, plan, projection, output=output)
    assert sentinel.read_text(encoding='utf-8') == 'historic result'


def test_axiom_audit_requires_exact_complete_order_and_known_dependencies():
    source = '#print axioms first\n#print axioms second\n'
    valid = "'first' depends on axioms: [propext, Quot.sound]\n'second' does not depend on any axioms\n"
    audit = audit_output(source, valid)
    assert audit['declarations'] == ['first', 'second']
    for stdout in (valid.splitlines()[0], '\n'.join(reversed(valid.splitlines())),
                   valid + "'extra' does not depend on any axioms\n",
                   valid.replace('propext', 'sorryAx'), valid.replace('Quot.sound', 'unexplainedAxiom')):
        with pytest.raises(ValueError):
            audit_output(source, stdout)


def lifecycle_tool(monkeypatch, action):
    """Replace discovery only for failure-path tests; no positive proof claim."""
    from sylph_tr.verification import lean_development
    class FailurePathTool:
        def __init__(self):
            self.client = SimpleNamespace(checker_identity=lambda:{'identity':'test-only'})
            self.version_execution = {'test_only':True}
        def run(self, arguments, **kwargs):
            return action(Path(arguments[0]))
    monkeypatch.setattr(lean_development, 'LeanDevelopmentTool', FailurePathTool)


@pytest.mark.parametrize('kind', ['timeout', 'tool_failure', 'compile_failure', 'abnormal_exit',
                                'candidate_change', 'executed_source_change', 'late_cancel'])
def test_lifecycle_failures_are_never_success(bundle, tmp_path, monkeypatch, kind):
    directory, environment, plan, projection, _ = bundle
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    cancelled = [False]
    def action(source):
        if kind in {'timeout', 'tool_failure'}:
            raise LeanKernelError('test-only lifecycle exception', status=kind)
        original = source.read_text(encoding='utf-8')
        if kind == 'candidate_change':
            (directory/NAMES[3]).write_text('changed during checking', encoding='utf-8')
        if kind == 'executed_source_change':
            source.write_text('changed executed file', encoding='utf-8')
        if kind == 'late_cancel': cancelled[0] = True
        # Synthetic stdout deliberately cannot be a production proof result.
        stdout = ''.join(f"'{name}' does not depend on any axioms\n" for name in
                         re.findall(r'^#print axioms\s+(\w+)\s*$', original, re.MULTILINE))
        return SimpleNamespace(returncode=1 if kind == 'compile_failure' else 0,
            stdout=stdout, stderr='test-only lifecycle diagnostic',
            execution={'status':'timeout' if kind == 'abnormal_exit' else 'exited', 'test_only':True})
    lifecycle_tool(monkeypatch, action)
    report = check_bundle(directory, environment, plan, projection, output=tmp_path/'result',
                          cancelled=lambda:cancelled[0])
    assert_no_authority(report)
    if kind in {'timeout', 'tool_failure', 'compile_failure', 'late_cancel'}:
        assert report['status'] == {'compile_failure':'compilation_failed', 'late_cancel':'cancelled'}.get(kind, kind)
    else:
        assert report['status'] == 'invalid_or_stale_bundle'
    assert read(tmp_path/'result/report.json') == report
    if kind == 'executed_source_change':
        assert (tmp_path/'result/lean.stderr.log').read_text(encoding='utf-8') == 'test-only lifecycle diagnostic'
