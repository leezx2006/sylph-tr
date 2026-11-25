"""Unambiguous raw JSON reaches actual proof exporters without granting authority."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.proof_input_json import (
    ARTIFACT_NAMES, ProofInputError, load_proof_inputs, strict_json_loads,
    write_input_artifacts)


ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('raw', [
    '{"x":1,"x":2}', '{"x":1,"x":1}', '{"x":{"y":1,"y":2}}',
    '[{"x":1,"x":2}]', '{"x":1,"\\u0078":2}',
])
def test_duplicate_names_are_rejected_before_mapping_construction(raw):
    with pytest.raises(ProofInputError) as error:
        strict_json_loads(raw)
    assert error.value.code == 'proof_input.json_duplicate_key'


@pytest.mark.parametrize('number', ['NaN', 'Infinity', '-Infinity', '1e999', '-1e999'])
def test_nonfinite_numbers_never_enter_a_proof_input(number):
    with pytest.raises(ProofInputError) as error:
        strict_json_loads('{"value":' + number + '}')
    assert error.value.code == 'proof_input.json_number'
    assert error.value.path == '$.value'


@pytest.mark.parametrize('raw', [b'{"x":"\xff"}', '{"x":"\\ud800"}', '{"\\udfff":1}'])
def test_invalid_unicode_is_rejected_without_normalizing_values(raw):
    with pytest.raises(ProofInputError) as error:
        strict_json_loads(raw)
    assert error.value.code == 'proof_input.json_unicode'


def test_whitespace_unicode_order_and_booleans_are_preserved():
    raw = b'\xef\xbb\xbf {\r\n "text":"  \\u00e9 \\ud83d\\udd11  ", "list":[false,1,true,0,"e\\u0301"] } \n'
    result = strict_json_loads(raw)
    assert result == {'text':'  é 🔑  ', 'list':[False, 1, True, 0, 'e\u0301']}
    assert list(result) == ['text', 'list']
    assert [type(value) for value in result['list']] == [bool, int, bool, int, str]
    assert strict_json_loads('"' + '[' * 100 + '"', max_depth=2) == '[' * 100
    assert strict_json_loads('{"x":"\\\"[{}]"}', max_depth=2) == {'x':'"[{}]'}


@pytest.mark.parametrize('raw,limits,code', [
    ('[[]]', {'max_depth':1}, 'proof_input.json_depth'),
    ('[0,1,2]', {'max_nodes':3}, 'proof_input.json_nodes'),
    ('"é"', {'max_bytes':3}, 'proof_input.json_size'),
    ('{"x":1}', {'max_nodes':2}, 'proof_input.json_nodes'),
    ('{"x":}', {}, 'proof_input.json_syntax'),
    ('{"x":1} true', {}, 'proof_input.json_syntax'),
])
def test_bounded_decoder_has_explicit_failures(raw, limits, code):
    with pytest.raises(ProofInputError) as error:
        strict_json_loads(raw, **limits)
    assert error.value.code == code


@pytest.mark.parametrize('value,code', [
    ([], 'proof_input.envelope_type'),
    ({'environment':{}, 'plan':{}}, 'proof_input.missing_field'),
    ({'environment':{}, 'plan':{}, 'projection':{}, 'uninterpreted':True}, 'proof_input.unknown_field'),
    ({'environment':True, 'plan':{}, 'projection':{}}, 'proof_input.field_type'),
    ({'environment':{}, 'plan':[], 'projection':{}}, 'proof_input.field_type'),
])
def test_closed_envelope_separates_missing_unknown_and_wrong_type(tmp_path, value, code):
    path = tmp_path / 'input.json'
    path.write_text(json.dumps(value), encoding='utf-8')
    with pytest.raises(ProofInputError) as error:
        load_proof_inputs(path)
    assert error.value.code == code


def test_receipt_retains_original_byte_snapshot_and_cannot_be_overwritten(tmp_path):
    raw = b'\xef\xbb\xbf{\r\n "environment":{},"plan":{},"projection":{}\r\n}\r\n'
    path = tmp_path / 'input.json'
    path.write_bytes(raw)
    document = load_proof_inputs(path)
    path.write_text('{"changed":true}', encoding='utf-8')
    out = tmp_path / 'export'
    receipt_path = write_input_artifacts(out, document)
    receipt = json.loads(Path(receipt_path).read_text(encoding='utf-8'))
    assert (out / ARTIFACT_NAMES[0]).read_bytes() == raw
    assert receipt['raw_input_sha256'] == hashlib.sha256(raw).hexdigest()
    assert receipt['decoded_input_sha256'] == canonical_sha256(document.value)
    assert receipt['decoded_fields_sha256'] == {name:canonical_sha256({}) for name in ('environment','plan','projection')}
    assert receipt['proof_authority'] == 'none'
    assert receipt['json_translation_soundness_proved'] is False
    with pytest.raises(ProofInputError, match='preserve existing'):
        write_input_artifacts(out, document)
    document.value['plan']['changed'] = True
    with pytest.raises(ProofInputError, match='changed after reading'):
        write_input_artifacts(tmp_path / 'changed-export', document)
    assert not (tmp_path / 'changed-export').exists()


def run_cli(exporter, source, output):
    return subprocess.run([sys.executable, '-B', '-X', 'utf8',
        str(ROOT / 'tools/evaluation' / exporter), str(source), '--output', str(output)],
        cwd=ROOT, env={**os.environ, 'PYTHONPATH':str(ROOT/'src'), 'PYTHONUTF8':'1'},
        capture_output=True, text=True, encoding='utf-8', timeout=60)


@pytest.mark.parametrize('exporter', ['export_source_stateful_v6.py', 'export_source_atomic.py'])
def test_real_cli_exports_actual_compiler_inputs_and_byte_receipt(tmp_path, exporter):
    environment, plan, projection = fixture()
    value = {'environment':environment, 'plan':plan, 'projection':projection}
    raw = b'\xef\xbb\xbf' + json.dumps(value, ensure_ascii=False, indent=2).replace('\n','\r\n').encode()
    source = tmp_path / 'input.json'
    source.write_bytes(raw)
    output = tmp_path / 'proof'
    result = run_cli(exporter, source, output)
    assert result.returncode == 0, result.stdout + result.stderr
    paths = json.loads(result.stdout)
    request = json.loads(Path(paths['request_path']).read_text(encoding='utf-8'))
    assert paths['proof_status'] == request['proof_status'] == 'not_compiled'
    assert paths['proof_authority'] == request['proof_authority'] == 'none'
    assert request['discharged_blockers'] == []
    assert (output / ARTIFACT_NAMES[0]).read_bytes() == raw
    receipt = json.loads(Path(paths['input_receipt_path']).read_text(encoding='utf-8'))
    assert receipt['decoded_fields_sha256']['projection'] == canonical_sha256(projection)
    # The actual compiler model, rather than an expected renderer model, was exported.
    assert (output / 'actual-model.spthy').read_bytes() == projection['compiled_protocol']['model_spthy'].encode()


@pytest.mark.parametrize('exporter', ['export_source_stateful_v6.py', 'export_source_atomic.py'])
@pytest.mark.parametrize('mutation,code', [
    ('duplicate_root','proof_input.json_duplicate_key'),
    ('duplicate_nested','proof_input.json_duplicate_key'),
    ('unknown_envelope','proof_input.unknown_field'),
    ('unknown_environment','semantic.fields'),
    ('invalid_boolean','requirement.boolean'),
    ('unknown_operation','plan.operation_fields'),
])
def test_real_cli_rejects_ambiguous_and_uninterpreted_input_before_artifacts(tmp_path, exporter, mutation, code):
    environment, plan, projection = fixture()
    value = {'environment':deepcopy(environment), 'plan':deepcopy(plan), 'projection':projection}
    if mutation == 'unknown_environment': value['environment']['undeclared_semantics'] = True
    elif mutation == 'invalid_boolean': value['environment']['values'][0]['public'] = 1
    elif mutation == 'unknown_operation': value['plan']['steps'][0]['operations'][0]['uninterpreted_condition'] = True
    raw = json.dumps(value, ensure_ascii=False)
    if mutation == 'duplicate_root': raw = '{"environment":{},' + raw[1:]
    elif mutation == 'duplicate_nested': raw = raw.replace('"schema_version":', '"schema_version":"discarded","schema_version":', 1)
    elif mutation == 'unknown_envelope': raw = '{"uninterpreted_semantics":true,' + raw[1:]
    source = tmp_path / 'input.json'
    source.write_text(raw, encoding='utf-8')
    output = tmp_path / 'proof'
    result = run_cli(exporter, source, output)
    assert result.returncode != 0
    assert code in result.stderr, result.stderr
    assert not output.exists()
