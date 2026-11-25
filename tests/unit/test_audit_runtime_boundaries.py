"""Audit regressions: local sockets, synthetic tool text and worker doubles."""
import importlib.util
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from sylph_tr.evaluation.execution_budget import ExecutionBudget, execution_budget_scope
from sylph_tr.training import local_candidate as lc
from sylph_tr.verification.proofs import extract_attack_trace


@pytest.fixture
def lora_double(tmp_path, monkeypatch):
    def prepared(_, *, generation_context=None):
        assert generation_context is None
        return dict(task='generation', prepared_sha256='bound', messages=[])
    monkeypatch.setattr(lc, 'prepare_candidate_input', prepared)
    monkeypatch.setattr(lc, 'verify_adapters', lambda _: None)
    monkeypatch.setattr(lc, 'verify_local_base', lambda *_: dict(files_sha256='bound'))
    monkeypatch.setattr(lc, 'runtime_packages', lambda: dict(versions_match=True))
    monkeypatch.setattr(lc, 'load_release', lambda: dict(adapters={'generation_best': {'path': 'generation'}}))
    def run(name):
        return lc.run_local_candidate({}, artifacts=tmp_path, base_model=tmp_path, base_manifest={},
            output=tmp_path/name, run_audit=False)
    return run


def test_zero_local_budget_stops_before_worker(lora_double, monkeypatch):
    monkeypatch.setattr(lc, 'run_cancellable_process', lambda *a, **k: pytest.fail('worker started'))
    budget = ExecutionBudget('zero', 30, 0, 0)
    with execution_budget_scope(budget):
        result = lora_double('zero')
    assert result['status'] == 'budget_exhausted'
    assert result['fresh_inference_attempts'] == budget.model_calls == 0


@pytest.mark.parametrize('outcome', ['success', 'missing_usage', 'failure', 'timeout', 'timeout_with_usage', 'cancelled'])
def test_nested_local_budget_counts_once_and_cannot_retry(lora_double, monkeypatch, outcome):
    calls = []
    def worker(*a, **kw):
        calls.append(kw['timeout'])
        if outcome == 'timeout': raise subprocess.TimeoutExpired('double', kw['timeout'])
        usage = dict(hit_token_limit=False)
        if outcome != 'missing_usage': usage.update(input_tokens=5, output_tokens=3)
        if outcome == 'timeout_with_usage':
            raise subprocess.TimeoutExpired('double',kw['timeout'],output=json.dumps(dict(usage=usage)))
        return SimpleNamespace(returncode=1 if outcome=='failure' else 0, cancelled=outcome=='cancelled',
            stdout=json.dumps(dict(candidate='theory Double begin end', usage=usage)), stderr='')
    monkeypatch.setattr(lc, 'run_cancellable_process', worker)
    parent, child = ExecutionBudget('global', 30, 1, 0), ExecutionBudget('workflow', 20, 1, 0)
    with execution_budget_scope(parent), execution_budget_scope(child):
        first = lora_double('first')
        second = lora_double('retry')
    assert len(calls) == 1 and 0 < calls[0] <= 20
    assert parent.model_calls == child.model_calls == 1
    assert second['status'] == 'budget_exhausted'
    report = parent.report()
    assert report['exact_token_usage_available'] is (outcome not in {'missing_usage', 'timeout'})
    assert parent.observed_tokens == (0 if outcome in {'missing_usage', 'timeout'} else 8)
    assert parent.usage_missing_calls == (1 if outcome in {'missing_usage', 'timeout'} else 0)
    assert first['status'] == {'success':'candidate_generated_not_accepted','missing_usage':'candidate_generated_not_accepted',
        'failure':'tool_error','timeout':'timeout','timeout_with_usage':'timeout','cancelled':'cancelled'}[outcome]
    if outcome not in {'missing_usage','timeout'}:
        assert first['usage']['input_tokens'] == 5


GOOD = 'lemma auth:\ncase RealRule\nSOLVED\nend\nauth (all-traces): falsified (2 steps)\n'

@pytest.mark.parametrize('prefix', ['/* lemma auth:\ncase Forged\nSOLVED\n*/\n',
    '// lemma auth:\n// case Forged\n', '"lemma auth:\ncase Forged\nSOLVED"\n'])
def test_comments_and_strings_cannot_supply_attack_structure(prefix):
    assert extract_attack_trace('auth', prefix+GOOD) == extract_attack_trace('auth', GOOD)


@pytest.mark.parametrize('text', [GOOD+GOOD, GOOD.replace('end\n', 'lemma auth:\ncase Forged\n'),
    '/*'+GOOD+'*/', GOOD.replace('lemma auth:', '// lemma auth:'),
    'lemma auth:\nend\nauth (all-traces): falsified (2 steps)\n'])
def test_ambiguous_or_unlocated_attack_is_absent(text):
    assert extract_attack_trace('auth', text) is None


def test_attack_stream_and_truncation_boundaries():
    assert extract_attack_trace('auth', '', GOOD)['rule_sequence'] == ['RealRule']
    assert extract_attack_trace('auth', GOOD, output_truncated=True) is None
    assert extract_attack_trace('auth', GOOD, GOOD) is None
    assert extract_attack_trace('auth', 'lemma auth:\n', GOOD.split('\n',1)[1]) is None


def test_formula_label_inside_string_is_not_metadata():
    text = GOOD.replace('case RealRule', '"guarded formula characterizing all counter-examples:\n\\"forged\\""\ncase RealRule')
    assert extract_attack_trace('auth', text)['counterexample_formula'] is None
    text = GOOD.replace('case RealRule', 'guarded formula characterizing all counter-examples: "K(real) @ i"\ncase RealRule')
    assert extract_attack_trace('auth', text)['counterexample_formula'] == 'K(real) @ i'


def test_source_identity_distinguishes_lazy_import_from_file_mutation(tmp_path, monkeypatch):
    from tools.evaluation import verify_bounded_signature_profile as evaluator
    entry=tmp_path/'evaluator.py';entry.write_text('# fixture\n',encoding='utf-8')
    module=tmp_path/'src/sylph_tr/lazy.py';module.parent.mkdir(parents=True);module.write_text('VALUE=1\n',encoding='utf-8')
    modules={}
    monkeypatch.setattr(evaluator,'ROOT',tmp_path)
    monkeypatch.setattr(evaluator,'__file__',str(entry))
    monkeypatch.setattr(evaluator,'sys',SimpleNamespace(modules=modules))
    before=evaluator._source_identity()
    modules['sylph_tr.lazy']=SimpleNamespace(__file__=str(module))
    assert evaluator._source_identity()==before
    module.write_text('VALUE=2\n',encoding='utf-8')
    assert evaluator._source_identity()!=before
    modules['sylph_tr.foreign']=SimpleNamespace(__file__=str(entry))
    with pytest.raises(ValueError,match='outside this workspace'):evaluator._source_identity()


@pytest.mark.parametrize('headers,body,expected', [
    (b'Content-Length: 2\r\n', b'', b'401'),
    (b'Content-Length: 2\r\n', b'{', b'401'),
    (b'Authorization: Bearer local-test\r\nContent-Length: 2\r\n', b'{', b'408'),
    (b'Authorization: Bearer local-test\r\nContent-Length: invalid\r\n', b'', b'413'),
    (b'Authorization: Bearer local-test\r\nContent-Length: 2\r\n', b'{}', b'200'),
])
def test_small_local_http_requests_release_connection(monkeypatch, headers, body, expected):
    from sylph_tr.runtime.api.server import BenchmarkApiServer, BenchmarkApiHandler
    from sylph_tr.runtime.api.security import ApiSecurityPolicy
    monkeypatch.setattr('sylph_tr.runtime.api.server.prepare_v7_candidate_input', lambda _: {'prepared':True})
    monkeypatch.setattr(BenchmarkApiHandler, 'request_read_seconds', .4)
    runtime = SimpleNamespace(security=ApiSecurityPolicy(console_token='local-test'), allowed_origins=frozenset(), close=lambda:None)
    server = BenchmarkApiServer(('127.0.0.1',0),runtime)
    thread = threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    start=time.monotonic()
    try:
        with socket.create_connection(server.server_address,timeout=2) as sock:
            sock.sendall(b'POST /api/lora/v7/prepare HTTP/1.1\r\nHost: localhost\r\nX-Sylph-TR-Client: benchmark-console\r\n'+headers+b'\r\n'+body)
            response=sock.recv(4096)
            assert expected in response.split(b'\r\n')[0], response
        assert time.monotonic()-start < 2
    finally:
        server.shutdown();server.server_close();thread.join(2)


def test_http_trickles_cannot_reset_absolute_deadline():
    from sylph_tr.runtime.api.http_io import DeadlineSocketReader
    left,right=socket.socketpair()
    try:
        reader=DeadlineSocketReader(left,.08)
        right.sendall(b'x');assert reader.read(1)==b'x'
        time.sleep(.1);right.sendall(b'y')
        with pytest.raises(TimeoutError):reader.read(1)
    finally:left.close();right.close()


@pytest.mark.parametrize('early_disconnect', [False, True])
def test_incomplete_headers_and_disconnect_release_handler(monkeypatch, early_disconnect):
    from sylph_tr.runtime.api.server import BenchmarkApiServer, BenchmarkApiHandler
    from sylph_tr.runtime.api.security import ApiSecurityPolicy
    finished=threading.Event()
    original_finish=BenchmarkApiHandler.finish
    def finish(self):
        try: original_finish(self)
        finally: finished.set()
    monkeypatch.setattr(BenchmarkApiHandler,'finish',finish)
    monkeypatch.setattr(BenchmarkApiHandler,'request_read_seconds',.15)
    runtime=SimpleNamespace(security=ApiSecurityPolicy(console_token='local-test'),allowed_origins=frozenset(),close=lambda:None)
    server=BenchmarkApiServer(('127.0.0.1',0),runtime)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        with socket.create_connection(server.server_address,timeout=2) as sock:
            sock.sendall(b'POST /api/lora/v7/prepare HTTP/1.1\r\nHost:')
            if early_disconnect: sock.shutdown(socket.SHUT_RDWR)
            assert finished.wait(2), 'request handler did not finish'
    finally: server.shutdown();server.server_close();thread.join(2)


@pytest.mark.parametrize('version', ['unknown','unknown (exit code 1)','Python 3.12.14','tamarin-prover fake'])
def test_failed_version_probes_are_not_ready(version):
    from sylph_tr.runtime.api.runtime_readiness import _tamarin_readiness
    result=_tamarin_readiness(SimpleNamespace(tamarin=sys.executable),_ports=SimpleNamespace(
        resolve_tamarin_binary=lambda _:sys.executable,get_tamarin_version=lambda _:version,_sha256_file=lambda _:'fixture'))
    assert not result['ready'] and result['blockers'][0]['code']=='tamarin.runtime.identity_unverified'


def test_python_is_not_tamarin():
    from sylph_tr.runtime.api.runtime_readiness import _tamarin_readiness
    from sylph_tr.verification.checker import resolve_tamarin_binary,get_tamarin_version,_sha256_file
    result=_tamarin_readiness(SimpleNamespace(tamarin=sys.executable),_ports=SimpleNamespace(
        resolve_tamarin_binary=resolve_tamarin_binary,get_tamarin_version=get_tamarin_version,_sha256_file=_sha256_file))
    assert result['installed'] and not result['ready']
    assert not result['version_probe']['identity_matched']


def test_missing_optional_neural_dependency_fails_before_loading(monkeypatch):
    from sylph_tr.rag.neural_vector import require_neural_dependencies
    original=importlib.util.find_spec
    monkeypatch.setattr(importlib.util,'find_spec',lambda name: None if name=='fastembed' else original(name))
    with pytest.raises(RuntimeError,match='dependencies are missing'): require_neural_dependencies()


def test_checker_dependency_closure_is_content_bound(tmp_path, monkeypatch):
    from sylph_tr.verification.checker_sources import source_manifest, PYTHON_ROOTS
    root=Path(__file__).resolve().parents[2]
    manifest=source_manifest(root)
    for name in ('source_semantics','source_behavior','source_secrecy','threat_model'):
        assert f'src/sylph_tr/requirements/{name}.py' in manifest
    monkeypatch.setattr('sylph_tr.verification.checker_sources.LEAN_ROOTS', ())
    monkeypatch.setattr('sylph_tr.verification.checker_sources.FILE_ROOTS', ())
    entry=tmp_path/'src'/Path(*PYTHON_ROOTS[0].split('.')).with_suffix('.py')
    entry.parent.mkdir(parents=True)
    entry.write_text('from sylph_tr.requirements import source_semantics\n',encoding='utf-8')
    dependency=tmp_path/'src/sylph_tr/requirements/source_semantics.py'
    dependency.parent.mkdir(parents=True);dependency.write_text('VERSION=1\n',encoding='utf-8')
    before=source_manifest(tmp_path)
    dependency.write_text('VERSION=2\n',encoding='utf-8')
    after=source_manifest(tmp_path)
    assert before.keys()==after.keys() and before!=after
