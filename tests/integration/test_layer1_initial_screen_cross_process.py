"""Two processes must not screen the same first candidate twice."""
import multiprocessing
import json
from types import SimpleNamespace

from integration.test_layer1_registry_runtime import valid_case

from sylph_tr.acceptance.host_contracts import HostContractStore
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
from sylph_tr.runtime.api.runtime_clarification import (
    _call_first_extraction, _screen_initial_v23,
)
from sylph_tr.runtime.api.layer1_workflow import _patch_call


_REGISTRY = {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}}


def _start_ready_workers(start, results):
    # Windows spawn/import time is not part of the race under test. Wait until
    # both workers can contend for the same host reservation before releasing.
    ready = [results.get(timeout=60) for _ in range(2)]
    assert {row[:2] for row in ready} == {('a', 'ready'), ('b', 'ready')}, ready
    start.set()


def _screen_worker(root, identity, request, candidate, preflight,
                   start, called, release, results, tag):
    try:
        store = HostContractStore(root, _REGISTRY)

        def model(**kwargs):
            results.put((tag, 'model_called', None))
            called.set()
            if not release.wait(timeout=25):
                raise TimeoutError('screen call barrier timed out')
            raise RuntimeError('simulated provider failure after call')

        runtime = SimpleNamespace(_contract_store=store,
            _model_call_context=SimpleNamespace(), _call_generation_chat=model)
        results.put((tag, 'ready', None))
        if not start.wait(timeout=25):
            raise TimeoutError('screen start barrier timed out')
        _, _, _, error = _screen_initial_v23(
            runtime, identity, request, 'test-model', candidate, preflight, None)
        results.put((tag, 'returned', error))
    except Exception as exc:
        results.put((tag, 'exception', str(exc)))


def _patch_worker(root, identity, start, called, release, results, tag):
    try:
        store = HostContractStore(root, _REGISTRY)

        def model(**kwargs):
            results.put((tag, 'model_called', None))
            called.set()
            if not release.wait(timeout=25):
                raise TimeoutError('patch call barrier timed out')
            raise RuntimeError('simulated provider failure after call')

        runtime = SimpleNamespace(_contract_store=store, _call_generation_chat=model)
        results.put((tag, 'ready', None))
        if not start.wait(timeout=25):
            raise TimeoutError('patch start barrier timed out')
        _patch_call(runtime, identity, 'a' * 24,
                    messages=[{'role': 'user', 'content': 'test'}], model='test')
        results.put((tag, 'returned', None))
    except Exception as exc:
        results.put((tag, 'exception', str(exc)))


def _first_extraction_worker(root, identity, request, start, called, release,
                             results, tag):
    try:
        store = HostContractStore(root, _REGISTRY)

        def model(**kwargs):
            results.put((tag, 'model_called', None))
            called.set()
            if not release.wait(timeout=25):
                raise TimeoutError('first extraction call barrier timed out')
            return {'choices': [{'message': {'content': '{}'}, 'finish_reason': 'stop'}]}

        runtime = SimpleNamespace(_contract_store=store, _call_generation_chat=model)
        results.put((tag, 'ready', None))
        if not start.wait(timeout=25):
            raise TimeoutError('first extraction start barrier timed out')
        output = _call_first_extraction(runtime, identity, request,
            messages=[{'role': 'system', 'content': 'Extract the English protocol.'},
                {'role': 'user', 'content': json.dumps({'natural_language_requirement': request['natural_language']})}],
            model='test', response_schema=anchored_extraction_schema(request['natural_language'], revision='2.3'),
            schema_name='protocol_requirement_outline')
        results.put((tag, 'returned', output))
    except Exception as exc:
        results.put((tag, 'exception', str(exc)))


def test_two_processes_reserve_one_first_extraction_call(tmp_path):
    request, _ = valid_case()
    assert request['outline_format'] == 'structured_v2_3'
    identity = 'same-first-extraction-candidate'
    HostContractStore(tmp_path, _REGISTRY)
    context = multiprocessing.get_context('spawn')
    start, called, release = (context.Event() for _ in range(3))
    results = context.Queue()
    processes = [context.Process(target=_first_extraction_worker,
        args=(str(tmp_path), identity, request, start, called, release,
              results, tag)) for tag in ('a', 'b')]
    for process in processes:
        process.start()
    try:
        _start_ready_workers(start, results)
        assert called.wait(timeout=25), 'neither worker reached the provider call'
        observed = [results.get(timeout=25) for _ in range(2)]
        release.set()
        observed.append(results.get(timeout=25))
        (tmp_path/'observed.json').write_text(json.dumps(observed), encoding='utf-8')
        assert sum(row[1] == 'model_called' for row in observed) == 1
        assert sum(row[1] == 'exception' and 'extraction.uncertain' in str(row[2])
                   for row in observed) == 1
        assert sum(row[1] == 'returned' for row in observed) == 1
        for process in processes:
            process.join(timeout=25)
            assert process.exitcode == 0
        store = HostContractStore(tmp_path, _REGISTRY)
        assert store.load_clarification(identity, 'extraction-request') is not None
        assert store.load_clarification(identity, 'extraction-result') is not None
    finally:
        release.set()
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)


def test_two_processes_reserve_one_initial_screen_call(tmp_path):
    request, candidate = valid_case()
    request['source_agreement_gate'] = True
    preflight = inspect_candidate(candidate, source_text=request['natural_language'])
    identity = 'same-first-screen-candidate'
    HostContractStore(tmp_path, _REGISTRY)
    context = multiprocessing.get_context('spawn')
    start, called, release = (context.Event() for _ in range(3))
    results = context.Queue()
    processes = [context.Process(target=_screen_worker,
        args=(str(tmp_path), identity, request, candidate, preflight,
              start, called, release, results, tag)) for tag in ('a', 'b')]
    for process in processes:
        process.start()
    try:
        _start_ready_workers(start, results)
        assert called.wait(timeout=25), 'neither worker reached the provider call'
        observed = [results.get(timeout=25) for _ in range(2)]
        release.set()
        observed.extend(results.get(timeout=25) for _ in range(1))
        (tmp_path/'observed.json').write_text(json.dumps(observed), encoding='utf-8')
        assert sum(row[1] == 'model_called' for row in observed) == 1
        assert sum(row[1] == 'exception' and 'screen_uncertain' in str(row[2])
                   for row in observed) == 1
        assert sum(row[1] == 'returned' and row[2] == (
            'simulated provider failure after call') for row in observed) == 1
        for process in processes:
            process.join(timeout=25)
            assert process.exitcode == 0
        store = HostContractStore(tmp_path, _REGISTRY)
        assert store.load_clarification(identity, 'source-screen-request') is not None
        assert store.load_clarification(identity, 'source-screen-result')['error'] == (
            'simulated provider failure after call')
    finally:
        release.set()
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)


def test_two_processes_reserve_one_repair_generation_call(tmp_path):
    identity = 'same-repair-generation'
    HostContractStore(tmp_path, _REGISTRY)
    context = multiprocessing.get_context('spawn')
    start, called, release = (context.Event() for _ in range(3))
    results = context.Queue()
    processes = [context.Process(target=_patch_worker,
        args=(str(tmp_path), identity, start, called, release, results, tag))
        for tag in ('a', 'b')]
    for process in processes:
        process.start()
    try:
        _start_ready_workers(start, results)
        assert called.wait(timeout=25), 'neither worker reached the provider call'
        observed = [results.get(timeout=25) for _ in range(2)]
        release.set()
        observed.append(results.get(timeout=25))
        (tmp_path/'observed.json').write_text(json.dumps(observed), encoding='utf-8')
        assert sum(row[1] == 'model_called' for row in observed) == 1
        assert sum(row[1] == 'exception' and 'uncertain' in str(row[2])
                   for row in observed) == 1
        assert sum(row[1] == 'exception' and row[2] == (
            'simulated provider failure after call') for row in observed) == 1
        for process in processes:
            process.join(timeout=25)
            assert process.exitcode == 0
        store = HostContractStore(tmp_path, _REGISTRY)
        assert store.load_clarification(identity,
            'repair-op-' + 'a' * 24 + '-generation-request') is not None
        assert store.load_clarification(identity,
            'repair-op-' + 'a' * 24 + '-generation-result')['error'] == (
            'simulated provider failure after call')
    finally:
        release.set()
        for process in processes:
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)
