"""A working opinion and manual revision share one cross-process candidate guard."""

import multiprocessing
from types import SimpleNamespace

import pytest

from sylph_tr.acceptance.host_contracts import HostContractStore
from sylph_tr.runtime.api.runtime_clarification import _working_candidate_guard


_REGISTRY = {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}}


def _hold_candidate_guard(root, identity, ready, release, results):
    try:
        store = HostContractStore(root, _REGISTRY)
        runtime = SimpleNamespace(_contract_store=store)
        with _working_candidate_guard(runtime, identity):
            ready.set()
            if not release.wait(15):
                raise TimeoutError('fixture guard release timed out')
        results.put(None)
    except Exception as exc:
        results.put(repr(exc))


def test_working_candidate_guard_excludes_another_process(tmp_path):
    context = multiprocessing.get_context('spawn')
    ready, release, results = context.Event(), context.Event(), context.Queue()
    identity = 'review_concurrent_1'
    worker = context.Process(target=_hold_candidate_guard,
        args=(str(tmp_path), identity, ready, release, results))
    worker.start()
    try:
        assert ready.wait(15)
        store = HostContractStore(tmp_path, _REGISTRY)
        runtime = SimpleNamespace(_contract_store=store)
        with pytest.raises(ValueError, match='working_review.concurrent'):
            with _working_candidate_guard(runtime, identity):
                pass
        release.set()
        worker.join(15)
        assert worker.exitcode == 0
        assert results.get(timeout=5) is None
        with _working_candidate_guard(runtime, identity):
            pass
    finally:
        release.set()
        if worker.is_alive():
            worker.terminate()
        worker.join(5)
