"""The host key and first-layer records survive two real process initializers."""
import hashlib
import multiprocessing
from pathlib import Path

from sylph_tr.acceptance.host_contracts import HostContractStore


def _initialize_store(root, tag, ready, release, results, delay_publish):
    try:
        if delay_publish:
            from sylph_tr.acceptance import host_contracts
            original_link = host_contracts.os.link

            def delayed_link(source, target):
                if Path(target).name == '.host-evidence-key':
                    ready.set()
                    if not release.wait(timeout=15):
                        raise TimeoutError('key publish test barrier timed out')
                return original_link(source, target)

            host_contracts.os.link = delayed_link
        registry = {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}}
        store = HostContractStore(Path(root), registry)
        store.save_clarification('cross_' + tag, 'extraction-raw', {'worker': tag})
        results.put((tag, hashlib.sha256(store._key).hexdigest(), None))
    except Exception as exc:
        results.put((tag, None, repr(exc)))


def test_two_processes_publish_one_complete_key_and_read_each_others_records(tmp_path):
    context = multiprocessing.get_context('spawn')
    ready = context.Event()
    release = context.Event()
    results = context.Queue()
    first = context.Process(target=_initialize_store,
        args=(str(tmp_path), 'a', ready, release, results, True))
    second = context.Process(target=_initialize_store,
        args=(str(tmp_path), 'b', ready, release, results, False))
    first.start()
    try:
        assert ready.wait(timeout=15), 'first initializer did not reach key publication'
        second.start()
        second_result = results.get(timeout=20)
        release.set()
        first_result = results.get(timeout=20)
        first.join(timeout=20)
        second.join(timeout=20)
        assert first.exitcode == second.exitcode == 0
        by_tag = {row[0]: row for row in (first_result, second_result)}
        assert by_tag['a'][2] is None and by_tag['b'][2] is None
        assert by_tag['a'][1] == by_tag['b'][1]
        store = HostContractStore(tmp_path,
            {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}})
        assert store.load_clarification('cross_a', 'extraction-raw') == {'worker': 'a'}
        assert store.load_clarification('cross_b', 'extraction-raw') == {'worker': 'b'}
    finally:
        release.set()
        for process in (first, second):
            if process.pid is None:
                continue
            if process.is_alive():
                process.terminate()
            process.join(timeout=5)
