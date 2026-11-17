"""A failed extraction remains recoverable and immutable before a draft exists."""
import json
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from sylph_tr.acceptance.host_contracts import HostContractStore
from sylph_tr.hashing import canonical_sha256


@pytest.mark.skipif(os.name != 'nt', reason='Windows MAX_PATH regression')
def test_long_repair_stage_publishes_with_short_atomic_temporary_path(tmp_path):
    identity = 'a' * 24
    stage = f'repair-op-{"b" * 24}-generation-request'
    basename = f'{stage}.json'
    base = tmp_path / 'host-trust-v1'
    # The final record fits MAX_PATH, whereas a temporary filename that
    # repeats the entire stage name exceeds it on hosts without long paths.
    target_length = 245
    padding = target_length - len(str(base / 'clarifications' / identity / basename)) - 1
    assert 1 <= padding <= 180
    root = tmp_path / ('p' * padding) / 'host-trust-v1'
    destination = root / 'clarifications' / identity / basename
    assert len(str(destination)) == target_length
    registry = {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}}
    store = HostContractStore(root, registry)
    record = {'request': 'saved before model call'}
    store.save_clarification(identity, stage, record)
    assert store.load_clarification(identity, stage) == record


def test_concurrent_store_initialization_never_reads_partial_host_key(tmp_path, monkeypatch):
    key_path = tmp_path / '.host-evidence-key'
    opened_final_key = threading.Event()
    release_writer = threading.Event()
    original_open = Path.open

    def delayed_open(path, mode='r', *args, **kwargs):
        handle = original_open(path, mode, *args, **kwargs)
        if path == key_path and mode == 'xb':
            opened_final_key.set()
            release_writer.wait(timeout=5)
        return handle

    monkeypatch.setattr(Path, 'open', delayed_open)
    registry = {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}}
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(HostContractStore, tmp_path, registry)
        opened_final_key.wait(timeout=1)
        second = pool.submit(HostContractStore, tmp_path, registry)
        try:
            second_store = second.result(timeout=5)
        finally:
            release_writer.set()
        first_store = first.result(timeout=5)
    assert first_store._key == second_store._key
    assert len(first_store._key) == 32


def test_extraction_attempts_are_immutable_and_authenticated(tmp_path):
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}})
    original = {"role": "first_pass", "source_sha256": "a" * 64, "response": {"untrusted": True}}
    repaired = {"role": "automatic_repair", "parent_attempt_sha256": "b" * 64}
    store.save_extraction_attempt("outline_case", 0, original)
    store.save_extraction_attempt("outline_case", 1, repaired)
    assert store.load_extraction_attempt("outline_case", 0) == original
    assert store.load_extraction_attempt("outline_case", 1) == repaired
    with pytest.raises(FileExistsError):
        store.save_extraction_attempt("outline_case", 0, {"role": "replacement"})
    path = tmp_path / "clarifications/outline_case/extraction-1.json"
    envelope = json.loads(path.read_text(encoding="utf8"))
    envelope["record"]["role"] = "analyst_revision"
    path.write_text(json.dumps(envelope), encoding="utf8")
    with pytest.raises(ValueError, match="authentication"):
        store.load_extraction_attempt("outline_case", 1)


def test_versioned_attempt_rejects_wrong_parent_even_with_valid_host_authentication(tmp_path):
    store = HostContractStore(tmp_path, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}})
    first = {"schema_version": "sylph-tr.layer1-extraction-attempt/1.0",
             "role": "first_pass", "candidate_sha256": "a" * 64,
             "original_response_sha256": "b" * 64}
    first["attempt_sha256"] = canonical_sha256(first)
    second = {"schema_version": "sylph-tr.layer1-extraction-attempt/1.0",
              "role": "automatic_repair", "parent_attempt_sha256": "c" * 64,
              "context": {"parent_attempt_sha256": "c" * 64,
                          "parent_candidate_sha256": first["candidate_sha256"],
                          "original_response_sha256": first["original_response_sha256"]}}
    second["attempt_sha256"] = canonical_sha256(second)
    store.save_extraction_attempt("outline_case", 0, first)
    store.save_extraction_attempt("outline_case", 1, second)
    with pytest.raises(ValueError, match="extraction.binding"):
        store.load_extraction_attempt("outline_case", 1)
