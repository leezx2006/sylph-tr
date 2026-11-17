from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import threading

import faiss
import numpy as np
import pytest

from sylph_tr.rag.card_vector_index import CardVectorIndex, persist_card_vector_index


def _binding(namespace="development"):
    return {"namespace": namespace, "catalog_sha256": "a" * 64,
            "release_sha256": "b" * 64 if namespace == "formal" else None,
            "source_ledger_sha256": "c" * 64,
            "encoder_fingerprint": {"model": "publication-test", "dimensions": 384}}


def _publish(root, *, axis=0, namespace="development", temporary_parent=None):
    vector = np.zeros((1, 384), dtype="float32")
    vector[0, axis] = 1
    return persist_card_vector_index(output_dir=root,
        rows=[{"document_id": "public-a", "view_id": "v001",
               "text_sha256": "d" * 64, "card_sha256": "e" * 64,
               "token_count": 12}], vectors=vector, binding=_binding(namespace),
        temporary_parent=temporary_parent or root.parent)


def _files(root):
    return {path.name: path.read_bytes() for path in root.iterdir() if path.is_file()}


def _assert_search(root, axis):
    with CardVectorIndex(root, expected_catalog_sha256="a" * 64,
                         expected_encoder_fingerprint=_binding()["encoder_fingerprint"]) as index:
        vector = np.zeros(384, dtype="float32")
        vector[axis] = 1
        hits = index.search_vector(vector, allowed_document_ids={"public-a"})
        assert hits[0]["score"] == 1.0


def _fail_promotion(monkeypatch, root):
    """Fail real filesystem publication, whether file-based or directory-based."""
    rename, replace = os.rename, os.replace
    copyfile = __import__("shutil").copyfile

    def fails(source, target):
        source, target = Path(source), Path(target)
        return (target == root / "metadata.sqlite3"
                or target == root and source.name.startswith("card-index-"))

    def checked_rename(source, target, *args, **kwargs):
        if fails(source, target):
            raise PermissionError("controlled card publication write failure")
        return rename(source, target, *args, **kwargs)

    def checked_replace(source, target, *args, **kwargs):
        if fails(source, target):
            raise PermissionError("controlled card publication write failure")
        return replace(source, target, *args, **kwargs)

    def checked_copy(source, target, *args, **kwargs):
        if fails(source, target):
            raise PermissionError("controlled card publication write failure")
        return copyfile(source, target, *args, **kwargs)

    monkeypatch.setattr(os, "rename", checked_rename)
    monkeypatch.setattr(os, "replace", checked_replace)
    monkeypatch.setattr("shutil.copyfile", checked_copy)


def test_failed_card_publication_restores_existing_index_bytes_and_search(tmp_path, monkeypatch):
    root = tmp_path / "index"
    _publish(root)
    original = _files(root)
    _fail_promotion(monkeypatch, root)

    with pytest.raises(OSError, match="controlled card publication"):
        _publish(root, axis=1)

    assert _files(root) == original
    _assert_search(root, 0)


def test_failed_initial_card_publication_leaves_no_partial_artifacts(tmp_path, monkeypatch):
    root = tmp_path / "index"
    _fail_promotion(monkeypatch, root)

    with pytest.raises(OSError, match="controlled card publication"):
        _publish(root)

    assert not root.exists() or not list(root.iterdir())


def test_staged_card_index_is_validated_before_existing_destination_changes(tmp_path, monkeypatch):
    root = tmp_path / "index"
    _publish(root)
    original = _files(root)
    monkeypatch.setattr(faiss, "serialize_index", lambda _index: np.array([1, 2, 3], dtype="uint8"))

    with pytest.raises((ValueError, RuntimeError)):
        _publish(root, axis=1)

    assert _files(root) == original
    _assert_search(root, 0)


@pytest.mark.parametrize("namespace", ["development", "formal"])
def test_card_publication_preserves_unrelated_nonempty_destination(tmp_path, namespace):
    root = tmp_path / "user-files"
    root.mkdir()
    (root / "notes.txt").write_bytes(b"existing user material")

    with pytest.raises(ValueError, match="unused|existing|immutable"):
        _publish(root, namespace=namespace)

    assert _files(root) == {"notes.txt": b"existing user material"}


def test_development_card_publisher_cannot_replace_existing_formal_index(tmp_path):
    root = tmp_path / "formal-index"
    _publish(root, namespace="formal")
    original = _files(root)

    with pytest.raises(ValueError, match="formal|immutable"):
        _publish(root, axis=1)

    assert _files(root) == original


def test_development_card_publisher_rejects_unknown_existing_namespace(tmp_path):
    root = tmp_path / "foreign-index"
    _publish(root)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["binding"]["namespace"] = "legacy-isolated"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    original = _files(root)

    with pytest.raises(ValueError, match="namespace|development index"):
        _publish(root, axis=1)

    assert _files(root) == original


def test_card_publication_rejects_other_volume_staging_without_modifying_index(tmp_path, monkeypatch):
    root = tmp_path / "index"
    _publish(root)
    original = _files(root)
    other_volume = tmp_path / "other-volume"
    other_volume.mkdir()
    original_stat = Path.stat

    def different_volume(path, *args, **kwargs):
        result = original_stat(path, *args, **kwargs)
        if path == other_volume:
            values = list(result)
            values[2] += 1
            return os.stat_result(values)
        return result

    monkeypatch.setattr(Path, "stat", different_volume)
    with pytest.raises(ValueError, match="same.volume"):
        _publish(root, axis=1, temporary_parent=other_volume)

    assert _files(root) == original


def test_same_destination_concurrent_card_publisher_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "index"
    _publish(root)
    publication_started = threading.Event()
    allow_publication = threading.Event()
    rename, replace = os.rename, os.replace

    def pause_first(source, target, operation, *args, **kwargs):
        if (threading.current_thread().name.startswith("first-publisher")
                and Path(target) in {root, root / "vectors.faiss"}):
            publication_started.set()
            if not allow_publication.wait(10):
                raise TimeoutError("test did not release first publisher")
        return operation(source, target, *args, **kwargs)

    monkeypatch.setattr(os, "rename", lambda source, target, *a, **k:
        pause_first(source, target, rename, *a, **k))
    monkeypatch.setattr(os, "replace", lambda source, target, *a, **k:
        pause_first(source, target, replace, *a, **k))
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="first-publisher") as pool:
        first = pool.submit(_publish, root, axis=1)
        try:
            assert publication_started.wait(5)
            with pytest.raises(ValueError, match="locked|busy"):
                _publish(root, axis=2)
        finally:
            allow_publication.set()
        first.result(timeout=10)

    _assert_search(root, 1)
