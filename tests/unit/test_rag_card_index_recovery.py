from __future__ import annotations

import hashlib
from pathlib import Path
import shutil

import numpy as np
import pytest

from sylph_tr.hashing import canonical_sha256
import sylph_tr.rag.card_index_recovery as recovery
from sylph_tr.rag.card_vector_index import CardVectorIndex, _card_publication_lock, persist_card_vector_index


def _fixture(tmp_path, namespace="development"):
    source = tmp_path / "previous"
    fingerprint = {"model": "recovery-test", "dimensions": 384}
    binding = {"namespace": namespace, "catalog_sha256": "a" * 64,
               "source_ledger_sha256": "b" * 64, "encoder_fingerprint": fingerprint,
               "release_sha256": "c" * 64 if namespace == "formal" else None}
    vector = np.zeros((1, 384), dtype="float32")
    vector[0, 0] = 1
    manifest = persist_card_vector_index(output_dir=source,
        rows=[{"document_id": "unit-a", "view_id": "v000", "text_sha256": "d" * 64,
               "card_sha256": "e" * 64, "token_count": 10}], vectors=vector,
        binding=binding, temporary_parent=tmp_path)
    arguments = {"source_dir": source, "output_dir": tmp_path / "restored",
        "expected_manifest_sha256": canonical_sha256(manifest),
        "expected_catalog_sha256": "a" * 64, "expected_source_ledger_sha256": "b" * 64,
        "expected_encoder_fingerprint": fingerprint, "temporary_parent": tmp_path}
    return source, arguments


def _hashes(path):
    return {name: hashlib.sha256((path / name).read_bytes()).hexdigest()
            for name in ("manifest.json", "vectors.faiss", "metadata.sqlite3")}


def test_pinned_recovery_preserves_previous_bytes_and_restores_actual_search(tmp_path):
    source, arguments = _fixture(tmp_path)
    before = _hashes(source)

    result = recovery.recover_development_card_index(**arguments)

    assert result["formal_admission"] is False
    assert _hashes(arguments["output_dir"]) == before == _hashes(source)
    with CardVectorIndex(arguments["output_dir"], expected_catalog_sha256="a" * 64,
            expected_encoder_fingerprint=arguments["expected_encoder_fingerprint"]) as restored:
        vector = np.zeros(384, dtype="float32")
        vector[0] = 1
        assert restored.search_vector(vector, allowed_document_ids={"unit-a"})[0]["score"] == 1


@pytest.mark.parametrize("field", ["expected_manifest_sha256", "expected_catalog_sha256", "expected_source_ledger_sha256"])
def test_recovery_rejects_wrong_pin_without_publishing_or_changing_previous(tmp_path, field):
    source, arguments = _fixture(tmp_path)
    before = _hashes(source)
    arguments[field] = "f" * 64

    with pytest.raises(ValueError):
        recovery.recover_development_card_index(**arguments)

    assert not arguments["output_dir"].exists()
    assert _hashes(source) == before


def test_recovery_never_overwrites_existing_target_material(tmp_path):
    source, arguments = _fixture(tmp_path)
    before = _hashes(source)
    target = arguments["output_dir"]
    target.mkdir()
    (target / "notes.txt").write_bytes(b"existing operator material")

    with pytest.raises(ValueError, match="unused|exists"):
        recovery.recover_development_card_index(**arguments)

    assert list(target.iterdir()) == [target / "notes.txt"]
    assert (target / "notes.txt").read_bytes() == b"existing operator material"
    assert _hashes(source) == before


def test_development_recovery_cannot_copy_formal_index(tmp_path):
    source, arguments = _fixture(tmp_path, namespace="formal")
    before = _hashes(source)

    with pytest.raises(ValueError, match="development|formal"):
        recovery.recover_development_card_index(**arguments)

    assert not arguments["output_dir"].exists()
    assert _hashes(source) == before


def test_recovery_rejects_corrupt_previous_vector_file(tmp_path):
    source, arguments = _fixture(tmp_path)
    with (source / "vectors.faiss").open("ab") as stream:
        stream.write(b"controlled-corruption")

    with pytest.raises(ValueError, match="hash"):
        recovery.recover_development_card_index(**arguments)

    assert not arguments["output_dir"].exists()


def test_recovery_copy_failure_leaves_source_intact_and_no_partial_target(tmp_path, monkeypatch):
    source, arguments = _fixture(tmp_path)
    before = _hashes(source)
    copyfile = shutil.copyfile

    def failed_copy(original, target, *a, **k):
        if Path(target).name == "metadata.sqlite3":
            raise PermissionError("controlled recovery copy failure")
        return copyfile(original, target, *a, **k)

    monkeypatch.setattr(shutil, "copyfile", failed_copy)
    with pytest.raises(PermissionError, match="controlled recovery"):
        recovery.recover_development_card_index(**arguments)

    assert not arguments["output_dir"].exists()
    assert _hashes(source) == before


def test_recovery_is_rejected_while_target_publisher_holds_os_lock(tmp_path):
    source, arguments = _fixture(tmp_path)
    before = _hashes(source)
    with _card_publication_lock(arguments["output_dir"]):
        with pytest.raises(ValueError, match="locked"):
            recovery.recover_development_card_index(**arguments)

    assert not arguments["output_dir"].exists()
    assert _hashes(source) == before


def test_recovery_post_validation_failure_unpublishes_copy_and_keeps_previous(tmp_path):
    source, arguments = _fixture(tmp_path)
    before = _hashes(source)

    def source_gate(path):
        if path == arguments["output_dir"]:
            raise ValueError("controlled current-source rejection after recovery")

    with pytest.raises(ValueError, match="controlled current-source"):
        recovery.recover_development_card_index(**arguments, validate_current_inputs=source_gate)

    assert not arguments["output_dir"].exists()
    assert _hashes(source) == before


def test_recovery_rejects_target_inside_retained_source(tmp_path):
    source, arguments = _fixture(tmp_path)
    before = _hashes(source)
    arguments["output_dir"] = source / "nested-copy"

    with pytest.raises(ValueError, match="separate|nested"):
        recovery.recover_development_card_index(**arguments)

    assert not arguments["output_dir"].exists()
    assert _hashes(source) == before
