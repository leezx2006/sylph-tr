"""Recover an explicitly pinned development index without changing its source."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import copy
import json
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any

from sylph_tr.rag.card_vector_index import CardVectorIndex, _card_publication_lock, _sha256


_FILES = ("manifest.json", "vectors.faiss", "metadata.sqlite3")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def recover_development_card_index(*, source_dir: Path, output_dir: Path,
        expected_manifest_sha256: str, expected_catalog_sha256: str,
        expected_source_ledger_sha256: str,
        expected_encoder_fingerprint: Mapping[str, Any],
        expected_knowledge_hierarchy_sha256: str | None = None,
        expected_hierarchy_routing_sha256: str | None = None,
        temporary_parent: Path | None = None,
        validate_current_inputs: Callable[[Path], None] | None = None) -> dict[str, Any]:
    """Copy an explicit, validated version to an unused same-volume destination.

    This operation never replaces a destination, removes a retained source,
    selects a version from filesystem timestamps, or grants formal admission.
    The CLI additionally revalidates current source files and projected views.
    """
    for pin in (expected_manifest_sha256, expected_catalog_sha256,
                expected_source_ledger_sha256):
        if not isinstance(pin, str) or not _SHA256.fullmatch(pin):
            raise ValueError("development index recovery requires explicit SHA-256 pins")
    if not isinstance(expected_encoder_fingerprint, Mapping) or not expected_encoder_fingerprint:
        raise ValueError("development index recovery requires an encoder fingerprint pin")
    if validate_current_inputs is not None and not callable(validate_current_inputs):
        raise ValueError("current-input recovery validator must be callable")
    fingerprint = copy.deepcopy(dict(expected_encoder_fingerprint))
    source_dir, output_dir = Path(source_dir).resolve(), Path(output_dir).resolve()
    if (source_dir == output_dir or output_dir.is_relative_to(source_dir)
            or source_dir.is_relative_to(output_dir)):
        raise ValueError("recovery source and destination must be separate, not nested")
    if output_dir.exists() or output_dir.is_symlink():
        raise ValueError("recovery destination must be unused; existing destinations are preserved")
    parent = Path(temporary_parent or output_dir.parent).resolve()
    if (parent == output_dir or parent.is_relative_to(output_dir)
            or parent == source_dir or parent.is_relative_to(source_dir)):
        raise ValueError("recovery temporary parent must be separate from source and destination")
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    parent.mkdir(parents=True, exist_ok=True)
    if (parent.anchor.lower() != output_dir.anchor.lower()
            or parent.stat().st_dev != output_dir.parent.stat().st_dev):
        raise ValueError("recovery staging and destination must be on the same volume")

    def checked(root: Path) -> dict[str, Any]:
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        binding = manifest.get("binding", {})
        if binding.get("namespace") != "development" or binding.get("release_sha256") is not None:
            raise ValueError("development recovery cannot copy a formal or foreign-namespace index")
        with CardVectorIndex(root, expected_catalog_sha256=expected_catalog_sha256,
                expected_encoder_fingerprint=fingerprint,
                expected_source_ledger_sha256=expected_source_ledger_sha256,
                expected_manifest_sha256=expected_manifest_sha256,
                expected_knowledge_hierarchy_sha256=expected_knowledge_hierarchy_sha256,
                expected_hierarchy_routing_sha256=expected_hierarchy_routing_sha256) as index:
            return copy.deepcopy(index.manifest)

    with _card_publication_lock(output_dir):
        if output_dir.exists() or output_dir.is_symlink():
            raise ValueError("recovery destination must be unused; existing destinations are preserved")
        manifest = checked(source_dir)
        if validate_current_inputs is not None:
            validate_current_inputs(source_dir)
        before = {name: _sha256(source_dir / name) for name in _FILES}
        with tempfile.TemporaryDirectory(prefix="card-recovery-", dir=parent) as temp_name:
            stage = Path(temp_name)
            for name in _FILES:
                shutil.copyfile(source_dir / name, stage / name)
            checked(source_dir)
            if before != {name: _sha256(source_dir / name) for name in _FILES}:
                raise ValueError("retained recovery source changed during copying")
            if validate_current_inputs is not None:
                validate_current_inputs(stage)
            checked(stage)
            if before != {name: _sha256(stage / name) for name in _FILES}:
                raise ValueError("recovery stage file bytes differ from the pinned source")
            if output_dir.exists() or output_dir.is_symlink():
                raise ValueError("recovery destination appeared during staging; preserved")
            promoted = False
            try:
                stage.rename(output_dir)
                promoted = True
                if validate_current_inputs is not None:
                    validate_current_inputs(output_dir)
                checked(output_dir)
                if before != {name: _sha256(output_dir / name) for name in _FILES}:
                    raise ValueError("recovered output differs from the pinned source")
            except BaseException as exc:
                if promoted:
                    try:
                        output_dir.rename(stage)
                    except OSError as error:
                        raise RuntimeError(f"recovery failed: {exc}; cannot return output to stage {stage}: {error}") from exc
                raise
    return {"schema_version": "sylph-tr.development-card-index-recovery/1.0",
            "status": "recovered_development_index_not_formally_admitted",
            "namespace": "development", "formal_admission": False,
            "source_dir": str(source_dir), "output_dir": str(output_dir),
            "index_manifest_sha256": expected_manifest_sha256,
            "catalog_sha256": expected_catalog_sha256,
            "source_ledger_sha256": expected_source_ledger_sha256,
            "document_count": manifest["document_count"],
            "vector_count": manifest["vector_count"],
            "artifacts_sha256": before,
            "additional_validation_callback_executed": validate_current_inputs is not None,
            "source_preserved": True}
