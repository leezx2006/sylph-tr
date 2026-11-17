"""Checked directory switch for a staged legacy template/index bundle.

The switch is a sequence of same-volume renames. Callers must stop live readers
and validate every staged component before entering this function.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import closing
import gc
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from typing import Any


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_template_promotion_bundle(
    repository_root: Path,
    template_library_root: Path,
    governance_root: Path,
    semantic_root: Path,
    neural_root: Path,
    *, model_cache: Path,
) -> dict[str, Any]:
    """Read-only validation of all four mutually versioned legacy RAG parts."""
    from .governance import KnowledgeGovernanceIndex
    from .governance_bundle import validate_governance_bundle
    from .neural_vector import NeuralVectorStore
    from .property_templates import retrieve_property_templates
    from .semantic_vector import SemanticVectorIndex

    root = repository_root.resolve()
    library = template_library_root.resolve()
    governance_dir = governance_root.resolve()
    semantic_dir = semantic_root.resolve()
    neural_dir = neural_root.resolve()
    for path in (library, governance_dir, semantic_dir, neural_dir, model_cache.resolve()):
        if not path.is_dir():
            raise FileNotFoundError(f"template promotion directory is missing: {path}")

    catalog_path = library / "templates.jsonl"
    report_path = library / "validation_results.jsonl"
    template_index = library / "property_templates.sqlite3"
    template_manifest_path = library / "manifest.json"
    template_manifest = json.loads(template_manifest_path.read_text(encoding="utf-8"))
    template_inputs = {
        "templates_sha256": catalog_path,
        "validation_results_sha256": report_path,
        "property_templates_sqlite_sha256": template_index,
    }
    for key, path in template_inputs.items():
        if template_manifest.get(key) != _sha256_file(path):
            raise ValueError(f"template promotion library {key} mismatch")
    with closing(sqlite3.connect(template_index)) as connection:
        template_integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        template_rows = int(connection.execute("SELECT COUNT(*) FROM templates").fetchone()[0])
    if template_integrity != "ok":
        raise ValueError("template promotion library SQLite integrity failed")
    templates = [
        json.loads(line) for line in catalog_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    template_ids = {str(item["template_id"]) for item in templates}
    if (len(template_ids) != len(templates) or len(templates) != template_rows
            or template_manifest.get("template_count") != len(templates)
            or template_manifest.get("verified_pair_count") != len(templates)):
        raise ValueError("template promotion library count or IDs mismatch")
    verified = retrieve_property_templates(template_index, "", verified_only=True, top_k=20)
    if len(verified) != len(templates) or {str(item["template_id"]) for item in verified} != template_ids:
        raise ValueError("template promotion library has unbound fixture pairs")
    catalog = {str(item["template_id"]): item for item in templates}

    governance_report = validate_governance_bundle(
        root, governance_dir, template_library_root=library,
    )
    governance = KnowledgeGovernanceIndex(governance_dir, template_library_root=library)
    for template_id in template_ids:
        document = governance.by_id.get(f"template:{template_id}")
        if document is None or document.get("verification_status") != "fixture_pair_verified":
            raise ValueError(f"template promotion governance did not bind fixture pair: {template_id}")

    active = root / "knowledge_base/active"
    models_path = active / "models.jsonl"
    chunks_path = active / "chunks.jsonl"
    source_hashes = {
        "chunks_jsonl": _sha256_file(chunks_path),
        "models_jsonl": _sha256_file(models_path),
        "templates_jsonl": _sha256_file(catalog_path),
    }
    semantic_path = semantic_dir / "semantic_vectors.sqlite3"
    semantic = SemanticVectorIndex(semantic_path)
    combined_source_hash = hashlib.sha256(
        models_path.read_bytes() + catalog_path.read_bytes()
    ).hexdigest()
    with closing(sqlite3.connect(semantic_path)) as connection:
        semantic_integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        semantic_count = int(connection.execute("SELECT COUNT(*) FROM documents").fetchone()[0])
        semantic_templates = connection.execute(
            "SELECT doc_id, metadata_json, trusted FROM documents WHERE document_type='property_template'"
        ).fetchall()
    external_semantic_manifest = json.loads(
        (semantic_dir / "manifest.json").read_text(encoding="utf-8")
    )
    if (semantic_integrity != "ok" or semantic.manifest != external_semantic_manifest
            or semantic.manifest.get("source_sha256") != combined_source_hash
            or semantic.manifest.get("document_count") != semantic_count
            or len(semantic_templates) != len(templates)
            or any(
                doc_id != f"template:{item['template_id']}" or not trusted
                or json.loads(metadata) != item
                for doc_id, metadata, trusted in semantic_templates
                for item in (catalog.get(doc_id.removeprefix("template:")),)
                if item is not None
            )
            or any(doc_id.removeprefix("template:") not in catalog for doc_id, _, _ in semantic_templates)):
        raise ValueError("template promotion semantic index is not bound to candidate sources")

    with NeuralVectorStore(neural_dir, model_cache=model_cache, threads=1) as neural:
        neural_manifest = neural.manifest
        neural_templates = [
            row for row in neural._documents.values()
            if row["document_type"] == "property_template"
        ]
        if (neural_manifest.get("schema_version") != "1.1"
                or neural_manifest.get("source_sha256") != source_hashes
                or len(neural_templates) != len(templates)
                or any(
                    row["doc_id"].removeprefix("template:") not in catalog
                    or not row["trusted"]
                    or json.loads(row["metadata_json"]) != catalog[row["doc_id"].removeprefix("template:")]
                    for row in neural_templates
                )):
            raise ValueError("template promotion neural index is not bound to candidate sources")
        neural_hits = neural.search(
            "authentication injective agreement",
            document_types=["property_template"], top_k=5,
        )
        if not neural_hits:
            raise ValueError("template promotion neural index returned no template results")
        neural_count = int(neural_manifest["document_count"])

    if source_hashes != {
        "chunks_jsonl": _sha256_file(chunks_path),
        "models_jsonl": _sha256_file(models_path),
        "templates_jsonl": _sha256_file(catalog_path),
    }:
        raise ValueError("template promotion source changed during validation")
    if template_manifest.get("validation_results_sha256") != _sha256_file(report_path):
        raise ValueError("template promotion proof report changed during validation")
    if {str(item["template_id"]) for item in retrieve_property_templates(
        template_index, "", verified_only=True, top_k=20,
    )} != template_ids:
        raise ValueError("template promotion proof files changed during validation")
    return {
        "schema_version": "sylph-tr.template-promotion-bundle-validation/1.0",
        "status": "valid",
        "repository_root": str(root),
        "template_library_root": str(library),
        "governance_root": str(governance_dir),
        "semantic_root": str(semantic_dir),
        "neural_root": str(neural_dir),
        "template_count": len(templates),
        "bound_fixture_pair_count": len(verified),
        "governance_corpus_hash": governance_report["governance_corpus_hash"],
        "governance_document_count": governance_report["document_count"],
        "semantic_document_count": semantic_count,
        "neural_document_count": neural_count,
        "neural_template_query_hits": len(neural_hits),
        "source_sha256": source_hashes,
        "sqlite_integrity": {
            **governance_report["sqlite_integrity"],
            "property_templates": template_integrity,
            "semantic_vectors": semantic_integrity,
        },
    }


def validate_historical_template_bundle(
    repository_root: Path,
    template_library_root: Path,
    governance_root: Path,
    semantic_root: Path,
    neural_root: Path,
    *, model_cache: Path,
) -> dict[str, Any]:
    """Verify an archived pre-promotion bundle remains usable with templates denied."""
    from .governance import KnowledgeGovernanceIndex
    from .governance_bundle import validate_governance_bundle
    from .neural_vector import NeuralVectorStore
    from .property_templates import retrieve_property_templates
    from .semantic_vector import SemanticVectorIndex

    root = repository_root.resolve()
    library = template_library_root.resolve()
    governance_dir = governance_root.resolve()
    semantic_dir = semantic_root.resolve()
    neural_dir = neural_root.resolve()
    for path in (library, governance_dir, semantic_dir, neural_dir, model_cache.resolve()):
        if not path.is_dir():
            raise FileNotFoundError(f"historical template rollback directory is missing: {path}")

    catalog_path = library / "templates.jsonl"
    template_index = library / "property_templates.sqlite3"
    template_manifest = json.loads((library / "manifest.json").read_text(encoding="utf-8"))
    if not template_index.is_file():
        raise FileNotFoundError(f"historical template index missing: {template_index}")
    # The pre-promotion manifest predates edits to templates.jsonl. It grants no
    # authority: current governance, semantic and neural source pins below must
    # all match the archived catalog, and default template retrieval stays off.
    stale_template_manifest = template_manifest.get("templates_sha256") != _sha256_file(
        catalog_path
    )
    templates = [json.loads(line) for line in catalog_path.read_text(encoding="utf-8").splitlines()
                 if line.strip()]
    catalog = {str(item["template_id"]): item for item in templates}
    if (len(catalog) != len(templates)
            or template_manifest.get("template_count") != len(templates)
            or retrieve_property_templates(template_index, "", verified_only=True, top_k=100)):
        raise ValueError("historical template library must retain default-denied proof status")
    with closing(sqlite3.connect(template_index)) as connection:
        if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("historical template SQLite integrity failed")
        if connection.execute("SELECT COUNT(*) FROM templates").fetchone()[0] != len(templates):
            raise ValueError("historical template index count mismatch")

    governance_report = validate_governance_bundle(
        root, governance_dir, template_library_root=library,
    )
    governance = KnowledgeGovernanceIndex(governance_dir, template_library_root=library)
    for template_id in catalog:
        document = governance.by_id.get(f"template:{template_id}")
        if document is None or document.get("verification_status") != "needs_revalidation":
            raise ValueError(f"historical template governance unexpectedly admits {template_id}")

    active = root / "knowledge_base/active"
    models_path = active / "models.jsonl"
    chunks_path = active / "chunks.jsonl"
    source_hashes = {
        "chunks_jsonl": _sha256_file(chunks_path),
        "models_jsonl": _sha256_file(models_path),
        "templates_jsonl": _sha256_file(catalog_path),
    }
    semantic_path = semantic_dir / "semantic_vectors.sqlite3"
    if not semantic_path.is_file():
        raise FileNotFoundError(f"historical semantic index missing: {semantic_path}")
    semantic = SemanticVectorIndex(semantic_path)
    combined_source_hash = hashlib.sha256(
        models_path.read_bytes() + catalog_path.read_bytes()
    ).hexdigest()
    with closing(sqlite3.connect(semantic_path)) as connection:
        semantic_integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
        semantic_count = connection.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
        semantic_templates = connection.execute(
            "SELECT doc_id, metadata_json FROM documents WHERE document_type='property_template'"
        ).fetchall()
    if (semantic_integrity != "ok"
            or semantic.manifest != json.loads((semantic_dir / "manifest.json").read_text(encoding="utf-8"))
            or semantic.manifest.get("source_sha256") != combined_source_hash
            or semantic_count != governance_report["document_count"]
            or len(semantic_templates) != len(templates)
            or any(doc_id != f"template:{item['template_id']}" or json.loads(metadata) != item
                   for doc_id, metadata in semantic_templates
                   for item in (catalog.get(doc_id.removeprefix("template:")),) if item is not None)
            or any(doc_id.removeprefix("template:") not in catalog
                   for doc_id, _ in semantic_templates)):
        raise ValueError("historical semantic index is not bound to rollback sources")

    with NeuralVectorStore(neural_dir, model_cache=model_cache, threads=1) as neural:
        if neural.manifest.get("source_sha256") != source_hashes:
            raise ValueError("historical neural index source hashes differ")
        neural_templates = [row for row in neural._documents.values()
                            if row["document_type"] == "property_template"]
        if (len(neural_templates) != len(templates)
                or any(row["doc_id"].removeprefix("template:") not in catalog
                       or json.loads(row["metadata_json"]) != catalog[
                           row["doc_id"].removeprefix("template:")]
                       for row in neural_templates)):
            raise ValueError("historical neural template metadata differs")
        neural_hits = neural.search("authentication", document_types=["model"], top_k=5)
        if not neural_hits:
            raise ValueError("historical neural index returned no model results")
        neural_count = neural.manifest["document_count"]

    if source_hashes != {
        "chunks_jsonl": _sha256_file(chunks_path),
        "models_jsonl": _sha256_file(models_path),
        "templates_jsonl": _sha256_file(catalog_path),
    }:
        raise ValueError("historical rollback sources changed during validation")
    return {
        "schema_version": "sylph-tr.historical-template-bundle-validation/1.0",
        "status": "valid_historical_default_denied",
        "governance_corpus_hash": governance_report["governance_corpus_hash"],
        "governance_document_count": governance_report["document_count"],
        "semantic_document_count": semantic_count,
        "neural_document_count": neural_count,
        "historical_template_count": len(templates),
        "historical_template_manifest_stale": stale_template_manifest,
        "default_template_hits": 0,
        "neural_model_query_hits": len(neural_hits),
        "source_sha256": source_hashes,
    }


def switch_stage_directories(
    pairs: Sequence[tuple[Path, Path, Path]],
    *, after_switch: Callable[[], dict[str, Any]],
) -> dict[str, Any]:
    """Archive old directories, promote stages, and restore all on failure.

    Each tuple is ``(active, stage, archive)``. Archives are never overwritten;
    a failed post-switch validation restores old active paths and staged data.
    """
    if not pairs:
        raise ValueError("directory switch requires at least one pair")
    prepared: list[tuple[Path, Path, Path]] = []
    used: set[Path] = set()
    for active_raw, stage_raw, archive_raw in pairs:
        if any(path.is_symlink() for path in (active_raw, stage_raw, archive_raw)):
            raise ValueError("directory switch paths cannot be symbolic links")
        active, stage, archive = (path.resolve() for path in (active_raw, stage_raw, archive_raw))
        if len({active, stage, archive}) != 3 or any(path in used for path in (active, stage, archive)):
            raise ValueError("directory switch paths must be distinct")
        if (stage.anchor.lower() != active.anchor.lower()
                or archive.parent != active.parent):
            raise ValueError("directory switch requires same-volume stages and sibling archives")
        if not active.is_dir() or not stage.is_dir():
            raise FileNotFoundError("active and staged bundle directories must both exist")
        if archive.exists() or archive.is_symlink():
            raise FileExistsError(f"directory switch archive already exists: {archive}")
        prepared.append((active, stage, archive))
        used.update((active, stage, archive))

    moved: list[tuple[Path, Path, Path, bool]] = []

    def rename_with_retry(source: Path, target: Path) -> None:
        for attempt in range(5):
            try:
                source.rename(target)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                gc.collect()
                time.sleep(0.2 * (attempt + 1))

    try:
        for active, stage, archive in prepared:
            rename_with_retry(active, archive)
            moved.append((active, stage, archive, False))
            rename_with_retry(stage, active)
            moved[-1] = (active, stage, archive, True)
        return after_switch()
    except BaseException as exc:
        rollback_errors: list[str] = []
        for active, stage, archive, promoted in reversed(moved):
            if promoted:
                try:
                    rename_with_retry(active, stage)
                except OSError as error:
                    rollback_errors.append(f"could not return {active} to stage: {error}")
            if archive.is_dir() and not active.exists():
                try:
                    rename_with_retry(archive, active)
                except OSError as error:
                    rollback_errors.append(f"could not restore {archive}: {error}")
        if rollback_errors:
            raise RuntimeError(
                f"directory switch failed: {exc}; rollback failed: {'; '.join(rollback_errors)}"
            ) from exc
        raise


__all__ = [
    "switch_stage_directories", "validate_historical_template_bundle",
    "validate_template_promotion_bundle",
]
