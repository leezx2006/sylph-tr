"""Read-only preflight for a complete, repository-local governance bundle."""

from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3
from typing import Any

from .cross_protocol_graph import CrossProtocolGraphRag, build_cross_protocol_graph
from .governance import KnowledgeGovernanceIndex, build_governance, sha256_file
from .model_level import ModelLevelIndex, build_model_level_index


def _integrity_and_counts(path: Path, tables: tuple[str, ...]) -> tuple[str, dict[str, int]]:
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as connection:
        rows = connection.execute("PRAGMA integrity_check").fetchall()
        integrity = "ok" if rows == [("ok",)] else "; ".join(str(row[0]) for row in rows)
        counts = {
            table: int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
            for table in tables
        }
    return integrity, counts


def validate_governance_bundle(
    repository_root: Path, governance_root: Path,
    *, template_library_root: Path | None = None,
) -> dict[str, Any]:
    """Reject a stale or mismatched governance/model/graph bundle before activation."""
    root = repository_root.resolve()
    selected = governance_root.resolve()
    if selected.parent != root / "knowledge_base":
        raise ValueError("governance root must be a direct child of repository knowledge_base")

    template_library = (
        template_library_root or root / "knowledge_base/security_property_templates"
    ).resolve()
    governance = KnowledgeGovernanceIndex(
        selected, template_library_root=template_library,
    )
    required_governance_inputs = {"models_jsonl", "templates_jsonl", "source_registry"}
    if (template_library / "validation_results.jsonl").is_file():
        required_governance_inputs.add("template_validation_results")
    if (root / "knowledge_base/protocol_census/source_manifest.json").is_file():
        required_governance_inputs.add("protocol_census_source_manifest")
    if (root / "benchmarks/effectiveness/verifier-search-repair-v1.json").is_file():
        required_governance_inputs.add("phase4_benchmark")
    if not required_governance_inputs.issubset(governance.manifest.get("input_sha256", {})):
        raise ValueError("governance manifest missing required input hashes")
    if len(governance.by_id) != int(governance.manifest["document_count"]):
        raise ValueError("governance document count or document IDs mismatch")
    authorized = sum(
        "generation" in document.get("allowed_capabilities", [])
        for document in governance.by_id.values()
    )
    if authorized != int(governance.manifest["generation_document_count"]):
        raise ValueError("governance generation count mismatch")

    model = ModelLevelIndex(
        root, governance_root=selected, template_library_root=template_library,
    )
    required_model_inputs = {
        "models_jsonl", "chunks_sqlite3", "governance_manifest", "governance_documents"
    }
    if not required_model_inputs.issubset(model.manifest.get("input_sha256", {})):
        raise ValueError("model-level manifest missing required input hashes")
    model_integrity, model_counts = _integrity_and_counts(
        model.path, ("models", "model_chunks")
    )
    if model_integrity != "ok":
        raise ValueError(f"model-level SQLite integrity failed: {model_integrity}")
    if model_counts["models"] != int(model.manifest["model_count"]):
        raise ValueError("model-level row count mismatch")
    if model_counts["model_chunks"] != int(model.manifest["model_chunk_link_count"]):
        raise ValueError("model-level chunk-link count mismatch")

    graph_path = selected / "cross_protocol_graph.sqlite3"
    graph = CrossProtocolGraphRag(
        graph_path,
        selected / "cross_protocol_graph_manifest.json",
        root / "knowledge_base/active/tamarin_rag.sqlite3",
        governance,
    )
    required_graph_inputs = {
        "documents", "duplicate_clusters", "model_catalog", "governance_manifest"
    }
    if not required_graph_inputs.issubset(graph.manifest.get("input_sha256", {})):
        raise ValueError("graph manifest missing required input hashes")
    graph_inputs = {
        "documents": selected / "documents.jsonl",
        "duplicate_clusters": selected / "duplicate_clusters.json",
        "model_catalog": root / "knowledge_base/active/model_catalog.sqlite3",
        "governance_manifest": selected / "manifest.json",
    }
    for name, expected in graph.manifest["input_sha256"].items():
        path = graph_inputs.get(name)
        if path is None or sha256_file(path) != expected:
            raise ValueError(f"graph input hash mismatch: {name}")
    graph_integrity, graph_counts = _integrity_and_counts(graph_path, ("nodes", "edges"))
    if graph_integrity != "ok" or graph.manifest.get("sqlite_integrity") != "ok":
        raise ValueError(f"cross-protocol graph SQLite integrity failed: {graph_integrity}")
    for table in ("nodes", "edges"):
        if graph_counts[table] != int(graph.manifest[table]):
            raise ValueError(f"cross-protocol graph {table} count mismatch")
    if int(graph.manifest["isolated_nodes"]):
        raise ValueError("cross-protocol graph contains isolated nodes")

    return {
        "schema_version": "sylph-tr.governance-bundle-validation/1.0",
        "status": "valid",
        "repository_root": str(root),
        "governance_root": str(selected),
        "governance_corpus_hash": governance.corpus_hash,
        "document_count": len(governance.by_id),
        "generation_document_count": authorized,
        "model_count": model_counts["models"],
        "graph_node_count": graph_counts["nodes"],
        "graph_edge_count": graph_counts["edges"],
        "sqlite_integrity": {
            "model_level": model_integrity,
            "cross_protocol_graph": graph_integrity,
        },
    }


def build_staged_governance_bundle(
    repository_root: Path, output_root: Path,
    *, template_library_root: Path | None = None,
) -> dict[str, Any]:
    """Build three bound artifacts in a new directory without replacing active data."""
    root = repository_root.resolve()
    selected = output_root.resolve()
    if selected.parent != (root / "knowledge_base").resolve():
        raise ValueError("staged governance root must be inside repository knowledge_base")
    if selected.name == "governance":
        raise ValueError("refusing to build over active governance")
    if selected.exists() or selected.is_symlink():
        raise FileExistsError(f"staged governance root already exists: {selected}")

    selected.mkdir()
    governance_manifest = build_governance(
        root, selected, template_library_root=template_library_root,
    )
    if governance_manifest["violations"] or governance_manifest["benchmark_generation_leakage_count"]:
        raise ValueError("staged governance build contains policy violations")
    build_model_level_index(
        root, governance_root=selected, template_library_root=template_library_root,
    )
    build_cross_protocol_graph(selected)
    return validate_governance_bundle(
        root, selected, template_library_root=template_library_root,
    )


def activate_staged_governance_bundle(
    repository_root: Path,
    staging_root: Path,
    archive_root: Path,
    *,
    expected_corpus_hash: str,
) -> dict[str, Any]:
    """Switch a prevalidated stage while retaining and restoring the old directory."""
    root = repository_root.resolve()
    base = (root / "knowledge_base").resolve()
    if staging_root.is_symlink() or archive_root.is_symlink():
        raise ValueError("governance switch paths must not be symbolic links")
    stage = staging_root.resolve()
    archive = archive_root.resolve()
    active = base / "governance"
    if stage.parent != base or stage == active:
        raise ValueError("staged governance root must be a non-active child of knowledge_base")
    if archive.parent != base or archive.name in {"governance", stage.name}:
        raise ValueError("archive root must be a separate child of knowledge_base")
    if not active.is_dir() or active.is_symlink():
        raise FileNotFoundError("active governance directory is missing or a symbolic link")
    if archive.exists() or archive.is_symlink():
        raise FileExistsError(f"governance archive already exists: {archive}")

    staged_report = validate_governance_bundle(root, stage)
    if staged_report["governance_corpus_hash"] != expected_corpus_hash:
        raise ValueError("expected governance corpus hash does not match staged bundle")

    active.rename(archive)
    try:
        stage.rename(active)
        active_report = validate_governance_bundle(root, active)
        if active_report["governance_corpus_hash"] != expected_corpus_hash:
            raise ValueError("activated governance corpus hash changed during switch")
    except Exception as exc:
        rollback_errors: list[str] = []
        if active.exists() and not stage.exists():
            try:
                active.rename(stage)
            except OSError as error:
                rollback_errors.append(f"could not return new bundle to stage: {error}")
        if archive.exists() and not active.exists():
            try:
                archive.rename(active)
            except OSError as error:
                rollback_errors.append(f"could not restore prior active bundle: {error}")
        if rollback_errors:
            raise RuntimeError(
                f"governance switch failed: {exc}; rollback failed: {'; '.join(rollback_errors)}"
            ) from exc
        raise

    return {
        **active_report,
        "status": "activated",
        "active_root": str(active),
        "archived_previous_root": str(archive),
    }


__all__ = [
    "activate_staged_governance_bundle",
    "build_staged_governance_bundle",
    "validate_governance_bundle",
]
