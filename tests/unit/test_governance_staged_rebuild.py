from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from sylph_tr.rag import governance as governance_module
from sylph_tr.rag import cross_protocol_graph as graph_module
from sylph_tr.rag.cross_protocol_graph import CrossProtocolGraphRag, build_cross_protocol_graph
from sylph_tr.rag.governance import (
    KnowledgeGovernanceIndex,
    build_governance,
    canonical_json,
    sha256_file,
    sha256_text,
)
from sylph_tr.rag import governance_bundle as bundle_module
from sylph_tr.rag import model_level as model_level_module
from sylph_tr.rag.governance_bundle import (
    activate_staged_governance_bundle,
    validate_governance_bundle,
)
from sylph_tr.rag.model_level import ModelLevelIndex, build_model_level_index


ROOT = Path(__file__).resolve().parents[2]


def _empty_repository(tmp_path: Path) -> Path:
    root = tmp_path / "repository"
    active = root / "knowledge_base" / "active"
    templates = root / "knowledge_base" / "security_property_templates"
    active.mkdir(parents=True)
    templates.mkdir(parents=True)
    (root / "knowledge_base" / "source_registry.json").write_text(
        json.dumps({"schema_version": "1.0", "captured_at": "2026-09-29", "sources": []}),
        encoding="utf-8",
    )
    (active / "models.jsonl").write_text("", encoding="utf-8")
    (templates / "templates.jsonl").write_text("", encoding="utf-8")
    with sqlite3.connect(active / "tamarin_rag.sqlite3") as connection:
        connection.execute("CREATE TABLE chunks (chunk_id TEXT PRIMARY KEY, metadata_json TEXT NOT NULL)")
    with sqlite3.connect(active / "model_catalog.sqlite3") as connection:
        connection.execute("CREATE TABLE models (model_id TEXT PRIMARY KEY)")
    return root


def _empty_staged_repository(tmp_path: Path) -> tuple[Path, Path, dict]:
    root = _empty_repository(tmp_path)
    staged = root / "knowledge_base" / "governance-staged"
    governed = build_governance(root, staged)
    return root, staged, governed


def test_direct_governance_build_preserves_nonempty_active_directory(tmp_path: Path) -> None:
    root = _empty_repository(tmp_path)
    active_governance = root / "knowledge_base" / "governance"
    active_governance.mkdir()
    sentinel = active_governance / "sentinel.txt"
    sentinel.write_text("existing governance", encoding="utf-8")

    with pytest.raises(FileExistsError, match="governance output directory is not empty"):
        build_governance(root)

    assert sentinel.read_text(encoding="utf-8") == "existing governance"
    assert sorted(path.name for path in active_governance.iterdir()) == ["sentinel.txt"]


def test_model_level_build_uses_selected_staged_governance(tmp_path: Path) -> None:
    root, staged, governed = _empty_staged_repository(tmp_path)

    result = build_model_level_index(
        root, staged / "model_level.sqlite3", governance_root=staged
    )

    assert result["governance_corpus_hash"] == governed["corpus_hash"]
    assert (staged / "model_level.sqlite3").is_file()
    assert (staged / "model_level_manifest.json").is_file()
    assert not (root / "knowledge_base" / "governance").exists()


def test_model_level_build_preserves_existing_index_file(tmp_path: Path) -> None:
    root, staged, _ = _empty_staged_repository(tmp_path)
    output = staged / "model_level.sqlite3"
    output.write_bytes(b"existing index sentinel")

    with pytest.raises(FileExistsError, match="model-level index output already exists"):
        build_model_level_index(root, governance_root=staged)

    assert output.read_bytes() == b"existing index sentinel"
    assert not (staged / "model_level_manifest.json").exists()


def test_graph_build_preserves_existing_index_file(tmp_path: Path) -> None:
    _, staged, _ = _empty_staged_repository(tmp_path)
    output = staged / "cross_protocol_graph.sqlite3"
    output.write_bytes(b"existing graph sentinel")

    with pytest.raises(FileExistsError, match="cross-protocol graph output already exists"):
        build_cross_protocol_graph(staged)

    assert output.read_bytes() == b"existing graph sentinel"
    assert not (staged / "cross_protocol_graph_manifest.json").exists()


def test_model_level_build_preserves_existing_manifest(tmp_path: Path) -> None:
    root, staged, _ = _empty_staged_repository(tmp_path)
    manifest = staged / "model_level_manifest.json"
    manifest.write_bytes(b"existing manifest sentinel")

    with pytest.raises(FileExistsError, match="model-level manifest already exists"):
        build_model_level_index(root, governance_root=staged)

    assert manifest.read_bytes() == b"existing manifest sentinel"
    assert not (staged / "model_level.sqlite3").exists()


def test_graph_build_preserves_existing_manifest(tmp_path: Path) -> None:
    _, staged, _ = _empty_staged_repository(tmp_path)
    manifest = staged / "cross_protocol_graph_manifest.json"
    manifest.write_bytes(b"existing manifest sentinel")

    with pytest.raises(FileExistsError, match="cross-protocol graph manifest already exists"):
        build_cross_protocol_graph(staged)

    assert manifest.read_bytes() == b"existing manifest sentinel"
    assert not (staged / "cross_protocol_graph.sqlite3").exists()


def test_governance_manifest_pins_census_source_manifest(tmp_path: Path) -> None:
    root = _empty_repository(tmp_path)
    census = root / "knowledge_base" / "protocol_census" / "source_manifest.json"
    census.parent.mkdir()
    census.write_text(json.dumps({"audited_at": "2026-09-29", "sources": []}), encoding="utf-8")
    staged = root / "knowledge_base" / "governance-staged"

    manifest = build_governance(root, staged)

    assert manifest["input_sha256"]["protocol_census_source_manifest"] == sha256_file(census)
    assert KnowledgeGovernanceIndex(staged).corpus_hash == manifest["corpus_hash"]
    census.write_text(json.dumps({"audited_at": "2026-09-30", "sources": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="governance input hash mismatch: protocol_census_source_manifest"):
        KnowledgeGovernanceIndex(staged)


def test_governance_loader_rejects_changed_template_proof_report(tmp_path: Path) -> None:
    root = _empty_repository(tmp_path)
    report = root / "knowledge_base" / "security_property_templates" / "validation_results.jsonl"
    report.write_text('{"template_id":"A","pair_passed":false}\n', encoding="utf-8")
    staged = root / "knowledge_base" / "governance-staged"

    build_governance(root, staged)
    assert KnowledgeGovernanceIndex(staged).manifest["document_count"] == 0
    report.write_text('{"template_id":"A","pair_passed":true}\n', encoding="utf-8")

    with pytest.raises(ValueError, match="template_validation_results"):
        KnowledgeGovernanceIndex(staged)


def test_staged_bundle_can_bind_external_template_library_before_switch(tmp_path: Path) -> None:
    root = _empty_repository(tmp_path)
    candidate = tmp_path / "template-candidate"
    candidate.mkdir()
    (candidate / "templates.jsonl").write_text("\n", encoding="utf-8")
    report = candidate / "validation_results.jsonl"
    report.write_text('{"template_id":"A","pair_passed":false}\n', encoding="utf-8")
    stage = root / "knowledge_base/governance-template-candidate"

    built = bundle_module.build_staged_governance_bundle(
        root, stage, template_library_root=candidate,
    )

    assert built["status"] == "valid"
    assert KnowledgeGovernanceIndex(
        stage, template_library_root=candidate,
    ).manifest["input_sha256"]["templates_jsonl"] == sha256_file(candidate / "templates.jsonl")
    with pytest.raises(ValueError, match="template_validation_results"):
        KnowledgeGovernanceIndex(stage)
    report.write_text('{"template_id":"A","pair_passed":true}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="template_validation_results"):
        validate_governance_bundle(root, stage, template_library_root=candidate)


def test_governance_build_rejects_template_proof_report_changed_mid_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _empty_repository(tmp_path)
    report = root / "knowledge_base" / "security_property_templates" / "validation_results.jsonl"
    report.write_text('{"template_id":"A","pair_passed":false}\n', encoding="utf-8")
    original_registry = governance_module.SourceRegistry

    class MutatingRegistry(original_registry):
        def __init__(self, path: Path) -> None:
            super().__init__(path)
            report.write_text('{"template_id":"A","pair_passed":true}\n', encoding="utf-8")

    monkeypatch.setattr(governance_module, "SourceRegistry", MutatingRegistry)
    with pytest.raises(ValueError, match="governance input changed during build: template_validation_results"):
        build_governance(root, root / "knowledge_base" / "governance-staged")


@pytest.mark.parametrize("changed_input", ["source_registry", "protocol_census_source_manifest"])
def test_governance_build_rejects_source_input_change_mid_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed_input: str
) -> None:
    root = _empty_repository(tmp_path)
    census = root / "knowledge_base" / "protocol_census" / "source_manifest.json"
    census.parent.mkdir()
    census.write_text(json.dumps({"audited_at": "2026-09-29", "sources": []}), encoding="utf-8")
    source_registry = root / "knowledge_base" / "source_registry.json"
    target = source_registry if changed_input == "source_registry" else census
    original_registry = governance_module.SourceRegistry

    class MutatingRegistry(original_registry):
        def __init__(self, path: Path) -> None:
            super().__init__(path)
            target.write_text(
                json.dumps({"captured_at": "2026-09-30", "sources": []}), encoding="utf-8"
            )

    monkeypatch.setattr(governance_module, "SourceRegistry", MutatingRegistry)
    with pytest.raises(ValueError, match=f"governance input changed during build: {changed_input}"):
        build_governance(root, root / "knowledge_base" / "governance-staged")


def test_model_level_index_loads_selected_staged_governance(tmp_path: Path) -> None:
    root, staged, governed = _empty_staged_repository(tmp_path)
    build_model_level_index(root, governance_root=staged)

    loaded = ModelLevelIndex(root, governance_root=staged)

    assert loaded.stats()["governance_corpus_hash"] == governed["corpus_hash"]
    assert not (root / "knowledge_base" / "governance").exists()


def test_model_level_build_rejects_models_changed_after_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, staged, _ = _empty_staged_repository(tmp_path)
    models_path = root / "knowledge_base" / "active" / "models.jsonl"
    chunks_path = root / "knowledge_base" / "active" / "tamarin_rag.sqlite3"
    original_connect = model_level_module.sqlite3.connect

    def change_after_models_read(database: str | Path, *args: object, **kwargs: object):
        if Path(database) == chunks_path:
            models_path.write_text("\n", encoding="utf-8")
        return original_connect(database, *args, **kwargs)

    monkeypatch.setattr(model_level_module.sqlite3, "connect", change_after_models_read)
    with pytest.raises(ValueError, match="model-level input changed during build: models_jsonl"):
        build_model_level_index(root, governance_root=staged)


def test_graph_build_rejects_catalog_changed_after_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, staged, _ = _empty_staged_repository(tmp_path)
    catalog_path = root / "knowledge_base" / "active" / "model_catalog.sqlite3"
    output_path = staged / "cross_protocol_graph.sqlite3"
    original_connect = graph_module.sqlite3.connect

    def change_after_catalog_read(database: str | Path, *args: object, **kwargs: object):
        if Path(database) == output_path:
            with original_connect(catalog_path) as connection:
                connection.execute("INSERT INTO models(model_id) VALUES ('changed')")
        return original_connect(database, *args, **kwargs)

    monkeypatch.setattr(graph_module.sqlite3, "connect", change_after_catalog_read)
    with pytest.raises(ValueError, match="cross-protocol graph input changed during build: model_catalog"):
        build_cross_protocol_graph(staged)


def test_graph_build_rejects_governance_manifest_changed_after_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, staged, _ = _empty_staged_repository(tmp_path)
    governance_manifest = staged / "manifest.json"
    output_path = staged / "cross_protocol_graph.sqlite3"
    original_connect = graph_module.sqlite3.connect

    def change_after_governance_read(database: str | Path, *args: object, **kwargs: object):
        if Path(database) == output_path:
            manifest = json.loads(governance_manifest.read_text(encoding="utf-8"))
            manifest["unexpected_change"] = True
            governance_manifest.write_text(json.dumps(manifest), encoding="utf-8")
        return original_connect(database, *args, **kwargs)

    monkeypatch.setattr(graph_module.sqlite3, "connect", change_after_governance_read)
    with pytest.raises(ValueError, match="cross-protocol graph input changed during build: governance_manifest"):
        build_cross_protocol_graph(staged)


def test_model_level_cli_builds_from_staged_governance(tmp_path: Path) -> None:
    root, staged, governed = _empty_staged_repository(tmp_path)
    script = ROOT / "tools" / "rag" / "build_model_level_index.py"

    result = subprocess.run(
        [
            sys.executable, "-B", str(script),
            "--repository-root", str(root),
            "--governance-root", str(staged),
            "--output", str(staged / "model_level.sqlite3"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    manifest = json.loads(result.stdout)
    assert manifest["governance_corpus_hash"] == governed["corpus_hash"]
    assert not (root / "knowledge_base" / "governance").exists()


def test_graph_cli_builds_from_staged_governance(tmp_path: Path) -> None:
    root, staged, governed = _empty_staged_repository(tmp_path)
    script = ROOT / "tools" / "rag" / "build_cross_protocol_graph.py"

    result = subprocess.run(
        [
            sys.executable, "-B", str(script),
            "--repository-root", str(root),
            "--governance-root", str(staged),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    manifest = json.loads(result.stdout)
    assert manifest["governance_corpus_hash"] == governed["corpus_hash"]
    assert manifest["sqlite_integrity"] == "ok"
    assert (staged / "cross_protocol_graph.sqlite3").is_file()
    assert not (root / "knowledge_base" / "governance").exists()


def _complete_staged_bundle(tmp_path: Path) -> tuple[Path, Path, dict]:
    root, staged, governed = _empty_staged_repository(tmp_path)
    build_model_level_index(root, governance_root=staged)
    build_cross_protocol_graph(staged)
    return root, staged, governed


def test_staged_bundle_validates_before_activation(tmp_path: Path) -> None:
    root, staged, governed = _complete_staged_bundle(tmp_path)

    result = validate_governance_bundle(root, staged)

    assert result["status"] == "valid"
    assert result["governance_corpus_hash"] == governed["corpus_hash"]
    assert result["sqlite_integrity"] == {"model_level": "ok", "cross_protocol_graph": "ok"}
    assert not (root / "knowledge_base" / "governance").exists()


def test_staged_bundle_rejects_changed_source_registry(tmp_path: Path) -> None:
    root, staged, _ = _complete_staged_bundle(tmp_path)
    (root / "knowledge_base" / "source_registry.json").write_text(
        json.dumps({"schema_version": "1.0", "captured_at": "2026-09-30", "sources": []}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="governance input hash mismatch: source_registry"):
        validate_governance_bundle(root, staged)


def test_staged_bundle_rejects_changed_graph_catalog(tmp_path: Path) -> None:
    root, staged, _ = _complete_staged_bundle(tmp_path)
    with sqlite3.connect(root / "knowledge_base" / "active" / "model_catalog.sqlite3") as connection:
        connection.execute("INSERT INTO models(model_id) VALUES ('new-model')")

    with pytest.raises(ValueError, match="graph input hash mismatch: model_catalog"):
        validate_governance_bundle(root, staged)


def test_direct_graph_load_rejects_changed_model_catalog(tmp_path: Path) -> None:
    root, staged, _ = _complete_staged_bundle(tmp_path)
    with sqlite3.connect(root / "knowledge_base" / "active" / "model_catalog.sqlite3") as connection:
        connection.execute("INSERT INTO models(model_id) VALUES ('changed')")

    with pytest.raises(ValueError, match="cross-protocol graph input hash mismatch: model_catalog"):
        CrossProtocolGraphRag(
            staged / "cross_protocol_graph.sqlite3",
            staged / "cross_protocol_graph_manifest.json",
            root / "knowledge_base" / "active" / "tamarin_rag.sqlite3",
            KnowledgeGovernanceIndex(staged),
        )


def test_staged_bundle_rejects_missing_model_input_binding(tmp_path: Path) -> None:
    root, staged, _ = _complete_staged_bundle(tmp_path)
    path = staged / "model_level_manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    del manifest["input_sha256"]["governance_documents"]
    manifest["manifest_sha256"] = sha256_text(canonical_json({
        key: value for key, value in manifest.items() if key != "manifest_sha256"
    }))
    path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="model-level manifest missing required input hashes"):
        validate_governance_bundle(root, staged)


@pytest.mark.parametrize("missing_input", ["model_catalog", "governance_manifest"])
def test_staged_bundle_rejects_missing_graph_input_binding(
    tmp_path: Path, missing_input: str
) -> None:
    root, staged, _ = _complete_staged_bundle(tmp_path)
    path = staged / "cross_protocol_graph_manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    del manifest["input_sha256"][missing_input]
    manifest["manifest_contract_sha256"] = sha256_text(canonical_json({
        key: value for key, value in manifest.items() if key != "manifest_contract_sha256"
    }))
    path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="graph manifest missing required input hashes"):
        validate_governance_bundle(root, staged)


def test_staged_bundle_validation_cli_reports_success(tmp_path: Path) -> None:
    root, staged, governed = _complete_staged_bundle(tmp_path)
    script = ROOT / "tools" / "rag" / "validate_governance_bundle.py"

    result = subprocess.run(
        [
            sys.executable, "-B", str(script),
            "--repository-root", str(root),
            "--governance-root", str(staged),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "valid"
    assert report["governance_corpus_hash"] == governed["corpus_hash"]
    assert not (root / "knowledge_base" / "governance").exists()


def test_bundle_builder_cli_creates_and_validates_new_stage(tmp_path: Path) -> None:
    root = _empty_repository(tmp_path)
    staged = root / "knowledge_base" / "governance-stage-new"
    script = ROOT / "tools" / "rag" / "build_governance_bundle.py"

    result = subprocess.run(
        [
            sys.executable, "-B", str(script),
            "--repository-root", str(root),
            "--output-root", str(staged),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["status"] == "valid"
    assert (staged / "manifest.json").is_file()
    assert (staged / "model_level_manifest.json").is_file()
    assert (staged / "cross_protocol_graph_manifest.json").is_file()
    assert not (root / "knowledge_base" / "governance").exists()


@pytest.mark.parametrize("existing", [False, True])
def test_bundle_builder_cli_refuses_active_or_existing_stage(
    tmp_path: Path, existing: bool
) -> None:
    root = _empty_repository(tmp_path)
    output = root / "knowledge_base" / ("governance-staged" if existing else "governance")
    if existing:
        output.mkdir()
        (output / "sentinel.txt").write_text("preserve", encoding="utf-8")
    script = ROOT / "tools" / "rag" / "build_governance_bundle.py"

    result = subprocess.run(
        [
            sys.executable, "-B", str(script),
            "--repository-root", str(root),
            "--output-root", str(output),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert json.loads(result.stdout)["status"] == "failed"
    if existing:
        assert (output / "sentinel.txt").read_text(encoding="utf-8") == "preserve"
    else:
        assert not output.exists()


def test_staged_bundle_activation_archives_previous_directory(tmp_path: Path) -> None:
    root, staged, governed = _complete_staged_bundle(tmp_path)
    active = root / "knowledge_base" / "governance"
    archive = root / "knowledge_base" / "governance-archive-test"
    active.mkdir()
    (active / "sentinel.txt").write_text("old bundle", encoding="utf-8")

    result = activate_staged_governance_bundle(
        root, staged, archive, expected_corpus_hash=governed["corpus_hash"]
    )

    assert result["status"] == "activated"
    assert result["governance_corpus_hash"] == governed["corpus_hash"]
    assert (archive / "sentinel.txt").read_text(encoding="utf-8") == "old bundle"
    assert (active / "manifest.json").is_file()
    assert not staged.exists()
    assert validate_governance_bundle(root, active)["status"] == "valid"


def test_staged_bundle_activation_rejects_wrong_pin_without_moves(tmp_path: Path) -> None:
    root, staged, _ = _complete_staged_bundle(tmp_path)
    active = root / "knowledge_base" / "governance"
    archive = root / "knowledge_base" / "governance-archive-test"
    active.mkdir()
    (active / "sentinel.txt").write_text("old bundle", encoding="utf-8")

    with pytest.raises(ValueError, match="expected governance corpus hash"):
        activate_staged_governance_bundle(root, staged, archive, expected_corpus_hash="0" * 64)

    assert (active / "sentinel.txt").is_file()
    assert (staged / "manifest.json").is_file()
    assert not archive.exists()


def test_staged_bundle_activation_rolls_back_failed_postcheck(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, staged, governed = _complete_staged_bundle(tmp_path)
    active = root / "knowledge_base" / "governance"
    archive = root / "knowledge_base" / "governance-archive-test"
    active.mkdir()
    (active / "sentinel.txt").write_text("old bundle", encoding="utf-8")
    original_validate = bundle_module.validate_governance_bundle

    def fail_after_move(repository_root: Path, governance_root: Path) -> dict:
        result = original_validate(repository_root, governance_root)
        if governance_root.resolve() == active.resolve():
            raise ValueError("injected post-activation failure")
        return result

    monkeypatch.setattr(bundle_module, "validate_governance_bundle", fail_after_move)
    with pytest.raises(ValueError, match="injected post-activation failure"):
        activate_staged_governance_bundle(
            root, staged, archive, expected_corpus_hash=governed["corpus_hash"]
        )

    assert (active / "sentinel.txt").read_text(encoding="utf-8") == "old bundle"
    assert (staged / "manifest.json").is_file()
    assert not archive.exists()


def test_staged_bundle_activation_cli_switches_validated_stage(tmp_path: Path) -> None:
    root, staged, governed = _complete_staged_bundle(tmp_path)
    active = root / "knowledge_base" / "governance"
    archive = root / "knowledge_base" / "governance-archive-test"
    active.mkdir()
    (active / "sentinel.txt").write_text("old bundle", encoding="utf-8")
    script = ROOT / "tools" / "rag" / "activate_governance_bundle.py"

    result = subprocess.run(
        [
            sys.executable, "-B", str(script),
            "--repository-root", str(root),
            "--staging-root", str(staged),
            "--archive-root", str(archive),
            "--expected-corpus-hash", governed["corpus_hash"],
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout)["status"] == "activated"
    assert (active / "manifest.json").is_file()
    assert (archive / "sentinel.txt").read_text(encoding="utf-8") == "old bundle"
