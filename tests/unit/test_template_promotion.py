from __future__ import annotations

from pathlib import Path
import json
import os
import subprocess
import sys

import pytest

from sylph_tr.rag.template_promotion import switch_stage_directories


def _directory_pair(base: Path, name: str) -> tuple[Path, Path, Path]:
    active = base / name
    stage = base / f"{name}-stage"
    archive = base / f"{name}-archive"
    active.mkdir()
    stage.mkdir()
    (active / "identity.txt").write_text("old", encoding="utf-8")
    (stage / "identity.txt").write_text("new", encoding="utf-8")
    return active, stage, archive


def test_template_bundle_switch_keeps_archives_and_new_active_dirs(tmp_path: Path) -> None:
    base = tmp_path / "knowledge_base"
    base.mkdir()
    pairs = [_directory_pair(base, name) for name in ("templates", "governance")]

    result = switch_stage_directories(
        pairs,
        after_switch=lambda: {"status": "validated"},
    )

    assert result == {"status": "validated"}
    for active, stage, archive in pairs:
        assert (active / "identity.txt").read_text(encoding="utf-8") == "new"
        assert not stage.exists()
        assert (archive / "identity.txt").read_text(encoding="utf-8") == "old"


def test_template_bundle_switch_restores_every_dir_when_postcheck_fails(tmp_path: Path) -> None:
    base = tmp_path / "knowledge_base"
    base.mkdir()
    pairs = [_directory_pair(base, name) for name in ("templates", "governance", "vectors")]

    def reject() -> dict:
        raise ValueError("post-switch validation failed")

    with pytest.raises(ValueError, match="post-switch validation failed"):
        switch_stage_directories(pairs, after_switch=reject)

    for active, stage, archive in pairs:
        assert (active / "identity.txt").read_text(encoding="utf-8") == "old"
        assert (stage / "identity.txt").read_text(encoding="utf-8") == "new"
        assert not archive.exists()


def test_template_bundle_switch_restores_partial_rename_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path / "knowledge_base"
    base.mkdir()
    pairs = [_directory_pair(base, name) for name in ("templates", "governance")]
    original_rename = Path.rename

    def fail_second_stage(path: Path, target: Path) -> Path:
        if path == pairs[1][1]:
            raise OSError("stage locked by a reader")
        return original_rename(path, target)

    monkeypatch.setattr(Path, "rename", fail_second_stage)
    with pytest.raises(OSError, match="stage locked"):
        switch_stage_directories(pairs, after_switch=lambda: {})

    for active, stage, archive in pairs:
        assert (active / "identity.txt").read_text(encoding="utf-8") == "old"
        assert (stage / "identity.txt").read_text(encoding="utf-8") == "new"
        assert not archive.exists()


def test_template_bundle_switch_retries_temporary_directory_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path / "knowledge_base"
    base.mkdir()
    pairs = [_directory_pair(base, name) for name in ("templates", "semantic")]
    original_rename = Path.rename
    failures = 0

    def transient_lock(path: Path, target: Path) -> Path:
        nonlocal failures
        if path == pairs[1][0] and failures == 0:
            failures += 1
            raise PermissionError("temporary indexer handle")
        return original_rename(path, target)

    monkeypatch.setattr(Path, "rename", transient_lock)
    report = switch_stage_directories(pairs, after_switch=lambda: {"status": "valid"})

    assert report["status"] == "valid"
    assert failures == 1
    for active, stage, archive in pairs:
        assert (active / "identity.txt").read_text(encoding="utf-8") == "new"
        assert (archive / "identity.txt").read_text(encoding="utf-8") == "old"
        assert not stage.exists()


def test_template_bundle_switch_refuses_existing_archive_without_any_move(tmp_path: Path) -> None:
    base = tmp_path / "knowledge_base"
    base.mkdir()
    pairs = [_directory_pair(base, name) for name in ("templates", "governance")]
    pairs[1][2].mkdir()
    (pairs[1][2] / "identity.txt").write_text("existing archive", encoding="utf-8")

    with pytest.raises(FileExistsError, match="archive"):
        switch_stage_directories(pairs, after_switch=lambda: {})

    for active, stage, _ in pairs:
        assert (active / "identity.txt").read_text(encoding="utf-8") == "old"
        assert (stage / "identity.txt").read_text(encoding="utf-8") == "new"
    assert (pairs[1][2] / "identity.txt").read_text(encoding="utf-8") == "existing archive"


def test_historical_rollback_cli_rejects_incomplete_archive_without_moving_active(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "repository"
    kb = repository / "knowledge_base"
    kb.mkdir(parents=True)
    names = ("security_property_templates", "governance", "hybrid_retrieval", "vector_store")
    for name in names:
        active = kb / name
        active.mkdir()
        (active / "identity.txt").write_text("current", encoding="utf-8")
    old_template = kb / "old-template"
    old_template.mkdir()
    command = [
        sys.executable,
        str(Path(__file__).resolve().parents[2] / "tools/rag/rollback_template_promotion_bundle.py"),
        "--repository-root", str(repository),
        "--archived-template-library-root", str(old_template),
        "--archived-governance-root", str(kb / "missing-governance"),
        "--archived-semantic-root", str(kb / "missing-semantic"),
        "--archived-neural-root", str(kb / "missing-neural"),
        "--archive-tag", "rollback-test",
        "--expected-governance-corpus-hash", "a" * 64,
        "--services-stopped",
    ]

    result = subprocess.run(
        command, capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"}, check=False,
    )

    assert result.returncode == 1
    assert json.loads(result.stdout)["status"] == "failed"
    for name in names:
        assert (kb / name / "identity.txt").read_text(encoding="utf-8") == "current"
