"""The service launcher must refuse a Python installation bound to another repo."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "tools/environment/verify_repo_import.py"


def _run(repo: Path, python_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECK), "--repository-root", str(repo)],
        env={**os.environ, "PYTHONPATH": str(python_path), "PYTHONUTF8": "1"},
        cwd=repo,
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=20,
        check=False,
    )


def test_current_repository_imports_all_runtime_boundaries() -> None:
    result = _run(ROOT, ROOT / "src")
    assert result.returncode == 0, result.stderr or result.stdout
    report = json.loads(result.stdout)
    assert report["passed"] is True
    assert Path(report["package_root"]).resolve() == (ROOT / "src/sylph_tr").resolve()
    assert set(report["modules"]) == {
        "sylph_tr.runtime.providers.codex_cli_provider",
        "sylph_tr.rag.reviewed_card_runtime",
        "sylph_tr.generation.search.retrieval_search",
    }
    assert all(Path(path).resolve().is_relative_to(ROOT / "src/sylph_tr")
               for path in report["modules"].values())


def test_wrong_python_package_is_rejected_before_service_start(tmp_path: Path) -> None:
    foreign = tmp_path / "foreign"
    package = foreign / "sylph_tr"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text('__version__ = "unrelated"\n', encoding="utf-8")

    result = _run(ROOT, foreign)
    assert result.returncode != 0
    report = json.loads(result.stdout)
    assert report["passed"] is False
    assert report["reason"] == "repository_package_path_mismatch"
    assert Path(report["package_root"]).resolve() == package.resolve()


def test_console_launcher_has_read_only_repository_import_preflight() -> None:
    pwsh = shutil.which("pwsh")
    if pwsh is None:
        pytest.skip("PowerShell is unavailable")
    result = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(ROOT / "tools/environment/start_local_console.ps1"),
         "-Python", sys.executable, "-VerifyOnly"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr or result.stdout
    report = json.loads(result.stdout)
    assert report["mode"] == "verify_only"
    assert report["passed"] is True
    assert Path(report["package_root"]).resolve() == (ROOT / "src/sylph_tr").resolve()
    cache = Path(report["faiss_path_cache"])
    assert cache.anchor.lower() == ROOT.resolve().anchor.lower()
    assert str(cache).isascii()
    assert "backend_pid" not in report and "frontend_pid" not in report
