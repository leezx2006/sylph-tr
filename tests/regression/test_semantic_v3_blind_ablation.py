from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
RUNNER_PATH = ROOT / "tools" / "evaluation" / "run_semantic_v3_blind_ablation.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("semantic_v3_blind_ablation", RUNNER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_planner_help_does_not_require_legacy_execution_runtime(tmp_path) -> None:
    """A retired execution dependency must not prevent public planner usage."""
    import_guard = """
import importlib.abc
import runpy
import sys

class NoLegacyExecution(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == 'sylph_tr.benchmark.semantic_v3_workflow':
            raise ModuleNotFoundError('legacy execution runtime is unavailable')
        return None

sys.meta_path.insert(0, NoLegacyExecution())
sys.argv = [sys.argv[1], '--help']
runpy.run_path(sys.argv[0], run_name='__main__')
"""
    result = subprocess.run(
        [sys.executable, "-B", "-c", import_guard, str(RUNNER_PATH)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert "--arm" in result.stdout
    assert "--output" in result.stdout
    assert list(tmp_path.iterdir()) == []
