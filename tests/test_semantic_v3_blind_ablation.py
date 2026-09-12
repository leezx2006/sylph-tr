from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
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


def test_plan_only_builds_75_runs_without_loading_hidden_oracle(tmp_path, monkeypatch) -> None:
    runner = _load_runner()
    reads: list[Path] = []
    original_read = runner._read

    def audited_read(path: Path):
        reads.append(Path(path))
        return original_read(path)

    monkeypatch.setattr(runner, "_read", audited_read)
    monkeypatch.setattr(
        sys,
        "argv",
        [str(RUNNER_PATH), "--output", str(tmp_path / "experiment")],
    )

    assert runner.main() == 0
    assert not any(path.name == "blind-oracle.json" for path in reads)
    plan = json.loads((tmp_path / "experiment" / "experiment-plan.json").read_text(encoding="utf-8"))
    assert plan["run_count"] == 75
    assert plan["oracle_loaded_during_generation"] is False
    assert {row["arm"] for row in plan["runs"]} == {"A", "B", "C", "D", "E"}
    assert len({row["target_family_id"] for row in plan["runs"]}) == 15


def test_public_requirement_text_is_available_for_every_blind_family() -> None:
    runner = _load_runner()
    split = runner._read(ROOT / "knowledge_base" / "semantic_sketches-v3" / "blind-splits.json")
    for task in split["leave_one_family_out_tasks"]:
        text = runner._requirement_text(task["target_family_id"])
        assert text
        assert "secure_choices" not in text
        assert "diagnostic_id" not in text


def test_existing_plan_is_immutable(tmp_path, monkeypatch) -> None:
    runner = _load_runner()
    output = tmp_path / "experiment"
    monkeypatch.setattr(sys, "argv", [str(RUNNER_PATH), "--output", str(output)])
    assert runner.main() == 0
    frozen = (output / "experiment-plan.json").read_bytes()

    monkeypatch.setattr(sys, "argv", [str(RUNNER_PATH), "--output", str(output)])
    assert runner.main() == 0
    assert (output / "experiment-plan.json").read_bytes() == frozen
