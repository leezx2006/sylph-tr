"""Retired direct entrypoints refuse before catalog, provider or artifact effects."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

import pytest

import sylph_tr.benchmark as public_benchmark
from sylph_tr.benchmark import semantic_v3_workflow as workflow
from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
from sylph_tr.generation import semantic_protocol_sketch as catalog


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "tools" / "generation" / "run_semantic_v3_canonical.py"


@pytest.fixture(autouse=True)
def prohibit_legacy_external_effects(monkeypatch):
    # Catalog authentication reads evaluator-held materials; never let a failing
    # regression reach it. Provider construction can persist a runtime directory.
    def forbidden(*_args, **_kwargs):
        raise AssertionError("retired entrypoint reached catalog/provider/process")

    monkeypatch.setattr(catalog, "_catalog", forbidden)
    monkeypatch.setattr(CodexCliProvider, "__init__", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)


@pytest.mark.parametrize("entrypoint", [
    workflow.run_semantic_v3_workflow,
    public_benchmark.run_semantic_v3_workflow,
])
@pytest.mark.parametrize("requirement", ["Public signature request", ""])
def test_direct_v3_refuses_before_input_catalog_or_artifact_processing(
    tmp_path, entrypoint, requirement,
):
    # Removing the early retirement gate must fail, including through the public
    # package alias and before validation of an empty legacy requirement.
    callbacks = []
    config = workflow.SemanticV3WorkflowConfig(
        tamarin="must-not-run", artifact_dir=tmp_path / "runs",
        proof_store_dir=tmp_path / "proofs",
    )
    with pytest.raises(ValueError) as refused:
        entrypoint(
            run_id="retired", pilot_id="public-test/v3",
            natural_language_requirement=requirement,
            selection_provider=lambda request: callbacks.append(request),
            on_progress=lambda event: callbacks.append(event), config=config,
        )
    assert getattr(refused.value, "code", None) == "legacy_v3_retired"
    assert callbacks == []
    assert list(tmp_path.iterdir()) == []


def _load_cli():
    spec = importlib.util.spec_from_file_location("retired_v3_cli_test", CLI)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("mode", ["provider", "host-default", "selection-file", "blind"])
def test_cli_refuses_every_execution_mode_without_reading_or_writing(
    tmp_path, monkeypatch, capsys, mode,
):
    # A bypass through replay/default-selection must not open its file or load
    # the old catalog. A missing selection file makes accidental reads fail.
    argv = [str(CLI), "public-test/v3", "--requirement", "Public task",
            "--output", str(tmp_path / "output")]
    if mode == "host-default":
        argv += ["--host-default-selection"]
    elif mode == "selection-file":
        argv += ["--selection-file", str(tmp_path / "never-open.json")]
    elif mode == "blind":
        argv += ["--blind-benchmark"]
    monkeypatch.setattr(sys, "argv", argv)
    code = _load_cli().main()
    captured = capsys.readouterr()
    assert code == 2
    refusal = json.loads(captured.err)
    assert refusal["error"] == "legacy_v3_retired"
    assert refusal["accepted"] is False
    assert captured.out == ""
    assert list(tmp_path.iterdir()) == []


def test_retired_cli_help_remains_available_without_execution(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", [str(CLI), "--help"])
    with pytest.raises(SystemExit) as exited:
        _load_cli().main()
    assert exited.value.code == 0
    assert "--requirement" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []
