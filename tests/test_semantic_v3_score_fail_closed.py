"""Disabled legacy scoring must not open oracle, state, or output files."""
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest

from tools.evaluation import run_semantic_v3_blind_ablation as runner


def forbid_experiment_io(monkeypatch):
    reads = Mock(side_effect=AssertionError("experiment read reached"))
    writes = Mock(side_effect=AssertionError("experiment write reached"))
    mkdir = Mock(side_effect=AssertionError("experiment mkdir reached"))
    monkeypatch.setattr(runner, "_read", reads)
    monkeypatch.setattr(runner, "_write_json", writes)
    monkeypatch.setattr(Path, "mkdir", mkdir)
    return reads, writes, mkdir


def test_score_rejects_before_any_experiment_io(monkeypatch):
    calls = forbid_experiment_io(monkeypatch)
    with pytest.raises(RuntimeError, match="legacy.*host.*migration"):
        runner._score(Path("unused-output"), {"A/synthetic"})
    for call in calls:
        call.assert_not_called()


@pytest.mark.parametrize("mode", ["--score", "--execute"])
def test_cli_rejects_legacy_scoring_and_execution_before_io(monkeypatch, mode):
    calls = forbid_experiment_io(monkeypatch)
    provider_discovery = Mock(side_effect=AssertionError("provider discovery reached"))
    monkeypatch.setattr(runner, "_default_cli", provider_discovery)
    monkeypatch.setattr(sys, "argv", ["legacy-v3", mode, "--confirm-model-calls", "--output", "unused-output"])
    with pytest.raises(RuntimeError, match="legacy.*host.*migration"):
        runner.main()
    for call in (*calls, provider_discovery):
        call.assert_not_called()
