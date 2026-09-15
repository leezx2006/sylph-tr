from __future__ import annotations

import importlib.util
import hashlib
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "evaluation" / "run_semantic_action_novel_blind.py"
SPEC = importlib.util.spec_from_file_location("run_semantic_action_novel_blind", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def test_public_split_contains_no_oracle_material() -> None:
    public = runner.load_public_experiment(
        ROOT / "benchmarks" / "paper-b" / "novel-protocol-composition-public.json"
    )
    assert len(public["tasks"]) == 2
    assert runner._contains_forbidden_oracle_key(public) is False


def test_stratified_small5_is_public_only_and_balanced() -> None:
    public = runner.load_public_experiment(
        ROOT
        / "benchmarks"
        / "paper-b"
        / "semantic-action-stratified-small5-public.json"
    )
    tiers = [task["difficulty_tier"] for task in public["tasks"]]
    assert tiers.count("L1_basic") == 2
    assert tiers.count("L2_compositional") == 2
    assert tiers.count("L3_stress") == 1
    assert runner._contains_forbidden_oracle_key(public) is False


def test_stratified_small5_scores_follow_frozen_rubric() -> None:
    public = runner.load_public_experiment(
        ROOT
        / "benchmarks"
        / "paper-b"
        / "semantic-action-stratified-small5-public.json"
    )
    rubric = json.loads(
        (
            ROOT
            / "benchmarks"
            / "paper-b"
            / "semantic-action-difficulty-rubric.json"
        ).read_text(encoding="utf-8")
    )
    for task in public["tasks"]:
        assert task["difficulty_score"] == sum(task["difficulty_components"].values())
        bounds = rubric["tiers"][task["difficulty_tier"]]
        assert bounds["score_min"] <= task["difficulty_score"] <= bounds["score_max"]


def test_public_split_fails_closed_on_hidden_key(tmp_path: Path) -> None:
    path = tmp_path / "public.json"
    path.write_text(
        json.dumps({
            "schema_version": runner.PUBLIC_SCHEMA,
            "tasks": [
                {"task_id": "a", "protocol_family": "a", "protocol_id": "A", "natural_language": "a", "hidden_contract": {}},
                {"task_id": "b", "protocol_family": "b", "protocol_id": "B", "natural_language": "b"},
            ],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="hidden/oracle"):
        runner.load_public_experiment(path)


def test_oracle_join_is_refused_until_every_output_is_frozen(tmp_path: Path) -> None:
    public = runner.load_public_experiment(
        ROOT / "benchmarks" / "paper-b" / "novel-protocol-composition-public.json"
    )
    plan = runner._load_or_create_plan(public, tmp_path, "executable_operator")
    runner._state(plan, tmp_path)
    with pytest.raises(RuntimeError, match="before every output is frozen"):
        runner._validated_frozen_rows(tmp_path, plan)


def test_experiment_plan_rejects_budget_drift(tmp_path: Path) -> None:
    public = runner.load_public_experiment(
        ROOT
        / "benchmarks"
        / "paper-b"
        / "semantic-action-stratified-small5-public.json"
    )
    frozen_budget = {
        "cell_timeout_seconds": 7200,
        "model_timeout_seconds": 1800,
        "proof_timeout_seconds": 180,
    }
    plan = runner._load_or_create_plan(
        public, tmp_path, "executable_operator", frozen_budget
    )
    assert plan["execution_budget"] == frozen_budget
    with pytest.raises(RuntimeError, match="immutable"):
        runner._load_or_create_plan(
            public,
            tmp_path,
            "executable_operator",
            {**frozen_budget, "proof_timeout_seconds": 181},
        )


def test_executable_operator_freeze_binds_inputs_and_runtime() -> None:
    freeze = json.loads(
        (
            ROOT / "configs" / "semantic-action-executable-operator-freeze.json"
        ).read_text(encoding="utf-8")
    )
    assert freeze["generation"] == {
        "provider": "codex_app_cli",
        "model": "gpt-5.6-sol",
        "reasoning_effort": "low",
        "model_output_authority": "semantic_actions_only",
    }
    assert freeze["execution_budget"]["model_timeout_seconds"] == 1800
    assert freeze["execution_budget"]["proof_timeout_seconds"] == 180
    bindings = [
        *freeze["split_bindings"].values(),
        freeze["knowledge_bindings"]["vector_manifest"],
        freeze["knowledge_bindings"]["toolchain_lock"],
    ]
    for binding in bindings:
        assert hashlib.sha256((ROOT / binding["path"]).read_bytes()).hexdigest() == (
            binding["sha256"]
        )
    operator = freeze["knowledge_bindings"]["operator_catalog"]
    assert hashlib.sha256((ROOT / operator["path"]).read_bytes()).hexdigest() == (
        operator["file_sha256"]
    )
