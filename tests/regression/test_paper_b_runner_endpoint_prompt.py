from __future__ import annotations

import importlib.util
from pathlib import Path

from sylph_tr.benchmark.paper_b_security_endpoint import (
    paper_b_property_bundle,
    paper_b_required_actions_v2,
)
from sylph_tr.generation.direct_tamarin_generator import RequiredActionSpec


ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "tools" / "evaluation" / "run_paper_b_full_experiment.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("paper_b_runner", RUNNER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _task() -> dict:
    task = {
        "task_id": "prompt-test",
        "security_interface_version": "2.0",
        "natural_language": "Construct an authenticated session.",
        "security_properties": ["executability", "authentication"],
    }
    task["required_actions"] = paper_b_required_actions_v2(task)
    return task


def test_v2_offline_prompts_receive_only_public_security_interface() -> None:
    runner = _load_runner()
    task = _task()
    bundle = paper_b_property_bundle(task)
    required = tuple(
        RequiredActionSpec(row["name"], row["arity"])
        for row in task["required_actions"]
    )
    for method, schema in (
        ("raw_text", runner.raw_source_schema()),
        ("static_action_schema", runner.action_sequence_schema()),
        ("posthoc_action_sequence", runner.action_sequence_schema()),
    ):
        messages = runner.provider_messages(
            task,
            required,
            method=method,
            seed=1,
            schema=schema,
            security_bundle=bundle,
        )
        assert "placing them in a convenient order is not sufficient" in messages[0]["content"]
        assert bundle["property_ast_sha256"] in messages[1]["content"]
        assert '"property_ast":' not in messages[1]["content"]
        assert "SylphTRB_InjectiveAgreement" not in messages[1]["content"]
        assert "public_contract" in messages[1]["content"]


def test_v5_prompt_keeps_bounded_structural_policy() -> None:
    runner = _load_runner()
    task = _task()
    required = tuple(
        RequiredActionSpec(row["name"], row["arity"])
        for row in task["required_actions"]
    )
    messages = runner.provider_messages(
        task,
        required,
        method="posthoc_action_sequence",
        seed=1,
        schema=runner.action_sequence_schema(),
    )
    assert "minimal construction" in messages[0]["content"]
    assert "strictly before" not in messages[0]["content"]
    assert '"backend_owned_security_contract":null' in messages[1]["content"]
