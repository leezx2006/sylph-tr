from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "generation" / "run_semantic_action_canonical.py"
SPEC = importlib.util.spec_from_file_location("run_semantic_action_canonical", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def test_cli_uses_the_same_closed_semantic_action_api_contract() -> None:
    payload = runner.canonical_request_payload(
        natural_language="A new protocol requirement.",
        protocol_id="NovelProtocol",
        model="gpt-5.6-sol",
        reasoning_effort="low",
        model_timeout_seconds=1800,
        proof_timeout_seconds=180,
        benchmark_mode=True,
        excluded_family_ids=["novel-family"],
    )

    assert payload["workflow_kind"] == "semantic_action"
    assert payload["provider"] == "codex_app_cli"
    assert payload["model"] == "gpt-5.6-sol"
    assert payload["reasoning_effort"] == "low"
    assert payload["rule_seal_timeout_seconds"] == 180
    assert payload["static_timeout_seconds"] == 180
    assert payload["proof_timeout_seconds"] == 180
    assert payload["benchmark_mode"] is True
    assert payload["excluded_family_ids"] == ["novel-family"]
    forbidden = {
        "variables",
        "state_arguments",
        "requires_knowledge",
        "let_bindings",
        "property_ast",
        "tamarin_model",
    }
    assert forbidden.isdisjoint(payload)


def test_cli_terminal_states_keep_awaiting_fidelity_distinct_from_success() -> None:
    assert "awaiting_fidelity" in runner.TERMINAL_STATES
    assert "succeeded" in runner.TERMINAL_STATES
    assert "running" not in runner.TERMINAL_STATES
