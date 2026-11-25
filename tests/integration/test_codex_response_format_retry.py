"""Bounded transport recovery must not loosen the protocol contract."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider


def run_with_responses(tmp_path, monkeypatch, responses, budget=7):
    provider = CodexCliProvider(Path(sys.executable), tmp_path)
    provider._model_call_context.model_call_budget = budget
    prompts = []
    timeouts = []
    originals = [{"role": "user", "content": json.dumps({"frozen_signature_goal": {"injective": True}, "task": "Generate semantic actions."})}]
    original_copy = deepcopy(originals)
    def external(command, **kwargs):
        prompts.append(json.loads(kwargs["input"].split("\n", 1)[1]))
        timeouts.append(kwargs["timeout"])
        assert len(prompts) <= len(responses), "unexpected extra external call"
        response = responses[len(prompts)-1]
        Path(command[command.index("--output-last-message")+1]).write_text(response, encoding="utf-8")
        return subprocess.CompletedProcess(command, 0,
            '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":4}}\n', "")
    monkeypatch.setattr("sylph_tr.runtime.providers.codex_cli_provider._run_cancellable_cli", external)
    def invoke():
        try:
            return provider.call_json(messages=originals,
                response_schema={"type":"object","additionalProperties":True}, timeout_seconds=30)
        finally:
            assert originals == original_copy
    return provider, prompts, timeouts, originals, invoke


@pytest.mark.parametrize("invalid", ['{"result_json":"{\\"steps\\":["}', '{"result_json":42}', '{'])
def test_format_failure_retries_with_frozen_input_and_retains_both_calls(tmp_path, monkeypatch, invalid):
    valid = json.dumps({"result_json": json.dumps({"steps": []})})
    provider, prompts, timeouts, originals, invoke = run_with_responses(tmp_path, monkeypatch, [invalid, valid])
    assert invoke() == {"steps": []}  # Formatting recovery grants no semantic acceptance.
    assert len(prompts) == 2
    assert prompts[1]["messages"][:len(originals)] == originals
    assert prompts[0]["result_json_schema"] == prompts[1]["result_json_schema"]
    feedback = json.loads(prompts[1]["messages"][-1]["content"])["response_format_feedback"]
    assert feedback["retry_index"] == 1
    assert feedback["authority"] == "format_only_host_validation_still_required"
    records = provider._model_ledger_snapshot("unbound")["model_call_records"]
    assert len(records) == 2
    assert records[1]["format_retry_of"] == records[0]["call_id"]
    assert provider._model_ledger_snapshot("unbound")["model_usage_summary"]["total_tokens"] == 28
    assert 0 < timeouts[1] <= timeouts[0] <= 30
    raw = sorted(tmp_path.glob("*/*/last-message.json"))
    assert raw[0].read_text(encoding="utf-8") == invalid
    assert raw[1].read_text(encoding="utf-8") == valid


def test_repeated_format_failure_stops_after_one_retry(tmp_path, monkeypatch):
    provider, prompts, _, _, invoke = run_with_responses(tmp_path, monkeypatch, ['{', '{'])
    with pytest.raises(RuntimeError, match="invalid JSON"):
        invoke()
    assert len(prompts) == 2
    assert provider._model_ledger_snapshot("unbound")["model_calls"] == 2


def test_format_retry_cannot_exceed_remaining_workflow_budget(tmp_path, monkeypatch):
    provider, prompts, _, _, invoke = run_with_responses(tmp_path, monkeypatch, ['{'], budget=1)
    with pytest.raises(RuntimeError, match="invalid JSON"):
        invoke()
    assert len(prompts) == 1
    assert provider._model_ledger_snapshot("unbound")["model_calls"] == 1


def test_format_retry_cannot_reset_stage_deadline(tmp_path, monkeypatch):
    provider, prompts, _, _, invoke = run_with_responses(tmp_path, monkeypatch, ['{'])
    # perf_counter is used for the shared deadline and each recorded call.
    ticks = iter([0.0, 0.0, 31.0, 31.0, 31.0])
    monkeypatch.setattr("sylph_tr.benchmark.codex_cli_provider.time.perf_counter", lambda: next(ticks, 31.0))
    with pytest.raises(RuntimeError, match="invalid JSON"):
        invoke()
    assert len(prompts) == 1
    assert provider._model_ledger_snapshot("unbound")["model_calls"] == 1


@pytest.mark.parametrize("failure", ["timeout", "exit_error", "tool_call", "missing_output"])
def test_nonformat_failure_never_retries_even_with_spare_budget(tmp_path, monkeypatch, failure):
    provider = CodexCliProvider(Path(sys.executable), tmp_path)
    provider._model_call_context.model_call_budget = 7
    calls = []
    def external(command, **kwargs):
        calls.append(command)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 30)
        if failure != "missing_output":
            Path(command[command.index("--output-last-message")+1]).write_text('{', encoding="utf-8")
        events = '{"type":"item.completed","item":{"type":"command_execution"}}\n' if failure == "tool_call" else ""
        return subprocess.CompletedProcess(command, 1 if failure == "exit_error" else 0, events, "failed")
    monkeypatch.setattr("sylph_tr.runtime.providers.codex_cli_provider._run_cancellable_cli", external)
    with pytest.raises((TimeoutError, RuntimeError)):
        provider.call_json(messages=[], response_schema={"type":"object"}, timeout_seconds=30)
    assert len(calls) == 1
    assert provider._model_ledger_snapshot("unbound")["model_calls"] == 1


def test_format_recovery_still_leaves_invalid_plan_to_host_rejection(tmp_path, monkeypatch):
    from unit.test_signature_goal_llm_adapter import model_fixture
    from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
    _, design, _ = model_fixture()
    provider, _, _, _, invoke = run_with_responses(tmp_path, monkeypatch,
        ['{', json.dumps({"result_json": '{"steps":[]}'})])
    plan = invoke()
    elaboration = elaborate_requirement_semantic_plan(design, source_text="Authenticate the badge.")
    with pytest.raises(SemanticActionError):
        compile_semantic_action_plan(plan, elaboration["requirement_environment"])
    assert provider._model_ledger_snapshot("unbound")["model_calls"] == 2
