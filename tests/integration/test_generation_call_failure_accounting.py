"""Failed external calls still consume budget and belong in workflow costs."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
from sylph_tr.benchmark.server import DeepSeekIntegrationError


@pytest.mark.parametrize("failure", ["invalid_json", "timeout", "exit_error", "tool_call"])
def test_workflow_ledger_retains_failed_provider_call_and_budget(tmp_path, monkeypatch, failure):
    # Removing the finally-path ledger synchronization must lose the second call.
    runtime = _runtime(tmp_path)
    provider = CodexCliProvider(Path(sys.executable), tmp_path / "calls")
    context = runtime._model_call_context
    context.provider = "codex_app_cli"
    context.codex_provider = provider
    context.workflow_id = "failure-accounting"
    context.model_call_budget = 2
    invocations = []
    usage = '{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":4}}\n'

    def external(command, **kwargs):
        invocations.append(command)
        last = Path(command[command.index("--output-last-message") + 1])
        if len(invocations) == 1:
            last.write_text(json.dumps({"result_json": '{"ok":true}'}), encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, usage, "")
        assert len(invocations) == 2, "budget denial must not launch another process"
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 30, output=b"", stderr=b"timeout")
        last.write_text(json.dumps({"result_json": '{"ok":'}), encoding="utf-8")
        events = usage
        if failure == "tool_call":
            events += '{"type":"item.completed","item":{"type":"command_execution","command":"forbidden"}}\n'
        return subprocess.CompletedProcess(command, 1 if failure == "exit_error" else 0, events, "failed" if failure == "exit_error" else "")

    monkeypatch.setattr("sylph_tr.runtime.providers.codex_cli_provider._run_cancellable_cli", external)
    args = dict(messages=[{"role": "user", "content": "Return an object."}],
                model="gpt-5.6-sol", temperature=0, max_tokens=100,
                timeout_seconds=30, response_schema={"type": "object", "additionalProperties": True})
    try:
        first = runtime._call_generation_chat(**args)
        assert json.loads(first["choices"][0]["message"]["content"]) == {"ok": True}
        with pytest.raises(DeepSeekIntegrationError):
            runtime._call_generation_chat(**args)
        snapshot = runtime._model_ledger_snapshot("failure-accounting")
        assert snapshot["model_calls"] == 2
        assert snapshot["model_usage_summary"]["total_tokens"] == (14 if failure == "timeout" else 28)
        assert snapshot["model_usage_summary"]["usage_record_count"] == (1 if failure == "timeout" else 2)
        recorded = snapshot["model_call_records"]
        assert len(recorded) == 2
        disk_records = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((tmp_path / "calls").glob("*/*/call-record.json"))]
        assert recorded == disk_records
        with pytest.raises(DeepSeekIntegrationError, match="budget exhausted"):
            runtime._call_generation_chat(**args)
        assert runtime._model_ledger_snapshot("failure-accounting")["model_call_records"] == recorded
        assert len(invocations) == 2
    finally:
        runtime.close()
