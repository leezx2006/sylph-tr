"""The subprocess is the external boundary; no live model in these tests."""
import json
from pathlib import Path
from types import SimpleNamespace

from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider


def test_isolated_provider_exposes_non_promotional_identity(tmp_path, monkeypatch):
    def external(command, **kwargs):
        final = Path(command[command.index("--output-last-message") + 1])
        final.write_text('{"result":{"ok":true}}', encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout=json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 5}}), stderr="")
    monkeypatch.setattr("sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli", external)
    provider = CodexCliProvider(Path(__file__), tmp_path)
    provider.call_json(messages=[{"role": "user", "content": "probe"}], response_schema={"type": "object", "additionalProperties": False,
        "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}, timeout_seconds=2)
    row = provider._model_ledger_snapshot("unbound")["model_call_records"][0]
    assert row.get("requested_model") == "gpt-5.6-sol"
    assert row.get("execution_model_identity_status") == "unavailable"
    assert row.get("execution_model") is None


def test_isolated_command_disables_tools_and_scrubs_api_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "fixture-key-not-real")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://invalid.example")
    captured = {}
    def external(command, **kwargs):
        captured.update(command=command, **kwargs)
        final = Path(command[command.index("--output-last-message") + 1])
        final.write_text('{"result":{"ok":true}}', encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout='{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}', stderr="")
    monkeypatch.setattr("sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli", external)
    provider = CodexCliProvider(Path(__file__), tmp_path, isolated_generation=True)
    assert provider.call_once(messages=[{"role": "user", "content": "probe"}], response_schema={"type": "object", "additionalProperties": False,
        "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}, timeout_seconds=2) == {"ok": True}
    command = captured["command"]
    disabled = {command[i + 1] for i, token in enumerate(command) if token == "--disable"}
    assert {"shell_tool", "unified_exec", "plugins", "apps", "multi_agent", "memories", "hooks", "browser_use", "computer_use"} <= disabled
    assert "--ignore-user-config" in command and "--ignore-rules" in command
    assert 'forced_login_method="chatgpt"' in command
    assert "OPENAI_API_KEY" not in captured["env"] and "OPENAI_BASE_URL" not in captured["env"]
    assert provider._model_ledger_snapshot("unbound")["model_calls"] == 1


def test_adapter_records_internal_retries_separately_from_cli_calls(tmp_path, monkeypatch):
    def external(command, **kwargs):
        final = Path(command[command.index("--output-last-message") + 1])
        final.write_text('{"result":{"ok":true}}', encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout='{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":5}}',
            stderr='stream disconnected - retrying sampling request (1/5 in 213ms)\nstream disconnected - retrying sampling request (2/5 in 394ms)\n')
    monkeypatch.setattr("sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli", external)
    provider = CodexCliProvider(Path(__file__), tmp_path)
    provider.call_json(messages=[{"role": "user", "content": "probe"}], response_schema={"type": "object", "additionalProperties": False,
        "required": ["ok"], "properties": {"ok": {"type": "boolean"}}}, timeout_seconds=2)
    row = provider._model_ledger_snapshot("unbound")["model_call_records"][0]
    assert row.get("observed_sampling_retries") == 2
    assert row.get("sampling_attempts_lower_bound") == 3
    assert row.get("sampling_accounting_complete") is False
