"""The runtime must propagate an explicit host isolation choice to CLI execution."""
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from integration.test_semantic_action_server_adapter import _runtime


def test_runtime_isolation_reaches_actual_child_command_and_environment(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    runtime.codex_isolated_generation = True
    monkeypatch.setenv('OPENAI_API_KEY', 'must-not-enter-child')
    observed = []
    def child(command, **options):
        observed.append((command, options))
        Path(command[command.index('--output-last-message') + 1]).write_text(
            json.dumps({'result': {'ok': True}}), encoding='utf-8')
        return subprocess.CompletedProcess(command, 0, '{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1}}\n', '')
    try:
        runtime._model_call_context.provider = 'codex_app_cli'
        with patch('sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli', side_effect=child):
            result = runtime._call_generation_chat(messages=[{'role': 'user', 'content': 'Return ok.'}],
                model='gpt-5.6-sol', temperature=0, max_tokens=10, timeout_seconds=10,
                response_schema={'type': 'object', 'additionalProperties': False,
                    'required': ['ok'], 'properties': {'ok': {'type': 'boolean'}}})
        assert json.loads(result['choices'][0]['message']['content']) == {'ok': True}
        command, options = observed[0]
        assert '--ignore-rules' in command
        assert '--strict-config' in command
        assert not Path(command[command.index('-C') + 1]).is_relative_to(runtime.repository_root)
        assert 'OPENAI_API_KEY' not in options['env']
        assert 'forced_login_method="chatgpt"' in command
    finally:
        runtime.close()


def test_explicit_empty_host_catalog_supports_atomic_only_rag_without_legacy_load(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.trusted_public_rag_catalog = []
    job = SimpleNamespace(workflow_id='public-exploration', benchmark_mode=False, text_rag_enabled=True,
        document_contract=None, excluded_family_ids=[], retrieval_scope='public_and_atomic')
    try:
        packet = runtime._build_workflow_retrieval(job, phase='initial', natural_language='Sign an operation request.', atomic_only=False)
        assert packet['retrieval_scope'] == 'atomic_only'
        assert packet['retrieved_units'] == []
        assert packet['retrieved_executable_operators'] == []
        assert packet['retrieved_atomic_operators']
        assert packet['isolation_status'] == 'isolation_unverified'
    finally:
        runtime.close()
