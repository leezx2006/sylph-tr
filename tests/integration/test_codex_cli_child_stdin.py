"""A real local child reads the Codex transport pipe; no model is called."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from sylph_tr.runtime.providers.codex_cli_provider import CodexCliProvider
from tools.evidence.verify_call_evidence import _verify_codex_cli_call_directory


MODULES = ("participants", "cryptography", "initial_trust", "interaction",
           "state_and_threat", "goals")


def test_isolated_codex_transport_child_reads_exact_six_module_stdin(tmp_path: Path, monkeypatch) -> None:
    # Python treats the first Codex-style argument, "exec", as a script path.
    # This exercises the provider's actual subprocess and UTF-8 pipe on Windows.
    (tmp_path / "exec").write_text(
        """import hashlib, json, sys
from pathlib import Path
raw = sys.stdin.buffer.read()
text = raw.decode('utf-8')
last = Path(sys.argv[sys.argv.index('--output-last-message') + 1])
last.with_name('child-observed.json').write_text(json.dumps({
    'stdin_sha256': hashlib.sha256(raw).hexdigest(),
    'stdin_utf8_bytes': len(raw),
    'carriage_return_bytes': raw.count(b'\\r'),
    'line_feed_bytes': raw.count(b'\\n'),
    'module_labels_seen': [name for name in (
        'participants', 'cryptography', 'initial_trust', 'interaction',
        'state_and_threat', 'goals') if name in text],
}), encoding='utf-8')
last.write_text('{"result":{"ok":true}}', encoding='utf-8')
print(json.dumps({'type':'turn.completed','usage':{'input_tokens':1,'output_tokens':1}}))
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    provider = CodexCliProvider(Path(sys.executable), tmp_path / "calls", isolated_generation=True)
    message = json.dumps({"sections": {name: {"status": "known", "value": "示例"}
                                      for name in MODULES}}, ensure_ascii=False)
    result = provider.call_once(
        messages=[{"role": "user", "content": message}],
        response_schema={"type": "object", "additionalProperties": False,
                         "required": ["ok"], "properties": {"ok": {"type": "boolean"}}},
        timeout_seconds=10,
    )

    assert result == {"ok": True}
    record = provider._model_ledger_snapshot("unbound")["model_call_records"][0]
    call_dir = tmp_path / "calls" / record["artifact_dir"]
    child = json.loads((call_dir / "child-observed.json").read_text(encoding="utf-8"))
    assert child["stdin_sha256"] == record["stdin_sha256"]
    assert child["stdin_utf8_bytes"] == record["stdin_utf8_bytes"]
    assert child["carriage_return_bytes"] == 0
    assert child["line_feed_bytes"] == 1
    assert child["module_labels_seen"] == list(MODULES)
    events = json.loads((call_dir / "events.jsonl").read_text(encoding="utf-8"))
    assert events["type"] == "turn.completed"
    verified = _verify_codex_cli_call_directory(call_dir, record)
    assert verified["passed"] and verified["stdin_binding_status"] == "verified"
    assert record["execution_model_identity_status"] == "unavailable"
