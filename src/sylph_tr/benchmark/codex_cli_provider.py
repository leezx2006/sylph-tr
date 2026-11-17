"""Auditable JSON provider backed by the ChatGPT-authenticated Codex CLI.

This adapter intentionally does not use an API key. Every call is ephemeral,
read-only, isolated in its own directory, and retained as JSONL evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace
from typing import Any, Mapping, Sequence
import uuid


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _const_type(value: Any) -> str | None:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if value is None:
        return "null"
    return None


def codex_output_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Wrap a host schema in the object root required by Structured Outputs."""

    def convert(value: Any) -> Any:
        if isinstance(value, list):
            return [convert(item) for item in value]
        if not isinstance(value, Mapping):
            return value
        converted: dict[str, Any] = {}
        for key, item in value.items():
            if key == "$schema" or key.startswith("x-sylph-tr-"):
                continue
            target_key = "anyOf" if key == "oneOf" else key
            converted[target_key] = convert(item)
        if "const" in converted and "type" not in converted:
            inferred = _const_type(converted["const"])
            if inferred is not None:
                converted["type"] = inferred
        return converted

    result_schema = convert(dict(schema))
    definitions = result_schema.pop("$defs", None)
    wrapper: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": False,
        "required": ["result"],
        "properties": {"result": result_schema},
    }
    if definitions is not None:
        wrapper["$defs"] = definitions
    return wrapper


@dataclass
class CodexCliProvider:
    """One-call-at-a-time structured-output provider with retained evidence."""

    cli_path: Path
    artifacts_root: Path
    model: str = "gpt-5.6-sol"
    reasoning_effort: str = "low"

    def __post_init__(self) -> None:
        self.cli_path = self.cli_path.resolve()
        self.artifacts_root = self.artifacts_root.resolve()
        if not self.cli_path.is_file():
            raise FileNotFoundError(f"Codex CLI not found: {self.cli_path}")
        self.artifacts_root.mkdir(parents=True, exist_ok=True)
        self._model_call_ledgers: dict[str, list[dict[str, Any]]] = {}
        self._model_call_context = SimpleNamespace(
            workflow_id="unbound",
            model_call_budget=32,
            source_text="",
            retrieval_payload={},
            node="idle",
            purpose="none",
            round_index=0,
        )

    def _model_ledger_snapshot(self, workflow_id: str) -> dict[str, Any]:
        records = [dict(row) for row in self._model_call_ledgers.get(workflow_id, [])]
        usage_records = [row for row in records if row.get("usage_missing") is False]

        def total(field: str) -> int:
            return sum(int(row.get(field) or 0) for row in usage_records)

        return {
            "model_call_records": records,
            "model_call_evidence_schema_version": "codex-cli/1.0",
            "model_call_evidence_root_sha256": _canonical_sha256(records),
            "model_calls": len(records),
            "model_usage": [
                {
                    key: row.get(key)
                    for key in (
                        "call_id",
                        "prompt_tokens",
                        "completion_tokens",
                        "total_tokens",
                        "cached_tokens",
                    )
                }
                for row in usage_records
            ],
            "model_usage_summary": {
                "call_count": len(records),
                "usage_record_count": len(usage_records),
                "prompt_tokens": total("prompt_tokens"),
                "completion_tokens": total("completion_tokens"),
                "total_tokens": total("total_tokens"),
                "cached_tokens": total("cached_tokens"),
            },
        }

    def call_json(
        self,
        *,
        messages: Sequence[Mapping[str, str]],
        response_schema: Mapping[str, Any],
        timeout_seconds: int,
    ) -> Mapping[str, Any]:
        workflow_id = str(self._model_call_context.workflow_id)
        ledger = self._model_call_ledgers.setdefault(workflow_id, [])
        budget = int(self._model_call_context.model_call_budget)
        if len(ledger) >= budget:
            raise RuntimeError(f"Codex model-call budget exhausted ({budget})")

        call_index = len(ledger) + 1
        call_id = uuid.uuid4().hex[:24]
        call_dir = self.artifacts_root / workflow_id / f"call-{call_index:02d}-{call_id}"
        call_dir.mkdir(parents=True, exist_ok=False)
        schema = codex_output_schema(response_schema)
        schema_path = call_dir / "output-schema.json"
        prompt_path = call_dir / "prompt.json"
        events_path = call_dir / "events.jsonl"
        stderr_path = call_dir / "stderr.log"
        last_path = call_dir / "last-message.json"
        schema_path.write_text(
            json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        prompt_payload = {
            "provider_contract": {
                "model": self.model,
                "mode": "codex-app-cli-no-api",
                "tools_forbidden": True,
                "required_envelope": {"result": "object matching the host schema"},
            },
            "messages": [dict(row) for row in messages],
        }
        prompt_path.write_text(
            json.dumps(prompt_payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        prompt = (
            "Act only as a JSON generation provider. Do not call or suggest any tool, "
            "command, browser, file operation, or network operation. Read the supplied "
            "conversation and return exactly the required JSON envelope.\n"
            + json.dumps(prompt_payload, ensure_ascii=False, sort_keys=True)
        )
        command = [
            str(self.cli_path),
            "exec",
            "--model",
            self.model,
            "--ephemeral",
            "--ignore-user-config",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            "-C",
            str(call_dir),
            "--disable",
            "responses_websockets",
            "--disable",
            "responses_websockets_v2",
            "-c",
            f'model_reasoning_effort="{self.reasoning_effort}"',
            "--output-schema",
            str(schema_path),
            "--output-last-message",
            str(last_path),
            "--json",
            "-",
        ]
        started_at = _utc_now()
        started = time.perf_counter()
        timed_out = False
        try:
            completed = subprocess.run(
                command,
                input=prompt,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=max(1, timeout_seconds),
                check=False,
            )
            return_code = completed.returncode
            stdout = completed.stdout
            stderr = completed.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            return_code = None
            stdout = (
                exc.stdout.decode("utf-8", "replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            stderr = (
                exc.stderr.decode("utf-8", "replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
        events_path.write_text(stdout, encoding="utf-8")
        stderr_path.write_text(stderr, encoding="utf-8")

        events: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                events.append(event)
        tool_items: list[dict[str, Any]] = []
        usage: dict[str, int] | None = None
        for event in events:
            if event.get("type") == "turn.completed" and isinstance(
                event.get("usage"), Mapping
            ):
                raw_usage = event["usage"]
                input_tokens = int(raw_usage.get("input_tokens") or 0)
                output_tokens = int(raw_usage.get("output_tokens") or 0)
                usage = {
                    "prompt_tokens": input_tokens,
                    "completion_tokens": output_tokens,
                    "total_tokens": input_tokens + output_tokens,
                    "cached_tokens": int(raw_usage.get("cached_input_tokens") or 0),
                    "reasoning_output_tokens": int(
                        raw_usage.get("reasoning_output_tokens") or 0
                    ),
                }
            item = event.get("item")
            if isinstance(item, Mapping) and item.get("type") in {
                "command_execution",
                "mcp_tool_call",
                "web_search",
                "file_change",
                "computer_use",
                "dynamic_tool_call",
            }:
                tool_items.append(dict(item))

        record = {
            "schema_version": "sylph-tr.codex-cli-call/1.0",
            "call_id": call_id,
            "workflow_id": workflow_id,
            "round_index": int(self._model_call_context.round_index),
            "node": str(self._model_call_context.node),
            "purpose": str(self._model_call_context.purpose),
            "provider": "codex_app_cli",
            "provider_called": True,
            "model": self.model,
            "reasoning_effort": self.reasoning_effort,
            "temperature": None,
            "sampling_seed": None,
            "started_at": started_at,
            "duration_seconds": round(time.perf_counter() - started, 6),
            "return_code": return_code,
            "timed_out": timed_out,
            "tool_call_count": len(tool_items),
            "tool_calls": tool_items,
            "prompt_sha256": _canonical_sha256(prompt_payload),
            "host_schema_sha256": _canonical_sha256(response_schema),
            "transport_schema_sha256": _canonical_sha256(schema),
            "cli_path": str(self.cli_path),
            "cli_sha256": _file_sha256(self.cli_path),
            "artifact_dir": call_dir.relative_to(self.artifacts_root).as_posix(),
            "usage_missing": usage is None,
            **(usage or {}),
        }
        record["record_sha256"] = _canonical_sha256(record)
        (call_dir / "call-record.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        ledger.append(record)

        if timed_out:
            raise TimeoutError(f"Codex CLI timed out after {timeout_seconds}s")
        if return_code != 0:
            tail = "\n".join(stderr.splitlines()[-8:])
            raise RuntimeError(f"Codex CLI exited with {return_code}: {tail}")
        if tool_items:
            raise RuntimeError("Codex CLI response contaminated by a forbidden tool call")
        if not last_path.is_file():
            raise RuntimeError("Codex CLI did not write the required final JSON")
        try:
            envelope = json.loads(last_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Codex CLI returned invalid JSON: {exc}") from exc
        if not isinstance(envelope, Mapping) or not isinstance(
            envelope.get("result"), Mapping
        ):
            raise RuntimeError("Codex CLI response is missing the result object")
        return dict(envelope["result"])


__all__ = ["CodexCliProvider", "codex_output_schema"]
