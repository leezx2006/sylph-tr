"""Auditable JSON provider backed by the ChatGPT-authenticated Codex CLI.

This adapter intentionally does not use an API key.  Every call is ephemeral,
read-only, isolated in its own directory, and retained as JSONL evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from types import SimpleNamespace
from typing import Any, Mapping, Sequence
import uuid

from sylph_tr.runtime.providers.structured_plan_transport import TRANSPORT_VERSION
from sylph_tr.runtime.providers.structured_plan_transport import StructuredPlanResponseError
from sylph_tr.runtime.providers.structured_plan_transport import compile_structured_plan_schema
from sylph_tr.runtime.providers.structured_plan_transport import requires_structured_plan
from sylph_tr.runtime.providers.structured_plan_transport import validate_structured_plan_response
from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError


from sylph_tr.runtime.providers.cancellable_process import run_cancellable_process as _run_cancellable_cli
from sylph_tr.verification.model_call_evidence import canonical_guidance_delivery


# The Responses Structured Outputs transport accepts only a JSON Schema
# subset.  These constraints remain authoritative in the host validator but
# must not be sent to the transport verbatim.  ``uniqueItems`` is rejected by
# the current service; object cardinality and the listed composition keywords
# are likewise outside the documented subset.
HOST_ONLY_SCHEMA_KEYWORDS = frozenset(
    {
        "uniqueItems",
        "minProperties",
        "maxProperties",
        "allOf",
        "not",
        "dependentRequired",
        "dependentSchemas",
        "if",
        "then",
        "else",
    }
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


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


def _requires_json_string_envelope(value: Any) -> bool:
    """Return whether a host schema cannot be represented by strict outputs.

    Codex Structured Outputs requires every object node to be closed.  Some
    workflow stages deliberately use an open object and rely on the existing
    host-side validator.  Encoding that object as a JSON string preserves the
    host contract without pretending that an open object is closed.
    """

    if isinstance(value, list):
        return any(_requires_json_string_envelope(item) for item in value)
    if not isinstance(value, Mapping):
        return False
    object_like = value.get("type") == "object" or "properties" in value
    if object_like:
        if value.get("additionalProperties") is not False:
            return True
        properties = value.get("properties", {})
        if isinstance(properties, Mapping):
            required = value.get("required")
            if not isinstance(required, list) or set(required) != set(properties):
                return True
    return any(
        _requires_json_string_envelope(item)
        for key, item in value.items()
        if key not in {"const", "enum", "default", "examples"}
    )


def codex_output_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Wrap a host schema in the object root required by Structured Outputs.

    The host validator remains authoritative.  This conversion only adapts
    equivalent syntax accepted by the Codex Responses transport: ``oneOf`` is
    represented as ``anyOf``, const-only nodes receive their JSON type, and
    experiment-only ``x-sylph-tr-*`` annotations are removed.
    """

    if requires_structured_plan(schema):
        return compile_structured_plan_schema(schema)

    def convert(value: Any) -> Any:
        if isinstance(value, list):
            return [convert(item) for item in value]
        if not isinstance(value, Mapping):
            return value
        converted: dict[str, Any] = {}
        for key, item in value.items():
            if key == "$schema" or key.startswith("x-sylph-tr-"):
                continue
            if key in HOST_ONLY_SCHEMA_KEYWORDS:
                continue
            target_key = "anyOf" if key == "oneOf" else key
            converted[target_key] = convert(item)
        if "const" in converted and "type" not in converted:
            inferred = _const_type(converted["const"])
            if inferred is not None:
                converted["type"] = inferred
        return converted

    if _requires_json_string_envelope(schema):
        return {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": False,
            "required": ["result_json"],
            "properties": {
                "result_json": {
                    "type": "string",
                    "description": "A JSON object serialized as a string.",
                }
            },
        }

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


def _host_only_schema_keywords(value: Any) -> list[str]:
    found: set[str] = set()

    def visit(current: Any) -> None:
        if isinstance(current, list):
            for item in current:
                visit(item)
            return
        if not isinstance(current, Mapping):
            return
        found.update(str(key) for key in current if key in HOST_ONLY_SCHEMA_KEYWORDS)
        for item in current.values():
            visit(item)

    visit(value)
    return sorted(found)


def _transport_error_messages(events: Sequence[Mapping[str, Any]]) -> list[str]:
    messages: list[str] = []
    for event in events:
        if event.get("type") == "error" and isinstance(event.get("message"), str):
            messages.append(str(event["message"]))
        error = event.get("error")
        if event.get("type") == "turn.failed" and isinstance(error, Mapping):
            message = error.get("message")
            if isinstance(message, str):
                messages.append(message)
    return messages


class _ResponseFormatError(RuntimeError):
    """A received response failed syntax/envelope checks, not protocol checks."""


@dataclass
class CodexCliProvider:
    cli_path: Path
    artifacts_root: Path
    model: str = "gpt-5.6-sol"
    reasoning_effort: str = "low"
    isolated_generation: bool = False

    def experiment_capabilities(self) -> dict[str, Any]:
        """Do not promote requested configuration or usage accounting to guarantees."""
        return {
            "schema_version": "sylph-tr.generation-capabilities/1.0",
            "isolation_profile_configured": self.isolated_generation,
            "public_only_isolation_verified": False,
            "execution_model_identity": False,
            "hard_token_limits": False,
            "bounded_sampling_attempts": False,
            "usage_accounting": "post_response",
            "model_identity_source": "request_configuration_only",
        }

    def call_once(self, *, messages, response_schema, timeout_seconds):
        """One candidate attempt, with no hidden format-repair model call."""
        return self._call_json_once(messages=messages, response_schema=response_schema,
                                    timeout_seconds=timeout_seconds)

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
        """Retry malformed responses once within the original time/call budgets."""
        deadline = time.perf_counter() + timeout_seconds
        workflow_id = str(self._model_call_context.workflow_id)
        try:
            return self._call_json_once(messages=messages, response_schema=response_schema,
                                        timeout_seconds=timeout_seconds)
        except _ResponseFormatError as exc:
            ledger = self._model_call_ledgers.get(workflow_id, [])
            remaining_seconds = deadline - time.perf_counter()
            if (not ledger or len(ledger) >= int(self._model_call_context.model_call_budget)
                    or remaining_seconds < 1):
                raise
            failed_call_id = str(ledger[-1]["call_id"])
            feedback = {
                "response_format_feedback": {
                    "retry_index": 1,
                    "failed_call_id": failed_call_id,
                    "diagnostic": str(exc),
                    "authority": "format_only_host_validation_still_required",
                    "instruction": (
                        "Return a complete valid JSON response to the original request and schema. "
                        "Keep every original requirement and frozen security goal. Do not weaken "
                        "the protocol contract or claim verification. This retry only addresses "
                        "response syntax/envelope errors; host semantic checks remain authoritative."
                    ),
                }
            }
            # Do not copy or automatically mend malformed output. The original
            # request remains intact, and the raw failed response stays on disk.
            retry_messages = [dict(row) for row in messages] + [{
                "role": "user", "content": json.dumps(feedback, ensure_ascii=False),
            }]
            return self._call_json_once(
                messages=retry_messages, response_schema=response_schema,
                timeout_seconds=remaining_seconds, format_retry_of=failed_call_id,
            )

    def _call_json_once(
        self,
        *,
        messages: Sequence[Mapping[str, str]],
        response_schema: Mapping[str, Any],
        timeout_seconds: float,
        format_retry_of: str | None = None,
    ) -> Mapping[str, Any]:
        workflow_id = str(self._model_call_context.workflow_id)
        ledger = self._model_call_ledgers.setdefault(workflow_id, [])
        budget = int(self._model_call_context.model_call_budget)
        if len(ledger) >= budget:
            raise RuntimeError(f"Codex model-call budget exhausted ({budget})")

        # Unsupported plan schemas fail before any external call or permissive
        # legacy fallback. The code-owned schema version also selects this path
        # if an advisory transport marker has been removed.
        structured_plan = requires_structured_plan(response_schema)
        schema = codex_output_schema(response_schema)
        call_index = len(ledger) + 1
        call_id = uuid.uuid4().hex[:24]
        call_dir = self.artifacts_root / workflow_id / f"call-{call_index:02d}-{call_id}"
        call_dir.mkdir(parents=True, exist_ok=False)
        host_only_schema_keywords = _host_only_schema_keywords(response_schema)
        json_string_envelope = "result_json" in schema.get("properties", {})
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
                "required_envelope": (
                    {"result_json": "JSON object serialized as a string"}
                    if json_string_envelope
                    else {"result": "object matching the host schema"}
                ),
                "host_only_schema_keywords": host_only_schema_keywords,
                "host_validator_authoritative": True,
                **({"schema_transport_version": TRANSPORT_VERSION,
                    "schema_transport_encoding": "identity_optional_presence_union",
                    "required_envelope": {"result": "object matching the transport schema; no value encoding"}}
                   if structured_plan else {}),
            },
            "messages": [dict(row) for row in messages],
        }
        # Snapshot the same host retrieval packet used to build messages. This
        # is audit data only, never implicitly injected into the model prompt.
        retrieval_snapshot = json.loads(json.dumps(
            getattr(self._model_call_context, "retrieval_payload", {}) or {},
            ensure_ascii=False, sort_keys=True))
        (call_dir / "retrieval.json").write_text(
            json.dumps(retrieval_snapshot, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if json_string_envelope:
            # The transport schema constrains only the envelope string. Without
            # the actual schema here the model has no action/parameter contract.
            def public_schema(value: Any) -> Any:
                if isinstance(value, list):
                    return [public_schema(item) for item in value]
                if isinstance(value, Mapping):
                    return {key: public_schema(item) for key, item in value.items()
                            if key != "$schema" and not key.startswith("x-sylph-tr-")}
                return value
            prompt_payload["result_json_schema"] = public_schema(response_schema)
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
            "-c",
            f'model_reasoning_effort="{self.reasoning_effort}"',
            "--output-schema",
            str(schema_path),
            "--output-last-message",
            str(last_path),
            "--json",
            "-",
        ]
        child_options: dict[str, Any] = {}
        if self.isolated_generation:
            # Keep generation CWD outside the repository and hidden evaluator
            # artifacts. Never give the child an inherited API key or endpoint.
            public_dir = Path(tempfile.mkdtemp(prefix="sylph-public-call-"))
            public_schema_path = public_dir / "output-schema.json"
            public_schema_path.write_text(json.dumps(schema, ensure_ascii=False), encoding="utf-8")
            command[command.index("-C") + 1] = str(public_dir)
            command[command.index("--output-schema") + 1] = str(public_schema_path)
            command[-1:-1] = ["--ignore-rules", "--strict-config"]
            for feature in (
                "shell_tool", "unified_exec", "shell_snapshot", "apps", "plugins", "remote_plugin",
                "browser_use", "browser_use_external", "browser_use_full_cdp_access", "in_app_browser",
                "computer_use", "code_mode", "code_mode_host", "multi_agent", "multi_agent_v2",
                "memories", "hooks", "image_generation", "view_image", "skill_search",
                "workspace_dependencies", "tool_suggest", "sleep_tool", "goals", "unbounded_connection_retries",
            ):
                command[-1:-1] = ["--disable", feature]
            for setting in ('forced_login_method="chatgpt"', 'model_provider="openai"',
                            'web_search="disabled"', "project_doc_max_bytes=0",
                            "features.skip_host_skill_discovery=true", 'mcp_servers={}'):
                command[-1:-1] = ["-c", setting]
            child_options["env"] = {
                key: value for key, value in os.environ.items()
                if not key.upper().startswith(("OPENAI_", "AZURE_OPENAI_", "DEEPSEEK_"))
                and (not key.upper().startswith("CODEX_") or key.upper() == "CODEX_HOME")
            }
        started_at = _utc_now()
        started = time.perf_counter()
        timed_out = False
        was_cancelled = False
        from sylph_tr.execution.budget import reserve_execution_call, check_execution_deadline
        if getattr(self._model_call_context, 'purpose', '') == 'correct_requirement_extraction':
            from sylph_tr.requirements.repair_prompt import enforce_repair_wire_budget
            enforce_repair_wire_budget(dict(prompt=prompt, response_schema=schema))
        timeout_seconds = reserve_execution_call("model", timeout_seconds)
        try:
            completed = _run_cancellable_cli(
                command,
                input=prompt,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
                cancelled=getattr(self._model_call_context, "cancelled", None),
                **child_options,
            )
            was_cancelled = getattr(completed, "cancelled", False)
            return_code = completed.returncode
            stdout = completed.stdout
            stderr = completed.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            return_code = None
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        except OSError as exc:
            return_code, stdout, stderr = None, "", f"{type(exc).__name__}: {exc}"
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
            if event.get("type") == "turn.completed" and isinstance(event.get("usage"), Mapping):
                raw_usage = event["usage"]
                input_tokens = int(raw_usage.get("input_tokens") or 0)
                output_tokens = int(raw_usage.get("output_tokens") or 0)
                usage = {
                    "prompt_tokens": input_tokens,
                    "completion_tokens": output_tokens,
                    "total_tokens": input_tokens + output_tokens,
                    "cached_tokens": int(raw_usage.get("cached_input_tokens") or 0),
                    "reasoning_output_tokens": int(raw_usage.get("reasoning_output_tokens") or 0),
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
            elif self.isolated_generation and isinstance(item, Mapping) and item.get("type") not in {"agent_message", "reasoning", "error"}:
                tool_items.append(dict(item))
        transport_errors = _transport_error_messages(events)
        observed_retries = len(re.findall(r"retrying sampling request \(\d+/\d+", stderr))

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
            "requested_model": self.model,
            "requested_reasoning_effort": self.reasoning_effort,
            "execution_model": None,
            "execution_model_identity_status": "unavailable",
            "command": command,
            "generation_capabilities": self.experiment_capabilities(),
            "observed_sampling_retries": observed_retries,
            "sampling_attempts_lower_bound": observed_retries + 1 if observed_retries else None,
            "sampling_accounting_complete": False,
            "temperature": None,
            "sampling_seed": None,
            "started_at": started_at,
            "duration_seconds": round(time.perf_counter() - started, 6),
            "return_code": return_code,
            "timed_out": timed_out,
            "cancelled": was_cancelled,
            "tool_call_count": len(tool_items),
            "tool_calls": tool_items,
            "prompt_sha256": _canonical_sha256(prompt_payload),
            "retrieval_sha256": _canonical_sha256(retrieval_snapshot),
            "host_schema_sha256": _canonical_sha256(response_schema),
            "transport_schema_sha256": _canonical_sha256(schema),
            **({"schema_transport_version": TRANSPORT_VERSION,
                "schema_transport_encoding": "identity_optional_presence_union"}
               if structured_plan else {}),
            "host_only_schema_keywords": host_only_schema_keywords,
            "transport_errors": transport_errors,
            "artifact_dir": call_dir.relative_to(self.artifacts_root).as_posix(),
            "usage_missing": usage is None,
            **({"format_retry_of": format_retry_of} if format_retry_of else {}),
            **(usage or {}),
        }
        delivery = canonical_guidance_delivery(messages, retrieval_snapshot,
            provider_called=True, transport_completed=return_code == 0 and not timed_out and not was_cancelled)
        if delivery is not None:
            record['canonical_guidance_delivery'] = delivery
        record["record_sha256"] = _canonical_sha256(record)
        (call_dir / "call-record.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        ledger.append(record)
        from sylph_tr.execution.budget import observe_execution_tokens
        observe_execution_tokens(usage.get("total_tokens") if usage else None)
        check_execution_deadline()

        if was_cancelled:
            raise TaskCancelledError("model call cancelled; owned CLI process tree terminated")
        if timed_out:
            raise TimeoutError(f"Codex CLI timed out after {timeout_seconds}s")
        if return_code != 0:
            stderr_tail = "\n".join(stderr.splitlines()[-8:])
            stdout_tail = "\n".join(stdout.splitlines()[-8:])
            diagnostic = transport_errors[-1] if transport_errors else stderr_tail or stdout_tail
            raise RuntimeError(
                f"Codex CLI exited with {return_code}: {diagnostic[-8000:]}"
            )
        if tool_items:
            raise RuntimeError("Codex CLI response contaminated by a forbidden tool call")
        if self.isolated_generation and (sum(event.get("type") == "turn.completed" for event in events) != 1
                or any(event.get("type") == "turn.failed" for event in events)):
            raise RuntimeError("isolated generation requires exactly one completed turn without turn.failed")
        if not last_path.is_file():
            raise RuntimeError("Codex CLI did not write the required final JSON")

        def format_error(message: str) -> _ResponseFormatError:
            (call_dir / "response-validation.json").write_text(
                json.dumps({"status": "response_format_rejected", "call_id": call_id,
                            "diagnostic": message,
                            "raw_response_sha256": hashlib.sha256(last_path.read_bytes()).hexdigest(),
                            "authority": "format_only_not_protocol_verification"},
                           ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
            )
            return _ResponseFormatError(message)

        try:
            envelope = json.loads(last_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise format_error(f"Codex CLI returned invalid JSON: {exc}") from exc
        if not isinstance(envelope, Mapping):
            raise format_error("Codex CLI response is missing the output envelope")
        if structured_plan:
            try:
                return validate_structured_plan_response(response_schema, schema, envelope)
            except StructuredPlanResponseError as exc:
                (call_dir / "response-validation.json").write_text(
                    json.dumps({"status": "structured_response_rejected", "stage": exc.stage,
                                "call_id": call_id, "violations": exc.violations,
                                "host_schema_sha256": _canonical_sha256(response_schema),
                                "transport_schema_sha256": _canonical_sha256(schema),
                                "raw_response_sha256": hashlib.sha256(last_path.read_bytes()).hexdigest(),
                                "authority": "schema_only_not_protocol_verification"},
                               ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                raise
        if json_string_envelope:
            raw_result = envelope.get("result_json")
            if not isinstance(raw_result, str):
                raise format_error("Codex CLI response is missing result_json")
            try:
                parsed_result = json.loads(raw_result)
            except json.JSONDecodeError as exc:
                raise format_error(
                    f"Codex CLI result_json contains invalid JSON: {exc}"
                ) from exc
            if not isinstance(parsed_result, Mapping):
                raise format_error("Codex CLI result_json must encode an object")
            return dict(parsed_result)
        if not isinstance(envelope.get("result"), Mapping):
            raise format_error("Codex CLI response is missing the result object")
        return dict(envelope["result"])


__all__ = ["CodexCliProvider", "codex_output_schema"]
