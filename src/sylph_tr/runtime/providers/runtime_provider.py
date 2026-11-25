"""Model provider transport, response parsing and call evidence.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import io
import json
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Mapping, cast
from urllib.error import HTTPError, URLError
from urllib.request import urlopen as _stdlib_urlopen
from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
from sylph_tr.runtime.providers.cancellable_process import run_cancellable_process


def _read_provider_response(request, *, timeout_seconds, cancelled, transport):
    """Keep real network I/O terminable, sharing the worker's cancellation.

    The injected transport remains the offline test port. Production urllib
    executes in one owned child, so cancellation also interrupts DNS, connect,
    waiting for headers and response reads without abandoning a Python thread.
    Credentials are sent through its pipe, never its command or artifacts.
    """
    if transport is not _stdlib_urlopen:
        # Tests may supply a deterministic transport; it must finish or observe
        # the same cancellation token itself when exercising cancellation.
        with transport(request, timeout=timeout_seconds) as response:
            result = json.loads(response.read().decode('utf-8'))
        if cancelled is not None and cancelled():
            raise TaskCancelledError('provider request cancelled')
        return result
    outgoing = {'url': request.full_url, 'headers': dict(request.header_items()),
        'body': base64.b64encode(request.data or b'').decode('ascii'), 'timeout': timeout_seconds}
    try:
        completed = run_cancellable_process(
            [sys.executable, '-I', str(Path(__file__).with_name('http_transport_worker.py'))],
            input=json.dumps(outgoing), timeout=timeout_seconds, cancelled=cancelled,
            text=True, encoding='utf-8', errors='replace', stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError('provider HTTP deadline exceeded') from exc
    if getattr(completed, 'cancelled', False):
        raise TaskCancelledError('provider HTTP request cancelled; owned transport process terminated')
    if completed.returncode != 0:
        raise URLError('provider HTTP transport process failed')
    envelope = json.loads(completed.stdout)
    if envelope.get('transport_error'):
        raise URLError('provider HTTP transport failed: ' + envelope['transport_error'])
    raw = base64.b64decode(envelope['body'])
    if envelope.get('http_status') is not None:
        raise HTTPError(request.full_url, envelope['http_status'], 'provider HTTP error', None, io.BytesIO(raw))
    return json.loads(raw.decode('utf-8'))


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CodexCliProvider: Any
    DeepSeekIntegrationError: Any
    GenerationRequestNotFoundError: Any
    MAX_DEEPSEEK_TOKENS: Any
    Request: Any
    _canonical_hash: Any
    _utc_now: Any
    build_model_call_record: Any
    derive_prompt_context: Any
    derive_source_text: Any
    persist_model_call_evidence: Any
    urlopen: Any


def _call_generation_chat(
    self,
    *,
    messages: list[dict[str, str]],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    response_schema: Mapping[str, Any] | None = None,
    schema_name: str = 'sylph_tr_response',
    _ports: Dependencies,
) -> Mapping[str, Any]:
    """Dispatch structured generation without changing the validation pipeline."""

    model_call_context = getattr(self, "_model_call_context", None)
    cancel_event = self._task_executor.current_cancel_event()
    cancelled = getattr(model_call_context, "cancelled", None) or (cancel_event.is_set if cancel_event else None)
    if cancelled is not None and cancelled():
        raise TaskCancelledError("model call cancelled")
    provider_name = str(getattr(model_call_context, "provider", "deepseek"))
    if getattr(model_call_context, "candidate_provider", "compiler") == "v7_lora":
        raise ValueError("lora.structured_input_required: V7 supplies model code, not requirement/action JSON; external fallback is disabled")
    if provider_name != "codex_app_cli":
        return self._call_deepseek_chat(
            messages=messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            response_schema=response_schema,
            schema_name=schema_name,
        )
    provider = getattr(self._model_call_context, "codex_provider", None)
    if not isinstance(provider, _ports.CodexCliProvider):
        provider = _ports.CodexCliProvider(
            cli_path=Path(str(self.codex_cli_path)),
            artifacts_root=self.artifacts_root / "generation-model-calls",
            model=model,
            isolated_generation=self.codex_isolated_generation,
            reasoning_effort=str(
                getattr(
                    self._model_call_context,
                    "reasoning_effort",
                    self.codex_reasoning_effort,
                )
            ),
        )
        self._model_call_context.codex_provider = provider
    workflow_id = str(
        getattr(self._model_call_context, "workflow_id", "unbound")
    )
    provider._model_call_context.workflow_id = workflow_id
    provider._model_call_context.cancelled = cancelled
    provider._model_call_context.model_call_budget = int(
        getattr(
            self._model_call_context,
            "model_call_budget",
            self.security.max_model_calls_per_workflow,
        )
    )
    provider._model_call_context.round_index = int(
        getattr(self._model_call_context, "round_index", 0)
    )
    provider._model_call_context.node = str(
        getattr(self._model_call_context, "node", "generation")
    )
    provider._model_call_context.purpose = str(
        getattr(self._model_call_context, "purpose", schema_name)
    )
    provider._model_call_context.source_text = str(
        getattr(self._model_call_context, "source_text", "")
    )
    provider._model_call_context.retrieval_payload = dict(
        getattr(self._model_call_context, "retrieval_payload", {}) or {}
    )
    schema = (
        dict(response_schema)
        if isinstance(response_schema, Mapping)
        else {"type": "object", "additionalProperties": True}
    )
    try:
        result = provider.call_json(
            messages=messages,
            response_schema=schema,
            timeout_seconds=timeout_seconds,
        )
    except TaskCancelledError:
        raise
    except Exception as exc:
        raise _ports.DeepSeekIntegrationError(
            f"Codex App CLI generation failed: {type(exc).__name__}: {exc}"
        ) from exc
    finally:
        # A rejected response still consumed an external call (and possibly
        # tokens). Preserve its evidence before propagating the failure.
        snapshot = provider._model_ledger_snapshot(workflow_id)
        self._model_call_ledgers[workflow_id] = [
            dict(row) for row in snapshot.get("model_call_records", [])
        ]
    return {
        "choices": [
            {
                "message": {"content": json.dumps(result, ensure_ascii=False)},
                "finish_reason": "stop",
            }
        ],
        "usage": None,
        "provider": "codex_app_cli",
    }


def _call_deepseek_chat(
    self,
    *,
    messages: list[dict[str, str]],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    response_schema: Mapping[str, Any] | None = None,
    schema_name: str = 'sylph_tr_response',
    _ports: Dependencies,
) -> Mapping[str, Any]:
    if not self.deepseek_api_key:
        raise _ports.DeepSeekIntegrationError(
            "DEEPSEEK_API_KEY is not configured on the backend"
        )
    url = f"{self.deepseek_base_url}/chat/completions"
    strict_schema_requested = isinstance(response_schema, Mapping)
    strict_schema_active = bool(
        strict_schema_requested and self.strict_json_schema_decoding
    )
    structured_output_downgrade = (
        "provider_capability_not_configured"
        if strict_schema_requested and not strict_schema_active
        else None
    )

    def response_format() -> dict[str, Any]:
        if strict_schema_active:
            return {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "strict": True,
                    "schema": dict(cast(Mapping[str, Any], response_schema)),
                },
            }
        return {"type": "json_object"}

    # JSON-object mode constrains JSON syntax, not the host's response shape.
    # Deliver the exact host schema in both modes so a provider fallback never
    # drops the output contract. This is guidance, not semantic certification;
    # the existing local schema/compiler/acceptance gates remain authoritative.
    output_contract: dict[str, Any] = {
        "instruction": (
            "Return exactly one JSON object, without Markdown fences or surrounding text. "
            "If response_schema is supplied, conform to that JSON Schema exactly: "
            "include all required fields, preserve fixed identity/version values, and do not "
            "add fields forbidden by the schema. Return an instance, not the schema itself."
        ),
    }
    if strict_schema_requested:
        output_contract.update(response_schema=dict(cast(Mapping[str, Any], response_schema)))
    # Do not mutate caller messages; persisted evidence must describe these
    # actual wire messages rather than the pre-adaptation prompt.
    wire_messages = [
        {"role": "system", "content": json.dumps(output_contract, ensure_ascii=False, sort_keys=True)},
        *[dict(message) for message in messages],
    ]
    request_payload = {
        "model": model,
        "messages": wire_messages,
        "temperature": temperature,
        "max_tokens": min(max_tokens, _ports.MAX_DEEPSEEK_TOKENS),
        "response_format": response_format(),
    }
    prompt_context = _ports.derive_prompt_context(wire_messages)
    retrieval_payload = getattr(
        self._model_call_context, "retrieval_payload", prompt_context
    )
    retrieval_graph = (
        retrieval_payload.get("graph", {})
        if isinstance(retrieval_payload, Mapping)
        and isinstance(retrieval_payload.get("graph"), Mapping)
        else {}
    )
    source_text = str(
        getattr(self._model_call_context, "source_text", "")
        or _ports.derive_source_text(wire_messages)
    )

    def append_evidence(
        *,
        call_id: str,
        workflow_id: str,
        node: str,
        purpose: str,
        provider_attempt: int,
        started_at: str,
        started_clock: float,
        response_payload: Any,
        success: bool,
        usage: Mapping[str, Any] | None,
        extra: Mapping[str, Any] | None = None,
    ) -> None:
        record = _ports.build_model_call_record(
            model_call_id=call_id,
            workflow_id=workflow_id,
            round_index=int(getattr(self._model_call_context, "round_index", 0)),
            langgraph_node=node,
            purpose=purpose,
            model=model,
            provider_attempt=provider_attempt,
            request_payload=request_payload,
            context_payload=prompt_context,
            retrieval_payload=retrieval_payload,
            response_payload=response_payload,
            source_text=source_text,
            provider_called=True,
            success=success,
            usage=usage,
            extra={
                "started_at": started_at,
                "duration_seconds": round(time.monotonic() - started_clock, 6),
                "knowledge_graph_hash": retrieval_graph.get("graph_hash"),
                "graph_version": retrieval_graph.get("graph_version"),
                "graph_query_sha256": (
                    _ports._canonical_hash(retrieval_graph.get("graph_query"))
                    if isinstance(retrieval_graph.get("graph_query"), Mapping)
                    else None
                ),
                "selected_graph_paths_sha256": _ports._canonical_hash(
                    retrieval_graph.get("selected_paths", [])
                ),
                "graph_context_hash": retrieval_graph.get("context_hash"),
                **dict(extra or {}),
            },
        )
        artifacts_root = getattr(self, "artifacts_root", None)
        if isinstance(artifacts_root, Path):
            record = _ports.persist_model_call_evidence(
                artifacts_root=artifacts_root,
                record=record,
                request_payload=request_payload,
                context_payload=prompt_context,
                retrieval_payload=retrieval_payload,
                response_payload=response_payload,
                source_text=source_text,
            )
        self._model_call_ledgers.setdefault(workflow_id, []).append(record)
        from sylph_tr.execution.budget import observe_execution_tokens
        observe_execution_tokens(usage.get("total_tokens") if isinstance(usage, Mapping) else None)

    for attempt in range(3):
        request_payload["response_format"] = response_format()
        body = json.dumps(request_payload, ensure_ascii=False).encode("utf-8")
        if getattr(self._model_call_context, 'purpose', '') == 'correct_requirement_extraction':
            from sylph_tr.requirements.repair_prompt import enforce_repair_wire_budget
            enforce_repair_wire_budget(request_payload)
        call_id = uuid.uuid4().hex[:24]
        workflow_id = str(getattr(self._model_call_context, "workflow_id", "unbound"))
        node = str(getattr(self._model_call_context, "node", "legacy_or_diagnostic"))
        purpose = str(getattr(self._model_call_context, "purpose", "chat_completion"))
        ledger = self._model_call_ledgers.setdefault(workflow_id, [])
        call_budget = min(
            self.security.max_model_calls_per_workflow,
            int(getattr(
                self._model_call_context,
                "model_call_budget",
                self.security.max_model_calls_per_workflow,
            )),
        )
        if workflow_id != "unbound":
            self._task_executor.raise_if_cancelled(
                f"workflow:{workflow_id}"
            )
        if (
            workflow_id != "unbound"
            and len(ledger) >= call_budget
        ):
            ledger.append({
                "call_id": call_id,
                "workflow_id": workflow_id,
                "node": node,
                "purpose": purpose,
                "model": model,
                "provider_attempt": attempt + 1,
                "started_at": _ports._utc_now(),
                "success": False,
                "provider_called": False,
                "usage_missing": True,
                "error_type": "model_call_budget_exhausted",
                "limit": call_budget,
            })
            raise _ports.DeepSeekIntegrationError(
                "DeepSeek model-call budget exhausted for this workflow "
                f"(limit={call_budget})"
            )
        started_at = _ports._utc_now()
        started_clock = time.monotonic()
        request = _ports.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.deepseek_api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            cancel_event = self._task_executor.current_cancel_event()
            cancelled = getattr(self._model_call_context, 'cancelled', None) or (cancel_event.is_set if cancel_event else None)
            from sylph_tr.execution.budget import reserve_execution_call, check_execution_deadline
            call_timeout = reserve_execution_call("model", timeout_seconds)
            parsed = _read_provider_response(request, timeout_seconds=call_timeout,
                cancelled=cancelled, transport=_ports.urlopen)
            usage = parsed.get("usage") if isinstance(parsed, Mapping) else None
            append_evidence(
                call_id=call_id,
                workflow_id=workflow_id,
                node=node,
                purpose=purpose,
                provider_attempt=attempt + 1,
                started_at=started_at,
                started_clock=started_clock,
                response_payload=parsed,
                success=True,
                usage=usage if isinstance(usage, Mapping) else None,
            )
            check_execution_deadline()
            if isinstance(parsed, dict):
                parsed["_sylph_structured_output"] = {
                    "requested": "json_schema" if strict_schema_requested else "json_object",
                    "used": "json_schema" if strict_schema_active else "json_object",
                    "strict": strict_schema_active,
                    "local_schema_validation_required": strict_schema_requested,
                    "downgrade_reason": structured_output_downgrade,
                }
            return parsed
        except TaskCancelledError:
            append_evidence(call_id=call_id, workflow_id=workflow_id, node=node,
                purpose=purpose, provider_attempt=attempt + 1, started_at=started_at,
                started_clock=started_clock, response_payload={'error_type': 'cancelled'},
                success=False, usage=None, extra={'error_type': 'cancelled', 'cancelled': True})
            raise
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1_000]
            append_evidence(
                call_id=call_id, workflow_id=workflow_id, node=node,
                purpose=purpose, provider_attempt=attempt + 1,
                started_at=started_at, started_clock=started_clock,
                response_payload={"error_type": "http_error", "http_status": exc.code, "detail": detail},
                success=False, usage=None,
                extra={"error_type": "http_error", "http_status": exc.code},
            )
            if strict_schema_active and exc.code in {400, 422}:
                strict_schema_active = False
                structured_output_downgrade = "provider_rejected_json_schema"
                if attempt < 2:
                    continue
            if attempt < 2 and (exc.code == 429 or 500 <= exc.code < 600):
                from sylph_tr.execution.budget import budgeted_retry_sleep
                budgeted_retry_sleep(2**attempt)
                continue
            raise _ports.DeepSeekIntegrationError(
                f"DeepSeek API returned HTTP {exc.code}: {detail}"
            ) from exc
        except (URLError, TimeoutError, OSError) as exc:
            append_evidence(
                call_id=call_id, workflow_id=workflow_id, node=node,
                purpose=purpose, provider_attempt=attempt + 1,
                started_at=started_at, started_clock=started_clock,
                response_payload={"error_type": type(exc).__name__, "detail": str(exc)[:1_000]},
                success=False, usage=None,
                extra={"error_type": type(exc).__name__},
            )
            if attempt < 2:
                from sylph_tr.execution.budget import budgeted_retry_sleep
                budgeted_retry_sleep(2**attempt)
                continue
            raise _ports.DeepSeekIntegrationError(f"DeepSeek API request failed: {exc}") from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            append_evidence(
                call_id=call_id, workflow_id=workflow_id, node=node,
                purpose=purpose, provider_attempt=attempt + 1,
                started_at=started_at, started_clock=started_clock,
                response_payload={"error_type": "response_decode_error"},
                success=False, usage=None,
                extra={"error_type": "response_decode_error"},
            )
            raise _ports.DeepSeekIntegrationError(
                "DeepSeek API returned a non-JSON response"
            ) from exc
    raise _ports.DeepSeekIntegrationError("DeepSeek API request exhausted retry budget")


def _extract_deepseek_result(
    self,
    response: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> dict[str, Any]:
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices:
        raise _ports.DeepSeekIntegrationError("DeepSeek response has no choices")
    first = choices[0]
    if not isinstance(first, Mapping):
        raise _ports.DeepSeekIntegrationError("DeepSeek choice is malformed")
    message = first.get("message")
    if not isinstance(message, Mapping):
        raise _ports.DeepSeekIntegrationError("DeepSeek message is malformed")
    content = message.get("content")
    if isinstance(content, list):
        content = "".join(
            part.get("text", "")
            for part in content
            if isinstance(part, Mapping) and isinstance(part.get("text"), str)
        )
    if not isinstance(content, str) or not content.strip():
        finish_reason = first.get("finish_reason", "unknown")
        reasoning = message.get("reasoning_content")
        reasoning_length = len(reasoning) if isinstance(reasoning, str) else 0
        tool_calls = message.get("tool_calls")
        has_tool_calls = isinstance(tool_calls, list) and bool(tool_calls)
        raise _ports.DeepSeekIntegrationError(
            "DeepSeek 未返回可用的代码内容"
            f"（finish_reason={finish_reason!s}, "
            f"reasoning_chars={reasoning_length}, "
            f"tool_calls={str(has_tool_calls).lower()}）。"
            "请改用 deepseek-chat 后重试；若 finish_reason=length，"
            "请同时提高 max_tokens。"
        )
    content = content.strip()
    if content.startswith("```"):
        lines = content.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        content = "\n".join(lines).strip()
    try:
        parsed = json.loads(content)
    except json.JSONDecodeError as exc:
        raise _ports.DeepSeekIntegrationError(
            "DeepSeek did not return the required JSON object"
        ) from exc
    if not isinstance(parsed, dict):
        raise _ports.DeepSeekIntegrationError("DeepSeek JSON result must be an object")
    return parsed


def run_deepseek_generation(
    self,
    request_id: str,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> dict[str, Any]:
    # Compatibility only: this endpoint has no generator, repair path, or
    # acceptance truth of its own.  It submits the exact stored request to
    # the canonical typed-DSL LangGraph workflow.
    generation = self.get_generation_request(request_id)
    if generation is None:
        raise _ports.GenerationRequestNotFoundError(request_id)
    input_packet = generation.get("input")
    if not isinstance(input_packet, Mapping):
        raise ValueError("stored generation request has no valid input")
    reasoning_mode = payload.get("reasoning_mode", "two_stage")
    if reasoning_mode not in {
        "two_stage", "structured_cot", "vost_cot", "verifier_guided_search"
    }:
        raise ValueError("unsupported compatibility strategy")
    canonical_payload = {
        **dict(input_packet),
        "reasoning_mode": reasoning_mode,
        "model": payload.get("model", self.deepseek_model),
        "timeout_seconds": payload.get("timeout_seconds", 180),
        "max_rounds": payload.get("max_rounds", 2),
        "extra_instruction": payload.get("extra_instruction", ""),
    }
    workflow = self.start_generation_workflow(canonical_payload)
    return {
        "schema_version": "2.0",
        "deprecated": True,
        "legacy": True,
        "forwarded": True,
        "production_path": "/api/generation-workflows",
        "request_id": request_id,
        "workflow_id": workflow.workflow_id,
        "state": workflow.state,
        "accepted": False,
        "accepted_authority": "canonical_workflow_obligation_certificate_only",
        "strategy": reasoning_mode,
        "typed_dsl_gate_required": True,
        "links": {"workflow": f"/api/generation-workflows/{workflow.workflow_id}"},
    }
