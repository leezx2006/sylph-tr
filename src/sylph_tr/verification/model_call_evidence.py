"""Tamper-evident, call-level evidence for external model invocations.

The provider request persisted by this module intentionally excludes HTTP
headers, so API credentials can never enter the evidence bundle.  Hashes are
over canonical JSON values (or the exact source text), while each JSON file is
also byte-hashed by the independent verifier for transport diagnostics.
"""

from __future__ import annotations

import json
from copy import deepcopy
import os
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256, text_sha256


MODEL_CALL_EVIDENCE_SCHEMA = "sylph-tr.model-call-evidence/2.0"
MODEL_CALL_ROOT_SCHEMA = "sylph-tr.model-call-root/1.0"
_CANONICAL_CONTEXT_FIELDS = ('atomic_guidance', 'retrieved_cross_family_semantics',
    'retrieved_executable_operators', 'dependency_context', 'advisory_knowledge_guidance')
REPAIR_CONTEXT_ADAPTER_VERSION = 'sylph-tr.repair-call-context/1.0'


def repair_message_context(payload):
    if (not isinstance(payload, Mapping) or 'natural_language_requirement' not in payload
            or 'dependency_context' not in payload or not isinstance(payload.get('repair_context_sha256'), str)):
        return None
    return dict(adapter_version=REPAIR_CONTEXT_ADAPTER_VERSION,
        **{key:deepcopy(payload[key]) for key in ('case_guidance', 'previous_failure', 'dependency_context') if key in payload})


def _canonical_message_context(messages):
    for payload in reversed(_decoded_message_payloads(messages)):
        if isinstance(payload, Mapping) and isinstance(payload.get('retrieval_search_binding'), Mapping):
            return ({key: deepcopy(payload[key]) for key in _CANONICAL_CONTEXT_FIELDS if key in payload},
                    deepcopy(payload['retrieval_search_binding']))
    return None


def canonical_guidance_delivery(messages, retrieval, *, provider_called, transport_completed):
    """Public guidance reconstructed from actual wire messages, never a queue plan."""
    canonical = _canonical_message_context(messages)
    if canonical is None:
        return None
    context, binding = canonical
    bound, selected_ids = retrieval_context_binding(context, retrieval)
    actual_hash = canonical_sha256(context)
    return {'schema_version': 'sylph-tr.canonical-guidance-delivery/1.0',
        'provider_called': provider_called,
        'status': 'sent_to_provider' if provider_called and transport_completed else 'request_attempted' if provider_called else 'not_sent',
        'delivery_semantics': 'wire request; does not attest model attention or provider-side processing',
        'phase': binding.get('phase'), 'candidate_id': binding.get('candidate_id'),
        'retrieval_packet_sha256': retrieval.get('retrieval_sha256') if isinstance(retrieval, Mapping) else None,
        'prepared_context_sha256': binding.get('prompt_context_sha256'),
        'actual_context_sha256': actual_hash,
        'prepared_context_matches_actual': actual_hash == binding.get('prompt_context_sha256'),
        'retrieval_context_bound': bound, 'delivered_ids': selected_ids,
        'prompt_context': context, 'proof_authority': 'none'}


def _json_values(value: Any):
    yield value
    if isinstance(value, Mapping):
        for child in value.values():
            yield from _json_values(child)
    elif isinstance(value, list):
        for child in value:
            yield from _json_values(child)


def _decoded_message_payloads(messages: Sequence[Mapping[str, Any]]) -> list[Any]:
    decoded: list[Any] = []
    for message in messages:
        content = message.get("content")
        if not isinstance(content, str):
            continue
        try:
            decoded.append(json.loads(content))
        except json.JSONDecodeError:
            continue
    return decoded


def derive_prompt_context(messages: Sequence[Mapping[str, Any]]) -> Any:
    """Return the exact structured context embedded in the provider prompt."""

    canonical = _canonical_message_context(messages)
    if canonical is not None:
        return canonical[0]
    payloads = _decoded_message_payloads(messages)
    for payload in reversed(payloads):
        repair = repair_message_context(payload)
        if repair is not None:
            return repair
    for key in ("retrieval_context", "context", "input_packet"):
        for payload in reversed(payloads):
            if isinstance(payload, Mapping) and key in payload:
                return payload[key]
    return {}


def derive_source_text(messages: Sequence[Mapping[str, Any]]) -> str:
    for payload in reversed(_decoded_message_payloads(messages)):
        if not isinstance(payload, Mapping):
            continue
        packet = payload.get("input_packet")
        if isinstance(packet, Mapping) and isinstance(packet.get("natural_language"), str):
            return str(packet["natural_language"])
        if isinstance(payload.get("natural_language"), str):
            return str(payload["natural_language"])
        if isinstance(payload.get('natural_language_requirement'), str):
            return payload['natural_language_requirement']
    return ""


def _contains_value(messages: Sequence[Mapping[str, Any]], expected: Any) -> bool:
    if isinstance(expected, Mapping) and expected.get('adapter_version') == REPAIR_CONTEXT_ADAPTER_VERSION:
        return any(repair_message_context(payload) == expected for payload in _decoded_message_payloads(messages))
    expected_hash = canonical_sha256(expected)
    canonical = _canonical_message_context(messages)
    if canonical is not None and canonical_sha256(canonical[0]) == expected_hash:
        return True
    return any(
        canonical_sha256(value) == expected_hash
        for payload in _decoded_message_payloads(messages)
        for value in _json_values(payload)
    )


def _contains_hash(messages: Sequence[Mapping[str, Any]], expected_hash: str) -> bool:
    return any(
        value == expected_hash
        for payload in _decoded_message_payloads(messages)
        for value in _json_values(payload)
    )


def _selected_context_rows(context: Any) -> list[Mapping[str, Any]]:
    if not isinstance(context, Mapping):
        return []
    if context.get('adapter_version') == REPAIR_CONTEXT_ADAPTER_VERSION:
        selected = context.get('case_guidance', {}).get('retrieval', {}).get('selected')
        return [selected] if isinstance(selected, Mapping) else []
    if 'atomic_guidance' in context:
        guide = context.get('atomic_guidance')
        return [row for rows in (guide.get('operators', []) if isinstance(guide, Mapping) else [],
            context.get('retrieved_cross_family_semantics', []), context.get('retrieved_executable_operators', []))
            for row in rows if isinstance(row, Mapping)]
    rows = context.get("design_context")
    if not isinstance(rows, list):
        rows = context.get("hits")
    return [row for row in (rows or []) if isinstance(row, Mapping)]


def _retrieval_rows(retrieval: Any) -> list[Mapping[str, Any]]:
    rows: list[Mapping[str, Any]] = []
    for value in _json_values(retrieval):
        if not isinstance(value, Mapping):
            continue
        identifier = value.get("id", value.get("document_id", value.get("chunk_id")))
        if identifier is not None:
            rows.append(value)
    return rows


def retrieval_context_binding(context: Any, retrieval: Any) -> tuple[bool, list[str]]:
    if isinstance(context, Mapping) and context.get('adapter_version') == REPAIR_CONTEXT_ADAPTER_VERSION:
        guidance = context.get('case_guidance', {})
        selected = guidance.get('retrieval', {}).get('selected') if isinstance(guidance, Mapping) else None
        return guidance == retrieval, [selected['case_id']] if isinstance(selected, Mapping) and selected.get('case_id') else []
    if isinstance(context, Mapping) and 'atomic_guidance' in context:
        if not isinstance(retrieval, Mapping):
            return False, []
        from sylph_tr.rag.semantic_action_rag import atomic_prompt_guidance
        guide = context['atomic_guidance']
        if not isinstance(guide, Mapping):
            return False, []
        try:
            if guide != atomic_prompt_guidance(retrieval, enabled=guide.get('enabled')):
                return False, []
        except (ValueError, KeyError, TypeError):
            return False, []
        selected_ids = [row['operator_id'] for row in guide.get('operators', [])]
        for key, source in (('retrieved_cross_family_semantics', 'retrieved_units'),
                            ('retrieved_executable_operators', 'retrieved_executable_operators')):
            available = {row.get('document_id'): canonical_sha256(row) for row in retrieval.get(source, [])}
            for row in context.get(key, []):
                if not isinstance(row, Mapping) or available.get(row.get('document_id')) != canonical_sha256(row):
                    return False, selected_ids
                selected_ids.append(row['document_id'])
        # Hashes asserted by the wire cannot promote explanation-only material
        # or remove the host's low-authority guardrails. Reuse the canonical
        # projection rather than maintaining a second interpretation of usage.
        from sylph_tr.generation.search.retrieval_search import _prompt_projection
        selected_retrieval = dict(retrieval)
        for key, source in (('retrieved_cross_family_semantics', 'retrieved_units'),
                            ('retrieved_executable_operators', 'retrieved_executable_operators')):
            selected_retrieval[source] = context.get(key, [])
        try:
            expected, _ = _prompt_projection(selected_retrieval, enabled=guide.get('enabled'),
                dependencies=context.get('dependency_context'))
        except (ValueError, KeyError, TypeError):
            return False, selected_ids
        if dict(context) != expected:
            return False, selected_ids
        return len(selected_ids) == len(set(selected_ids)), selected_ids
    selected = _selected_context_rows(context)
    if not selected:
        return True, []
    available = _retrieval_rows(retrieval)
    selected_ids: list[str] = []
    for row in selected:
        identifier = row.get("id", row.get("document_id", row.get("chunk_id")))
        if identifier is None:
            return False, selected_ids
        identifier = str(identifier)
        selected_ids.append(identifier)
        text = row.get("text")
        source_hash = row.get("source_sha256")
        matched = False
        for candidate in available:
            candidate_id = candidate.get(
                "id", candidate.get("document_id", candidate.get("chunk_id"))
            )
            if str(candidate_id) != identifier:
                continue
            candidate_text = candidate.get("text")
            candidate_hash = candidate.get("source_sha256")
            text_ok = not isinstance(text, str) or candidate_text == text
            hash_ok = source_hash is None or candidate_hash == source_hash
            if text_ok and hash_ok:
                matched = True
                break
        if not matched:
            return False, selected_ids
    return True, selected_ids


_CHAIN_FIELDS = (
    "schema_version",
    "model_call_id",
    "workflow_id",
    "round",
    "langgraph_node",
    "purpose",
    "model",
    "provider_attempt",
    "provider_called",
    "success",
    "prompt_sha256",
    "request_sha256",
    "context_sha256",
    "retrieval_sha256",
    "response_sha256",
    "source_sha256",
    "prompt_context_binding_sha256",
    "context_in_prompt",
    "context_hash_in_prompt",
    "retrieval_context_bound",
    "specific_retrieval_in_prompt",
    "selected_retrieval_ids",
    "prompt_tokens",
    "completion_tokens",
    "total_tokens",
    "cached_tokens",
    "usage_missing",
    "error_type",
    "http_status",
)

_GRAPH_CHAIN_FIELDS = (
    "knowledge_graph_hash",
    "graph_version",
    "graph_query_sha256",
    "selected_graph_paths_sha256",
    "graph_context_hash",
)


def model_call_chain_payload(record: Mapping[str, Any]) -> dict[str, Any]:
    fields = [*_CHAIN_FIELDS]
    # Preserve byte-compatible verification for stage-one evidence while
    # binding the complete GraphRAG trace on every new graph-aware call.
    if any(field in record for field in _GRAPH_CHAIN_FIELDS):
        fields.extend(_GRAPH_CHAIN_FIELDS)
    if 'canonical_guidance_delivery' in record:
        fields.append('canonical_guidance_delivery')
    if 'repair_context_adapter_version' in record:
        fields.append('repair_context_adapter_version')
    return {field: record.get(field) for field in fields}


def seal_model_call_record(record: Mapping[str, Any]) -> dict[str, Any]:
    sealed = dict(record)
    sealed["evidence_chain_sha256"] = canonical_sha256(model_call_chain_payload(sealed))
    return sealed


def build_model_call_record(
    *,
    model_call_id: str,
    workflow_id: str,
    round_index: int,
    langgraph_node: str,
    purpose: str,
    model: str,
    provider_attempt: int,
    request_payload: Mapping[str, Any],
    context_payload: Any,
    retrieval_payload: Any,
    response_payload: Any,
    source_text: str,
    provider_called: bool,
    success: bool,
    usage: Mapping[str, Any] | None,
    extra: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    messages = request_payload.get("messages", [])
    prompt_messages = [row for row in messages if isinstance(row, Mapping)] if isinstance(messages, list) else []
    context_hash = canonical_sha256(context_payload)
    retrieval_bound, selected_ids = retrieval_context_binding(
        context_payload, retrieval_payload
    )
    context_in_prompt = _contains_value(prompt_messages, context_payload)
    repair_context = next((repair_message_context(p) for p in reversed(_decoded_message_payloads(prompt_messages))
                           if repair_message_context(p) is not None), None)
    if repair_context is not None:
        context_in_prompt = context_payload == repair_context
    context_hash_in_prompt = _contains_hash(prompt_messages, context_hash)
    specific = bool(selected_ids) and context_in_prompt and context_hash_in_prompt and retrieval_bound
    usage_map = usage if isinstance(usage, Mapping) else {}
    record: dict[str, Any] = {
        "schema_version": MODEL_CALL_EVIDENCE_SCHEMA,
        "model_call_id": model_call_id,
        "call_id": model_call_id,
        "workflow_id": workflow_id,
        "round": int(round_index),
        "langgraph_node": langgraph_node,
        "node": langgraph_node,
        "purpose": purpose,
        "model": model,
        "provider_attempt": int(provider_attempt),
        "provider_called": bool(provider_called),
        "success": bool(success),
        "prompt_sha256": canonical_sha256(prompt_messages),
        "request_sha256": canonical_sha256(request_payload),
        "context_sha256": context_hash,
        "retrieval_sha256": canonical_sha256(retrieval_payload),
        "response_sha256": canonical_sha256(response_payload),
        "source_sha256": text_sha256(source_text),
        "prompt_context_binding_sha256": canonical_sha256(
            {
                "prompt_sha256": canonical_sha256(prompt_messages),
                "context_sha256": context_hash,
                "retrieval_sha256": canonical_sha256(retrieval_payload),
                "source_sha256": text_sha256(source_text),
            }
        ),
        "context_in_prompt": context_in_prompt,
        "context_hash_in_prompt": context_hash_in_prompt,
        "retrieval_context_bound": retrieval_bound,
        "specific_retrieval_in_prompt": specific,
        "selected_retrieval_ids": selected_ids,
        "prompt_tokens": usage_map.get("prompt_tokens"),
        "completion_tokens": usage_map.get("completion_tokens"),
        "total_tokens": usage_map.get("total_tokens"),
        "cached_tokens": usage_map.get(
            "prompt_cache_hit_tokens", usage_map.get("cached_tokens")
        ),
        "usage_missing": not isinstance(usage, Mapping),
    }
    if repair_context is not None:
        record['repair_context_adapter_version'] = REPAIR_CONTEXT_ADAPTER_VERSION
    if extra:
        record.update(dict(extra))
    delivery = canonical_guidance_delivery(prompt_messages, retrieval_payload,
        provider_called=provider_called, transport_completed=success)
    if delivery is not None:
        record['canonical_guidance_delivery'] = delivery
    return seal_model_call_record(record)


def model_call_evidence_root(records: Sequence[Mapping[str, Any]]) -> str:
    bound = [
        {
            "model_call_id": row.get("model_call_id", row.get("call_id")),
            "evidence_chain_sha256": row.get("evidence_chain_sha256"),
        }
        for row in records
        if row.get("provider_called") is not False
    ]
    return canonical_sha256({"schema_version": MODEL_CALL_ROOT_SCHEMA, "calls": bound})


def verify_model_call_record(record: Mapping[str, Any]) -> bool:
    if record.get("schema_version") != MODEL_CALL_EVIDENCE_SCHEMA:
        return True  # legacy records are readable but are not stage-one evidence
    return record.get("evidence_chain_sha256") == canonical_sha256(
        model_call_chain_payload(record)
    )


def _atomic_json(path: Path, payload: Any, *, temporary_root: Path | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Evidence directories deliberately include the workflow and call ids.  On
    # Windows those useful, auditable names can leave too little room for the
    # random suffix used by mkstemp.  Keep the staging file in a short sibling
    # directory on the same volume, so os.replace remains atomic without
    # weakening the final evidence layout.
    staging = temporary_root or path.parent
    staging.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".tmp-", dir=staging)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def persist_model_call_evidence(
    *,
    artifacts_root: Path,
    record: Mapping[str, Any],
    request_payload: Mapping[str, Any],
    context_payload: Any,
    retrieval_payload: Any,
    response_payload: Any,
    source_text: str,
) -> dict[str, Any]:
    workflow_id = str(record["workflow_id"])
    call_id = str(record["model_call_id"])
    directory = (artifacts_root / "model-calls" / workflow_id / call_id).resolve()
    expected = (artifacts_root / "model-calls").resolve()
    if expected not in directory.parents:
        raise ValueError("invalid model-call evidence path")
    payloads = {
        "request.json": dict(request_payload),
        "context.json": context_payload,
        "retrieval.json": retrieval_payload,
        "response.json": response_payload,
        "source.json": {"natural_language": source_text},
    }
    temporary_root = expected / ".tmp"
    for name, payload in payloads.items():
        _atomic_json(directory / name, payload, temporary_root=temporary_root)
    stored = dict(record)
    stored["artifact_directory"] = str(directory.relative_to(artifacts_root.resolve())).replace("\\", "/")
    _atomic_json(directory / "evidence.json", stored, temporary_root=temporary_root)
    return stored


def verify_model_call_directory(directory: Path) -> dict[str, Any]:
    directory = directory.resolve()
    names = ("request.json", "context.json", "retrieval.json", "response.json", "source.json", "evidence.json")
    missing = [name for name in names if not (directory / name).is_file()]
    if missing:
        return {"passed": False, "missing": missing, "directory": str(directory)}
    loaded = {
        name: json.loads((directory / name).read_text(encoding="utf-8"))
        for name in names
    }
    record = loaded["evidence.json"]
    request = loaded["request.json"]
    context = loaded["context.json"]
    retrieval = loaded["retrieval.json"]
    response = loaded["response.json"]
    source = loaded["source.json"].get("natural_language", "")
    messages = request.get("messages", []) if isinstance(request, Mapping) else []
    prompt_messages = [row for row in messages if isinstance(row, Mapping)] if isinstance(messages, list) else []
    selected_rows = _selected_context_rows(context)
    checks = {
        "record_chain": verify_model_call_record(record),
        "prompt_sha256": record.get("prompt_sha256") == canonical_sha256(prompt_messages),
        "request_sha256": record.get("request_sha256") == canonical_sha256(request),
        "context_sha256": record.get("context_sha256") == canonical_sha256(context),
        "retrieval_sha256": record.get("retrieval_sha256") == canonical_sha256(retrieval),
        "response_sha256": record.get("response_sha256") == canonical_sha256(response),
        "source_sha256": record.get("source_sha256") == text_sha256(str(source)),
        "context_in_prompt": _contains_value(prompt_messages, context),
        "context_hash_in_prompt": (
            not selected_rows
            or _contains_hash(prompt_messages, canonical_sha256(context))
        ),
        "retrieval_context_bound": retrieval_context_binding(context, retrieval)[0],
    }
    if 'repair_context_adapter_version' in record:
        checks['repair_context_adapter'] = record['repair_context_adapter_version'] == REPAIR_CONTEXT_ADAPTER_VERSION
        checks['context_in_prompt'] = bool(context) and context == derive_prompt_context(prompt_messages)
        checks['actual_source_in_prompt'] = source == derive_source_text(prompt_messages)
        checks['context_hash_in_prompt'] = _contains_hash(prompt_messages, canonical_sha256(context))
    if 'canonical_guidance_delivery' in record:
        checks['canonical_guidance_delivery'] = record['canonical_guidance_delivery'] == canonical_guidance_delivery(
            prompt_messages, retrieval, provider_called=record.get('provider_called') is True,
            transport_completed=record.get('success') is True)
    return {
        "schema_version": MODEL_CALL_EVIDENCE_SCHEMA,
        "passed": all(checks.values()),
        "model_call_id": record.get("model_call_id"),
        "workflow_id": record.get("workflow_id"),
        "checks": checks,
        "evidence_chain_sha256": record.get("evidence_chain_sha256"),
        "directory": str(directory),
    }
