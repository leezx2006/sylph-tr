"""Tamper-evident, call-level evidence for external model invocations.

The provider request persisted by this module intentionally excludes HTTP
headers, so API credentials can never enter the evidence bundle.  Hashes are
over canonical JSON values (or the exact source text), while each JSON file is
also byte-hashed by the independent verifier for transport diagnostics.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256, text_sha256


MODEL_CALL_EVIDENCE_SCHEMA = "sylph-tr.model-call-evidence/2.0"
MODEL_CALL_ROOT_SCHEMA = "sylph-tr.model-call-root/1.0"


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

    payloads = _decoded_message_payloads(messages)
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
    return ""


def _contains_value(messages: Sequence[Mapping[str, Any]], expected: Any) -> bool:
    expected_hash = canonical_sha256(expected)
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
    rows = context.get("design_context")
    if not isinstance(rows, list):
        rows = context.get("hits")
    selected = [row for row in (rows or []) if isinstance(row, Mapping)]
    for key in ("retrieved_cross_family_semantics", "retrieved_executable_operators"):
        values = context.get(key)
        if isinstance(values, list):
            selected.extend(row for row in values if isinstance(row, Mapping))
    atomic = context.get("atomic_guidance")
    if isinstance(atomic, Mapping) and isinstance(atomic.get("operators"), list):
        selected.extend(row for row in atomic["operators"] if isinstance(row, Mapping))
    return selected


def _retrieval_identity(row):
    return row.get("id", row.get("document_id", row.get("chunk_id", row.get("operator_id"))))


def _retrieval_rows(retrieval: Any) -> list[Mapping[str, Any]]:
    rows: list[Mapping[str, Any]] = []
    for value in _json_values(retrieval):
        if not isinstance(value, Mapping):
            continue
        identifier = _retrieval_identity(value)
        if identifier is not None:
            rows.append(value)
    return rows


def retrieval_context_binding(context: Any, retrieval: Any) -> tuple[bool, list[str]]:
    selected = _selected_context_rows(context)
    if not selected:
        return True, []
    available = _retrieval_rows(retrieval)
    canonical = isinstance(context, Mapping) and any(key in context for key in (
        "retrieved_cross_family_semantics", "retrieved_executable_operators", "atomic_guidance"))
    if canonical:
        # Atomic prompt contracts have deliberate, code-owned clarifications.
        # Compare with that exact projection, not an arbitrary same-ID source row.
        from sylph_tr.rag.semantic_action_rag import atomic_prompt_guidance
        try:
            for value in _json_values(retrieval):
                if isinstance(value, Mapping) and "retrieved_atomic_operators" in value:
                    available.extend(atomic_prompt_guidance(value, enabled=True)["operators"])
        except ValueError:
            return False, []
    selected_ids: list[str] = []
    for row in selected:
        identifier = _retrieval_identity(row)
        if identifier is None:
            return False, selected_ids
        identifier = str(identifier)
        selected_ids.append(identifier)
        text = row.get("text")
        source_hash = row.get("source_sha256")
        matched = False
        for candidate in available:
            candidate_id = _retrieval_identity(candidate)
            if str(candidate_id) != identifier:
                continue
            if canonical:
                if dict(row) == dict(candidate):
                    matched = True
                    break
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
    if extra:
        record.update(dict(extra))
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


def verify_model_call_directory(
    directory: Path, *, expected_record: Mapping[str, Any] | None = None
) -> dict[str, Any]:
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
    prompt_hash = canonical_sha256(prompt_messages)
    context_hash = canonical_sha256(context)
    retrieval_hash = canonical_sha256(retrieval)
    source_hash = text_sha256(str(source))
    context_in_prompt = _contains_value(prompt_messages, context)
    context_hash_in_prompt = _contains_hash(prompt_messages, context_hash)
    retrieval_bound, selected_ids = retrieval_context_binding(context, retrieval)
    specific = bool(selected_ids) and context_in_prompt and context_hash_in_prompt and retrieval_bound
    checks = {
        "record_schema": record.get("schema_version") == MODEL_CALL_EVIDENCE_SCHEMA,
        "record_chain": verify_model_call_record(record),
        "ledger_record": expected_record is None or record == dict(expected_record),
        "prompt_context_derived": derive_prompt_context(prompt_messages) == context,
        "prompt_sha256": record.get("prompt_sha256") == prompt_hash,
        "request_sha256": record.get("request_sha256") == canonical_sha256(request),
        "context_sha256": record.get("context_sha256") == context_hash,
        "retrieval_sha256": record.get("retrieval_sha256") == retrieval_hash,
        "response_sha256": record.get("response_sha256") == canonical_sha256(response),
        "source_sha256": record.get("source_sha256") == source_hash,
        "prompt_context_binding_sha256": record.get("prompt_context_binding_sha256") == canonical_sha256({
            "prompt_sha256": prompt_hash,
            "context_sha256": context_hash,
            "retrieval_sha256": retrieval_hash,
            "source_sha256": source_hash,
        }),
        "context_in_prompt": context_in_prompt or (context == {} and not selected_ids),
        "context_in_prompt_claim": record.get("context_in_prompt") is context_in_prompt,
        "context_hash_in_prompt": (
            not selected_rows
            or context_hash_in_prompt
        ),
        "context_hash_in_prompt_claim": record.get("context_hash_in_prompt") is context_hash_in_prompt,
        "retrieval_context_bound": retrieval_bound,
        "retrieval_context_bound_claim": record.get("retrieval_context_bound") is retrieval_bound,
        "selected_retrieval_ids_claim": record.get("selected_retrieval_ids") == selected_ids,
        "specific_retrieval_in_prompt_claim": record.get("specific_retrieval_in_prompt") is specific,
    }
    return {
        "schema_version": MODEL_CALL_EVIDENCE_SCHEMA,
        "passed": all(checks.values()),
        "model_call_id": record.get("model_call_id"),
        "workflow_id": record.get("workflow_id"),
        "checks": checks,
        "evidence_chain_sha256": record.get("evidence_chain_sha256"),
        "directory": str(directory),
    }


def verify_native_retrieval_message(
    native_context: Mapping[str, Any],
    request_payload: Mapping[str, Any],
    retrieval_payload: Any,
) -> dict[str, Any]:
    """Compare one saved host receipt with the structured Layer2 wire packet.

    The caller must separately bind these files to a real service workflow and
    verify host policy/release admission. This function checks their exact
    delivery projection; it does not certify provider receipt or knowledge.
    """

    from sylph_tr.requirements.layer2_input import validate_layer2_input

    messages = request_payload.get("messages")
    packets: list[Mapping[str, Any]] = []
    if isinstance(messages, list):
        for message in messages:
            if not isinstance(message, Mapping) or message.get("role") != "user":
                continue
            content = message.get("content")
            if not isinstance(content, str):
                continue
            try:
                value = json.loads(content)
            except json.JSONDecodeError:
                continue
            if isinstance(value, Mapping) and str(value.get("schema_version", "")).startswith(
                "sylph-tr.layer2-input/"
            ):
                packets.append(value)
    packet = packets[0] if len(packets) == 1 else {}
    wire_context = packet.get("retrieval_context") if isinstance(packet, Mapping) else None
    layer1 = packet.get("layer1_output") if isinstance(packet, Mapping) else None
    binding = native_context.get("binding") if isinstance(native_context, Mapping) else None
    native_prompt = native_context.get("prompt_context") if isinstance(native_context, Mapping) else None
    delivery = native_context.get("delivery") if isinstance(native_context, Mapping) else None
    native_retrieval = native_context.get("retrieval") if isinstance(native_context, Mapping) else None
    expected_wire = None
    if isinstance(binding, Mapping) and isinstance(native_prompt, Mapping) and isinstance(delivery, Mapping):
        expected_wire = {
            **dict(native_prompt),
            "retrieval_search_binding": {
                "prompt_context_sha256": delivery.get("prompt_context_sha256"),
                "phase": binding.get("phase"),
                "candidate_id": binding.get("candidate_id"),
                "proof_authority": "none",
            },
            "authority": "advisory_knowledge_cannot_override_reviewed_requirements",
        }
    try:
        layer2_valid = bool(packet) and validate_layer2_input(dict(packet)) is not None
    except (ValueError, KeyError, TypeError):
        layer2_valid = False
    checks = {
        "one_structured_layer2_packet": len(packets) == 1,
        "layer2_input_valid": layer2_valid,
        "native_context_schema": native_context.get("schema_version") == "sylph-tr.retrieval-search-context/1.0",
        "native_context_sha256": native_context.get("context_sha256") == canonical_sha256({
            key: value for key, value in native_context.items() if key != "context_sha256"
        }),
        "retrieval_packet": native_retrieval == retrieval_payload,
        "retrieval_packet_sha256": isinstance(native_retrieval, Mapping) and (
            native_retrieval.get("retrieval_sha256") == canonical_sha256({
                key: value for key, value in native_retrieval.items() if key != "retrieval_sha256"
            })
        ),
        "native_delivery_sha256": isinstance(delivery, Mapping) and isinstance(native_prompt, Mapping) and (
            delivery.get("prompt_context_sha256") == canonical_sha256(native_prompt)
        ),
        "wire_retrieval_context": wire_context == expected_wire,
        "wire_retrieval_context_sha256": isinstance(wire_context, Mapping) and (
            packet.get("retrieval_context_sha256") == canonical_sha256(wire_context)
        ),
        "layer1_handoff_sha256": isinstance(binding, Mapping) and (
            binding.get("layer1_output_sha256") ==
            (layer1.get("content_sha256") if isinstance(layer1, Mapping) else None)
        ),
    }
    return {
        "schema_version": "sylph-tr.native-retrieval-message-verification/1.0",
        "passed": all(checks.values()),
        "candidate_id": binding.get("candidate_id") if isinstance(binding, Mapping) else None,
        "checks": checks,
    }
