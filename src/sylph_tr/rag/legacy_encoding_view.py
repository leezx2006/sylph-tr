"""Lossless, bounded encoding views for the quarantined legacy corpus.

Views are exact, contiguous character spans of the legacy embedding text.
Line and punctuation breaks are preferred near the token budget; long
unbroken spans fall back to tokenizer offsets. The actual final view is
retokenized without truncation before it can be emitted. These views do not
grant any legacy record admission to the reviewed public-card runtime.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any, Callable, Iterable, Mapping, TextIO


LEGACY_VIEW_VERSION = "sylph-tr.legacy-complete-encoding-view/1.0"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _preferred_end(text: str, start: int, hard_end: int) -> tuple[int, str]:
    """Use a nearby semantic delimiter without crossing the token cap."""
    if hard_end >= len(text):
        return len(text), "document_end"
    floor = start + int((hard_end - start) * 0.68)
    for delimiter, name in (("\n\n", "paragraph"), ("\n", "line"),
                            ("},", "json_object"), ("],", "json_array"),
                            ("; ", "clause"), (". ", "sentence")):
        offset = text.rfind(delimiter, floor, hard_end)
        if offset >= floor:
            return offset + len(delimiter), name
    return hard_end, "token_boundary"


def project_legacy_encoding_views(
    *,
    parent_doc_id: str,
    text: str,
    tokenizer: Any,
    max_input_tokens: int,
    target_payload_tokens: int,
) -> list[dict[str, Any]]:
    """Cover every source character with independently bounded model inputs.

    The tokenizer must have truncation and padding disabled by the caller.
    The bound is checked on each actual view text, including special tokens.
    A whitespace-only document remains a single exact source span.
    """
    if (not isinstance(parent_doc_id, str) or not parent_doc_id
            or not isinstance(text, str) or not text
            or type(max_input_tokens) is not int or max_input_tokens < 4
            or type(target_payload_tokens) is not int
            or not 1 <= target_payload_tokens <= max_input_tokens - 2):
        raise ValueError("legacy view input or token budget is invalid")
    full = tokenizer.encode(text)
    source_sha = _sha256(text)
    if len(full.ids) <= max_input_tokens:
        return [{
            "schema_version": LEGACY_VIEW_VERSION,
            "parent_doc_id": parent_doc_id,
            "view_id": "v000000",
            "source_start": 0, "source_end": len(text),
            "source_text_sha256": source_sha,
            "text": text, "text_sha256": source_sha,
            "token_count": len(full.ids),
            "boundary_kind": "document_end",
        }]
    offsets = [(start, end) for start, end in full.offsets if end > start]
    if not offsets:
        raise ValueError("long legacy text has no tokenizer offsets")
    if offsets[-1][1] > len(text):
        raise ValueError("tokenizer offsets exceed source text")
    views: list[dict[str, Any]] = []
    cursor = 0
    token_index = 0
    while cursor < len(text):
        while token_index < len(offsets) and offsets[token_index][1] <= cursor:
            token_index += 1
        if token_index >= len(offsets):
            # The only remaining characters are un-tokenized trailing space.
            if not views:
                raise ValueError("legacy projection lost all tokenized content")
            last = views[-1]
            last["source_end"] = len(text)
            last["text"] = text[last["source_start"]:]
            last["text_sha256"] = _sha256(last["text"])
            last["token_count"] = len(tokenizer.encode(last["text"]).ids)
            last["boundary_kind"] = "document_end"
            if last["token_count"] > max_input_tokens:
                raise ValueError("trailing whitespace exceeded view token budget")
            break
        last_token_index = min(token_index + target_payload_tokens - 1, len(offsets) - 1)
        hard_end = offsets[last_token_index][1]
        if last_token_index == len(offsets) - 1:
            hard_end = len(text)
        end, boundary_kind = _preferred_end(text, cursor, hard_end)
        while end > cursor and len(tokenizer.encode(text[cursor:end]).ids) > max_input_tokens:
            if last_token_index <= token_index:
                raise ValueError("single legacy token exceeds the model view budget")
            last_token_index -= 1
            end = offsets[last_token_index][1]
            boundary_kind = "token_budget_fallback"
        if end <= cursor:
            raise ValueError("legacy view projection made no progress")
        view_text = text[cursor:end]
        views.append({
            "schema_version": LEGACY_VIEW_VERSION,
            "parent_doc_id": parent_doc_id,
            "view_id": f"v{len(views):06d}",
            "source_start": cursor, "source_end": end,
            "source_text_sha256": source_sha,
            "text": view_text, "text_sha256": _sha256(view_text),
            "token_count": len(tokenizer.encode(view_text).ids),
            "boundary_kind": boundary_kind,
        })
        cursor = end
    if views[0]["source_start"] != 0 or views[-1]["source_end"] != len(text):
        raise ValueError("legacy view coverage is incomplete")
    if any(a["source_end"] != b["source_start"] for a, b in zip(views, views[1:])):
        raise ValueError("legacy view spans overlap or have gaps")
    return views


def write_legacy_view_projection(
    *,
    documents: Iterable[Mapping[str, Any]],
    audits: Iterable[Mapping[str, Any]],
    tokenizer: Any,
    output: TextIO,
    max_input_tokens: int,
    target_payload_tokens: int,
    progress_callback: Callable[[int, int], None] | None = None,
) -> dict[str, Any]:
    """Write lossless views only when each parent matches its frozen audit.

    The output is an isolated legacy development artifact. Callers must stage
    it and publish a complete manifest only after all records are checked.
    """
    audit_iterator = iter(audits)
    seen_ids: set[str] = set()
    document_types: Counter[str] = Counter()
    boundaries: Counter[str] = Counter()
    documents_written = views_written = over_limit = source_tokens = 0
    max_view_tokens = 0
    for document in documents:
        audit = next(audit_iterator, None)
        if audit is None:
            raise ValueError("legacy audit has fewer records than sources")
        doc_id = document["doc_id"]
        document_type = document["document_type"]
        text = document["text_for_embedding"]
        text_sha = _sha256(text)
        if doc_id in seen_ids:
            raise ValueError(f"duplicate legacy document ID: {doc_id}")
        seen_ids.add(doc_id)
        token_count = len(tokenizer.encode(text).ids)
        if (audit.get("doc_id") != doc_id
                or audit.get("document_type") != document_type
                or audit.get("embedding_text_sha256") != text_sha
                or audit.get("token_count") != token_count):
            raise ValueError(f"legacy audit mismatch: {doc_id}")
        views = project_legacy_encoding_views(
            parent_doc_id=doc_id, text=text, tokenizer=tokenizer,
            max_input_tokens=max_input_tokens,
            target_payload_tokens=target_payload_tokens,
        )
        if "".join(view["text"] for view in views) != text:
            raise ValueError(f"legacy view text coverage mismatch: {doc_id}")
        for view in views:
            projected = {
                "namespace": "legacy-isolated",
                "doc_id": doc_id,
                "document_type": document_type,
                "source_path": document["source_path"],
                "source_sha256": document["source_sha256"],
                **view,
            }
            output.write(json.dumps(projected, ensure_ascii=False,
                                    sort_keys=True, separators=(",", ":")) + "\n")
            views_written += 1
            max_view_tokens = max(max_view_tokens, view["token_count"])
            boundaries[view["boundary_kind"]] += 1
        documents_written += 1
        document_types[document_type] += 1
        source_tokens += token_count
        over_limit += int(token_count > max_input_tokens)
        if progress_callback is not None and documents_written % 1024 == 0:
            progress_callback(documents_written, views_written)
    if next(audit_iterator, None) is not None:
        raise ValueError("legacy audit has more records than sources")
    return {
        "documents": documents_written,
        "views": views_written,
        "over_limit_documents": over_limit,
        "source_tokens": source_tokens,
        "max_view_tokens": max_view_tokens,
        "document_types": dict(sorted(document_types.items())),
        "boundary_kinds": dict(sorted(boundaries.items())),
    }


def validate_legacy_view_projection(
    *,
    documents: Iterable[Mapping[str, Any]],
    views: Iterable[Mapping[str, Any]],
    tokenizer: Any,
    max_input_tokens: int,
) -> dict[str, Any]:
    """Independently replay every encoded span against the current source."""
    view_iterator = iter(views)
    seen_ids: set[str] = set()
    types: Counter[str] = Counter()
    boundaries: Counter[str] = Counter()
    document_count = view_count = max_view_tokens = 0
    for document in documents:
        doc_id = document["doc_id"]
        if doc_id in seen_ids:
            raise ValueError(f"duplicate legacy document ID: {doc_id}")
        seen_ids.add(doc_id)
        source_text = document["text_for_embedding"]
        source_text_sha = _sha256(source_text)
        cursor = ordinal = 0
        while cursor < len(source_text):
            view = next(view_iterator, None)
            if view is None:
                raise ValueError(f"legacy view coverage missing: {doc_id}")
            end = view.get("source_end")
            if (view.get("namespace") != "legacy-isolated"
                    or view.get("schema_version") != LEGACY_VIEW_VERSION
                    or view.get("doc_id") != doc_id
                    or view.get("parent_doc_id") != doc_id
                    or view.get("document_type") != document["document_type"]
                    or view.get("source_path") != document["source_path"]
                    or view.get("source_sha256") != document["source_sha256"]
                    or view.get("source_text_sha256") != source_text_sha
                    or view.get("view_id") != f"v{ordinal:06d}"
                    or view.get("source_start") != cursor
                    or type(end) is not int or end <= cursor or end > len(source_text)
                    or "trusted" in view):
                raise ValueError(f"legacy view identity or span mismatch: {doc_id}")
            span_text = source_text[cursor:end]
            if (view.get("text") != span_text
                    or view.get("text_sha256") != _sha256(span_text)):
                raise ValueError(f"legacy view content mismatch: {doc_id}")
            token_count = len(tokenizer.encode(span_text).ids)
            if (view.get("token_count") != token_count
                    or token_count > max_input_tokens):
                raise ValueError(f"legacy view token budget mismatch: {doc_id}")
            max_view_tokens = max(max_view_tokens, token_count)
            boundaries[view["boundary_kind"]] += 1
            cursor = end
            ordinal += 1
            view_count += 1
        document_count += 1
        types[document["document_type"]] += 1
    if next(view_iterator, None) is not None:
        raise ValueError("legacy projection has extra views")
    return {
        "documents": document_count,
        "views": view_count,
        "max_view_tokens": max_view_tokens,
        "document_types": dict(sorted(types.items())),
        "boundary_kinds": dict(sorted(boundaries.items())),
    }
