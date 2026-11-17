"""Verification of pinned public source files and locatable passages."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re


SCHEMA_VERSION = "sylph-tr.rag-source-ledger/1.0"
REQUIRED_SOURCE_FIELDS = {
    "source_id", "url", "revision", "license", "redistribution", "raw_path",
    "raw_sha256", "extracted_path", "extracted_sha256", "converter",
    "content_type", "language", "protocol_family", "derivation", "purpose",
    "passages",
}


def newline_line_span(text: str, *, first_line: int, last_line: int) -> tuple[int, int]:
    """Convert one-based physical LF lines to character offsets.

    RFC text includes form-feed page breaks, which `str.splitlines()` also
    treats as line boundaries even though source line numbers count only LF.
    """
    if (not isinstance(text, str) or type(first_line) is not int
            or type(last_line) is not int or first_line < 1 or last_line < first_line):
        raise ValueError("invalid source line span")
    starts = [0, *(position + 1 for position, char in enumerate(text) if char == "\n")]
    if last_line > len(starts):
        raise ValueError("source line span exceeds text")
    return starts[first_line - 1], starts[last_line] if last_line < len(starts) else len(text)


def validate_card_source_bindings(cards: list[dict], ledger: dict) -> dict:
    """Require each public card passage to point back to its pinned source."""
    if ledger.get("schema_version") != SCHEMA_VERSION or not isinstance(cards, list):
        raise ValueError("card source binding needs the pinned source ledger and cards")
    passages = {passage["passage_id"]: source
                for source in ledger["sources"] for passage in source["passages"]}

    def equivalent(card_url: str, ledger_url: str) -> bool:
        card_rfc = re.search(r"^https://www\.rfc-editor\.org/rfc/rfc(\d+)\.html(?:#.*)?$", card_url)
        ledger_rfc = re.search(r"^https://www\.rfc-editor\.org/rfc/rfc(\d+)\.txt$", ledger_url)
        return (bool(card_rfc and ledger_rfc and card_rfc.group(1) == ledger_rfc.group(1))
                or card_url.split("#", 1)[0] == ledger_url)

    seen = set()
    results = []
    for card in cards:
        identifier = card.get("document_id") if isinstance(card, dict) else None
        errors = []
        if not isinstance(identifier, str) or not identifier or identifier in seen:
            errors.append("duplicate_or_invalid_card_id")
        else:
            seen.add(identifier)
        knowledge = card.get("knowledge") if isinstance(card, dict) else None
        provenance = knowledge.get("provenance") if isinstance(knowledge, dict) else None
        refs = provenance.get("source_passage_ids") if isinstance(provenance, dict) else None
        source_ids = card.get("source_ids") if isinstance(card, dict) else None
        if (not isinstance(refs, list) or not refs or len(set(refs)) != len(refs)
                or not isinstance(source_ids, list) or not source_ids):
            errors.append("missing_or_duplicate_source_bindings")
        else:
            for passage_id in refs:
                source = passages.get(passage_id)
                if source is None:
                    errors.append("unknown_source_passage")
                elif not any(isinstance(url, str) and equivalent(url, source["url"])
                             for url in source_ids):
                    errors.append("passage_source_not_in_card_sources")
        results.append({"document_id": identifier, "errors": sorted(set(errors))})
    return {"schema_version": "sylph-tr.rag-card-source-bindings/1.0",
            "ok": bool(results) and all(not row["errors"] for row in results),
            "card_count": len(results), "cards": results}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _source_path(root: Path, relative: object) -> Path | None:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        return None
    path = (root / relative).resolve()
    return path if path.is_relative_to(root) else None


def verify_source_ledger(ledger_path: str | Path, *, root: str | Path) -> dict:
    """Check source identities, bytes and character offsets without modifying files."""
    root = Path(root).resolve()
    ledger = json.loads(Path(ledger_path).read_text(encoding="utf-8"))
    if ledger.get("schema_version") != SCHEMA_VERSION or not isinstance(ledger.get("sources"), list):
        raise ValueError("source_ledger: unsupported schema or missing sources")
    seen_sources: set[str] = set()
    seen_passages: set[str] = set()
    rows = []
    passage_count = 0
    for source in ledger["sources"]:
        errors = []
        if not isinstance(source, dict) or not REQUIRED_SOURCE_FIELDS <= set(source):
            rows.append({"source_id": None, "errors": ["missing_source_fields"]})
            continue
        source_id = source["source_id"]
        if not isinstance(source_id, str) or not source_id or source_id in seen_sources:
            errors.append("duplicate_or_invalid_source_id")
        else:
            seen_sources.add(source_id)
        if any(not isinstance(source[key], str) or not source[key].strip()
               for key in ("url", "revision", "license", "redistribution", "converter",
                           "content_type", "language", "protocol_family", "derivation", "purpose")):
            errors.append("missing_source_metadata")
        extracted_text = None
        for kind in ("raw", "extracted"):
            path = _source_path(root, source[f"{kind}_path"])
            if path is None:
                errors.append(f"{kind}_path_escape")
            elif not path.is_file():
                errors.append(f"{kind}_file_missing")
            elif _sha256(path) != source[f"{kind}_sha256"]:
                errors.append(f"{kind}_sha256_mismatch")
            if kind == "extracted" and path is not None and path.is_file():
                try:
                    extracted_text = path.read_text(encoding="utf-8")
                except UnicodeError:
                    errors.append("extracted_text_not_utf8")
        passages = source["passages"]
        if not isinstance(passages, list):
            errors.append("invalid_passages")
        else:
            for passage in passages:
                passage_count += 1
                if not isinstance(passage, dict) or set(passage) != {"passage_id", "locator", "start", "end", "text_sha256"}:
                    errors.append("invalid_passage")
                    continue
                identifier = passage["passage_id"]
                if not isinstance(identifier, str) or not identifier or identifier in seen_passages:
                    errors.append("duplicate_or_invalid_passage_id")
                else:
                    seen_passages.add(identifier)
                start, end = passage["start"], passage["end"]
                if (not isinstance(passage["locator"], str) or not passage["locator"].strip()
                        or type(start) is not int or type(end) is not int or start < 0 or end <= start
                        or extracted_text is None or end > len(extracted_text)):
                    errors.append("invalid_passage_span")
                elif hashlib.sha256(extracted_text[start:end].encode("utf-8")).hexdigest() != passage["text_sha256"]:
                    errors.append("passage_sha256_mismatch")
                locator = passage["locator"]
                if (isinstance(locator, str) and extracted_text is not None
                        and type(start) is int and type(end) is int):
                    match = re.search(r"\bextracted lines (\d+)-(\d+)\b", locator)
                    if match:
                        try:
                            declared = newline_line_span(extracted_text,
                                first_line=int(match.group(1)), last_line=int(match.group(2)))
                        except ValueError:
                            declared = None
                        if declared != (start, end):
                            errors.append("passage_locator_mismatch")
        rows.append({"source_id": source_id, "errors": sorted(set(errors))})
    return {"schema_version": "sylph-tr.rag-source-verification/1.0",
            "ok": bool(rows) and all(not row["errors"] for row in rows),
            "source_count": len(rows), "passage_count": passage_count, "sources": rows}
