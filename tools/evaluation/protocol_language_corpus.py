"""Index full English protocol sources without declaring semantic correctness.

All offsets refer to exact saved UTF-8 text decoded without newline translation.
Layout/lexical categories are candidate labels, not a semantic gold standard.
This standalone evaluation utility does not change the Layer 1 runtime.
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import re
from typing import Any


FEATURES = {
    "normative_modal": (r"\b(?:MUST\s+NOT|SHALL\s+NOT|SHOULD\s+NOT|NOT\s+RECOMMENDED|MUST|SHALL|SHOULD|REQUIRED|RECOMMENDED|MAY|OPTIONAL)\b", 0),
    "ordinary_modal": (r"\b(?:must|should|may|can|could|need\s+to|has\s+to|have\s+to)\b", 0),
    "necessary_condition": (r"\bonly\s+(?:if|when|after)|\bif\s+and\s+only\s+if\b", re.I),
    "condition": (r"\b(?:if|unless|when|provided\s+(?:that\s+)?|as\s+long\s+as|in\s+case|in\s+the\s+case|assuming|subject\s+to)\b", re.I),
    "temporal": (r"\b(?:after|before|upon|until|subsequently|previously|already|first|then|once|during|within|immediately)\b", re.I),
    "exception_or_contrast": (r"\b(?:except|otherwise|however|although|despite|rather\s+than|in\s+contrast|instead|unless)\b", re.I),
    "negation": (r"\b(?:not|never|neither|no|without|cannot|doesn't|isn't)\b", re.I),
    "quantifier_or_scope": (r"\b(?:each|every|all|any|both|same|different|unique|only|at\s+least|at\s+most|per|one[- ]time|single|multiple)\b", re.I),
    "alternative": (r"\b(?:or|either|alternatively|and/or)\b", re.I),
    "coordination": (r"\band\b", re.I),
    "cross_reference": (r"\b(?:Section|Appendix|Figure|Table|RFC)\s+(?:[A-Z]\.?|\d+)(?:[.\dA-Z]*)(?:\b|$)", 0),
    "anaphora_or_list_scope": (r"\b(?:it|its|this|these|that|those|such|the\s+following|the\s+above|the\s+former|the\s+latter)\b", re.I),
    "passive_candidate": (r"\b(?:is|are|was|were|be|been|being)\s+(?:\w+\s+)?(?:\w+ed|known|sent|given|written|bound|held|shown|found|made|chosen)\b", re.I),
    "crypto_action": (r"\b(?:sign(?:s|ed|ing|ature|atures)?|verif(?:y|ies|ied|ication)|encrypt(?:s|ed|ion|ing)?|decrypt(?:s|ed|ion|ing)?|hash(?:es|ed|ing)?|MAC|HMAC|HKDF|derive(?:s|d)?|derivation|authenticate(?:s|d)?|authentication)\b", re.I),
    "communication_action": (r"\b(?:send(?:s|ing)?|sent|receiv(?:e|es|ed|ing)|transmit(?:s|ted|ting)?|request(?:s|ed)?|response(?:s)?|return(?:s|ed)?|push(?:es|ed)?)\b", re.I),
    "state_or_validation": (r"\b(?:accept(?:s|ed|ance)?|reject(?:s|ed)?|abort(?:s|ed)?|fail(?:s|ed|ure)?|discard(?:s|ed)?|cache|caching|store(?:s|d)?|storage|repeat(?:s|ed)?|replay|reus(?:e|ed)|state|retry|retries|poll(?:s|ing)?)\b", re.I),
    "definition": (r"\b(?:defined\s+as|denotes|stands\s+for|means|is\s+called|is\s+the|refers\s+to|consists\s+of|contains|comprises|includes|represents)\b", re.I),
    "reason_or_consequence": (r"\b(?:because|therefore|thus|so\s+that|in\s+order\s+to|to\s+prevent|results?\s+in|enables?|allows?)\b", re.I),
    "model_or_example_framing": (r"\b(?:for\s+example|e\.g\.|example|illustrat\w*|let\s+us|we\s+(?:model|assume|define|add)|in\s+our\s+model|hypothetical)\b", re.I),
    "security_claim_or_limit": (r"\b(?:secrecy|confidentiality|integrity|forward\s+secrecy|authentication|guarantee\w*|protect\w*|vulnerab\w*|attack\w*|does\s+not\s+provide|not\s+prevent)\b", re.I),
}
COMPILED = {key: re.compile(pattern, flags) for key, (pattern, flags) in FEATURES.items()}
HEADING = re.compile(r"^(?:(?:Appendix\s+)?(?P<id>\d+(?:\.\d+)*|[A-Z](?:\.\d+)*))\.?\s+(?P<title>\S.*)$")
SPECIAL_HEADINGS = {"Abstract", "Status of This Memo", "Copyright Notice", "Table of Contents",
                    "Acknowledgements", "Acknowledgments", "Authors' Addresses", "Author's Address",
                    "ABSTRACT", "REFERENCES", "ACKNOWLEDGMENTS", "References", "Normative References",
                    "Informative References", "Full Copyright Statement", "Intellectual Property", "Acknowledgement"}


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_digest(value: Any) -> str:
    return digest_bytes(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                   separators=(",", ":")).encode("utf-8"))


def find_features(text: str) -> list[dict[str, Any]]:
    hits = []
    necessary_spans = [(m.start(), m.end()) for m in COMPILED["necessary_condition"].finditer(text)]
    for feature, pattern in COMPILED.items():
        for match in pattern.finditer(text):
            if feature == "condition" and any(a <= match.start() < b for a, b in necessary_spans):
                continue
            hits.append({"feature": feature, "start": match.start(), "end": match.end(),
                         "value": re.sub(r"\s+", " ", match.group())})
    return sorted(hits, key=lambda row: (row["start"], row["feature"]))


def _block_kind(text: str) -> str:
    if re.search(r"\bkey words\b[\s\S]*\binterpreted\b", text, re.I):
        return "requirements_language_boilerplate"
    if (re.search(r"::=|^\s*[A-Za-z_]\w*\s*=\s*\S", text, re.M)
        or re.search(r"^\s*(?:struct|enum|opaque|uint\d+|POST |GET |HTTP/|\{|\})", text, re.M)
        or sum("|" in line or "--->" in line or "+---" in line for line in text.splitlines()) >= 2):
        return "formal_or_example_candidate"
    return "prose_candidate"


def _purpose(titles: list[str], region: str) -> str:
    joined = " / ".join(titles).lower()
    if region in {"front", "toc", "back"}:
        return region
    if "references" in joined:
        return "references"
    if "iana" in joined or "registry" in joined:
        return "registration"
    if "security consideration" in joined or "security properties" in joined:
        return "security_discussion"
    if "example" in joined or "test vector" in joined:
        return "example_or_test_vector"
    return "protocol_or_explanation"


def analyze_text(text: str, *, protocol: str, source_kind: str) -> dict[str, Any]:
    lines: list[dict[str, Any]] = []
    sections: list[dict[str, Any]] = []
    blocks: list[dict[str, Any]] = []
    hits: list[dict[str, Any]] = []
    section = None
    region = "front"
    page = None
    heading_titles: dict[str, str] = {}
    offset = 0
    pending: list[dict[str, Any]] = []

    def flush() -> None:
        if not pending:
            return
        first, last = pending[0], pending[-1]
        start, end = first["start"], last["end"]
        body = text[start:end]
        titles = first["section_titles"]
        block_id = f"{protocol}-b{len(blocks) + 1:05}"
        kind = _block_kind(body)
        block = {"id": block_id, "protocol": protocol, "start": start, "end": end,
                 "line_start": first["line"], "line_end": last["line"], "page": first["page"],
                 "section": first["section"], "section_titles": titles,
                 "region": first["region"], "purpose": _purpose(titles, first["region"]),
                 "kind": kind, "characters": len(body), "word_count": len(re.findall(r"\b[\w'-]+\b", body)),
                 "text_sha256": digest_bytes(body.encode("utf-8")), "feature_counts": {}}
        local_hits = find_features(body)
        block["feature_counts"] = dict(Counter(row["feature"] for row in local_hits))
        for hit in local_hits:
            local_start = hit["start"]
            line_row = next(row for row in pending if row["start"] <= start + local_start < row["end"])
            hits.append({**hit, "start": start + local_start, "end": start + hit["end"],
                         "protocol": protocol, "block_id": block_id, "section": block["section"],
                         "line": line_row["line"], "page": block["page"], "block_kind": kind,
                         "purpose": block["purpose"], "region": block["region"]})
        blocks.append(block)
        pending.clear()

    # Form feeds in paginated RFCs are page separators, not extra editor lines.
    for number, line_match in enumerate(re.finditer(r"[^\n]*\n|[^\n]+$", text), 1):
        raw = line_match.group()
        value = raw.rstrip("\r\n\f")
        stripped = value.strip()
        kind = "text"
        pdf_marker = re.match(r"\[\[PDF PAGE (\d+)\]\]", stripped)
        furniture = bool(re.match(r"^\s*RFC\s+\d+\s+", value)
                         or re.search(r"\[Page \d+\]\s*$", value)
                         or (source_kind == "paper" and re.fullmatch(r"24[0-9]|23[89]", stripped)))
        match = HEADING.match(value) if value and not value[0].isspace() else None
        if match and source_kind == "paper":
            identifier, title = match["id"], match["title"]
            # In this full two-column paper, actors A/B, rule line numbers,
            # measurements and bibliography years are flush left after extraction.
            if (not re.fullmatch(r"[1-9](?:\.\d+)*", identifier)
                or not title[0].isupper()
                or ("." not in identifier and not title.isupper())):
                match = None
        if pdf_marker:
            flush()
            page = int(pdf_marker.group(1))
            kind = "page_furniture"
        elif not stripped:
            flush()
            kind = "whitespace"
        elif furniture:
            flush()
            kind = "page_furniture"
        elif value in SPECIAL_HEADINGS:
            flush()
            region = "toc" if value == "Table of Contents" else ("back" if "Address" in value or "Acknowledg" in value or value in {"REFERENCES", "ACKNOWLEDGMENTS", "References", "Normative References", "Informative References", "Full Copyright Statement", "Intellectual Property"} else "front")
            section = None
            kind = "heading"
        elif match and re.search(r"[A-Za-z]", match["title"]):
            flush()
            section = match["id"]
            title = match["title"]
            heading_titles[section] = title
            region = "appendix" if section[0].isalpha() else "body"
            sections.append({"protocol": protocol, "id": section, "title": title,
                             "line": number, "start": offset, "end": offset + len(raw), "page": page,
                             "region": region})
            kind = "heading"
        elif (source_kind == "paper" and sections and lines and lines[-1]["kind"] == "heading"
              and lines[-1]["section"] == section and value.isupper()
              and re.fullmatch(r"[A-Z][A-Z ,()/\-]+", value)):
            heading_titles[section] += " " + value
            sections[-1]["title"] = heading_titles[section]
            sections[-1]["end"] = offset + len(raw)
            kind = "heading"
        elif region == "toc":
            kind = "toc"
        parents = []
        if section:
            pieces = section.split(".")
            parents = [heading_titles.get(".".join(pieces[:i]), "") for i in range(1, len(pieces) + 1)]
        row = {"protocol": protocol, "line": number, "start": offset, "end": offset + len(raw), "kind": kind,
               "section": section, "section_titles": parents, "region": region, "page": page}
        lines.append(row)
        if kind == "text":
            pending.append(row)
        offset += len(raw)
    flush()
    prose = [row for row in blocks if row["kind"] == "prose_candidate" and row["region"] in {"body", "appendix"}
             and row["purpose"] not in {"references", "registration"}]
    prose_ids = {row["id"] for row in prose}
    eligible_hits = [row for row in hits if row["block_id"] in prose_ids]
    counts = Counter(row["feature"] for row in eligible_hits)
    modal_counts = Counter(row["value"] for row in eligible_hits if row["feature"] == "normative_modal")
    statistics = {
        "protocol": protocol, "character_count": len(text), "line_count": len(lines),
        "word_count_lexical": len(re.findall(r"\b[\w'-]+\b", text)),
        "section_count": len(sections), "block_count": len(blocks), "body_prose_blocks": len(prose),
        "formal_or_example_blocks": sum(row["kind"] == "formal_or_example_candidate" for row in blocks),
        "line_kind_counts": dict(Counter(row["kind"] for row in lines)),
        "purpose_block_counts": dict(Counter(row["purpose"] for row in blocks)),
        "normative_modal_counts": dict(sorted(modal_counts.items())),
        "eligible_prose_feature_occurrences": dict(sorted(counts.items())),
        "eligible_prose_blocks_with_feature": {
            feature: sum(row["feature_counts"].get(feature, 0) > 0 for row in prose) for feature in FEATURES
        },
        "all_blocks_feature_occurrences": dict(sorted(Counter(row["feature"] for row in hits).items())),
        "scan_character_coverage": offset == len(text),
    }
    return {"lines": lines, "sections": sections, "blocks": blocks, "hits": hits, "statistics": statistics}


def verify_manifest(root: Path, manifest: dict[str, Any]) -> list[dict[str, Any]]:
    checks = []
    rows = list(manifest["sources"])
    if "sigfox_experiment_excerpt" in manifest:
        rows.append({"protocol": "sigfox_experiment_excerpt", **manifest["sigfox_experiment_excerpt"]})
    for row in rows:
        path = root / row["path"]
        data = path.read_bytes()
        checks.append({"protocol": row["protocol"], "path": row["path"],
                       "actual_sha256": digest_bytes(data),
                       "passed": digest_bytes(data) == row["sha256"] and len(data) == row.get("byte_count", len(data))})
    return checks


def _write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    manifest = json.loads((root / "source-manifest.json").read_text(encoding="utf-8"))
    source_checks = verify_manifest(root, manifest)
    if not all(row["passed"] for row in source_checks):
        raise ValueError("downloaded source hash verification failed")
    derived = json.loads((root / "sigfox-pdf-page-map.json").read_text(encoding="utf-8"))
    extracted = (root / derived["text_path"]).read_bytes()
    if digest_bytes(extracted) != derived["text_sha256"]:
        raise ValueError("PDF extracted text hash mismatch")
    dest = root / "scan"
    dest.mkdir(exist_ok=True)
    combined = {name: [] for name in ("lines", "sections", "blocks", "hits")}
    statistics = []
    input_records = []
    for source in manifest["sources"]:
        protocol = source["protocol"]
        relative = derived["text_path"] if protocol == "sigfox" else source["path"]
        data = (root / relative).read_bytes()
        text = data.decode("utf-8")
        result = analyze_text(text, protocol=protocol, source_kind="paper" if protocol == "sigfox" else "rfc")
        for name in combined:
            combined[name].extend({"source_path": relative, **row} for row in result[name])
        statistics.append({"source_path": relative, "source_sha256": source["sha256"],
                           "scan_text_sha256": digest_bytes(data), **result["statistics"]})
        input_records.append({"protocol": protocol, "source_path": relative, "text_sha256": digest_bytes(data)})
    for name, rows in combined.items():
        with (dest / f"{name}.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    _write_json(dest / "protocol-statistics.json", statistics)
    with (dest / "protocol-statistics.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["protocol", "character_count", "line_count", "section_count", "block_count", "body_prose_blocks", "formal_or_example_blocks", *FEATURES])
        writer.writeheader()
        for row in statistics:
            writer.writerow({**{key: row[key] for key in writer.fieldnames[:7]},
                             **{key: row["eligible_prose_blocks_with_feature"][key] for key in FEATURES}})
    _write_json(dest / "analysis-method.json", {
        "schema_version": "sylph-tr.protocol-language-scan/1.0",
        "inputs": input_records, "source_checks": source_checks,
        "script_sha256": digest_bytes(Path(__file__).read_bytes()),
        "feature_patterns": FEATURES,
        "offset_unit": "unicode codepoints; half-open offsets in exact decoded text; one-based lines",
        "coverage": "Every line and character is indexed; no semantic completeness claim.",
        "statistical_denominator": "Prose-candidate blocks in body/appendices, excluding requirements-keyword boilerplate, references, registration; appendices are not discarded.",
        "limitations": ["Layout/block classification is heuristic.", "Keyword hits are not facts or successful parses.",
                        "One paragraph can activate multiple features.", "PDF extracted text has page mapping, not byte offsets in the PDF.",
                        "Full Sigfox paper contains several protocols and scientific discussion; its document-wide counts are not Sigfox-only requirements."]
    })
    print(json.dumps({"sources": len(statistics), "characters": sum(row["character_count"] for row in statistics),
                      "sections": len(combined["sections"]), "blocks": len(combined["blocks"]), "hits": len(combined["hits"]),
                      "hash_checks_passed": all(row["passed"] for row in source_checks)}))


if __name__ == "__main__":
    main()
