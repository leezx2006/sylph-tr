"""Exact source context and conservative negative evidence, never positive review."""
import re

from sylph_tr.hashing import text_sha256

LEGACY_VERSION = "sylph-tr.reference-context/1.0"
VERSION = "sylph-tr.reference-context/2.0"
_COMMENT = re.compile(r"/\*[\s\S]*?\*/|//[^\r\n]*")
_NEGATIVE = re.compile(r"failed\s+to\s+derive|should\s+(?:generate|produce)\s+(?:a\s+)?warning|"
                       r"(?:cannot|impossible\s+to)\s+derive|which\s+is\s+impossible", re.I)


def reference_context(rows, fragment, *, version=VERSION):
    """Preserve complete nearby comments from an exact distributed full parent.

    Negative phrases only quarantine advice. Their absence is never positive
    evidence, and names/paths are not used as a semantic approval heuristic.
    """
    if version not in {LEGACY_VERSION, VERSION}:
        raise ValueError("unsupported source-context version")
    for row in sorted(rows, key=lambda r: (not bool(r.get("source_store") or r.get("source_file")), r.get("kind") != "complete_model", r["chunk_id"])):
        if row.get("kind") != "complete_model":
            continue
        text = row["text"]
        start = text.find(fragment)
        if start < 0 or text.find(fragment, start + 1) >= 0:
            continue
        comments = [m for m in _COMMENT.finditer(text[:start])][-8:]
        units, omitted = [], []
        for match in comments:
            span = {"start_char": match.start(), "end_char": match.end(),
                    "text_sha256": text_sha256(match.group())}
            if len(match.group()) > 2400:
                omitted.append({**span, "reason": "whole_comment_exceeds_context_limit"})
            else:
                units.append({**span, "text": match.group()})
        # Even an oversized comment can quarantine a negative example; keep
        # its digest without exposing an arbitrarily truncated comment.
        negative = any(_NEGATIVE.search(m.group()) and not text[m.end():start].strip() for m in comments)
        result = {"schema_version": version, "parent_chunk_id": row["chunk_id"],
                "source_sha256": row["source_sha256"], "parent_text_sha256": text_sha256(text),
                "fragment_span": {"start_char": start, "end_char": start + len(fragment)},
                "position_base": "distributed_parent_chunk_text", "comments": units, "omitted_comments": omitted,
                "reference_role": "counterexample" if negative else "unreviewed",
                "review_scope": "source commentary observations; no positive semantic qualification",
                "copy_permission": "none; source bindings and modeling purpose require target validation"}
        if version == VERSION:
            from .source_units import structural_units
            declarations, omissions, cost = [], [], 0
            for part in structural_units(text):
                if part["kind"] not in {"header", "signature", "equational_theory", "macro", "predicate", "restriction"}:
                    continue
                span = {key: part[key] for key in ("kind", "start_char", "end_char", "text_sha256")}
                if len(part["text"]) > 2400 or cost + len(part["text"]) > 4800:
                    omissions.append({**span, "reason": "whole_declaration_exceeds_context_limit"})
                else:
                    declarations.append({**span, "text": part["text"]})
                    cost += len(part["text"])
            result.update(declarations=declarations, omitted_declarations=omissions,
                source_completeness="complete_verified_text" if text_sha256(text) == row["source_sha256"] else "distributed_projection",
                binding_obligations=["target key/identity mapping", "target state and session lifecycle", "target equations", "event and lemma arguments"])
            result.update({key: row[key] for key in ("source_file", "source_store") if key in row})
        return result
    return {"schema_version": version, "reference_role": "unreviewed", "comments": [],
            "omitted_comments": [], "pending": ["exact_full_parent_context_unavailable"],
            "copy_permission": "none; source bindings and modeling purpose require target validation"}
