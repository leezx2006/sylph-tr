"""Measure actual pinned-tokenizer parent lengths and bounded-window coverage."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import statistics
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.encoding_windows import encoding_contract, text_windows, projected_text
from sylph_tr.rag.neural_vector import _document_rows
from sylph_tr.rag.source_units import structural_units
from sylph_tr.hashing import text_sha256


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    contract, tokenizer = encoding_contract(args.model_cache.resolve())
    lengths, windows, oversized = defaultdict(list), Counter(), Counter()
    omitted_tokens, omitted_units, omission_examples, unique = Counter(), Counter(), defaultdict(list), set()
    max_window = 0
    for row in _document_rows(ROOT / "knowledge_base/active/chunks.jsonl", ROOT / "knowledge_base/active/models.jsonl",
                              ROOT / "knowledge_base/security_property_templates/templates.jsonl"):
        kind, text = row["document_type"], row["text_for_embedding"]
        encoded = tokenizer.encode(text)
        size = len(encoded.ids)
        lengths[kind].append(size)
        oversized[kind] += size > contract["effective_max_tokens"]
        if size > contract["effective_max_tokens"]:
            raw = tokenizer.encode(text, add_special_tokens=False)
            cut = raw.offsets[contract["effective_max_tokens"] - contract["special_tokens"]][0]
            omitted_tokens[kind] += size - contract["effective_max_tokens"]
            if kind == "chunk":
                for unit in structural_units(text):
                    if unit["end_char"] > cut:
                        omitted_units[unit["kind"]] += 1
            if len(omission_examples[kind]) < 5:
                omission_examples[kind].append({"doc_id": row["doc_id"], "source_path": row["source_path"],
                    "source_sha256": row["source_sha256"], "position_base": "encoded_parent_text_projection",
                    "first_omitted_char": cut, "end_char": len(text), "omitted_text_sha256": text_sha256(text[cut:]),
                    "omitted_tokens": size - contract["effective_max_tokens"]})
        parts = text_windows(projected_text(kind, row["metadata"], contract), tokenizer, contract)
        windows[kind] += len(parts)
        unique.update(part["text_sha256"] for part in parts)
        max_window = max(max_window, *(part["token_count"] for part in parts))
    report = {"scope": "all distributed parent representations including metadata; actual pinned tokenizer",
              "encoding_contract": contract,
              "before": {kind: {"parents": len(values), "over_effective_limit": oversized[kind],
                         "over_limit_rate": oversized[kind] / len(values), "median_tokens": statistics.median(values),
                         "max_tokens": max(values), "sum_tokens": sum(values)} for kind, values in lengths.items()},
              "legacy_omissions": {"omitted_tokens_by_parent_type": dict(omitted_tokens),
                  "structural_units_crossing_or_after_v1_prefix": dict(omitted_units),
                  "unit_counting": "occurrences per supplied parent, including overlapping parents; not unique source declarations",
                  "examples": dict(omission_examples),
                  "scope": "syntactic positions in supplied text; no claim that a prefix encodes the meaning of a whole unit"},
              "after": {"windows_by_parent_type": dict(windows), "window_count": sum(windows.values()),
                        "unique_window_texts": len(unique),
                        "max_window_tokens": max_window, "silently_truncated_windows": 0,
                        "coverage_scope": "supplied source projection only; not unavailable upstream text"}}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"before": report["before"], "after": report["after"]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
