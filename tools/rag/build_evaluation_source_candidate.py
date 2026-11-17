"""Build or check one immutable, unadjudicated evaluation source ledger."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _under(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or Path(relative).is_absolute():
        raise ValueError("path escapes output root")
    path = (root / relative).resolve()
    try:
        path.relative_to(root)
    except ValueError as exc:
        raise ValueError("path escapes output root") from exc
    return path


def build(spec: dict, root: Path, *, check: bool) -> dict:
    if spec.get("schema_version") != "sylph-tr.rag-evaluation-source-build-spec/1.0":
        raise ValueError("unsupported evaluation source build spec")
    source = spec["source"]
    if not str(source.get("purpose", "")).startswith("evaluation_") or not str(
        source.get("purpose", "")
    ).endswith("_not_runtime_admitted"):
        raise ValueError("evaluation-only purpose required")
    if source.get("redistribution") != "local_evaluation_only_no_export_pending_independent_review":
        raise ValueError("evaluation-only redistribution required")
    status = spec.get("status", "")
    if "unadjudicated" not in status or "not_frozen_gold" not in status:
        raise ValueError("unadjudicated evaluation status required")

    raw_path = _under(root, source["raw_path"])
    extracted_path = _under(root, source["extracted_path"])
    ledger_path = _under(root, spec["ledger_path"])
    if len({raw_path, extracted_path, ledger_path}) != 3:
        raise ValueError("source files require distinct paths")
    raw = raw_path.read_bytes()
    if _sha256(raw) != source["raw_sha256"]:
        raise ValueError("raw bytes changed from fixed source SHA-256")
    text = raw.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    if source.get("converter") != "utf8-universal-newline/1.0":
        raise ValueError("unsupported extraction contract")
    if spec["source_notice_anchor"] not in text:
        raise ValueError("source notice anchor absent")
    extracted = text.encode("utf-8")

    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
    from sylph_tr.rag.source_ledger import newline_line_span

    passages = []
    seen = set()
    for row in spec["passages"]:
        passage_id = row["passage_id"]
        if passage_id in seen:
            raise ValueError("duplicate passage ID")
        seen.add(passage_id)
        first, last = row["first_line"], row["last_line"]
        start, end = newline_line_span(text, first_line=first, last_line=last)
        passage = text[start:end]
        if row["anchor"] not in passage:
            raise ValueError(f"passage anchor absent: {passage_id}")
        passages.append({
            "passage_id": passage_id,
            "locator": f"{row['section']}; extracted lines {first}-{last}",
            "start": start,
            "end": end,
            "text_sha256": _sha256(passage.encode("utf-8")),
        })
    source_record = {}
    for key, value in source.items():
        source_record[key] = value
        if key == "extracted_path":
            source_record["extracted_sha256"] = _sha256(extracted)
    source_record["passages"] = passages
    ledger = {
        "schema_version": "sylph-tr.rag-source-ledger/1.0",
        "status": status,
        "retrieval_admission_granted": False,
        "sources": [source_record],
    }
    if check:
        if extracted_path.read_bytes() != extracted:
            raise ValueError("extracted bytes changed")
        if json.loads(ledger_path.read_text(encoding="utf-8")) != ledger:
            raise ValueError("evaluation source ledger drifted")
    else:
        if extracted_path.exists() or ledger_path.exists():
            raise ValueError("evaluation source artifacts already exist")
        extracted_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        with extracted_path.open("xb") as stream:
            stream.write(extracted)
        with ledger_path.open("x", encoding="utf-8") as stream:
            json.dump(ledger, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
    return {
        "ledger_path": str(ledger_path),
        "ledger_file_sha256": _sha256(ledger_path.read_bytes()),
        "source_count": 1,
        "passage_count": len(passages),
        "retrieval_admission_granted": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spec", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--check", action="store_true", help="Verify existing artifacts without writing")
    args = parser.parse_args()
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    result = build(spec, args.output_root.resolve(), check=args.check)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
