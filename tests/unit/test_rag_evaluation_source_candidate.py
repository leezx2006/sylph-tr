"""Evaluation-only source material must rebuild from fixed raw bytes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys


TOOL = Path(__file__).resolve().parents[2] / "tools" / "rag" / "build_evaluation_source_candidate.py"
RAW_REL = "evaluation/example/raw/spec.txt"
EXTRACTED_REL = "evaluation/example/extracted/spec.txt"
LEDGER_REL = "evaluation/example/source-ledger.json"
RAW = b"header\r\ncondition MUST remain\r\nstep follows\r\n"


def _fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    root = tmp_path / "output"
    raw = root / RAW_REL
    raw.parent.mkdir(parents=True)
    raw.write_bytes(RAW)
    spec = {
        "schema_version": "sylph-tr.rag-evaluation-source-build-spec/1.0",
        "status": "ood_source_candidate_unadjudicated_not_frozen_gold",
        "ledger_path": LEDGER_REL,
        "source_notice_anchor": "header",
        "source": {
            "source_id": "test-evaluation-only",
            "url": "https://example.invalid/spec.txt",
            "revision": "test revision",
            "license": "review pending",
            "redistribution": "local_evaluation_only_no_export_pending_independent_review",
            "raw_path": RAW_REL,
            "raw_sha256": hashlib.sha256(RAW).hexdigest(),
            "extracted_path": EXTRACTED_REL,
            "converter": "utf8-universal-newline/1.0",
            "content_type": "text/plain",
            "language": "en",
            "protocol_family": "test-family",
            "derivation": "primary_specification",
            "purpose": "evaluation_ood_source_candidate_only_not_runtime_admitted",
            "acquired_at": "2026-09-29T00:00:00+08:00",
            "copyright_notice_locator": "test header",
        },
        "passages": [{
            "passage_id": "test-condition",
            "section": "Section 1",
            "first_line": 2,
            "last_line": 3,
            "anchor": "MUST remain",
        }],
    }
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    return root, spec_path, raw


def _run(root: Path, spec: Path, *, check: bool = False) -> subprocess.CompletedProcess[str]:
    args = [sys.executable, str(TOOL), "--spec", str(spec), "--output-root", str(root)]
    if check:
        args.append("--check")
    return subprocess.run(args, capture_output=True, text=True, check=False)


def test_builds_precise_passage_and_refuses_overwrite(tmp_path: Path) -> None:
    root, spec, _ = _fixture(tmp_path)
    created = _run(root, spec)
    assert created.returncode == 0, created.stderr

    ledger = json.loads((root / LEDGER_REL).read_text(encoding="utf-8"))
    source = ledger["sources"][0]
    passage = source["passages"][0]
    expected_text = b"condition MUST remain\nstep follows\n"
    assert source["extracted_sha256"] == hashlib.sha256(b"header\n" + expected_text).hexdigest()
    assert passage["start"] == len(b"header\n")
    assert passage["end"] == len(b"header\n" + expected_text)
    assert passage["text_sha256"] == hashlib.sha256(expected_text).hexdigest()
    assert ledger["retrieval_admission_granted"] is False
    serialized = (root / LEDGER_REL).read_text(encoding="utf-8")
    assert serialized.index('"extracted_path"') < serialized.index('"extracted_sha256"') < serialized.index('"converter"')
    assert _run(root, spec, check=True).returncode == 0
    assert _run(root, spec).returncode != 0


def test_rejects_changed_raw_bytes_during_check(tmp_path: Path) -> None:
    root, spec, raw = _fixture(tmp_path)
    assert _run(root, spec).returncode == 0

    raw.write_bytes(RAW + b"tampered\n")
    checked = _run(root, spec, check=True)
    assert checked.returncode != 0
    assert "raw bytes changed" in checked.stderr


def test_rejects_runtime_admission_and_output_escape(tmp_path: Path) -> None:
    root, spec_path, _ = _fixture(tmp_path)
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    spec["source"]["purpose"] = "runtime_admitted"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    denied_purpose = _run(root, spec_path)
    assert denied_purpose.returncode != 0
    assert "evaluation-only purpose required" in denied_purpose.stderr
    assert not (root / LEDGER_REL).exists()

    spec["source"]["purpose"] = "evaluation_ood_source_candidate_only_not_runtime_admitted"
    spec["ledger_path"] = "../outside.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")
    denied_path = _run(root, spec_path)
    assert denied_path.returncode != 0
    assert "path escapes output root" in denied_path.stderr
    assert not (tmp_path / "outside.json").exists()
