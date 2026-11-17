from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from sylph_tr.rag.source_ledger import (newline_line_span,
    validate_card_source_bindings, verify_source_ledger)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fixture(tmp_path: Path) -> Path:
    (tmp_path / "raw.txt").write_bytes(b"A public key must have authenticated origin.\n")
    (tmp_path / "extracted.txt").write_bytes(b"A public key must have authenticated origin.\n")
    row = {
        "source_id": "rfc-example",
        "url": "https://www.rfc-editor.org/rfc/rfc7515.txt",
        "revision": "RFC 7515",
        "license": "IETF Trust Legal Provisions",
        "redistribution": "consult_original_notice",
        "raw_path": "raw.txt",
        "raw_sha256": _sha("A public key must have authenticated origin.\n"),
        "extracted_path": "extracted.txt",
        "extracted_sha256": _sha("A public key must have authenticated origin.\n"),
        "converter": "identity-utf8/1.0",
        "content_type": "text/plain",
        "language": "en",
        "protocol_family": "generic-jws",
        "derivation": "primary_specification",
        "purpose": "public_modeling_advice_candidate",
        "passages": [{"passage_id": "rfc-example-p1", "locator": "Section 10.3", "start": 2, "end": 12,
                      "text_sha256": _sha("public key")}],
    }
    path = tmp_path / "ledger.json"
    path.write_text(json.dumps({"schema_version": "sylph-tr.rag-source-ledger/1.0", "sources": [row]}), encoding="utf-8")
    return path


def test_source_ledger_verifies_file_hashes_and_exact_passage(tmp_path: Path) -> None:
    ledger = _fixture(tmp_path)
    report = verify_source_ledger(ledger, root=tmp_path)
    assert report["ok"] is True
    assert report["source_count"] == 1
    assert report["passage_count"] == 1


def test_newline_line_span_does_not_count_rfc_page_break_as_a_new_line() -> None:
    text = "page one\fcontinuation\nactual claim\nend\n"
    start, end = newline_line_span(text, first_line=2, last_line=2)
    assert text[start:end] == "actual claim\n"


def test_every_primary_passage_includes_its_actual_semantic_anchor() -> None:
    repo = Path(__file__).resolve().parents[2]
    ledger = json.loads((repo / "knowledge_base/rag_sources/source_ledger.json").read_text(encoding="utf-8"))
    anchors = {
        "rfc7515-section-6-key-identification": "6.  Key Identification",
        "rfc7515-section-10-3-key-origin": "authenticate the origin of the key",
        "rfc9449-section-4-2-proof-claims": "htm",
        "rfc9449-section-4-3-proof-validation": "Checking DPoP Proofs",
        "rfc9449-section-11-3-nonce-downgrade": "MUST NOT accept",
        "rfc8446-section-4-4-1-transcript": "4.4.1.  The Transcript Hash",
        "rfc8446-section-4-4-3-certificate-verify": "4.4.3.  Certificate Verify",
        "rfc4226-section-7-2-validation": "Validation of HOTP Values",
        "rfc4226-section-7-3-throttling": "Throttling at the Server",
        "rfc4226-appendix-counter-state": "increments its counter to i+1",
        "rfc6238-section-3-shared-secret": "share the same secret",
        "rfc6238-section-4-2-time-step": "TOTP = HOTP(K, T)",
        "rfc6238-section-5-2-validation": "Validation and Time-Step Size",
        "rfc6238-section-5-2-one-use": "MUST NOT accept",
        "tamarin-manual-004-cryptographic-messages-intro": "symbolic model of cryptography",
        "tamarin-manual-005-linear-persistent-facts": "Linear versus persistent facts",
        "tamarin-manual-007-lemma-guarded-property": "### Guardedness",
        "tamarin-manual-010-exist-trace-lemmas": "vacuously true",
        "tamarin-manual-014-limitations": "Tamarin operates in the symbolic model",
    }
    for source in ledger["sources"]:
        text = (repo / source["extracted_path"]).read_text(encoding="utf-8")
        for passage in source["passages"]:
            anchor = anchors[passage["passage_id"]]
            assert anchor in text[passage["start"]:passage["end"]], passage["passage_id"]


def test_source_ledger_rejects_modified_extracted_text(tmp_path: Path) -> None:
    ledger = _fixture(tmp_path)
    (tmp_path / "extracted.txt").write_text("A public key has unauthenticated origin.\n", encoding="utf-8")
    report = verify_source_ledger(ledger, root=tmp_path)
    assert report["ok"] is False
    assert "extracted_sha256_mismatch" in report["sources"][0]["errors"]


def test_source_ledger_rejects_hash_correct_passage_at_wrong_declared_lines(tmp_path: Path) -> None:
    ledger = _fixture(tmp_path)
    body = json.loads(ledger.read_text(encoding="utf-8"))
    body["sources"][0]["passages"][0]["locator"] = "Section 10.3; extracted lines 1-1"
    ledger.write_text(json.dumps(body), encoding="utf-8")
    report = verify_source_ledger(ledger, root=tmp_path)
    assert report["ok"] is False
    assert "passage_locator_mismatch" in report["sources"][0]["errors"]


def test_source_ledger_rejects_path_escape(tmp_path: Path) -> None:
    ledger = _fixture(tmp_path)
    body = json.loads(ledger.read_text(encoding="utf-8"))
    body["sources"][0]["raw_path"] = "../outside.txt"
    ledger.write_text(json.dumps(body), encoding="utf-8")
    report = verify_source_ledger(ledger, root=tmp_path)
    assert report["ok"] is False
    assert "raw_path_escape" in report["sources"][0]["errors"]


def test_development_cards_bind_to_registered_primary_passages() -> None:
    repo = Path(__file__).resolve().parents[2]
    ledger = json.loads((repo / "knowledge_base/rag_sources/source_ledger.json").read_text(encoding="utf-8"))
    cards = json.loads((repo / "knowledge_base/rag_cards/development/initial-10.json").read_text(encoding="utf-8"))["documents"]
    assert validate_card_source_bindings(cards, ledger)["ok"] is True
    changed = json.loads(json.dumps(cards))
    changed[0]["knowledge"]["provenance"]["source_passage_ids"] = ["rfc9449-section-11-3-nonce-downgrade"]
    report = validate_card_source_bindings(changed, ledger)
    assert report["ok"] is False
    assert "passage_source_not_in_card_sources" in report["cards"][0]["errors"]
