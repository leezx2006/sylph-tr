"""Corpus indexing checks; these are not semantic-extraction correctness tests."""
import json
from pathlib import Path

import pytest

from tools.evaluation.protocol_language_corpus import (
    analyze_text, find_features, verify_manifest,
)


def test_every_character_keeps_an_exact_source_location():
    text = "\r\n1.  Intro\r\n\r\n   A MUST use α.\r\n\f\r\nRFC 1234    Example\r\n"
    result = analyze_text(text, protocol="example", source_kind="rfc")
    lines = result["lines"]
    assert "".join(text[row["start"]:row["end"]] for row in lines) == text
    assert lines[0]["start"] == 0 and lines[-1]["end"] == len(text)
    for previous, current in zip(lines, lines[1:]):
        assert previous["end"] == current["start"]
    hit = next(row for row in result["hits"] if row["feature"] == "normative_modal")
    assert text[hit["start"]:hit["end"]] == "MUST"
    assert hit["line"] == 4


def test_toc_and_page_furniture_are_not_counted_as_protocol_prose():
    text = ("Table of Contents\n\n   1.  Introduction .... 3\n\n"
            "RFC 1234    Protocol\nAuthor Standards Track [Page 2]\n\n"
            "1.  Introduction\n\n   The sender MUST sign.\n")
    result = analyze_text(text, protocol="example", source_kind="rfc")
    assert len(result["sections"]) == 1
    assert result["sections"][0]["id"] == "1"
    assert result["statistics"]["body_prose_blocks"] == 1
    assert result["statistics"]["normative_modal_counts"] == {"MUST": 1}
    assert {row["kind"] for row in result["lines"]} >= {"toc", "page_furniture"}


def test_multiword_modals_and_uppercase_scope_are_preserved():
    text = "A MUST\n   NOT accept. B SHOULD NOT retry. MAYBE is not MAY. A may retry."
    hits = find_features(text)
    values = [row["value"] for row in hits if row["feature"] == "normative_modal"]
    assert values == ["MUST NOT", "SHOULD NOT", "MAY"]
    assert sum(row["feature"] == "ordinary_modal" for row in hits) == 1
    assert all(text[row["start"]:row["end"]].strip() for row in hits)


def test_only_if_is_not_mistaken_for_a_sufficient_condition_cue():
    hits = find_features("A accepts only if C. If D, reject. Unless E, stop.")
    assert [row["value"] for row in hits if row["feature"] == "necessary_condition"] == ["only if"]
    assert [row["value"].lower() for row in hits if row["feature"] == "condition"] == ["if", "unless"]


def test_code_and_appendix_text_stay_in_the_inventory():
    text = ("3.  Processing\n\n   ClientKey = HMAC(k, label)\n\n"
            "Appendix A.  Verification\n\n   The server MUST verify the proof.\n")
    result = analyze_text(text, protocol="example", source_kind="rfc")
    assert result["blocks"][0]["kind"] == "formal_or_example_candidate"
    assert result["blocks"][1]["region"] == "appendix"
    assert result["statistics"]["body_prose_blocks"] == 1
    assert result["statistics"]["formal_or_example_blocks"] == 1


def test_pdf_pages_and_model_assumptions_do_not_become_rfc_requirements():
    text = ("[[PDF PAGE 4]]\n3.1 Modelling SigFox (PKC)\n"
            "Let us assume Bob sends a response.\n241\n")
    result = analyze_text(text, protocol="sigfox", source_kind="paper")
    block = result["blocks"][0]
    assert block["page"] == 4
    assert block["section"] == "3.1"
    assert any(row["feature"] == "model_or_example_framing" for row in result["hits"])
    assert result["statistics"]["normative_modal_counts"] == {}


def test_manifest_check_rejects_changed_downloads(tmp_path):
    import hashlib
    source = tmp_path / "source.txt"
    source.write_bytes(b"original")
    manifest = {"sources": [{"protocol": "example", "path": "source.txt",
                 "sha256": hashlib.sha256(b"original").hexdigest(), "byte_count": 8}]}
    assert verify_manifest(tmp_path, manifest)[0]["passed"]
    source.write_bytes(b"changed!")
    assert not verify_manifest(tmp_path, manifest)[0]["passed"]


def test_numeric_expression_is_not_silently_turned_into_a_section():
    text = "4.  Algorithm\n\n   1.  T must be non-negative.\n   T = floor((t - T0)/X)\n"
    result = analyze_text(text, protocol="example", source_kind="rfc")
    assert [row["id"] for row in result["sections"]] == ["4"]
    assert result["statistics"]["character_count"] == len(text)


def test_pdf_actors_rule_numbers_and_bibliography_years_are_not_headings():
    text = ("[[PDF PAGE 4]]\n3.1 Modelling SigFox (PKC)\n"
            "A signs the message using its own private key.\n"
            "2. sig = sign(msg,ltkA) in\nB first verifies the signature.\n"
            "REFERENCES\n2010 Security of protocols.\n")
    result = analyze_text(text, protocol="sigfox", source_kind="paper")
    assert [row["id"] for row in result["sections"]] == ["3.1"]
    assert result["lines"][-1]["region"] == "back"


def test_multiline_pdf_heading_retains_its_complete_title():
    text = "3 SYMBOLIC MODELLING OF\nINTERNET OF THINGS PROTOCOLS\nWe model a notification.\n"
    result = analyze_text(text, protocol="sigfox", source_kind="paper")
    assert result["sections"][0]["title"] == "SYMBOLIC MODELLING OF INTERNET OF THINGS PROTOCOLS"
    assert result["blocks"][0]["line_start"] == 3


def test_formfeed_does_not_shift_text_editor_line_numbers():
    text = "1.  Intro\n\n   First.\n\f\nRFC 1234    Example\n\n2.  Security\n\n   Verify.\n"
    result = analyze_text(text, protocol="example", source_kind="rfc")
    assert result["sections"][-1]["line"] == 7
    assert result["statistics"]["line_count"] == 9


def test_conditional_safety_claim_cues_remain_in_the_full_scan():
    hits = find_features("As long as duplicates are rejected, reuse adds no additional risk.")
    assert any(row["feature"] == "condition" and row["value"] == "As long as" for row in hits)


def test_line_index_can_be_combined_without_losing_document_identity():
    result = analyze_text("1.  Intro\n\n   Send.\n", protocol="example", source_kind="rfc")
    assert all(row["protocol"] == "example" for row in result["lines"])
