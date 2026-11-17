"""The source verifier checks bytes and spans, not semantic correctness."""

import pytest

from tools.evaluation.verify_rfc_v9_sources import check_span


def test_span_must_match_both_frozen_input_and_authoritative_parent():
    span = {"start": 4, "end": 9, "quote": "R1: X"}
    check_span("abc R1: X xyz", "parent R1: X source", span)

    with pytest.raises(ValueError, match="frozen input"):
        check_span("abc R1: Y xyz", "parent R1: X source", span)
    with pytest.raises(ValueError, match="RFC parent"):
        check_span("abc R1: X xyz", "parent R1: Y source", span)


def test_span_rejects_out_of_range_offsets():
    with pytest.raises(ValueError, match="frozen input"):
        check_span("abc", "abc", {"start": -1, "end": 3, "quote": "abc"})
