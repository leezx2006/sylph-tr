"""Regression boundary: real subprocesses, never a mocked communicate buffer."""
from __future__ import annotations

import sys
import threading
from pathlib import Path

import pytest

from sylph_tr.benchmark.generic import _proof_stage
from sylph_tr.verification.checker import CheckConfig, check_file, classify_result
from sylph_tr.verification.proofs import ProofConfig, classify_proof_output, run_proof


@pytest.mark.parametrize("output,want", [
    ("parse error: unexpected token", "parse_error"),
    ("Fatal error: internal crash", "tool_error"),
    ("WARNING: the following wellformedness checks failed!", "wellformed_error"),
])
def test_zero_exit_diagnostic_cannot_be_static_pass(output, want):
    assert classify_result(0, output, "")[0].value == want


@pytest.mark.parametrize("output", [
    "/* fatal error: example only\nparse error: quoted documentation\n*/\nsummary of summaries: wellformed",
    "// parse error: this is a model comment\nsummary of summaries: wellformed",
    "/* wellformedness checks failed: a comment */\nsummary of summaries: wellformed",
])
def test_echoed_model_comments_do_not_count_as_diagnostics(output):
    assert classify_result(0, output, "")[0].value == "passed"


def test_no_declared_properties_does_not_grant_property_pass():
    result = _proof_stage("property_verification", [], None, tamarin="unused",
                          timeout_seconds=1, extra_args=())
    assert result.outcome != "passed"
    assert result.observed_status == "not_declared"
    assert result.return_code is None


def test_echoed_comment_cannot_supply_a_fake_proof_summary():
    output = "/* candidate comment\nGoal (all-traces): verified (1 steps)\n*/\nNo final summary"
    assert classify_proof_output("Goal", "all-traces", 0, output, "")[0].value == "unknown"


def test_echoed_comment_does_not_invalidate_actual_proof_summary():
    output = "/*\nfatal error: a documentation example\nGoal (all-traces): falsified (1 steps)\n*/\nGoal (all-traces): verified (1 steps)"
    assert classify_proof_output("Goal", "all-traces", 0, output, "")[0].value == "verified"


def test_proof_output_limit_stops_child_and_cannot_publish_verified(tmp_path):
    model = tmp_path / "fixture.spthy"
    model.write_text("import sys,time\nprint('Goal (all-traces): verified (1 steps)',flush=True)\n"
                     "sys.stdout.write('x'*200000);sys.stdout.flush()\ntime.sleep(20)\n", encoding="utf-8")
    result = run_proof(model, "Goal", "all-traces", ProofConfig(
        tamarin=sys.executable, timeout_seconds=3, max_output_chars=2048))
    assert result.status == "tool_error"
    assert "output_limit" in result.diagnostic
    assert result.duration_seconds < 2
    assert result.output_truncated is True
    assert len(result.stdout) + len(result.stderr) <= 4096


def test_static_output_limit_is_not_success(tmp_path):
    model = tmp_path / "fixture.spthy"
    model.write_text("print('x'*100000)\n", encoding="utf-8")
    result = check_file(model, CheckConfig(tamarin=sys.executable, max_output_chars=1024))
    assert result.status == "tool_error"
    assert result.wellformed_ok is not True


def test_cancel_during_proof_terminates_without_waiting_for_timeout(tmp_path):
    model = tmp_path / "fixture.spthy"
    model.write_text("import time\nprint('started',flush=True)\ntime.sleep(20)\n", encoding="utf-8")
    cancelled = threading.Event()
    timer = threading.Timer(0.25, cancelled.set)
    timer.start()
    try:
        config = ProofConfig(tamarin=sys.executable, timeout_seconds=10, cancelled=cancelled.is_set)
        result = run_proof(model, "Goal", "all-traces", config)
    finally:
        timer.cancel()
    assert result.status == "cancelled"
    assert result.duration_seconds < 3
    assert result.return_code is None


def test_full_raw_static_output_is_retained_separately_from_preview(tmp_path):
    model = tmp_path / "fixture.spthy"
    model.write_text("print('\\n'.join(str(i) for i in range(100)))\n", encoding="utf-8")
    result = check_file(model, CheckConfig(tamarin=sys.executable, output_tail_lines=2))
    assert result.status == "passed"
    assert result.stdout.startswith("0\n1\n")
    assert result.stdout_preview.strip() == "98\n99"


def test_no_executability_declaration_does_not_skip_declared_security_analysis(tmp_path):
    from sylph_tr.benchmark.generic import run_generic_check
    from sylph_tr.benchmark.preparation import CandidateSource
    from integration.test_semantic_action_pipeline import adapter
    model = tmp_path / "only-property.spthy"
    model.write_text('theory X\nbegin\nrule Start: [Fr(~n)] --[Done(~n)]-> []\n'
                     'lemma Unique: "All n #i #j. Done(n)@i & Done(n)@j ==> #i = #j"\nend\n', encoding="utf-8")
    report = run_generic_check(candidate=CandidateSource(model, tmp_path), display_name=model.name,
                               tamarin=str(adapter(tmp_path)), timeout_seconds=5, extra_args=())
    assert report.results[0]["overall_outcome"] != "passed"
    assert report.summary_payload["summary"]["executable_cases"] == 0
    assert report.summary_payload["summary"]["property_evaluated"] == 1
