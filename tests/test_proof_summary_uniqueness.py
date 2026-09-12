"""A solved row must not hide a conflicting or unfinished target summary."""

import pytest

from sylph_tr.verification.proofs import ProofStatus, classify_proof_output


@pytest.mark.parametrize("other", [
    "Goal (all-traces): analysis incomplete (1 steps)",
    "Goal (all-traces): unknown",
    "Goal (all-traces): timeout",
    "Goal (exists-trace): verified (2 steps)",
])
@pytest.mark.parametrize("other_on_stderr", [False, True])
def test_every_target_summary_counts_toward_uniqueness(other, other_on_stderr):
    good = "Goal (all-traces): verified (3 steps)"
    stdout = good if other_on_stderr else good + "\n" + other
    stderr = other if other_on_stderr else ""
    status, steps, _ = classify_proof_output("Goal", "all-traces", 0, stdout, stderr)
    assert status is ProofStatus.TOOL_ERROR
    assert steps is None


@pytest.mark.parametrize("verdict", ["verifiedness", "verified_pending", "falsifiedness"])
def test_verdict_prefix_is_not_a_completed_result(verdict):
    status, _, _ = classify_proof_output(
        "Goal", "all-traces", 0, f"Goal (all-traces): {verdict}", ""
    )
    assert status is ProofStatus.UNKNOWN


def test_other_lemmas_do_not_make_the_requested_target_ambiguous():
    status, steps, _ = classify_proof_output(
        "Goal", "all-traces", 0,
        "Other (all-traces): analysis incomplete (1 steps)\n"
        "Goal (all-traces): verified (3 steps)", ""
    )
    assert status is ProofStatus.VERIFIED
    assert steps == 3
