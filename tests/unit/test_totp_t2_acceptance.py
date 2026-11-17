"""Numeric TOTP acceptance is a source-scoped development model, not an RFC proof."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from sylph_tr.verification.totp_t2_acceptance import TotpCredential, TotpVerifier


def credential(prover="alice", identity="alice-device", key=b"12345678901234567890"):
    return TotpCredential(prover, identity, key, t0=0, step_seconds=30,
                          digest_name="sha1", digits=8)


def test_successful_numeric_otp_is_accepted_once_and_failure_does_not_consume():
    verifier = TotpVerifier(past_steps=1)
    verifier.provision(credential())
    code = verifier.generate("alice-device", 59)

    assert verifier.verify("alice-device", "00000000", 59).reason == "no_match"
    first = verifier.verify("alice-device", code, 59)
    assert first.accepted is True and first.matched_step == 1
    assert verifier.verify("alice-device", code, 59).reason == "reused"


def test_previous_step_window_expiration_and_fresh_next_step():
    verifier = TotpVerifier(past_steps=1)
    verifier.provision(credential())
    previous = verifier.generate("alice-device", 59)
    next_code = verifier.generate("alice-device", 60)
    assert verifier.verify("alice-device", previous, 60).matched_step == 1
    assert verifier.verify("alice-device", next_code, 60).accepted is True
    assert verifier.verify("alice-device", previous, 90).reason == "no_match"


def test_numeric_collision_is_rejected_while_old_step_remains_eligible():
    verifier = TotpVerifier(past_steps=1, otp_function=lambda *_: "12345678")
    verifier.provision(credential())
    assert verifier.verify("alice-device", "12345678", 59).accepted is True
    assert verifier.verify("alice-device", "12345678", 60).reason == "reused"


def test_concurrent_same_code_has_one_atomic_acceptance():
    verifier = TotpVerifier(past_steps=1)
    verifier.provision(credential())
    code = verifier.generate("alice-device", 59)
    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(lambda _: verifier.verify("alice-device", code, 59), range(16)))
    assert sum(row.accepted for row in decisions) == 1
    assert {row.reason for row in decisions} == {"accepted", "reused"}


def test_distinct_credentials_for_one_prover_and_clock_rollback():
    verifier = TotpVerifier(past_steps=1)
    verifier.provision(credential())
    verifier.provision(credential("alice", "other-device", b"other secret"))
    assert verifier.verify("other-device", verifier.generate("other-device", 59), 59).accepted is True
    with pytest.raises(ValueError, match="key shared"):
        verifier.provision(credential("bob", "bob-device"))
    with pytest.raises(ValueError, match="key shared"):
        verifier.provision(credential("alice", "third-device"))
    with pytest.raises(ValueError, match="credential already"):
        verifier.provision(credential("alice", "other-device", b"third secret"))
    assert verifier.verify("alice-device", "00000000", 60).reason == "no_match"
    assert verifier.verify("alice-device", verifier.generate("alice-device", 59), 59).reason == "clock_rollback"


def test_numeric_adapter_error_does_not_advance_clock_or_prune_ledger():
    def adapter(key, step, digest, digits):
        if step == 2:
            raise RuntimeError("numeric adapter unavailable")
        return "12345678"

    verifier = TotpVerifier(past_steps=1, otp_function=adapter)
    verifier.provision(credential())
    with pytest.raises(RuntimeError, match="unavailable"):
        verifier.verify("alice-device", "12345678", 60)
    assert verifier.verify("alice-device", "12345678", 59).accepted is True
