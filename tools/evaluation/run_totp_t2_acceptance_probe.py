"""Replay bounded numeric TOTP acceptance checks against the v8 source plan.

This is a deterministic Python development probe, not a Tamarin model or an
admitted implementation of RFC 6238.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.totp_t2_acceptance import TotpCredential, TotpVerifier
from build_rfc_model_gate_matrix import build_matrix
from run_totp_numeric_probe import validate_report as validate_numeric_report


FOLDER = Path("artifacts/layer1-handoff-20260923")
KEY = b"12345678901234567890"


def _verifier(*, otp_function=None):
    kwargs = {"past_steps": 1}
    if otp_function is not None:
        kwargs["otp_function"] = otp_function
    verifier = TotpVerifier(**kwargs)
    verifier.provision(TotpCredential("alice", "alice-device", KEY, 0, 30, "sha1", 8))
    return verifier


def _checks():
    verifier = _verifier()
    code_s1 = verifier.generate("alice-device", 59)
    current = verifier.verify("alice-device", code_s1, 59)
    replay = verifier.verify("alice-device", code_s1, 59)
    code_s2 = verifier.generate("alice-device", 60)
    next_step = verifier.verify("alice-device", code_s2, 60)

    previous_verifier = _verifier()
    previous = previous_verifier.verify("alice-device", code_s1, 60)
    expired_verifier = _verifier()
    expired = expired_verifier.verify("alice-device", code_s1, 90)

    collision_verifier = _verifier(otp_function=lambda *_: "12345678")
    first_collision = collision_verifier.verify("alice-device", "12345678", 59)
    second_collision = collision_verifier.verify("alice-device", "12345678", 60)

    concurrent_verifier = _verifier()
    with ThreadPoolExecutor(max_workers=8) as pool:
        concurrent = list(pool.map(
            lambda _: concurrent_verifier.verify("alice-device", code_s1, 59), range(16)))

    def interrupted_adapter(key, step, digest, digits):
        if step == 2:
            raise RuntimeError("numeric adapter unavailable")
        return "12345678"

    failure_verifier = _verifier(otp_function=interrupted_adapter)
    adapter_raised = False
    try:
        failure_verifier.verify("alice-device", "12345678", 60)
    except RuntimeError:
        adapter_raised = True
    after_failure = failure_verifier.verify("alice-device", "12345678", 59)

    rollback_verifier = _verifier()
    rollback_verifier.verify("alice-device", "00000000", 60)
    rollback = rollback_verifier.verify("alice-device", code_s1, 59)

    malformed_verifier = _verifier()
    malformed = malformed_verifier.verify("alice-device", "not-an-otp", 59)
    after_malformed = malformed_verifier.verify("alice-device", code_s1, 59)

    multi_credential = _verifier()
    multi_credential.provision(TotpCredential("alice", "alice-second-device", b"another secret",
                                              0, 30, "sha1", 8))
    second_code = multi_credential.generate("alice-second-device", 59)
    same_prover_distinct_key = multi_credential.verify(
        "alice-second-device", second_code, 59).accepted
    rejected_key_reuse = []
    for prover_id, credential_id in (("bob", "bob-device"),
                                      ("alice", "alice-third-device")):
        try:
            multi_credential.provision(TotpCredential(prover_id, credential_id, KEY,
                                                       0, 30, "sha1", 8))
        except ValueError:
            rejected_key_reuse.append(True)
        else:
            rejected_key_reuse.append(False)

    return {
        "honest_current": current.accepted and current.matched_step == 1,
        "previous_step": previous.accepted and previous.matched_step == 1,
        "next_step_after_success": next_step.accepted and next_step.matched_step == 2,
        "same_value_replay": replay.reason == "reused",
        "expired_step": expired.reason == "no_match",
        "overlapping_numeric_collision": first_collision.accepted and second_collision.reason == "reused",
        "concurrent_single_acceptance": (sum(row.accepted for row in concurrent) == 1
                                         and all(row.reason in {"accepted", "reused"} for row in concurrent)),
        "adapter_failure_is_atomic": adapter_raised and after_failure.accepted,
        "clock_rollback_rejected": rollback.reason == "clock_rollback",
        "malformed_failure_does_not_consume": malformed.reason == "invalid_format" and after_malformed.accepted,
        "same_prover_distinct_credentials_allowed": same_prover_distinct_key,
        "key_reuse_across_credentials_rejected": all(rejected_key_reuse),
    }


def build_report(root=ROOT):
    matrix = json.loads((root / FOLDER / "rfc-model-gate-matrix-v4.json").read_text(encoding="utf8"))
    if matrix != build_matrix(root, candidate_revision="v8"):
        raise ValueError("v8 source matrix differs from the saved candidate")
    numeric = json.loads((root / FOLDER / "totp-numeric-rfc6238-v1.json").read_text(encoding="utf8"))
    validate_numeric_report(numeric, root)
    checks = _checks()
    if not all(checks.values()):
        raise ValueError("at least one bounded T2 acceptance check failed")
    body = {
        "schema_version": "sylph-tr.totp-t2-numeric-acceptance-probe/2.0",
        "status": "development_numeric_acceptance_probe",
        "source_candidate_revision": "v8",
        "source_matrix_sha256": matrix["matrix_sha256"],
        "source_draft_sha256": matrix["cases"]["rfc6238_fragment"]["draft_sha256"],
        "numeric_vector_evidence_sha256": numeric["evidence_sha256"],
        "numeric_adapter_sha256": hashlib.sha256((
            root / "src/sylph_tr/verification/totp_t2_acceptance.py").read_bytes()).hexdigest(),
        "experiment_policy": {"t0": 0, "step_seconds": 30, "past_steps": 1,
                              "digits": 8, "digest_name": "sha1",
                              "ledger_scope": "one_atomic_verifier_per_credential",
                              "clock_rule": "reject_step_rollback",
                              "successful_value_retention": "through_last_eligible_step"},
        "credential_policy": "distinct_keys_per_credential_for_credential_scoped_replay_ledger_not_an_RFC_R5_MUST",
        "checks": checks,
        "excluded_scope": ["independent_source_review", "clock_accuracy_or_sync",
                           "online_guessing_and_key_compromise", "full_RFC_6238_conformance",
                           "cross_process_shared_state", "Tamarin_compilation_or_proof",
                           "all_possible_numeric_collisions"],
        "tamarin_proof": False,
        "runtime_admission_granted": False,
        "semantic_fidelity_verified": False,
        "security_verified_for_full_rfc": False,
        "model_calls": 0,
        "prover_calls": 0,
    }
    return {**body, "evidence_sha256": canonical_sha256(body)}


def validate_report(report, root=ROOT):
    if report != build_report(root):
        raise ValueError("T2 acceptance evidence, source, or checks differ")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / FOLDER / "totp-t2-numeric-acceptance-v2.json")
    args = parser.parse_args()
    report = validate_report(build_report())
    content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("existing T2 report differs; choose a new versioned output")
    if not args.output.exists():
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"checks": len(report["checks"]), "model_calls": 0,
                      "prover_calls": 0, "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
