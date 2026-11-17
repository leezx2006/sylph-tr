"""Check a development TOTP calculation against RFC 6238 Appendix B.

This is a numeric interoperability probe, not a protocol model or login service.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.totp_t2_acceptance import hotp, time_step


FOLDER = Path("artifacts/layer1-handoff-20260923")
MATRIX = "rfc-model-gate-matrix-v1.json"
PARENT = Path("artifacts/layer1-handoff-20260922/real-source-pilot/rfc6238.txt")
RFC_VECTOR_URL = "https://www.rfc-editor.org/rfc/rfc6238.html#appendix-B"
RFC_HOTP_URL = "https://www.rfc-editor.org/rfc/rfc4226.html#section-5.3"

# Public test keys and expected values from RFC 6238 Appendix B, Table 1.
KEYS = {
    "sha1": b"12345678901234567890",
    "sha256": b"12345678901234567890123456789012",
    "sha512": b"1234567890123456789012345678901234567890123456789012345678901234",
}
VECTORS = (
    (59, ("94287082", "46119246", "90693936")),
    (1111111109, ("07081804", "68084774", "25091201")),
    (1111111111, ("14050471", "67062674", "99943326")),
    (1234567890, ("89005924", "91819424", "93441116")),
    (2000000000, ("69279037", "90698825", "38618901")),
    (20000000000, ("65353130", "77737706", "47863826")),
)


def vector_outputs(timestamp):
    counter = time_step(timestamp, 0, 30)
    return {name: hotp(key, counter, name, 8) for name, key in KEYS.items()}


def _source(root):
    matrix = json.loads((root / FOLDER / MATRIX).read_text(encoding="utf8"))
    checksum = matrix.get("matrix_sha256")
    if checksum != canonical_sha256({key: value for key, value in matrix.items()
                                     if key != "matrix_sha256"}):
        raise ValueError("source matrix checksum differs")
    parent_hash = text_sha256((root / PARENT).read_text(encoding="utf8"))
    if parent_hash != matrix["cases"]["rfc6238_fragment"]["parent_source_sha256"]:
        raise ValueError("RFC 6238 parent source hash differs")
    return checksum, parent_hash


def build_report(root=ROOT):
    matrix_hash, parent_hash = _source(root)
    observed = []
    for timestamp, codes in VECTORS:
        expected = dict(zip(KEYS, codes))
        actual = vector_outputs(timestamp)
        if actual != expected:
            raise ValueError(f"RFC 6238 vector mismatch at Unix time {timestamp}")
        observed.append({"unix_seconds": timestamp, "time_step": time_step(timestamp, 0, 30),
                         "codes": actual})
    boundaries = {
        "before_unix_32_bit_limit": {"unix_seconds": 2147483647,
                                     "time_step": time_step(2147483647, 0, 30)},
        "after_unix_32_bit_limit": {"unix_seconds": 2147483648,
                                    "time_step": time_step(2147483648, 0, 30)},
        "above_32_bit_counter": {"unix_seconds": 128849018910,
                                 "time_step": time_step(128849018910, 0, 30)},
    }
    if (boundaries["before_unix_32_bit_limit"]["time_step"] != 71582788
            or boundaries["after_unix_32_bit_limit"]["time_step"] != 71582788
            or boundaries["above_32_bit_counter"]["time_step"] != 4294967297):
        raise ValueError("numeric boundary case differs")
    body = {
        "schema_version": "sylph-tr.totp-numeric-source-probe/1.0",
        "status": "development_numeric_interoperability_probe",
        "source_matrix_sha256": matrix_hash,
        "rfc6238_parent_source_sha256": parent_hash,
        "source_urls": [RFC_VECTOR_URL, RFC_HOTP_URL],
        "experiment_parameters": {"t0": 0, "step_seconds": 30, "digits": 8,
                                  "digest_names": list(KEYS)},
        "official_vectors_matched": len(observed) * len(KEYS),
        "vector_results": observed,
        "boundary_cases": boundaries,
        "scope": "numeric_time_floor_and_hotp_for_official_public_test_keys",
        "excluded_scope": ["numeric_collision_policy", "server_acceptance_state",
                           "time_drift", "online_guessing", "credential_provisioning",
                           "formal_Tamarin_compilation"],
        "runtime_admission_granted": False,
        "normal_generation_eligible": False,
        "semantic_fidelity_verified": False,
        "security_verified_for_full_rfc": False,
        "model_calls": 0,
        "prover_calls": 0,
    }
    return {**body, "evidence_sha256": canonical_sha256(body)}


def validate_report(report, root=ROOT):
    if report != build_report(root):
        raise ValueError("numeric evidence checksum, source binding or values differ")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / FOLDER / "totp-numeric-rfc6238-v1.json")
    args = parser.parse_args()
    report = validate_report(build_report())
    content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output.exists() and args.output.read_text(encoding="utf8") != content:
        raise ValueError("existing numeric report differs; choose a new versioned output")
    if not args.output.exists():
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf8")
    print(json.dumps({"official_vectors_matched": report["official_vectors_matched"],
                      "output": str(args.output)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
