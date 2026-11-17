"""Check a development-only TOTP calculation against RFC 6238 Appendix B."""
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.verification import totp_t2_acceptance


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/run_totp_numeric_probe.py"
REPORT = ROOT / "artifacts/layer1-handoff-20260923/totp-numeric-rfc6238-v1.json"


def api():
    spec = importlib.util.spec_from_file_location("totp_numeric_probe", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("timestamp,sha1,sha256,sha512", [
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    (20000000000, "65353130", "77737706", "47863826"),
])
def test_appendix_b_vectors(timestamp, sha1, sha256, sha512):
    observed = api().vector_outputs(timestamp)
    assert observed == {"sha1": sha1, "sha256": sha256, "sha512": sha512}


def test_numeric_vector_probe_and_acceptance_model_use_one_algorithm():
    probe = api()
    assert probe.time_step is totp_t2_acceptance.time_step
    assert probe.hotp is totp_t2_acceptance.hotp


def test_time_floor_and_counter_width_boundaries():
    probe = api()
    assert probe.time_step(59, 0, 30) == 1
    assert probe.time_step(60, 0, 30) == 2
    assert probe.time_step(2147483647, 0, 30) == 71582788
    assert probe.time_step(2147483648, 0, 30) == 71582788
    assert probe.time_step(128849018910, 0, 30) == 4294967297
    assert len(probe.hotp(b"test secret", 4294967297, "sha1", 8)) == 8
    assert probe.time_step(112, 100, 30) == 0
    assert probe.time_step(130, 100, 30) == 1


@pytest.mark.parametrize("args", [(-1, 0, 30), (10, 11, 30), (10, 0, 0)])
def test_time_step_rejects_invalid_probe_domain(args):
    with pytest.raises(ValueError):
        api().time_step(*args)


def test_evidence_is_bound_to_source_and_does_not_grant_model_admission():
    probe = api()
    report = json.loads(REPORT.read_text(encoding="utf8"))
    assert probe.validate_report(report, ROOT) == report
    assert report["official_vectors_matched"] == 18
    assert report["runtime_admission_granted"] is False
    assert report["semantic_fidelity_verified"] is False
    assert report["security_verified_for_full_rfc"] is False
    assert report["model_calls"] == 0
    assert report["prover_calls"] == 0

    altered = json.loads(json.dumps(report))
    altered["boundary_cases"]["above_32_bit_counter"]["time_step"] = 0
    with pytest.raises(ValueError):
        probe.validate_report(altered, ROOT)
