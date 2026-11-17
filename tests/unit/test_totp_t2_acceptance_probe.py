"""The T2 acceptance probe is reproducible and has no formal-proof authority."""

import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/run_totp_t2_acceptance_probe.py"
REPORT = ROOT / "artifacts/layer1-handoff-20260923/totp-t2-numeric-acceptance-v2.json"


def api():
    assert SCRIPT.exists(), "T2 source-bound acceptance probe is missing"
    spec = importlib.util.spec_from_file_location("totp_t2_acceptance_probe", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_t2_probe_rebuilds_exactly_and_preserves_proof_boundaries():
    probe = api()
    saved = json.loads(REPORT.read_text(encoding="utf8"))
    assert probe.build_report(ROOT) == saved
    assert probe.validate_report(saved, ROOT) == saved
    assert saved["schema_version"] == "sylph-tr.totp-t2-numeric-acceptance-probe/2.0"
    assert saved["source_candidate_revision"] == "v8"
    assert saved["source_matrix_sha256"] and saved["numeric_vector_evidence_sha256"]
    assert saved["checks"] == {
        "honest_current": True,
        "previous_step": True,
        "next_step_after_success": True,
        "same_value_replay": True,
        "expired_step": True,
        "overlapping_numeric_collision": True,
        "concurrent_single_acceptance": True,
        "adapter_failure_is_atomic": True,
        "clock_rollback_rejected": True,
        "malformed_failure_does_not_consume": True,
        "same_prover_distinct_credentials_allowed": True,
        "key_reuse_across_credentials_rejected": True,
    }
    assert saved["tamarin_proof"] is False
    assert saved["runtime_admission_granted"] is False
    assert saved["semantic_fidelity_verified"] is False
    assert saved["security_verified_for_full_rfc"] is False
    assert saved["model_calls"] == saved["prover_calls"] == 0


def test_t2_probe_rejects_mutated_evidence():
    probe = api()
    saved = json.loads(REPORT.read_text(encoding="utf8"))
    saved["checks"]["overlapping_numeric_collision"] = False
    with pytest.raises(ValueError, match="evidence|source|check"):
        probe.validate_report(saved, ROOT)
