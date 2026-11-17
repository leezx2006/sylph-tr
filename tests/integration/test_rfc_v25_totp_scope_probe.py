"""The v5 TOTP scope probe is a frozen analyst checklist, not admission."""

import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/build_rfc_v25_totp_scope_probe.py"
FIXTURE = ROOT / "tests/fixtures/rfc_v25_totp_scope_probe_v1/report.json"


def _module():
    spec = importlib.util.spec_from_file_location("rfc_v25_totp_scope_probe", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v5_scope_probe_is_frozen_and_still_blocked():
    report = _module().build_report()
    assert report == json.loads(FIXTURE.read_text(encoding="utf8"))
    assert report["task_sufficiency"]["status"] == "incomplete"
    assert {"statement/stmt_001", "statement/stmt_015", "statement/stmt_021",
            "logic/logic_r2_secret_acquisition", "fact_key_shared_secret/owners",
            "fact_key_shared_secret/knowers"} <= set(report["task_sufficiency"]["blocking_targets"])
    assert report["runtime_admission_granted"] is False
    assert report["independent_scope_review"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0


def test_v5_scope_probe_rejects_modified_source_review(tmp_path):
    source = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v2"
    for name in ("handoff.json", "review.json", "report.json"):
        (tmp_path / name).write_bytes((source / name).read_bytes())
    review = json.loads((tmp_path / "review.json").read_text(encoding="utf8"))
    review["statement_decisions"][0]["rationale"] = "changed"
    (tmp_path / "review.json").write_text(json.dumps(review), encoding="utf8")
    with pytest.raises(ValueError, match="frozen v2 source review changed"):
        _module().build_report(source_review_dir=tmp_path)
