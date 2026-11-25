"""Local v2 certificate integrity cannot waive missing acquisition sources."""
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "knowledge_base/verified_sketches-v2"


@pytest.mark.parametrize("mismatch", [False, True])
def test_v2_audit_distinguishes_missing_bytes_and_keeps_signed_certificate_checks(tmp_path, monkeypatch, mismatch):
    spec = importlib.util.spec_from_file_location("v2_resource_boundary", ROOT / "tools/generation/audit_verified_sketches_v2.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    lock = json.loads((LIBRARY / "toolchain-lock.json").read_text(encoding="utf-8"))
    certificate = json.loads((LIBRARY / "families/needham-schroeder-lowe/certificate.json").read_text(encoding="utf-8"))
    # A unit tool-identity fixture, never an actual verifier run or attestation.
    monkeypatch.setattr(module, "_current_toolchain", lambda: {
        "tamarin_version": certificate["bindings"]["tamarin_version"],
        "tamarin_binary_sha256": lock["tamarin"]["sha256"],
        "maude_version": lock["maude"]["version"],
        "maude_binary_sha256": lock["maude"]["active_binary_sha256"],
    })
    monkeypatch.setattr(module, "ROOT", tmp_path)
    path = tmp_path / "knowledge_base/protocol_census/sources/tamarin-prover-official/examples/classic/NSLPK3.spthy"
    if mismatch:
        path.parent.mkdir(parents=True)
        path.write_bytes(b"synthetic mismatching acquisition bytes")
    report = module.audit(LIBRARY)
    assert report["passed"] is False
    codes = {row["code"] for row in report["violations"]}
    assert codes == ({"pinned_source_missing", "pinned_source_hash_mismatch"} if mismatch else {"pinned_source_missing"})
    assert report["counts"]["valid_certificates"] == 15
    assert len(report["certificate_results"]) == 15
    assert all(row["passed"] is True for row in report["certificate_results"])
    if mismatch:
        assert any(row["code"] == "pinned_source_hash_mismatch" and row["target"] == str(path) for row in report["violations"])
