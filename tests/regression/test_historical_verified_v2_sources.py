"""Original full v2 release audit; all pinned public sources are required."""
from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "knowledge_base" / "verified_sketches-v2"


def test_v2_governance_audit_passes_with_valid_certificates() -> None:
    spec = importlib.util.spec_from_file_location(
        "audit_verified_sketches_v2",
        ROOT / "tools" / "generation" / "audit_verified_sketches_v2.py",
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    report = module.audit(LIBRARY)
    assert report["passed"] is True
    assert report["counts"]["candidate_families"] == 24
    assert report["counts"]["valid_certificates"] == len(
        list((LIBRARY / "families").glob("*/certificate.json"))
    )
