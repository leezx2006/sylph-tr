from __future__ import annotations

import json
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from sylph_tr.rag.release_switch import activate_config, rollback_config


def _config(release: str) -> dict:
    return {"expected_release_sha256": release,
            "expected_source_ledger_sha256": "b" * 64,
            "expected_index_manifest_sha256": "c" * 64,
            "expected_encoder_fingerprint_sha256": "d" * 64}


def _acceptance(tmp_path: Path, release: str) -> dict:
    evidence = {}
    for name in ("independent_claim_review", "frozen_gold_retrieval",
                 "actual_end_to_end", "source_provenance", "isolation_and_revocation"):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps({"synthetic_test_evidence": name}), encoding="utf-8")
        evidence[name] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    return {"schema_version": "sylph-tr.rag-release-acceptance/1.0",
            "release_sha256": release,
            "source_ledger_sha256": "b" * 64,
            "index_manifest_sha256": "c" * 64,
            "encoder_fingerprint_sha256": "d" * 64,
            "gates": {name: "passed" for name in (
                "independent_claim_review", "frozen_gold_retrieval",
                "actual_end_to_end", "source_provenance", "isolation_and_revocation")},
            "evidence": evidence}


def test_activation_requires_frozen_acceptance_before_changing_active_config(tmp_path: Path):
    old = tmp_path / "active.json"
    old.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    new = tmp_path / "candidate.json"
    new.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    previous = tmp_path / "previous.json"
    acceptance = _acceptance(tmp_path, "a" * 64)
    acceptance["gates"]["actual_end_to_end"] = "pending"
    with pytest.raises(ValueError, match="acceptance"):
        activate_config(new, active_path=old, previous_path=previous,
            acceptance=acceptance, preflight=lambda p: SimpleNamespace(config=json.loads(p.read_text())))
    assert json.loads(old.read_text())["expected_release_sha256"] == "e" * 64
    assert not previous.exists()


def test_activation_and_rollback_revalidate_candidates(tmp_path: Path):
    active = tmp_path / "active.json"
    active.write_text(json.dumps(_config("e" * 64)), encoding="utf-8")
    candidate = tmp_path / "candidate.json"
    candidate.write_text(json.dumps(_config("a" * 64)), encoding="utf-8")
    previous = tmp_path / "previous.json"
    retired = tmp_path / "retired.json"
    verified = []
    def preflight(path):
        value = json.loads(path.read_text(encoding="utf-8"))
        verified.append(value["expected_release_sha256"])
        return SimpleNamespace(config=value)
    activate_config(candidate, active_path=active, previous_path=previous,
        acceptance=_acceptance(tmp_path, "a" * 64), preflight=preflight)
    assert verified == ["a" * 64]
    assert json.loads(active.read_text())["expected_release_sha256"] == "a" * 64
    assert json.loads(previous.read_text())["expected_release_sha256"] == "e" * 64
    with pytest.raises(ValueError, match="revoked"):
        rollback_config(previous, active_path=active, retired_path=retired,
            preflight=lambda p: (_ for _ in ()).throw(ValueError("revoked release")))
    assert json.loads(active.read_text())["expected_release_sha256"] == "a" * 64
    rollback_config(previous, active_path=active, retired_path=retired, preflight=preflight)
    assert verified[-1] == "e" * 64
    assert json.loads(active.read_text())["expected_release_sha256"] == "e" * 64
    assert json.loads(retired.read_text())["expected_release_sha256"] == "a" * 64
