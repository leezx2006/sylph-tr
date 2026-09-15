from __future__ import annotations

import json
from pathlib import Path

from sylph_tr.verification.repair_patch import replay_exact_replacements


ROOT = Path(__file__).resolve().parents[2]
FAMILY = (
    ROOT
    / "knowledge_base"
    / "verified_sketches-v2"
    / "families"
    / "oauth-dpop-resource-access"
)


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_dpop_has_two_distinct_typed_faults() -> None:
    suite = _json(FAMILY / "mutation-suite.json")
    assert len(suite["mutations"]) == 2
    assert {row["fault_class"] for row in suite["mutations"]} == {
        "replay_state_lifecycle_error",
        "request_context_binding_missing",
    }
    for row in suite["mutations"]:
        mutation = _json(FAMILY / row["mutant_path"] / "mutation.json")
        assert mutation["single_semantic_fault"] is True
        assert mutation["typed_path"]


def test_dpop_repairs_replay_from_each_mutant() -> None:
    correct = (FAMILY / "correct" / "model.spthy").read_text(encoding="utf-8")
    suite = _json(FAMILY / "mutation-suite.json")
    for row in suite["mutations"]:
        mutant_dir = FAMILY / row["mutant_path"]
        repair_dir = FAMILY / row["repair_path"]
        mutant = (mutant_dir / "model.spthy").read_text(encoding="utf-8")
        patch = _json(repair_dir / "patch.json")
        replayed, evidence = replay_exact_replacements(mutant, patch)
        assert evidence["passed"] is True
        assert replayed == correct
        assert replayed == (repair_dir / "model.spthy").read_text(encoding="utf-8")


def test_dpop_model_declares_exact_abstraction_boundary() -> None:
    mapping = _json(FAMILY / "literature-mapping.json")
    assert mapping["normative_sources"][0]["source_id"] == "rfc9449"
    assert "full RFC 9449 conformance" in mapping["unsupported_claims"]
    threat = _json(FAMILY / "threat-model.json")
    assert "JOSE parser confusion" in threat["excluded"]
