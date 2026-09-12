from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from sylph_tr.verification.repair_patch import replay_exact_replacements


ROOT = Path(__file__).resolve().parents[1]
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / "wireguard-noise-ik"


def _json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_wireguard_suite_has_two_distinct_single_fault_mutations() -> None:
    suite = _json(FAMILY / "mutation-suite.json")
    rows = suite["mutations"]
    assert len(rows) == 2
    assert len({row["mutation_id"] for row in rows}) == 2
    assert len({row["fault_class"] for row in rows}) == 2
    for row in rows:
        mutation = _json(FAMILY / row["mutant_path"] / "mutation.json")
        assert mutation["single_semantic_fault"] is True
        assert mutation["target_lemmas"]


def test_every_wireguard_repair_replays_from_its_mutant() -> None:
    suite = _json(FAMILY / "mutation-suite.json")
    for row in suite["mutations"]:
        mutant_dir = FAMILY / row["mutant_path"]
        repair_dir = FAMILY / row["repair_path"]
        mutant = (mutant_dir / "model.spthy").read_text(encoding="utf-8")
        expected_repair = (repair_dir / "model.spthy").read_text(encoding="utf-8")
        replayed, evidence = replay_exact_replacements(
            mutant, _json(repair_dir / "patch.json")
        )
        assert replayed == expected_repair
        assert evidence["passed"] is True


def test_mutation_expectations_cover_the_frozen_property_ast() -> None:
    properties = _json(FAMILY / "property-ast.json")["properties"]
    lemmas = {row["tamarin_lemma"] for row in properties}
    suite = _json(FAMILY / "mutation-suite.json")
    for row in suite["mutations"]:
        mutation = _json(FAMILY / row["mutant_path"] / "mutation.json")
        assert set(mutation["expected_properties"]) == lemmas
        assert set(mutation["target_lemmas"]).issubset(lemmas)


def test_v3_certifier_accepts_the_suite_layout() -> None:
    spec = importlib.util.spec_from_file_location(
        "certify_verified_sketches_v3",
        ROOT / "tools" / "generation" / "certify_verified_sketches_v3.py",
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = module._load_mutation_suite(FAMILY)
    assert [row["mutation_id"] for row in rows] == [
        "responder-accepts-untrusted-initiator-key",
        "initiator-session-key-exposure",
    ]

