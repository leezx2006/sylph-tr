from __future__ import annotations

import ast
import json
from pathlib import Path
import unittest

from sylph_tr.adequacy.public import (
    NATIVE_CERTIFICATION_API_VERSION,
    certify_native_candidate,
    verify_native_certification,
)
from sylph_tr.adequacy.contracts import requirement_contract
from sylph_tr.adequacy.native_syntax import parse_term
from sylph_tr.adequacy.tamarin_attestation import build_tamarin_frontend_attestation


ROOT = Path(__file__).resolve().parents[1]
PRODUCTION_PACKAGES = ("benchmark", "generation", "obligations", "refinement", "verification")
RESEARCH_MODULES = {
    "sylph_tr.adequacy.legacy",
    "sylph_tr.adequacy.experiment",
    "sylph_tr.adequacy.expressivity",
    "sylph_tr.adequacy.extended",
    "sylph_tr.adequacy.factorial",
    "sylph_tr.adequacy.mutations",
    "sylph_tr.adequacy.pilot",
    "sylph_tr.adequacy.research",
    "sylph_tr.adequacy.results",
}

SOURCE = """theory Boundary
begin
rule R: [ Fr(~x) ] --[ Accept(~x) ]-> [ Out(~x) ]
lemma e: exists-trace \"Ex x #i. Accept(x) @ i\"
end
"""
REQUIREMENT = "An acceptance action must be produced."


def _attestation(source: str) -> dict:
    stage = {
        "outcome": "pass",
        "return_code": 0,
        "timed_out": False,
        "command": ["tamarin-prover", "candidate.spthy", "--parse-only"],
        "transcript": {"uncompressed_sha256": "1" * 64, "gzip_sha256": "2" * 64},
    }
    wellformed = dict(stage)
    wellformed["command"] = [
        "tamarin-prover",
        "candidate.spthy",
        "--precompute-only",
        "--quit-on-warning",
    ]
    return build_tamarin_frontend_attestation(
        source=source,
        tamarin_version="1.12.0-test",
        executable_sha256="3" * 64,
        parse_stage=stage,
        wellformed_stage=wellformed,
    )


def _contract() -> dict:
    return requirement_contract(
        contract_id="architecture-boundary",
        protocol_id="boundary",
        requirement_text=REQUIREMENT,
        obligations=[
            {
                "id": "producer",
                "kind": "tamarin_action_producer_coverage",
                "actions": ["Accept"],
            },
            {
                "id": "binding",
                "kind": "native_action_argument",
                "action": "Accept",
                "index": 0,
                "term": parse_term("~x"),
            },
        ],
        independence_level="structural_only",
        candidate_model_access=False,
    )


class ArchitectureBoundaryTests(unittest.TestCase):
    def test_machine_readable_boundary_manifest_matches_public_api(self) -> None:
        manifest = json.loads(
            (ROOT / "docs" / "architecture" / "boundaries.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            "sylph_tr.adequacy.public",
            manifest["layers"]["paper_a_production"]["public_module"],
        )
        self.assertFalse(manifest["compatibility_policy"]["new_production_imports_allowed"])
        self.assertEqual(
            ["external requirement bytes", "candidate-independent contract"],
            manifest["acceptance_path"][:2],
        )

    def test_native_production_api_is_hash_bound_and_fail_closed(self) -> None:
        contract = _contract()
        certification = certify_native_candidate(
            requirement_text=REQUIREMENT,
            contract=contract,
            source=SOURCE,
            tamarin_attestation=_attestation(SOURCE),
            require_candidate_blind=False,
        )
        self.assertEqual(NATIVE_CERTIFICATION_API_VERSION, certification["schema_version"])
        self.assertEqual("pass", certification["decision"], certification)
        self.assertTrue(certification["accepted"])
        self.assertTrue(
            verify_native_certification(
                certification,
                requirement_text=REQUIREMENT,
                contract=contract,
                source=SOURCE,
            )["valid"]
        )
        missing = certify_native_candidate(
            requirement_text=REQUIREMENT,
            contract=contract,
            source=SOURCE,
            tamarin_attestation=None,
            require_candidate_blind=False,
        )
        self.assertEqual("unknown", missing["decision"])
        self.assertFalse(missing["accepted"])

    def test_public_api_does_not_route_through_legacy_gate(self) -> None:
        public = (ROOT / "src/sylph_tr/adequacy/public/api.py").read_text(encoding="utf-8")
        pipeline = (ROOT / "src/sylph_tr/adequacy/core/pipeline.py").read_text(encoding="utf-8")
        assert "from ..gate" not in public
        assert "source_certificate" not in pipeline
        assert "verified_bridge" not in pipeline

    def test_requirement_replay_is_provenance_error(self) -> None:
        result = certify_native_candidate(
            requirement_text="different requirement",
            contract=_contract(),
            source=SOURCE,
            tamarin_attestation=_attestation(SOURCE),
            require_candidate_blind=False,
        )
        self.assertEqual("provenance_error", result["decision"])
        self.assertFalse(result["accepted"])

    def test_production_packages_do_not_depend_on_research_or_ambiguous_root(self) -> None:
        violations: list[str] = []
        for package in PRODUCTION_PACKAGES:
            for path in (ROOT / "src" / "sylph_tr" / package).rglob("*.py"):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom):
                        module = node.module or ""
                        if module == "sylph_tr.adequacy":
                            violations.append(f"{path.relative_to(ROOT)}: ambiguous adequacy root import")
                        if module in RESEARCH_MODULES:
                            violations.append(f"{path.relative_to(ROOT)}: production-to-research import {module}")
                    elif isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name == "sylph_tr.adequacy" or alias.name in RESEARCH_MODULES:
                                violations.append(f"{path.relative_to(ROOT)}: forbidden import {alias.name}")
        self.assertEqual([], violations)

    def test_research_tools_use_explicit_adequacy_boundaries(self) -> None:
        violations: list[str] = []
        for path in (ROOT / "tools" / "research").glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "sylph_tr.adequacy":
                    violations.append(f"{path.relative_to(ROOT)}: ambiguous adequacy root import")
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "sylph_tr.adequacy":
                            violations.append(f"{path.relative_to(ROOT)}: ambiguous adequacy root import")
        self.assertEqual([], violations)


if __name__ == "__main__":
    unittest.main()
