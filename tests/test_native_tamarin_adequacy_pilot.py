from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from sylph_tr.adequacy.native_observation import (
    assess_native_tamarin_adequacy,
    observe_native_tamarin,
)


ROOT = Path(__file__).resolve().parents[1]
PILOT = ROOT / "artifacts/research/paper-a-native-adequacy-pilot-v1"
FACTORIAL = ROOT / "artifacts/research/paper-a-native-factorial-v1"
PRIVATE = ROOT / "artifacts/research/preconfirmatory-main-v2-private.json"
TAMARIN = ROOT / "artifacts/research/gpt56-sol-native-tamarin-v1/tamarin-validation-round2/jobs"


class NativeTamarinAdequacyPilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.private = json.loads(PRIVATE.read_text(encoding="utf-8"))
        cls.manifest = json.loads((PILOT / "FROZEN-MANIFEST.json").read_text(encoding="utf-8"))

    def test_all_six_frozen_sources_are_observed_with_source_witnesses(self) -> None:
        self.assertEqual(6, len(self.manifest["records"]))
        for row in self.manifest["records"]:
            source = (ROOT / row["frozen_snapshot_path"]).read_text(encoding="utf-8")
            observation = observe_native_tamarin(source)
            self.assertTrue(observation["supported"], row["case_id"])
            self.assertTrue(observation["rules"])
            self.assertEqual(2, len(observation["lemmas"]))
            for rule in observation["rules"]:
                self.assertEqual(observation["source_sha256"], rule["witness"]["source_sha256"])
                self.assertGreaterEqual(rule["witness"]["span"]["start_line"], 1)

    def test_frozen_baseline_verdicts_are_reproducible(self) -> None:
        expected = {
            "pilot-symmetric": "fail",
            "pilot-signature": "fail",
            "pilot-public_key": "fail",
            "extended-one-time-challenge": "pass",
            "extended-compromise-boundary": "pass",
            "extended-signed-dh": "fail",
        }
        for row in self.manifest["records"]:
            case_id = row["case_id"]
            source = (ROOT / row["frozen_snapshot_path"]).read_text(encoding="utf-8")
            job = json.loads((TAMARIN / f"{case_id}.json").read_text(encoding="utf-8"))
            certificate = assess_native_tamarin_adequacy(
                case_id=case_id,
                source=source,
                requirement_contract=self.private["contracts"][case_id],
                proof_job=job,
                expected_source_sha256=row["candidate_source_sha256"],
            )
            self.assertEqual(expected[case_id], certificate["verdict"])
            for diagnostic in certificate["diagnostics"]:
                self.assertTrue(
                    {"code", "path", "actual", "expected", "semantic_impact", "evidence_hash"}.issubset(diagnostic)
                )

    def test_unsupported_surface_is_unknown(self) -> None:
        source = "theory X\nbegin\ninclude \"other.spthy\"\nend\n"
        observation = observe_native_tamarin(source)
        self.assertFalse(observation["supported"])
        self.assertIn("native.unsupported_surface", [row["code"] for row in observation["diagnostics"]])

    def test_candidate_hash_mismatch_is_provenance_error(self) -> None:
        row = next(item for item in self.manifest["records"] if item["case_id"] == "extended-one-time-challenge")
        source = (ROOT / row["frozen_snapshot_path"]).read_text(encoding="utf-8")
        job = json.loads((TAMARIN / "extended-one-time-challenge.json").read_text(encoding="utf-8"))
        certificate = assess_native_tamarin_adequacy(
            case_id=row["case_id"],
            source=source,
            requirement_contract=self.private["contracts"][row["case_id"]],
            proof_job=job,
            expected_source_sha256="0" * 64,
        )
        self.assertEqual("provenance_error", certificate["verdict"])
        self.assertFalse(certificate["accepted"])

    def test_missing_proof_evidence_is_unknown(self) -> None:
        row = next(item for item in self.manifest["records"] if item["case_id"] == "extended-one-time-challenge")
        source = (ROOT / row["frozen_snapshot_path"]).read_text(encoding="utf-8")
        certificate = assess_native_tamarin_adequacy(
            case_id=row["case_id"],
            source=source,
            requirement_contract=self.private["contracts"][row["case_id"]],
            proof_job={},
            expected_source_sha256=row["candidate_source_sha256"],
        )
        self.assertEqual("provenance_error", certificate["verdict"])
        self.assertFalse(certificate["accepted"])

    def test_truncated_transcript_is_unknown(self) -> None:
        row = next(item for item in self.manifest["records"] if item["case_id"] == "extended-one-time-challenge")
        source = (ROOT / row["frozen_snapshot_path"]).read_text(encoding="utf-8")
        job = json.loads((TAMARIN / "extended-one-time-challenge.json").read_text(encoding="utf-8"))
        job = deepcopy(job)
        job["results"][0]["stages"][1]["details"]["output_truncated"] = True
        certificate = assess_native_tamarin_adequacy(
            case_id=row["case_id"],
            source=source,
            requirement_contract=self.private["contracts"][row["case_id"]],
            proof_job=job,
            expected_source_sha256=row["candidate_source_sha256"],
        )
        self.assertEqual("unknown", certificate["verdict"])
        self.assertFalse(certificate["accepted"])

    def test_real_factorial_establishes_limited_e_counterexample(self) -> None:
        report = json.loads((FACTORIAL / "FACTORIAL-SUMMARY.json").read_text(encoding="utf-8"))
        self.assertEqual(["control", "model-only", "property-only", "joint"], [row["cell"] for row in report["cells"]])
        self.assertTrue(report["e_equivalent"])
        self.assertTrue(report["adequacy_different"])
        self.assertTrue(report["counterexample_established"])
        cells = {row["cell"]: row for row in report["cells"]}
        self.assertTrue(cells["control"]["tamarin_pipeline_passed"])
        self.assertTrue(cells["joint"]["tamarin_pipeline_passed"])
        self.assertEqual("pass", cells["control"]["adequacy_verdict"])
        self.assertEqual("fail", cells["joint"]["adequacy_verdict"])
        for cell, row in cells.items():
            path = FACTORIAL / "candidates" / row["filename"]
            self.assertEqual(row["source_sha256"], hashlib.sha256(path.read_bytes()).hexdigest(), cell)
            self.assertEqual(report["parent_sha256"], row["parent_sha256"])


if __name__ == "__main__":
    unittest.main()
