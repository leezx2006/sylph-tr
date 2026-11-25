import json
import hashlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sylph_tr.training import AdapterSmokeModel, build_manifest, export_preference_rows, export_sft_rows, mutate_sample, validate_dataset


ROOT = Path(__file__).resolve().parents[2]


class TrainingPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = [json.loads(line) for line in (ROOT / "data" / "training" / "smoke.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_schema_manifest_exports_and_leakage_gate(self) -> None:
        validation = validate_dataset(self.rows)
        self.assertTrue(validation["passed"], validation["violations"])
        self.assertEqual(set(validation["task_counts"]), {"IntentParse", "DSLFill", "DiagnosticClassify", "RepairSelect", "CandidateRank"})
        self.assertEqual(len(build_manifest(self.rows, validation)["manifest_sha256"]), 64)
        self.assertEqual(len(export_sft_rows(self.rows)), 5)
        self.assertEqual(len(export_preference_rows(self.rows)), 5)
        leaked_hash = validation["content_hashes"][0]
        self.assertFalse(validate_dataset(self.rows, benchmark_hashes=[leaked_hash])["passed"])
        mutated = mutate_sample(self.rows[3], "invalid_option")
        self.assertEqual(mutated["output"]["option_id"], "not_in_machine_options")

    def test_real_optimization_checkpoint_reload_and_inference(self) -> None:
        model = AdapterSmokeModel(seed=7)
        probe = json.dumps({"instruction": self.rows[0]["instruction"], "input": self.rows[0]["input"]}, sort_keys=True)
        base = model.predict(probe, adapter=False)
        report = model.train(self.rows, steps=80)
        self.assertLess(report["final_loss"], report["initial_loss"])
        with tempfile.TemporaryDirectory() as temp:
            checkpoint = Path(temp) / "adapter.json"
            saved = model.save(checkpoint)
            reloaded = AdapterSmokeModel.load(checkpoint)
            self.assertEqual(reloaded.predict(probe), "IntentParse")
            self.assertEqual(len(saved["adapter_sha256"]), 64)
        self.assertIn(base, {"IntentParse", "DSLFill", "DiagnosticClassify", "RepairSelect", "CandidateRank"})

    def test_default_cli_input_is_available_and_smoke_is_not_a_production_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, str(ROOT / "tools/training/run_adapter_smoke.py"),
                "--output-dir", directory, "--steps", "10"], cwd=ROOT,
                capture_output=True, text=True, encoding="utf-8", timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads((Path(directory) / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "smoke_completed_not_production_adapter")
            self.assertEqual(report["evaluation_scope"], "training_set_self_check_not_held_out_protocol_generation")
            self.assertFalse(report["production_adapter_loaded"])
            self.assertEqual(report["input_dataset"]["sha256"],
                hashlib.sha256((ROOT / "data/training/smoke.jsonl").read_bytes()).hexdigest())
            self.assertTrue(report["checkpoint"]["reloaded"])


if __name__ == "__main__":
    unittest.main()
