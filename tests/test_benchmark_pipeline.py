from __future__ import annotations

import json
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.pipeline import (
    BenchmarkPipeline,
    StageOutcome,
    summarize_run,
    write_run_reports,
)
from sylph_tr.benchmark.schema import load_cases
from sylph_tr.benchmark.stages import ExecutabilityStage, SyntaxWellformedStage
from sylph_tr.cli import main as cli_main
from sylph_tr.verification.checker import CheckConfig
from sylph_tr.verification.executability import (
    ExecutabilityConfig,
    ExecutabilityStatus,
    classify_executability_output,
    inspect_executability_lemma,
)


CASES = ROOT / "benchmark" / "cases"
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


class BenchmarkPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._adapter_temp = tempfile.TemporaryDirectory()
        if sys.platform == "win32":
            cls._adapter = Path(cls._adapter_temp.name) / "fake_tamarin.cmd"
            cls._adapter.write_text(
                f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n',
                encoding="utf-8",
            )
        else:
            cls._adapter = Path(cls._adapter_temp.name) / "fake_tamarin"
            shutil.copy2(FAKE_TAMARIN, cls._adapter)
            cls._adapter.chmod(cls._adapter.stat().st_mode | stat.S_IEXEC)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._adapter_temp.cleanup()

    def pipeline(self) -> BenchmarkPipeline:
        command = str(self._adapter)
        return BenchmarkPipeline(
            [
                SyntaxWellformedStage(CheckConfig(tamarin=command, timeout_seconds=5)),
                ExecutabilityStage(
                    ExecutabilityConfig(tamarin=command, timeout_seconds=5)
                ),
            ]
        )

    def test_case_contract_and_reference_end_to_end(self) -> None:
        cases = load_cases([CASES])
        self.assertEqual([case.case_id for case in cases], ["smoke_executable"])
        results = self.pipeline().run(cases)
        self.assertEqual(results[0].overall_outcome, StageOutcome.PASSED.value)
        self.assertEqual(
            [stage.observed_status for stage in results[0].stages],
            ["passed", "verified"],
        )
        summary = summarize_run(results)
        self.assertEqual(summary.passed_cases, 1)
        self.assertEqual(summary.pr, 1.0)
        self.assertEqual(summary.wfr, 1.0)
        self.assertEqual(summary.er, 1.0)

    def test_falsified_candidate_fails_against_oracle(self) -> None:
        case = load_cases([CASES])[0]
        source = case.reference_model.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / f"{case.case_id}.spthy"
            candidate.write_text(
                source.replace("begin", "begin\n// EXECUTABILITY_FALSIFIED", 1),
                encoding="utf-8",
            )
            result = self.pipeline().run([case], candidates_dir=temp)[0]
        self.assertEqual(result.overall_outcome, StageOutcome.FAILED.value)
        self.assertEqual(result.stages[1].observed_status, "falsified")
        self.assertEqual(result.stages[1].expected_status, "verified")

    def test_layer_one_failure_gates_layer_two(self) -> None:
        case = load_cases([CASES])[0]
        source = case.reference_model.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / f"{case.case_id}.spthy"
            candidate.write_text(
                source.replace("begin", "begin\n// PARSE_ERROR", 1),
                encoding="utf-8",
            )
            result = self.pipeline().run([case], candidates_dir=temp)[0]
        self.assertEqual(result.stages[0].observed_status, "parse_error")
        self.assertEqual(result.stages[1].outcome, StageOutcome.SKIPPED.value)
        self.assertEqual(result.stages[1].observed_status, "not_run")

    def test_reports_contain_stage_results(self) -> None:
        results = self.pipeline().run(load_cases([CASES]))
        summary = summarize_run(results)
        with tempfile.TemporaryDirectory() as temp:
            write_run_reports(
                temp,
                results,
                summary,
                tamarin_version="fake",
                tamarin_binary=str(self._adapter),
                timeout_seconds=5,
                extra_args=[],
                candidates_dir=None,
            )
            payload = json.loads(
                (Path(temp) / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(payload["summary"]["er"], 1.0)
            self.assertTrue((Path(temp) / "per_case.jsonl").is_file())
            self.assertTrue((Path(temp) / "results.csv").is_file())
            self.assertTrue((Path(temp) / "logs" / "smoke_executable.log").is_file())

    def test_cli_runs_the_full_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            code = cli_main(
                [
                    "benchmark",
                    "run",
                    str(CASES),
                    "--tamarin",
                    str(self._adapter),
                    "--output-dir",
                    temp,
                    "--jobs",
                    "1",
                    "--fail-on-case-failure",
                    "--fail-on-unknown",
                ]
            )
            self.assertEqual(code, 0)
            self.assertTrue((Path(temp) / "summary.json").is_file())

    def test_proof_summary_parser_requires_named_exists_trace(self) -> None:
        status, executable, _ = classify_executability_output(
            "executable",
            0,
            "executable (exists-trace): verified (3 steps)",
            "",
        )
        self.assertEqual(status, ExecutabilityStatus.VERIFIED)
        self.assertTrue(executable)

    def test_multiline_exists_trace_declaration_is_accepted(self) -> None:
        source = """
        theory X
        begin
        lemma executable
          [reuse]
          :
          exists-trace
          "Ex #i. Init() @ i"
        end
        """
        self.assertIsNone(inspect_executability_lemma(source, "executable"))
        self.assertEqual(
            inspect_executability_lemma(source, "missing"),
            ExecutabilityStatus.MISSING_LEMMA,
        )


if __name__ == "__main__":
    unittest.main()
