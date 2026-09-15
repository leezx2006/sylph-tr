from __future__ import annotations

import json
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.pipeline import (
    BenchmarkPipeline,
    StageOutcome,
    summarize_run,
    write_run_reports,
)
from sylph_tr.benchmark.preparation import (
    CandidatePreparationError,
    CandidateSource,
    prepare_candidate,
)
from sylph_tr.benchmark.schema import (
    CaseValidationError,
    expand_case_variants,
    load_cases,
)
from sylph_tr.benchmark.semantic import SemanticFidelityStage
from sylph_tr.benchmark.stages import (
    ExecutabilityStage,
    PropertyVerificationStage,
    SyntaxWellformedStage,
)
from sylph_tr.cli import main as cli_main
from sylph_tr.verification.checker import CheckConfig
from sylph_tr.verification.proofs import (
    ProofConfig,
    ProofStatus,
    classify_proof_output,
)


CASES = ROOT / "benchmarks" / "sylph_tr_legacy" / "cases"
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"


def smoke_case():
    return next(
        case
        for case in load_cases([CASES])
        if case.case_id == "smoke_executable"
    )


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
        proof = ProofConfig(tamarin=command, timeout_seconds=5)
        return BenchmarkPipeline(
            [
                SyntaxWellformedStage(CheckConfig(tamarin=command, timeout_seconds=5)),
                ExecutabilityStage(proof),
                PropertyVerificationStage(proof),
                SemanticFidelityStage(),
            ]
        )

    def test_case_contract_and_reference_end_to_end(self) -> None:
        cases = load_cases([CASES])
        self.assertEqual(len(cases), 7)
        self.assertEqual(sum(len(case.variants) for case in cases), 6)
        results = self.pipeline().run([smoke_case()])
        self.assertEqual(results[0].overall_outcome, StageOutcome.PASSED.value)
        self.assertEqual(
            [stage.observed_status for stage in results[0].stages],
            ["passed", "verified", "matched", "matched"],
        )
        summary = summarize_run(results)
        self.assertEqual(summary.passed_cases, 1)
        self.assertEqual(summary.pr, 1.0)
        self.assertEqual(summary.wfr, 1.0)
        self.assertEqual(summary.er, 1.0)
        self.assertEqual(summary.vra, 1.0)
        self.assertEqual(summary.psr, 1.0)
        self.assertEqual(summary.adr, 1.0)
        self.assertEqual(summary.sc, 1.0)
        self.assertEqual(summary.property_correct, 2)
        self.assertEqual(summary.reference_passed, 1)
        self.assertEqual(summary.variant_cases, 0)

    def test_variant_contract_expands_expected_verdicts(self) -> None:
        cases = load_cases([CASES])
        expanded = expand_case_variants(cases)
        self.assertEqual(len(expanded), 13)
        variants = [case for case in expanded if case.variant_id is not None]
        self.assertEqual(len(variants), 6)
        plaintext = next(
            case
            for case in variants
            if case.case_id == "shared_key_message__plaintext_leak"
        )
        verdicts = {
            obligation.obligation_id: obligation.expected
            for obligation in plaintext.property_obligations
        }
        self.assertEqual(verdicts["message_secrecy"], "falsified")
        self.assertEqual(verdicts["receive_authenticity"], "verified")
        semantic = {
            constraint.constraint_id: constraint.expected
            for constraint in plaintext.semantic_constraints
        }
        self.assertFalse(semantic["message_not_public"])

    def test_variant_hash_mismatch_is_rejected(self) -> None:
        source = CASES / "shared_key_message"
        with tempfile.TemporaryDirectory() as temp:
            copied = Path(temp) / source.name
            shutil.copytree(source, copied)
            variants_path = copied / "variants.yaml"
            text = variants_path.read_text(encoding="utf-8")
            variants_path.write_text(
                text.replace(
                    "450bd7f4c426e78d76a8bec8a80a0c95"
                    "e571d66946eac1f523cc64a5d4e9a976",
                    "0" * 64,
                ),
                encoding="utf-8",
            )
            with self.assertRaises(CaseValidationError) as caught:
                load_cases([copied])
        self.assertIn("source_sha256", str(caught.exception))

    def test_falsified_reachability_fails_and_gates_properties(self) -> None:
        case = smoke_case()
        source = case.reference_model.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / f"{case.case_id}.spthy"
            candidate.write_text(
                source.replace("begin", "begin\n// EXECUTABILITY_FALSIFIED", 1),
                encoding="utf-8",
            )
            result = self.pipeline().run([case], candidates_dir=temp)[0]
        self.assertEqual(result.overall_outcome, StageOutcome.FAILED.value)
        self.assertEqual(result.stages[1].observed_status, "oracle_mismatch")
        self.assertEqual(result.stages[2].outcome, StageOutcome.SKIPPED.value)
        self.assertEqual(result.stages[3].outcome, StageOutcome.SKIPPED.value)

    def test_reachability_timeout_is_unknown_and_gates_properties(self) -> None:
        case = smoke_case()
        source = case.reference_model.read_text(encoding="utf-8")
        command = str(self._adapter)
        pipeline = BenchmarkPipeline(
            [
                SyntaxWellformedStage(
                    CheckConfig(tamarin=command, timeout_seconds=2)
                ),
                ExecutabilityStage(
                    ProofConfig(tamarin=command, timeout_seconds=0.1)
                ),
                PropertyVerificationStage(
                    ProofConfig(tamarin=command, timeout_seconds=0.1)
                ),
                SemanticFidelityStage(),
            ]
        )
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / f"{case.case_id}.spthy"
            candidate.write_text(
                source.replace(
                    "begin",
                    "begin\n// PROOF_TIMEOUT:SylphTR_Reach_Generated",
                    1,
                ),
                encoding="utf-8",
            )
            result = pipeline.run([case], candidates_dir=temp)[0]
        self.assertEqual(result.stages[1].outcome, StageOutcome.UNKNOWN.value)
        self.assertEqual(result.stages[2].outcome, StageOutcome.SKIPPED.value)
        self.assertEqual(result.stages[3].outcome, StageOutcome.SKIPPED.value)

    def test_layer_one_failure_gates_downstream_layers(self) -> None:
        case = smoke_case()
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
        self.assertEqual(result.stages[2].outcome, StageOutcome.SKIPPED.value)
        self.assertEqual(result.stages[3].outcome, StageOutcome.SKIPPED.value)
        summary = summarize_run([result])
        self.assertEqual(summary.reachability_total, 2)
        self.assertEqual(summary.property_total, 2)
        self.assertEqual(summary.vra, 0.0)

    def test_missing_required_action_is_an_interface_error(self) -> None:
        case = smoke_case()
        source = case.reference_model.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / f"{case.case_id}.spthy"
            candidate.write_text(
                source.replace(", Published(~public)", ""),
                encoding="utf-8",
            )
            result = self.pipeline().run([case], candidates_dir=temp)[0]
        self.assertEqual(result.stages[0].outcome, StageOutcome.PASSED.value)
        self.assertEqual(result.stages[1].observed_status, "interface_error")
        self.assertIn("Published/1", result.stages[1].diagnostic)

    def test_hidden_lemma_is_injected_without_modifying_source(self) -> None:
        case = smoke_case()
        original = case.reference_model.read_text(encoding="utf-8")
        self.assertNotIn("SylphTR_Reach_Generated", original)
        with prepare_candidate(
            case.resolve_candidate(),
            hidden_fragments=[case.reachability_lemmas_path],
        ) as prepared:
            injected = prepared.entry_path.read_text(encoding="utf-8")
            self.assertIn("SylphTR_Reach_Generated", injected)
            self.assertNotEqual(prepared.source_sha256, prepared.prepared_sha256)
        self.assertEqual(
            case.reference_model.read_text(encoding="utf-8"),
            original,
        )

    def test_unsafe_include_and_reserved_prefix_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            unsafe = root / "unsafe.spthy"
            unsafe.write_text(
                'theory X\nbegin\n#include "../secret.spthy"\nend\n',
                encoding="utf-8",
            )
            with self.assertRaises(CandidatePreparationError) as caught:
                with prepare_candidate(CandidateSource(unsafe, root)):
                    pass
            self.assertEqual(caught.exception.code, "unsafe_include")

            reserved = root / "reserved.spthy"
            reserved.write_text(
                "theory X\nbegin\nlemma SylphTR_Cheat: \"not F\"\nend\n",
                encoding="utf-8",
            )
            with self.assertRaises(CandidatePreparationError) as caught:
                with prepare_candidate(CandidateSource(reserved, root)):
                    pass
            self.assertEqual(caught.exception.code, "reserved_name")

    def test_modular_candidate_include_closure_is_hashed(self) -> None:
        case = smoke_case()
        with tempfile.TemporaryDirectory() as temp:
            candidates = Path(temp)
            project = candidates / case.case_id
            modules = project / "modules"
            modules.mkdir(parents=True)
            (project / "main.spthy").write_text(
                'theory Smoke_Executable\nbegin\n#include "modules/rule.spthy"\nend\n',
                encoding="utf-8",
            )
            (modules / "rule.spthy").write_text(
                "rule Generate:\n"
                "  [ Fr(~secret), Fr(~public) ]\n"
                "  --[ Generated(~secret), Published(~public) ]->\n"
                "  [ Out(~public) ]\n",
                encoding="utf-8",
            )
            result = self.pipeline().run([case], candidates_dir=candidates)[0]
        self.assertEqual(result.overall_outcome, StageOutcome.PASSED.value)
        self.assertEqual(
            result.stages[0].details["included_files"],
            ["modules/rule.spthy"],
        )
        self.assertTrue(result.project_sha256)

    def test_reports_contain_four_layers_and_toolchain(self) -> None:
        results = self.pipeline().run(load_cases([CASES]))
        summary = summarize_run(results)
        with tempfile.TemporaryDirectory() as temp:
            write_run_reports(
                temp,
                results,
                summary,
                toolchain={
                    "tamarin_binary": str(self._adapter),
                    "tamarin_version_full": "fake",
                },
                timeout_seconds=5,
                extra_args=[],
                candidates_dir=None,
            )
            payload = json.loads(
                (Path(temp) / "summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(payload["summary"]["vra"], 1.0)
            self.assertEqual(payload["summary"]["sc"], 1.0)
            self.assertEqual(
                payload["metadata"]["pipeline_stages"],
                [
                    "syntax_wellformed",
                    "executability",
                    "property_verification",
                    "semantic_fidelity",
                ],
            )
            self.assertTrue((Path(temp) / "per_case.jsonl").is_file())
            self.assertTrue((Path(temp) / "results.csv").is_file())
            self.assertTrue((Path(temp) / "logs" / "smoke_executable.log").is_file())

    def test_semantic_layer_detects_plaintext_leak_for_base_contract(self) -> None:
        case = next(
            case
            for case in load_cases([CASES])
            if case.case_id == "shared_key_message"
        )
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / f"{case.case_id}.spthy"
            candidate.write_text(
                (case.root / "buggy_plaintext_leak.spthy").read_text(
                    encoding="utf-8"
                ),
                encoding="utf-8",
            )
            stage = SemanticFidelityStage().run(
                type(
                    "Context",
                    (),
                    {"case": case, "candidate": case.resolve_candidate(temp)},
                )()
            )
        self.assertEqual(stage.outcome, StageOutcome.FAILED.value)
        self.assertEqual(stage.observed_status, "contract_mismatch")
        mismatch = next(
            item
            for item in stage.details["obligations"]
            if item["id"] == "message_not_public"
        )
        self.assertFalse(mismatch["observed"])
        self.assertFalse(mismatch["matched"])

    def test_semantic_contract_matches_references_and_expected_variants(self) -> None:
        cases = expand_case_variants(load_cases([CASES]))
        results = [
            SemanticFidelityStage().run(
                type(
                    "Context",
                    (),
                    {"case": case, "candidate": case.resolve_candidate()},
                )()
            )
            for case in cases
        ]
        self.assertEqual(
            [
                cases[index].case_id
                for index, result in enumerate(results)
                if result.outcome != StageOutcome.PASSED.value
            ],
            [],
        )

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

    def test_proof_summary_parser_supports_both_quantifiers(self) -> None:
        status, steps, _ = classify_proof_output(
            "SylphTR_Reach",
            "exists-trace",
            0,
            "SylphTR_Reach (exists-trace): verified (3 steps)",
            "",
        )
        self.assertEqual(status, ProofStatus.VERIFIED)
        self.assertEqual(steps, 3)
        status, steps, _ = classify_proof_output(
            "SylphTR_Secret",
            "all-traces",
            0,
            "SylphTR_Secret (all-traces): falsified - found trace (7 steps)",
            "",
        )
        self.assertEqual(status, ProofStatus.FALSIFIED)
        self.assertEqual(steps, 7)

    def test_proof_summary_parser_fails_closed_on_process_and_output_errors(self) -> None:
        status, _, _ = classify_proof_output(
            "Goal",
            "all-traces",
            1,
            "Goal (all-traces): verified (3 steps)",
            "fatal error",
        )
        self.assertEqual(status, ProofStatus.TOOL_ERROR)

        status, _, _ = classify_proof_output(
            "Goal",
            "all-traces",
            0,
            "Goal (all-traces): verified (3 steps)\nwellformedness check failed",
            "",
        )
        self.assertEqual(status, ProofStatus.TOOL_ERROR)

        status, _, _ = classify_proof_output(
            "Goal",
            "all-traces",
            0,
            "Goal (all-traces): verified (3 steps)\nGoal (all-traces): verified (3 steps)",
            "",
        )
        self.assertEqual(status, ProofStatus.TOOL_ERROR)


if __name__ == "__main__":
    unittest.main()
