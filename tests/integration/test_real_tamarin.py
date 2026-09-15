from __future__ import annotations

import os
import shutil
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.pipeline import BenchmarkPipeline, StageOutcome
from sylph_tr.benchmark.schema import expand_case_variants, load_cases
from sylph_tr.benchmark.semantic import SemanticFidelityStage
from sylph_tr.benchmark.stages import (
    ExecutabilityStage,
    PropertyVerificationStage,
    SyntaxWellformedStage,
)
from sylph_tr.verification.checker import CheckConfig
from sylph_tr.verification.proofs import ProofConfig


def _real_tamarin() -> str | None:
    configured = os.environ.get("TAMARIN_PROVER")
    if configured and Path(configured).expanduser().is_file():
        return str(Path(configured).expanduser().resolve())
    return shutil.which("tamarin-prover")


@unittest.skipUnless(_real_tamarin(), "real tamarin-prover is not configured")
class RealTamarinIntegrationTests(unittest.TestCase):
    def test_reference_and_variant_cases_match_all_four_layers(self) -> None:
        tamarin = _real_tamarin()
        assert tamarin is not None
        proof = ProofConfig(tamarin=tamarin, timeout_seconds=120)
        pipeline = BenchmarkPipeline(
            [
                SyntaxWellformedStage(
                    CheckConfig(tamarin=tamarin, timeout_seconds=120)
                ),
                ExecutabilityStage(proof),
                PropertyVerificationStage(proof),
                SemanticFidelityStage(),
            ]
        )
        cases = load_cases([ROOT / "benchmarks" / "sylph_tr_legacy" / "cases"])
        results = pipeline.run(expand_case_variants(cases), jobs=1)
        failures = [
            f"{result.case_id}: {result.overall_outcome}"
            for result in results
            if result.overall_outcome != StageOutcome.PASSED.value
        ]
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
