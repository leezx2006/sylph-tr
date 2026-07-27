"""Benchmark case loading and staged evaluation for Sylph-TR."""

from .pipeline import (
    BenchmarkCaseResult,
    BenchmarkPipeline,
    BenchmarkRunSummary,
    StageOutcome,
    StageResult,
)
from .schema import (
    ActionFact,
    BenchmarkCase,
    CaseValidationError,
    ProofObligation,
    load_cases,
)

__all__ = [
    "BenchmarkCase",
    "BenchmarkCaseResult",
    "BenchmarkPipeline",
    "BenchmarkRunSummary",
    "CaseValidationError",
    "ActionFact",
    "ProofObligation",
    "StageOutcome",
    "StageResult",
    "load_cases",
]
