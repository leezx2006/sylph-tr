"""Benchmark case loading and staged evaluation for Sylph-TR."""

from .pipeline import (
    BenchmarkCaseResult,
    BenchmarkPipeline,
    BenchmarkRunSummary,
    StageOutcome,
    StageResult,
)
from .schema import BenchmarkCase, CaseValidationError, load_cases

__all__ = [
    "BenchmarkCase",
    "BenchmarkCaseResult",
    "BenchmarkPipeline",
    "BenchmarkRunSummary",
    "CaseValidationError",
    "StageOutcome",
    "StageResult",
    "load_cases",
]
