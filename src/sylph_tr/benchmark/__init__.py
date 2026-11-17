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
    VariantDefinition,
    expand_case_variants,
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
    "VariantDefinition",
    "expand_case_variants",
    "StageOutcome",
    "StageResult",
    "load_cases",
]
