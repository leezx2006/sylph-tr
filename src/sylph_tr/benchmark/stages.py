"""Concrete benchmark pipeline stages implemented so far."""

from __future__ import annotations

from dataclasses import asdict

from ..verification.checker import CheckConfig, CheckStatus, check_file
from ..verification.executability import (
    ExecutabilityConfig,
    ExecutabilityStatus,
    check_executability,
)
from .pipeline import StageContext, StageOutcome, StageResult


class SyntaxWellformedStage:
    name = "syntax_wellformed"

    def __init__(self, config: CheckConfig):
        self.config = config

    def run(self, context: StageContext) -> StageResult:
        result = check_file(context.model_path, self.config)
        if result.status == CheckStatus.PASSED.value:
            outcome = StageOutcome.PASSED
        elif result.status in {
            CheckStatus.TIMEOUT.value,
            CheckStatus.TOOL_ERROR.value,
        }:
            outcome = StageOutcome.UNKNOWN
        else:
            outcome = StageOutcome.FAILED
        details = asdict(result)
        for field in ("command", "diagnostic", "stdout", "stderr", "return_code"):
            details.pop(field, None)
        return StageResult(
            name=self.name,
            outcome=outcome.value,
            observed_status=result.status,
            expected_status=CheckStatus.PASSED.value,
            duration_seconds=result.duration_seconds,
            diagnostic=result.diagnostic,
            command=result.command,
            return_code=result.return_code,
            stdout=result.stdout,
            stderr=result.stderr,
            details=details,
        )


class ExecutabilityStage:
    name = "executability"

    def __init__(self, config: ExecutabilityConfig):
        self.config = config

    def run(self, context: StageContext) -> StageResult:
        expected = context.case.expected_executability
        result = check_executability(
            context.model_path,
            context.case.executability_lemma,
            self.config,
        )
        if result.status in {
            ExecutabilityStatus.VERIFIED.value,
            ExecutabilityStatus.FALSIFIED.value,
        }:
            outcome = (
                StageOutcome.PASSED
                if result.status == expected
                else StageOutcome.FAILED
            )
        elif result.status in {
            ExecutabilityStatus.TIMEOUT.value,
            ExecutabilityStatus.TOOL_ERROR.value,
            ExecutabilityStatus.UNKNOWN.value,
        }:
            outcome = StageOutcome.UNKNOWN
        else:
            outcome = StageOutcome.FAILED
        details = asdict(result)
        for field in ("command", "diagnostic", "stdout", "stderr", "return_code"):
            details.pop(field, None)
        return StageResult(
            name=self.name,
            outcome=outcome.value,
            observed_status=result.status,
            expected_status=expected,
            duration_seconds=result.duration_seconds,
            diagnostic=result.diagnostic,
            command=result.command,
            return_code=result.return_code,
            stdout=result.stdout,
            stderr=result.stderr,
            details=details,
        )
