"""Core package for the self-contained Tamarin benchmark tester."""

from .checker import (
    CheckConfig,
    CheckResult,
    CheckStatus,
    Summary,
    check_file,
    discover_spthy_files,
    evaluate,
    summarize,
)

__all__ = [
    "CheckConfig",
    "CheckResult",
    "CheckStatus",
    "Summary",
    "check_file",
    "discover_spthy_files",
    "evaluate",
    "summarize",
]
