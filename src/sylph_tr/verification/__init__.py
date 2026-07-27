"""Tamarin verification primitives shared by Sylph-TR and its benchmark."""

from .checker import (
    CheckConfig,
    CheckResult,
    CheckStatus,
    Summary,
    check_file,
    discover_spthy_files,
    evaluate,
    get_tamarin_version,
    resolve_tamarin_binary,
    summarize,
    write_reports,
)
from .executability import (
    ExecutabilityConfig,
    ExecutabilityResult,
    ExecutabilityStatus,
    check_executability,
)

__all__ = [
    "CheckConfig",
    "CheckResult",
    "CheckStatus",
    "Summary",
    "check_file",
    "discover_spthy_files",
    "evaluate",
    "get_tamarin_version",
    "resolve_tamarin_binary",
    "summarize",
    "write_reports",
    "ExecutabilityConfig",
    "ExecutabilityResult",
    "ExecutabilityStatus",
    "check_executability",
]
