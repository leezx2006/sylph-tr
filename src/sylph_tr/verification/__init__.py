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
from .environment import collect_toolchain_fingerprint
from .frontend_attestation import run_tamarin_frontend_checks
from .proofs import ProofConfig, ProofResult, ProofStatus, run_proof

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
    "ProofConfig",
    "ProofResult",
    "ProofStatus",
    "run_proof",
    "collect_toolchain_fingerprint",
    "run_tamarin_frontend_checks",
]
