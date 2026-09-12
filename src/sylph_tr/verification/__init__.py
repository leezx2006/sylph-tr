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
from .proofs import (
    ProofConfig,
    ProofResult,
    ProofStatus,
    extract_attack_trace,
    run_proof,
)
from .resumable_proofs import (
    CACHE_SCHEMA_VERSION,
    LEMMA_SCHEMA_VERSION,
    QUEUE_SCHEMA_VERSION,
    ResumableProofConfig,
    ResumableProofQueue,
    proof_endpoint_from_queue,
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
    "ProofConfig",
    "ProofResult",
    "ProofStatus",
    "extract_attack_trace",
    "run_proof",
    "collect_toolchain_fingerprint",
    "CACHE_SCHEMA_VERSION",
    "LEMMA_SCHEMA_VERSION",
    "QUEUE_SCHEMA_VERSION",
    "ResumableProofConfig",
    "ResumableProofQueue",
    "proof_endpoint_from_queue",
]
