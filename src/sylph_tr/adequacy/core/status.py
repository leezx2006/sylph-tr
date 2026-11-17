"""One fail-closed verdict algebra for all Paper-A production components."""

from __future__ import annotations

from enum import Enum
from typing import Any, Iterable


class CertificationVerdict(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"
    PROVENANCE_ERROR = "provenance_error"


# This precedence is only a deterministic reporting rule.  Semantically the
# three non-pass values are incomparable rejecting outcomes above PASS.
_REPORTING_PRECEDENCE = {
    CertificationVerdict.PASS: 0,
    CertificationVerdict.FAIL: 1,
    CertificationVerdict.UNKNOWN: 2,
    CertificationVerdict.PROVENANCE_ERROR: 3,
}


def normalize_verdict(value: Any) -> CertificationVerdict:
    if isinstance(value, CertificationVerdict):
        return value
    normalized = str(value or "unknown").strip().lower().replace("-", "_")
    if normalized == "missing" or normalized == "timeout" or normalized == "unsupported":
        return CertificationVerdict.UNKNOWN
    try:
        return CertificationVerdict(normalized)
    except ValueError:
        return CertificationVerdict.UNKNOWN


def combine_verdicts(values: Iterable[Any]) -> CertificationVerdict:
    """Join component outcomes while retaining fail-closed acceptance.

    The returned scalar is for reporting; callers must retain all component
    verdicts so an UNKNOWN never erases a simultaneous semantic FAIL.
    """

    normalized = [normalize_verdict(value) for value in values]
    if not normalized:
        return CertificationVerdict.UNKNOWN
    return max(normalized, key=_REPORTING_PRECEDENCE.__getitem__)


def verdict_accepts(value: Any) -> bool:
    return normalize_verdict(value) is CertificationVerdict.PASS


def all_required_pass(values: Iterable[Any]) -> bool:
    normalized = list(values)
    return bool(normalized) and all(verdict_accepts(value) for value in normalized)


__all__ = [
    "CertificationVerdict",
    "all_required_pass",
    "combine_verdicts",
    "normalize_verdict",
    "verdict_accepts",
]
