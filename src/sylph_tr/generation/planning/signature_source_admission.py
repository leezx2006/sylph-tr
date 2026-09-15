"""Conservative preflight for the legacy signature-only design adapter.

This is NOT a natural-language parser or a completeness/fidelity certificate.
Recognized unsupported signals require document review, including when they
occur in a negated or ambiguous sentence. An absence of signals grants no
semantic-fidelity authority. Replace rejection with document-aware elaboration
only when the corresponding obligations are implemented and checked.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any


TASK_MODES = ("model_existing", "synthesize_new")
_SIGNALS = (
    ("encryption", re.compile(r"\b(?:encrypt\w*|decrypt\w*|ciphertext\w*|aenc|adec|senc|sdec)\b|加密|解密|密文", re.I)),
    ("confidentiality", re.compile(r"\b(?:confidential\w*|secrecy|forward\s+secrecy)\b|保密|机密|前向安全", re.I)),
    ("compromise", re.compile(r"\b(?:compromis\w*|corrupt\w*|key\s+reveal\w*)\b|密钥泄露|密钥泄漏|密钥妥协", re.I)),
    ("certificate_validation", re.compile(r"\b(?:certificate\s+(?:chain|path)|revocation|ocsp|x\.?509)\b|证书链|证书路径|吊销", re.I)),
)


def validate_task_mode(value: Any) -> str:
    if not isinstance(value, str) or value not in TASK_MODES:
        raise ValueError("task_mode must be model_existing or synthesize_new")
    return value


def signature_source_admission(source: str, *, task_mode: str, signature_only: bool) -> dict[str, Any]:
    """Retain precise source spans for known gaps without granting proof authority."""
    mode = validate_task_mode(task_mode)
    signals = []
    if signature_only:
        for capability, pattern in _SIGNALS:
            signals.extend({"capability": capability, "start": match.start(), "end": match.end(),
                            "quote": match.group()} for match in pattern.finditer(source))
    signals.sort(key=lambda row: (row["start"], row["end"], row["capability"]))
    diagnostic = None
    if mode == "model_existing":
        diagnostic = {"code": "document_contract.required", "path": "task_mode",
            "message": "Existing protocols require a reviewed document contract and obligation-preserving elaborator; legacy design search cannot model them faithfully."}
    elif signals:
        diagnostic = {"code": "signature_source.unrepresented_requirement", "path": "natural_language",
            "message": "The signature-only Goal cannot represent these source signals. Review the complete document contract; do not delete or reinterpret them to pass the gate."}
    return {
        "schema_version": "sylph-tr.signature-source-admission/1.0",
        "task_mode": mode,
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "scope": "signature_only_legacy_adapter" if signature_only else "semantic_action_adapter",
        "allowed_to_search": diagnostic is None,
        "signals": signals,
        "diagnostic": diagnostic,
        "review_required": True,
        "semantic_fidelity_passed": False,
        "authority": "conservative_preflight_only_not_natural_language_refinement",
    }
