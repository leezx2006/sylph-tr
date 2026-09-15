"""Deterministic, auditable replay of local repairs for certified models.

The repair description is deliberately small: every operation replaces one
exact source fragment and states how many occurrences must be present.  This
is not a semantic proof.  It is construction evidence that a repair artifact
was obtained from the mutant by the declared local edits instead of by copying
an oracle reference model.
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping, Sequence


PATCH_SCHEMA = "sylph-tr.deterministic-repair-patch/1.0"
SPLICE_PATCH_SCHEMA = "sylph-tr.deterministic-repair-patch/2.0"


class RepairPatchError(ValueError):
    """Raised when a patch is ambiguous, stale, or cannot be replayed."""


def text_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def replay_exact_replacements(
    mutant_source: str, patch: Mapping[str, Any]
) -> tuple[str, dict[str, Any]]:
    """Replay a fail-closed sequence of exact source replacements.

    Operations are applied in declaration order.  The preimage hash prevents
    applying a valid-looking patch to a different mutant, while per-operation
    occurrence counts prevent broad or ambiguous substitutions.
    """

    schema = patch.get("schema_version")
    if schema not in {PATCH_SCHEMA, SPLICE_PATCH_SCHEMA}:
        raise RepairPatchError("unsupported repair patch schema")
    expected_preimage = patch.get("mutant_model_sha256")
    actual_preimage = text_sha256(mutant_source)
    if expected_preimage != actual_preimage:
        raise RepairPatchError("mutant model hash does not match patch preimage")

    operations = patch.get("operations")
    if not isinstance(operations, Sequence) or isinstance(operations, (str, bytes)):
        raise RepairPatchError("patch operations must be a non-empty list")
    if not operations:
        raise RepairPatchError("repair patch must contain at least one operation")

    if schema == SPLICE_PATCH_SCHEMA:
        current = mutant_source
        evidence: list[dict[str, Any]] = []
        last_start = len(mutant_source) + 1
        for index, raw in enumerate(operations):
            if not isinstance(raw, Mapping) or raw.get("operation") != "splice_exact":
                raise RepairPatchError(f"operation {index} is not splice_exact")
            start, end = raw.get("start"), raw.get("end")
            before, after = raw.get("before"), raw.get("after")
            if not isinstance(start, int) or not isinstance(end, int) or not (0 <= start <= end <= len(mutant_source)):
                raise RepairPatchError(f"operation {index} has invalid source offsets")
            if not isinstance(before, str) or not isinstance(after, str):
                raise RepairPatchError(f"operation {index} has invalid exact fragments")
            if start >= last_start:
                raise RepairPatchError("splice operations must be ordered by descending source offset")
            if mutant_source[start:end] != before:
                raise RepairPatchError(f"operation {index} exact preimage does not match source offsets")
            before_sha = text_sha256(current)
            current = current[:start] + after + current[end:]
            evidence.append({
                "index": index,
                "start": start,
                "end": end,
                "source_before_sha256": before_sha,
                "source_after_sha256": text_sha256(current),
                "before_fragment_sha256": text_sha256(before),
                "after_fragment_sha256": text_sha256(after),
            })
            last_start = start
        expected_postimage = patch.get("repair_model_sha256")
        actual_postimage = text_sha256(current)
        if expected_postimage != actual_postimage:
            raise RepairPatchError("replayed repair hash does not match patch postimage")
        return current, {
            "schema_version": "sylph-tr.repair-replay-evidence/2.0",
            "patch_schema_version": SPLICE_PATCH_SCHEMA,
            "mutant_model_sha256": actual_preimage,
            "repair_model_sha256": actual_postimage,
            "operation_count": len(evidence),
            "operations": evidence,
            "passed": True,
            "claim_boundary": (
                "This proves deterministic construction from the exact mutant by bounded source splices. "
                "Security and semantic preservation remain separate proof obligations."
            ),
        }

    current = mutant_source
    evidence: list[dict[str, Any]] = []
    for index, raw in enumerate(operations):
        if not isinstance(raw, Mapping) or raw.get("operation") != "replace_exact":
            raise RepairPatchError(f"operation {index} is not replace_exact")
        before = raw.get("before")
        after = raw.get("after")
        expected = raw.get("expected_occurrences")
        if not isinstance(before, str) or not before:
            raise RepairPatchError(f"operation {index} has no exact preimage")
        if not isinstance(after, str):
            raise RepairPatchError(f"operation {index} has no replacement text")
        if not isinstance(expected, int) or expected < 1:
            raise RepairPatchError(f"operation {index} has invalid occurrence count")
        actual = current.count(before)
        if actual != expected:
            raise RepairPatchError(
                f"operation {index} expected {expected} occurrence(s), found {actual}"
            )
        before_sha = text_sha256(current)
        current = current.replace(before, after)
        evidence.append(
            {
                "index": index,
                "expected_occurrences": expected,
                "actual_occurrences": actual,
                "source_before_sha256": before_sha,
                "source_after_sha256": text_sha256(current),
                "before_fragment_sha256": text_sha256(before),
                "after_fragment_sha256": text_sha256(after),
            }
        )

    expected_postimage = patch.get("repair_model_sha256")
    actual_postimage = text_sha256(current)
    if expected_postimage != actual_postimage:
        raise RepairPatchError("replayed repair hash does not match patch postimage")
    return current, {
        "schema_version": "sylph-tr.repair-replay-evidence/1.0",
        "patch_schema_version": PATCH_SCHEMA,
        "mutant_model_sha256": actual_preimage,
        "repair_model_sha256": actual_postimage,
        "operation_count": len(evidence),
        "operations": evidence,
        "passed": True,
        "claim_boundary": (
            "This proves deterministic construction of the repair from the mutant "
            "by the declared exact edits. Security and semantic preservation remain "
            "separate proof obligations."
        ),
    }
