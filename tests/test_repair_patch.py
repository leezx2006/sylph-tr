from __future__ import annotations

import pytest

from sylph_tr.verification.repair_patch import (
    PATCH_SCHEMA,
    SPLICE_PATCH_SCHEMA,
    RepairPatchError,
    replay_exact_replacements,
    text_sha256,
)


def _patch(mutant: str, repair: str, *, occurrences: int = 1) -> dict:
    return {
        "schema_version": PATCH_SCHEMA,
        "mutant_model_sha256": text_sha256(mutant),
        "repair_model_sha256": text_sha256(repair),
        "operations": [
            {
                "operation": "replace_exact",
                "before": "In(peer_key)",
                "after": "!TrustedPeer(peer_key)",
                "expected_occurrences": occurrences,
            }
        ],
    }


def test_repair_is_replayed_from_mutant() -> None:
    mutant = "rule Complete: [ In(peer_key) ] --> []\n"
    repair = "rule Complete: [ !TrustedPeer(peer_key) ] --> []\n"
    replayed, evidence = replay_exact_replacements(mutant, _patch(mutant, repair))
    assert replayed == repair
    assert evidence["passed"] is True
    assert evidence["operation_count"] == 1


def test_repair_rejects_ambiguous_replacement() -> None:
    mutant = "In(peer_key)\nIn(peer_key)\n"
    repair = "!TrustedPeer(peer_key)\n!TrustedPeer(peer_key)\n"
    with pytest.raises(RepairPatchError, match="expected 1 occurrence"):
        replay_exact_replacements(mutant, _patch(mutant, repair))


def test_repair_rejects_wrong_mutant_preimage() -> None:
    mutant = "rule Complete: [ In(peer_key) ] --> []\n"
    repair = "rule Complete: [ !TrustedPeer(peer_key) ] --> []\n"
    patch = _patch(mutant, repair)
    with pytest.raises(RepairPatchError, match="preimage"):
        replay_exact_replacements(mutant + "// drift\n", patch)


def test_offset_bound_splices_replay_insert_delete_and_replace() -> None:
    mutant = "alpha\nbeta\ngamma\n"
    repair = "alpha\ntrusted-beta\ndelta\n"
    patch = {
        "schema_version": SPLICE_PATCH_SCHEMA,
        "mutant_model_sha256": text_sha256(mutant),
        "repair_model_sha256": text_sha256(repair),
        "operations": [
            {
                "operation": "splice_exact",
                "start": len("alpha\nbeta\n"),
                "end": len(mutant),
                "before": "gamma\n",
                "after": "delta\n",
            },
            {
                "operation": "splice_exact",
                "start": len("alpha\n"),
                "end": len("alpha\nbeta\n"),
                "before": "beta\n",
                "after": "trusted-beta\n",
            },
        ],
    }
    replayed, evidence = replay_exact_replacements(mutant, patch)
    assert replayed == repair
    assert evidence["patch_schema_version"] == SPLICE_PATCH_SCHEMA
    assert evidence["operation_count"] == 2
