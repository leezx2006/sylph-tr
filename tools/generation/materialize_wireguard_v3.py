"""Materialize a two-mutation WireGuard family from the pinned upstream model.

The source model is reused under MPL-2.0.  Both repairs are constructed by
replaying an inverse local patch against the corresponding mutant; the correct
model is never used as the repair construction input.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.verification.repair_patch import (  # noqa: E402
    PATCH_SCHEMA,
    replay_exact_replacements,
    text_sha256,
)


FAMILY_ID = "wireguard-noise-ik"
SOURCE_REPOSITORY = ROOT / "knowledge_base" / "protocol_census" / "sources" / "soundverification-wireguard"
SOURCE_MODEL = SOURCE_REPOSITORY / "wireguard" / "model" / "wireguard.spthy"
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / FAMILY_ID


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _write_model(path: Path, source: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8", newline="\n")


def _single_replace(source: str, before: str, after: str) -> str:
    count = source.count(before)
    if count != 1:
        raise ValueError(f"expected one mutation site, found {count}")
    return source.replace(before, after)


def _semantic_contract(variant: str, mutation_id: str | None = None) -> dict[str, Any]:
    return {
        "schema_version": "sylph-tr.protocol-semantic-contract/1.0",
        "family_id": FAMILY_ID,
        "variant": variant,
        "mutation_id": mutation_id,
        "roles": ["initiator", "responder"],
        "state_lifecycle": ["setup", "handshake", "transport-loop"],
        "cryptographic_abstraction": [
            "symbolic Diffie-Hellman",
            "authenticated encryption",
            "hash and KDF chains",
            "static and ephemeral key mixing",
        ],
        "claim_boundary": (
            "Imported canonical Tamarin model semantics only; this contract does not "
            "prove equivalence to the WireGuard implementation."
        ),
    }


def _materialize_variant(path: Path, source: str, variant: str, mutation_id: str | None) -> None:
    _write_model(path / "model.spthy", source)
    _write_json(path / "protocol-ir.json", _semantic_contract(variant, mutation_id))


def _make_inverse_patch(
    mutant: str,
    repair: str,
    *,
    mutation_id: str,
    before: str,
    after: str,
    typed_path: list[Any],
) -> dict[str, Any]:
    return {
        "schema_version": PATCH_SCHEMA,
        "patch_id": f"repair-{mutation_id}",
        "repairs_mutation_id": mutation_id,
        "construction_source": "mutant/model.spthy",
        "reference_correct_model_used_as_input": False,
        "mutant_model_sha256": text_sha256(mutant),
        "repair_model_sha256": text_sha256(repair),
        "typed_path": typed_path,
        "operations": [
            {
                "operation": "replace_exact",
                "before": before,
                "after": after,
                "expected_occurrences": 1,
            }
        ],
    }


def main() -> None:
    correct = SOURCE_MODEL.read_text(encoding="utf-8").replace("\r\n", "\n")
    if not correct.endswith("\n"):
        correct += "\n"

    peer_key_before = "    !LtpK(a, pkI),                            // long-term public key of a"
    peer_key_after = "    In(<a, pkI>),                              // MUTATION: attacker-selected initiator key"
    peer_mutant = _single_replace(correct, peer_key_before, peer_key_after)
    peer_patch = _make_inverse_patch(
        peer_mutant,
        correct,
        mutation_id="responder-accepts-untrusted-initiator-key",
        before=peer_key_after,
        after=peer_key_before,
        typed_path=["rules", "Handshake_St_Resp_1", "premises", "initiator_public_key"],
    )
    peer_repair, peer_replay = replay_exact_replacements(peer_mutant, peer_patch)

    leak_before = "    St_Init_2(~sidI, a, b, prologue, info, sidR, kIR, kRI)\n  ]"
    leak_after = (
        "    St_Init_2(~sidI, a, b, prologue, info, sidR, kIR, kRI),\n"
        "    Out(<kIR, kRI>)                    // MUTATION: transport keys exposed\n"
        "  ]"
    )
    leak_mutant = _single_replace(correct, leak_before, leak_after)
    leak_patch = _make_inverse_patch(
        leak_mutant,
        correct,
        mutation_id="initiator-session-key-exposure",
        before=leak_after,
        after=leak_before,
        typed_path=["rules", "Handshake_St_Init_2", "conclusions", "session_keys"],
    )
    leak_repair, leak_replay = replay_exact_replacements(leak_mutant, leak_patch)

    _materialize_variant(FAMILY / "correct", correct, "correct", None)
    _materialize_variant(
        FAMILY / "mutant",
        peer_mutant,
        "mutant",
        "responder-accepts-untrusted-initiator-key",
    )
    _materialize_variant(
        FAMILY / "repair",
        peer_repair,
        "repair",
        "responder-accepts-untrusted-initiator-key",
    )
    _write_json(
        FAMILY / "mutant" / "mutation.json",
        {
            "schema_version": "sylph-tr.typed-mutation/3.0",
            "mutation_id": "responder-accepts-untrusted-initiator-key",
            "classification": "injected_benchmark_fault",
            "fault_class": "peer_key_identity_binding_missing",
            "single_semantic_fault": True,
            "typed_path": peer_patch["typed_path"],
            "target_lemmas": ["auth_resp", "auth_init", "forward_secrecy"],
            "expected_properties": {
                "first_message_exec": "verified",
                "auth_resp": "falsified",
                "auth_init": "falsified",
                "forward_secrecy": "falsified",
            },
        },
    )
    _write_json(FAMILY / "repair" / "patch.json", peer_patch)
    _write_json(FAMILY / "repair" / "repair-replay-evidence.json", peer_replay)

    second_mutant = FAMILY / "mutants" / "initiator-session-key-exposure"
    second_repair = FAMILY / "repairs" / "initiator-session-key-exposure"
    _materialize_variant(
        second_mutant,
        leak_mutant,
        "mutant",
        "initiator-session-key-exposure",
    )
    _materialize_variant(
        second_repair,
        leak_repair,
        "repair",
        "initiator-session-key-exposure",
    )
    _write_json(
        second_mutant / "mutation.json",
        {
            "schema_version": "sylph-tr.typed-mutation/3.0",
            "mutation_id": "initiator-session-key-exposure",
            "classification": "injected_benchmark_fault",
            "fault_class": "session_key_exposure",
            "single_semantic_fault": True,
            "typed_path": leak_patch["typed_path"],
            "target_lemmas": ["auth_resp", "forward_secrecy"],
            "expected_properties": {
                "first_message_exec": "verified",
                "auth_resp": "falsified",
                "auth_init": "verified",
                "forward_secrecy": "falsified",
            },
        },
    )
    _write_json(second_repair / "patch.json", leak_patch)
    _write_json(second_repair / "repair-replay-evidence.json", leak_replay)

    _write_json(
        FAMILY / "mutation-suite.json",
        {
            "schema_version": "sylph-tr.mutation-suite/1.0",
            "family_id": FAMILY_ID,
            "minimum_distinct_fault_classes": 2,
            "mutations": [
                {
                    "mutation_id": "responder-accepts-untrusted-initiator-key",
                    "mutant_path": "mutant",
                    "repair_path": "repair",
                    "fault_class": "peer_key_identity_binding_missing",
                },
                {
                    "mutation_id": "initiator-session-key-exposure",
                    "mutant_path": "mutants/initiator-session-key-exposure",
                    "repair_path": "repairs/initiator-session-key-exposure",
                    "fault_class": "session_key_exposure",
                },
            ],
        },
    )

    _write_json(
        FAMILY / "requirement-ast.json",
        {
            "schema_version": "sylph-tr.requirement-ast/3.0",
            "family_id": FAMILY_ID,
            "requirements": [
                {
                    "requirement_id": "wg-flow",
                    "kind": "message_flow",
                    "statement": "The initiator handshake, responder handshake, and first transport message are executable.",
                    "sources": ["wireguard-formal-sections-2-4"],
                },
                {
                    "requirement_id": "wg-mutual-auth",
                    "kind": "authentication",
                    "statement": "Each honest completion agrees with a matching peer run on identities and transport keys, subject to declared corruption exceptions.",
                    "sources": ["wireguard-formal-section-3.1"],
                },
                {
                    "requirement_id": "wg-forward-secrecy",
                    "kind": "secrecy",
                    "statement": "Established transport keys remain secret unless an endpoint was compromised before completion.",
                    "sources": ["wireguard-formal-section-3.3"],
                },
            ],
            "review_status": "author_mapping_complete_pending_independent_expert_review",
        },
    )
    _write_json(
        FAMILY / "threat-model.json",
        {
            "schema_version": "sylph-tr.threat-model/3.0",
            "family_id": FAMILY_ID,
            "adversary": "Dolev-Yao active network attacker",
            "compromise_events": ["Corrupted(endpoint) reveals the endpoint static private key"],
            "excluded": [
                "computational attacks on primitives",
                "implementation side channels",
                "kernel and memory-safety failures",
                "denial of service",
            ],
            "claim_boundary": "The model is the pinned symbolic WireGuard Tamarin model, not the implementation.",
        },
    )
    _write_json(
        FAMILY / "property-ast.json",
        {
            "schema_version": "sylph-tr.property-ast/3.0",
            "family_id": FAMILY_ID,
            "properties": [
                {
                    "property_id": "wireguard-executability",
                    "kind": "exists_trace",
                    "tamarin_lemma": "first_message_exec",
                    "expected_correct": "verified",
                    "expected_mutant": "verified",
                    "expected_repair": "verified",
                },
                {
                    "property_id": "wireguard-responder-authentication",
                    "kind": "authentication",
                    "tamarin_lemma": "auth_resp",
                    "target": True,
                    "expected_correct": "verified",
                    "expected_mutant": "falsified",
                    "expected_repair": "verified",
                },
                {
                    "property_id": "wireguard-initiator-authentication",
                    "kind": "authentication",
                    "tamarin_lemma": "auth_init",
                    "expected_correct": "verified",
                    "expected_mutant": "falsified",
                    "expected_repair": "verified",
                },
                {
                    "property_id": "wireguard-forward-secrecy",
                    "kind": "secrecy",
                    "tamarin_lemma": "forward_secrecy",
                    "expected_correct": "verified",
                    "expected_mutant": "falsified",
                    "expected_repair": "verified",
                },
            ],
            "compiler_mode": "link_to_existing_upstream_lemmas_no_formula_synthesis",
        },
    )
    _write_json(
        FAMILY / "literature-mapping.json",
        {
            "family_id": FAMILY_ID,
            "normative_sources": [
                {
                    "source_id": "wireguard-technical-paper",
                    "title": "WireGuard: Next Generation Kernel Network Tunnel",
                    "url": "https://www.wireguard.com/papers/wireguard.pdf",
                    "exact_section": "Protocol and Cryptokey Routing sections",
                    "evidence_status": "primary_source_identified_and_locally_mapped",
                }
            ],
            "formal_analysis_sources": [
                {
                    "source_id": "wireguard-formal",
                    "title": "Formal Verification of the WireGuard Protocol",
                    "authors": ["Kevin Milner", "Jason A. Donenfeld"],
                    "url": "https://www.wireguard.com/papers/wireguard-formal-verification.pdf",
                    "exact_section": "Sections 2, 3, and 4",
                    "evidence_status": "primary_formal_analysis_and_pinned_model_identified",
                }
            ],
            "artifact_sources": [
                {
                    "source_id": "wireguard-tamarin",
                    "revision": "016ba5b54e615a06f698700498374388112ab3ff",
                    "path": "wireguard/model/wireguard.spthy",
                    "license": "MPL-2.0",
                    "sha256": hashlib.sha256(SOURCE_MODEL.read_bytes()).hexdigest(),
                }
            ],
            "claim_mapping": [
                {"requirement_id": "wg-flow", "tamarin_lemma": "first_message_exec", "status": "mapped_pending_independent_review"},
                {"requirement_id": "wg-mutual-auth", "tamarin_lemma": "auth_resp", "status": "mapped_pending_independent_review"},
                {"requirement_id": "wg-mutual-auth", "tamarin_lemma": "auth_init", "status": "mapped_pending_independent_review"},
                {"requirement_id": "wg-forward-secrecy", "tamarin_lemma": "forward_secrecy", "status": "mapped_pending_independent_review"},
            ],
            "modeling_abstractions": [
                "symbolic perfect cryptography",
                "abstract AEAD, hash, KDF, and Diffie-Hellman equations",
                "abstract transport payload and counters",
            ],
            "unsupported_claims": [
                "implementation correctness",
                "computational security",
                "full equivalence to every deployed WireGuard version",
            ],
            "independent_expert_review": False,
        },
    )

    shutil.copyfile(SOURCE_REPOSITORY / "LICENSE", FAMILY / "UPSTREAM_LICENSE.txt")
    _write_json(
        FAMILY / "PROVENANCE.json",
        {
            "family_id": FAMILY_ID,
            "source_repository": "https://git.zx2c4.com/wireguard-tamarin/",
            "revision": "016ba5b54e615a06f698700498374388112ab3ff",
            "source_model": "wireguard/model/wireguard.spthy",
            "source_model_sha256": hashlib.sha256(SOURCE_MODEL.read_bytes()).hexdigest(),
            "license": "MPL-2.0",
            "local_changes": [
                "primary benchmark mutant: replace trusted initiator public-key lookup with attacker input",
                "secondary benchmark mutant: expose established transport keys",
                "repairs replay exact inverse edits from each mutant",
            ],
        },
    )
    print(
        json.dumps(
            {
                "family_id": FAMILY_ID,
                "correct_sha256": text_sha256(correct),
                "mutation_count": 2,
                "repair_replay_passed": peer_replay["passed"] and leak_replay["passed"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
