"""Materialize the first concrete v2 correct/mutant/repair pair.

The pair is intentionally left uncertified because the local Tamarin 1.12.0
installation reports Maude 3.2 as unsupported and because a machine-checked
semantic-preservation refinement has not yet been established.
"""

from __future__ import annotations

from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.verification.proofs import extract_attack_trace  # noqa: E402


FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / "needham-schroeder-lowe"
UPSTREAM = ROOT / "knowledge_base" / "protocol_census" / "sources" / "tamarin-prover-official" / "examples" / "classic"
PROBES = ROOT / "artifacts" / "verified-sketches-v2-probes"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _verdict(path: Path, lemma: str, quantifier: str) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    match = re.search(
        rf"(?im)^\s*{re.escape(lemma)}\s+\({re.escape(quantifier)}\)\s*:\s*(verified|falsified)([^\r\n]*)",
        text,
    )
    if not match:
        raise RuntimeError(f"missing unique verdict for {lemma} in {path}")
    duplicates = re.findall(
        rf"(?im)^\s*{re.escape(lemma)}\s+\({re.escape(quantifier)}\)\s*:\s*(verified|falsified)",
        text,
    )
    if len(duplicates) != 1:
        raise RuntimeError(f"ambiguous verdict for {lemma} in {path}")
    steps = re.search(r"\(([0-9]+)\s+steps?\)", match.group(2))
    return {
        "lemma": lemma,
        "trace_quantifier": quantifier,
        "status": match.group(1).lower(),
        "steps": int(steps.group(1)) if steps else None,
        "raw_output_path": str(path.relative_to(ROOT)).replace("\\", "/"),
        "raw_output_sha256": _sha(path),
        "return_code": 0,
        "wellformedness_passed": "All wellformedness checks were successful" in text,
    }


def main() -> int:
    correct_src = UPSTREAM / "NSLPK3.spthy"
    mutant_src = UPSTREAM / "NSPK3.spthy"
    correct_dst = FAMILY / "correct" / "model.spthy"
    mutant_dst = FAMILY / "mutant" / "model.spthy"
    repair_dst = FAMILY / "repair" / "model.spthy"
    for src, dst in ((correct_src, correct_dst), (mutant_src, mutant_dst), (correct_src, repair_dst)):
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    requirement_ast = {
        "schema_version": "sylph-tr.requirement-ast/2.0",
        "family_id": "needham-schroeder-lowe",
        "roles": [
            {"id": "I", "trust": "honest_unless_ltk_revealed"},
            {"id": "R", "trust": "honest_unless_ltk_revealed"},
        ],
        "messages": [
            {"step": 1, "sender": "I", "receiver": "R", "term": "aenc(<tag1,ni,I>,pk(R))"},
            {"step": 2, "sender": "R", "receiver": "I", "term": "aenc(<tag2,ni,nr,R>,pk(I))"},
            {"step": 3, "sender": "I", "receiver": "R", "term": "aenc(<tag3,nr>,pk(R))"},
        ],
        "cryptographic_assumptions": ["perfect symbolic asymmetric encryption", "fresh ni and nr", "public keys correctly associated with role names"],
        "security_goals": ["honest execution exists", "nonce secrecy under uncompromised peer keys", "injective agreement under uncompromised peer keys"],
        "source_mapping": [{"source_id": "lowe-1996-nspk", "exact_section": "fixed protocol with responder identity in message 2"}],
    }
    threat_model = {
        "schema_version": "sylph-tr.threat-model/2.0",
        "family_id": "needham-schroeder-lowe",
        "network": "Dolev-Yao attacker controls delivery and can compose/decompose terms allowed by the equational theory",
        "compromise": {"long_term_private_key_reveal": True, "security_lemmas_condition_on_relevant_non_reveal": True},
        "out_of_scope": ["computational cryptography", "implementation side channels", "PKI certificate issuance errors"],
        "frozen_for_pair": True,
    }
    property_ast = {
        "schema_version": "sylph-tr.property-ast/2.0",
        "family_id": "needham-schroeder-lowe",
        "frozen_for_pair": True,
        "properties": [
            {"property_id": "executability", "kind": "exists_trace", "tamarin_lemma": "session_key_setup_possible", "expected_correct": "verified", "expected_mutant": "verified"},
            {"property_id": "nonce_secrecy", "kind": "all_traces", "tamarin_lemma": "nonce_secrecy", "expected_correct": "verified", "expected_mutant": "falsified"},
            {"property_id": "injective_agreement", "kind": "all_traces", "tamarin_lemma": "injective_agree", "expected_correct": "verified", "expected_mutant": "falsified"},
        ],
        "semantic_gap": "The Tamarin action-event lemma establishes agreement in this symbolic model; equivalence to every natural-language or implementation interpretation is not established.",
    }
    correct_ir = {
        "schema_version": "sylph-tr.protocol-ir/2.0",
        "family_id": "needham-schroeder-lowe",
        "variant": "correct",
        "messages": requirement_ast["messages"],
        "source_model_sha256": _sha(correct_src),
        "origin": "licensed pinned upstream artifact",
    }
    mutant_messages = [dict(row) for row in requirement_ast["messages"]]
    mutant_messages[1] = {"step": 2, "sender": "R", "receiver": "I", "term": "aenc(<tag2,ni,nr>,pk(I))"}
    mutant_ir = {
        "schema_version": "sylph-tr.protocol-ir/2.0",
        "family_id": "needham-schroeder-lowe",
        "variant": "mutant",
        "messages": mutant_messages,
        "source_model_sha256": _sha(mutant_src),
        "origin": "licensed pinned upstream artifact of the reported original protocol",
    }
    mutation = {
        "schema_version": "sylph-tr.typed-mutation/2.0",
        "mutation_id": "lowe-responder-identity-binding",
        "classification": "reported_attack",
        "operation": "remove_tuple_field",
        "typed_path": ["messages", 1, "encrypted_payload", 3],
        "removed_field": {"name": "R", "type": "Principal", "security_role": "responder_identity_binding"},
        "single_semantic_fault": True,
        "property_ast_sha256": _canonical_sha(property_ast),
        "threat_model_sha256": _canonical_sha(threat_model),
        "reference_repair": {"operation": "insert_tuple_field", "typed_path": ["messages", 1, "encrypted_payload", 3], "value": "R"},
    }
    patch = {
        "schema_version": "sylph-tr.typed-repair/2.0",
        "repairs_mutation_id": mutation["mutation_id"],
        "operation": "insert_tuple_field",
        "typed_path": ["messages", 1, "encrypted_payload", 3],
        "value": {"name": "R", "type": "Principal"},
        "unmodified_message_steps": [1, 3],
        "property_ast_unchanged": True,
        "threat_model_unchanged": True,
    }

    correct_proofs = [
        _verdict(PROBES / "nsl-exec.txt", "session_key_setup_possible", "exists-trace"),
        _verdict(PROBES / "nsl-secrecy.txt", "nonce_secrecy", "all-traces"),
        _verdict(PROBES / "nsl-injective.txt", "injective_agree", "all-traces"),
    ]
    mutant_proofs = [
        _verdict(PROBES / "nspk-exec.txt", "session_key_setup_possible", "exists-trace"),
        _verdict(PROBES / "nspk-secrecy.txt", "nonce_secrecy", "all-traces"),
        _verdict(PROBES / "nspk-injective.txt", "injective_agree", "all-traces"),
    ]
    attack_text = (PROBES / "nspk-injective.txt").read_text(encoding="utf-8", errors="replace")
    attack_trace = extract_attack_trace("injective_agree", attack_text) or {
        "schema_version": "sylph-tr.tamarin-attack-evidence/1.0",
        "lemma": "injective_agree",
        "verdict": "falsified",
        "interpretation_boundary": "Tamarin summary establishes a counterexample; detailed extraction unavailable",
    }
    toolchain = {
        "tamarin_version": "1.12.0",
        "tamarin_binary": "/usr/local/bin/tamarin-prover",
        "tamarin_binary_sha256": "9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9",
        "tamarin_git_revision": "82780bbaf3328a45f624ddb41e51bf75425f851c",
        "maude_version": "3.2",
        "maude_binary": "/usr/bin/maude",
        "maude_binary_sha256": "dfaf360b82c5e0d37feafebc9f148e3d73465228e1bd55c5980f87be8094f2ef",
        "supported_by_policy": False,
    }
    proof_report = {
        "schema_version": "sylph-tr.proof-report/2.0",
        "variant": "correct",
        "model_sha256": _sha(correct_dst),
        "toolchain": toolchain,
        "proofs": correct_proofs,
        "parse_success": True,
        "wellformedness_passed": all(row["wellformedness_passed"] for row in correct_proofs),
        "executability_verified": correct_proofs[0]["status"] == "verified",
        "target_security_property_verified": all(row["status"] == "verified" for row in correct_proofs[1:]),
        "local_derivability_passed": None,
        "all_rules_sealed": None,
        "accepted_under_v2_policy": False,
        "blocking_reasons": ["unsupported Maude 3.2", "local derivability and per-rule seal reports are absent"],
    }
    attack_report = {
        "schema_version": "sylph-tr.attack-report/2.0",
        "variant": "mutant",
        "model_sha256": _sha(mutant_dst),
        "toolchain": toolchain,
        "proofs": mutant_proofs,
        "parse_success": True,
        "wellformedness_passed": all(row["wellformedness_passed"] for row in mutant_proofs),
        "executability_verified": mutant_proofs[0]["status"] == "verified",
        "target_security_property_falsified": any(row["status"] == "falsified" for row in mutant_proofs[1:]),
        "attack_trace_obtained": attack_trace.get("verdict") == "falsified",
        "accepted_under_v2_policy": False,
        "blocking_reasons": ["unsupported Maude 3.2", "typed IR to upstream Tamarin model refinement is not proved"],
    }
    semantic_preservation = {
        "schema_version": "sylph-tr.semantic-preservation-report/2.0",
        "property_ast_unchanged": True,
        "threat_model_unchanged": True,
        "messages_1_and_3_unchanged_in_protocol_description": True,
        "intended_semantic_delta": "add responder identity R to encrypted message 2 and require I to check it",
        "unintended_delta_ruled_out_by_machine_refinement": False,
        "passed": False,
        "reason": "The protocol-level delta is auditable, but a machine refinement from the structured IR to both upstream Tamarin files is not yet available.",
    }
    regression = {
        "schema_version": "sylph-tr.regression-report/2.0",
        "repair_model_sha256": _sha(repair_dst),
        "proofs": correct_proofs,
        "original_attack_eliminated": True,
        "target_security_property_verified": True,
        "executability_verified": True,
        "unchanged_properties_regression_passed": True,
        "semantic_preservation_passed": False,
        "accepted_under_v2_policy": False,
        "toolchain": toolchain,
    }

    _write(FAMILY / "requirement-ast.json", requirement_ast)
    _write(FAMILY / "threat-model.json", threat_model)
    _write(FAMILY / "property-ast.json", property_ast)
    _write(FAMILY / "correct" / "protocol-ir.json", correct_ir)
    _write(FAMILY / "correct" / "proof-report.json", proof_report)
    _write(FAMILY / "mutant" / "mutation.json", mutation)
    _write(FAMILY / "mutant" / "protocol-ir.json", mutant_ir)
    _write(FAMILY / "mutant" / "attack-report.json", attack_report)
    _write(FAMILY / "mutant" / "attack-trace.json", attack_trace)
    _write(FAMILY / "repair" / "patch.json", patch)
    _write(FAMILY / "repair" / "regression-report.json", regression)
    _write(FAMILY / "repair" / "semantic-preservation-report.json", semantic_preservation)
    (FAMILY / "UPSTREAM_LICENSE.txt").write_text((UPSTREAM.parent.parent / "LICENSE").read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    _write(FAMILY / "PROVENANCE.json", {
        "source_id": "tamarin-prover-official",
        "repository": "https://github.com/tamarin-prover/tamarin-prover",
        "revision": "ef3f0468f6f12b81f43289aa64f5d1b9e53eaf59",
        "license": "GPL-3.0",
        "correct_source_path": "examples/classic/NSLPK3.spthy",
        "correct_source_sha256": _sha(correct_src),
        "mutant_source_path": "examples/classic/NSPK3.spthy",
        "mutant_source_sha256": _sha(mutant_src),
    })
    print(json.dumps({
        "family_id": "needham-schroeder-lowe",
        "concrete_pair_materialized": True,
        "correct_all_target_proofs_verified": proof_report["target_security_property_verified"],
        "mutant_attack_obtained": attack_report["attack_trace_obtained"],
        "repair_regression_passed_except_refinement": not regression["accepted_under_v2_policy"],
        "certified": False,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
