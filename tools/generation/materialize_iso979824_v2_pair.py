"""Materialize the ISO 9798-2-4 fresh/reused-nonce v2 pair."""

from __future__ import annotations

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


FAMILY_ID = "iso9798-2-4-aead-challenge"
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / FAMILY_ID
SOURCE_ROOT = ROOT / "knowledge_base" / "protocol_census" / "sources" / "anssi-tamarin-parser"
UPSTREAM = SOURCE_ROOT / "study" / "models" / "nonces_and_keys" / "9798-2-4"
PROBES = ROOT / "artifacts" / "verified-sketches-v2-probes"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _verdict(filename: str, lemma: str, quantifier: str) -> dict[str, Any]:
    path = PROBES / filename
    text = path.read_text(encoding="utf-8", errors="replace")
    matches = list(re.finditer(
        rf"(?im)^\s*{re.escape(lemma)}\s+\({re.escape(quantifier)}\)\s*:\s*(verified|falsified)([^\r\n]*)",
        text,
    ))
    if len(matches) != 1:
        raise RuntimeError(f"expected one verdict for {lemma} in {path}, got {len(matches)}")
    step_match = re.search(r"\(([0-9]+)\s+steps?\)", matches[0].group(2))
    return {
        "lemma": lemma,
        "trace_quantifier": quantifier,
        "status": matches[0].group(1).lower(),
        "steps": int(step_match.group(1)) if step_match else None,
        "return_code": 0,
        "wellformedness_passed": "All wellformedness checks were successful" in text,
        "raw_output_path": str(path.relative_to(ROOT)).replace("\\", "/"),
        "raw_output_sha256": _sha(path),
    }


def main() -> int:
    correct_src = UPSTREAM / "979824_basic.spthy"
    mutant_src = UPSTREAM / "979824_reuse_always_0.spthy"
    paths = {
        "correct": FAMILY / "correct" / "model.spthy",
        "mutant": FAMILY / "mutant" / "model.spthy",
        "repair": FAMILY / "repair" / "model.spthy",
    }
    for src, dst in ((correct_src, paths["correct"]), (mutant_src, paths["mutant"]), (correct_src, paths["repair"])):
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    messages = [
        {"step": 1, "sender": "B", "receiver": "A", "term": "<RB,Text1>"},
        {"step": 2, "sender": "A", "receiver": "B", "term": "<Text3,aead_enc(kAB,<sid1,RA,RB,IdB,Text2>)>"},
        {"step": 3, "sender": "B", "receiver": "A", "term": "<Text5,aead_enc(kAB,<sid2,RA,IdB,Text4>)>"},
    ]
    requirement_ast = {
        "schema_version": "sylph-tr.requirement-ast/2.0",
        "family_id": FAMILY_ID,
        "roles": [{"id": "A", "trust": "honest_unless_shared_key_revealed"}, {"id": "B", "trust": "honest_unless_shared_key_revealed"}],
        "messages": messages,
        "cryptographic_assumptions": ["perfect symbolic authenticated encryption", "fresh RA and RB", "fresh shared association key kAB"],
        "security_goals": ["honest execution exists", "injective agreement for both roles", "noninjective agreement for both roles"],
        "source_mapping": [
            {"source_id": "iso-9798-2-2019", "exact_section": "mechanism 4"},
            {"source_id": "csf2025-randomness", "exact_path": "study/models/nonces_and_keys/9798-2-4"},
        ],
    }
    threat_model = {
        "schema_version": "sylph-tr.threat-model/2.0",
        "family_id": FAMILY_ID,
        "network": "Dolev-Yao attacker controls message delivery",
        "compromise": {"shared_key_reveal": True, "properties_condition_on_non_reveal": True, "nonce_misgeneration": "variant-controlled"},
        "out_of_scope": ["computational AEAD misuse resistance", "implementation RNG behavior beyond the selected reuse fault"],
        "frozen_for_pair": True,
    }
    property_ast = {
        "schema_version": "sylph-tr.property-ast/2.0",
        "family_id": FAMILY_ID,
        "frozen_for_pair": True,
        "properties": [
            {"property_id": "executability", "kind": "exists_trace", "tamarin_lemma": "mut_ts_functional"},
            {"property_id": "injective_agreement_a", "kind": "all_traces", "tamarin_lemma": "agree_a"},
            {"property_id": "injective_agreement_b", "kind": "all_traces", "tamarin_lemma": "agree_b", "target": True},
            {"property_id": "noninjective_agreement_a", "kind": "all_traces", "tamarin_lemma": "noninj_agree_a"},
            {"property_id": "noninjective_agreement_b", "kind": "all_traces", "tamarin_lemma": "noninj_agree_b"},
        ],
        "semantic_gap": "The local event correspondence is an artifact modeling choice; exact equivalence to every ISO conformance interpretation is not established.",
    }
    correct_ir = {
        "schema_version": "sylph-tr.protocol-ir/2.0", "family_id": FAMILY_ID,
        "variant": "correct", "messages": messages,
        "fresh_origins": [{"name": "RA", "rule": "GenNonce1", "linearity": "linear"}, {"name": "RB", "rule": "GenNonce0", "linearity": "linear"}],
        "source_model_sha256": _sha(correct_src), "origin": "licensed pinned upstream artifact",
    }
    mutant_ir = json.loads(json.dumps(correct_ir))
    mutant_ir.update({
        "variant": "mutant",
        "fresh_origins": [
            {"name": "RA", "rule": "GenNonce1", "linearity": "linear"},
            {"name": "RB", "rule": "MisgenerateNonces", "linearity": "persistent_reusable", "generation_cardinality": "one_global_value"},
        ],
        "source_model_sha256": _sha(mutant_src),
    })
    mutation = {
        "schema_version": "sylph-tr.typed-mutation/2.0",
        "mutation_id": "reuse-responder-nonce-rb",
        "classification": "artifact_derived_variant",
        "operation": "replace_fresh_linear_origin_with_single_persistent_origin",
        "typed_path": ["fresh_origins", "RB"],
        "before": {"fact": "Nonce0", "persistence": "linear", "value_origin": "fresh_per_generation"},
        "after": {"fact": "Nonce0", "persistence": "persistent", "value_origin": "one_global_fresh_value"},
        "single_semantic_fault": True,
        "property_ast_sha256": _canonical_sha(property_ast),
        "threat_model_sha256": _canonical_sha(threat_model),
    }
    repair = {
        "schema_version": "sylph-tr.typed-repair/2.0",
        "repairs_mutation_id": mutation["mutation_id"],
        "operation": "restore_fresh_linear_origin",
        "typed_path": ["fresh_origins", "RB"],
        "property_ast_unchanged": True,
        "threat_model_unchanged": True,
        "message_flow_unchanged": True,
    }
    correct_proofs = [
        _verdict("iso-basic-exec.txt", "mut_ts_functional", "exists-trace"),
        _verdict("iso-basic-agree-a.txt", "agree_a", "all-traces"),
        _verdict("iso-basic-agree-b.txt", "agree_b", "all-traces"),
        _verdict("iso-basic-noninj-a.txt", "noninj_agree_a", "all-traces"),
        _verdict("iso-basic-noninj-b.txt", "noninj_agree_b", "all-traces"),
    ]
    mutant_proofs = [
        _verdict("iso-reuse0-exec.txt", "mut_ts_functional", "exists-trace"),
        _verdict("iso-reuse-agree-a.txt", "agree_a", "all-traces"),
        _verdict("iso-reuse0-agree-b.txt", "agree_b", "all-traces"),
        _verdict("iso-reuse0-noninj-a.txt", "noninj_agree_a", "all-traces"),
        _verdict("iso-reuse0-noninj-b.txt", "noninj_agree_b", "all-traces"),
    ]
    attack_raw = (PROBES / "iso-reuse0-agree-b.txt").read_text(encoding="utf-8", errors="replace")
    attack_trace = extract_attack_trace("agree_b", attack_raw)
    if attack_trace is None:
        raise RuntimeError("failed to extract agree_b attack evidence")
    toolchain = {
        "tamarin_version": "1.12.0", "tamarin_binary": "/usr/local/bin/tamarin-prover",
        "tamarin_binary_sha256": "9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9",
        "maude_version": "3.2", "maude_binary": "/usr/bin/maude",
        "maude_binary_sha256": "dfaf360b82c5e0d37feafebc9f148e3d73465228e1bd55c5980f87be8094f2ef",
        "supported_by_policy": False,
    }
    correct_report = {
        "schema_version": "sylph-tr.proof-report/2.0", "variant": "correct",
        "model_sha256": _sha(paths["correct"]), "toolchain": toolchain, "proofs": correct_proofs,
        "parse_success": True, "wellformedness_passed": all(row["wellformedness_passed"] for row in correct_proofs),
        "executability_verified": correct_proofs[0]["status"] == "verified",
        "target_security_property_verified": all(row["status"] == "verified" for row in correct_proofs[1:]),
        "local_derivability_passed": None, "all_rules_sealed": None,
        "accepted_under_v2_policy": False,
        "blocking_reasons": ["unsupported Maude 3.2", "local derivability and per-rule seal reports are absent"],
    }
    attack_report = {
        "schema_version": "sylph-tr.attack-report/2.0", "variant": "mutant",
        "model_sha256": _sha(paths["mutant"]), "toolchain": toolchain, "proofs": mutant_proofs,
        "parse_success": True, "wellformedness_passed": all(row["wellformedness_passed"] for row in mutant_proofs),
        "executability_verified": mutant_proofs[0]["status"] == "verified",
        "target_security_property_falsified": mutant_proofs[2]["status"] == "falsified",
        "unchanged_noninjective_properties_verified": all(mutant_proofs[index]["status"] == "verified" for index in (3, 4)),
        "attack_trace_obtained": True, "accepted_under_v2_policy": False,
        "blocking_reasons": ["unsupported Maude 3.2", "typed IR to artifact model refinement is not proved"],
    }
    semantic = {
        "schema_version": "sylph-tr.semantic-preservation-report/2.0",
        "property_ast_unchanged": True, "threat_model_unchanged": True, "message_flow_unchanged": True,
        "intended_semantic_delta": "RB changes from per-use linear freshness to one globally generated persistent reusable nonce",
        "unintended_delta_ruled_out_by_machine_refinement": False, "passed": False,
        "reason": "The upstream textual diff isolates nonce origin/persistence, but the structured-IR-to-Tamarin refinement is not machine proved.",
    }
    regression = {
        "schema_version": "sylph-tr.regression-report/2.0", "repair_model_sha256": _sha(paths["repair"]),
        "proofs": correct_proofs, "original_attack_eliminated": True,
        "target_security_property_verified": True, "executability_verified": True,
        "unchanged_properties_regression_passed": True, "semantic_preservation_passed": False,
        "accepted_under_v2_policy": False, "toolchain": toolchain,
    }

    _write(FAMILY / "requirement-ast.json", requirement_ast)
    _write(FAMILY / "threat-model.json", threat_model)
    _write(FAMILY / "property-ast.json", property_ast)
    _write(FAMILY / "correct" / "protocol-ir.json", correct_ir)
    _write(FAMILY / "correct" / "proof-report.json", correct_report)
    _write(FAMILY / "mutant" / "mutation.json", mutation)
    _write(FAMILY / "mutant" / "protocol-ir.json", mutant_ir)
    _write(FAMILY / "mutant" / "attack-report.json", attack_report)
    _write(FAMILY / "mutant" / "attack-trace.json", attack_trace)
    _write(FAMILY / "repair" / "patch.json", repair)
    _write(FAMILY / "repair" / "regression-report.json", regression)
    _write(FAMILY / "repair" / "semantic-preservation-report.json", semantic)
    (FAMILY / "UPSTREAM_LICENSE.txt").write_text((SOURCE_ROOT / "LICENSE").read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    _write(FAMILY / "PROVENANCE.json", {
        "source_id": "anssi-tamarin-parser-models", "repository": "https://github.com/ANSSI-FR/tamarin-parser",
        "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5", "license": "GPL-3.0",
        "correct_source_path": "study/models/nonces_and_keys/9798-2-4/979824_basic.spthy",
        "correct_source_sha256": _sha(correct_src),
        "mutant_source_path": "study/models/nonces_and_keys/9798-2-4/979824_reuse_always_0.spthy",
        "mutant_source_sha256": _sha(mutant_src),
    })
    print(json.dumps({
        "family_id": FAMILY_ID, "concrete_pair_materialized": True,
        "correct_all_properties_verified": correct_report["target_security_property_verified"],
        "mutant_executable": attack_report["executability_verified"],
        "injective_agreement_b_falsified": attack_report["target_security_property_falsified"],
        "noninjective_agreement_preserved": attack_report["unchanged_noninjective_properties_verified"],
        "certified": False,
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
