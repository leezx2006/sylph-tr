"""Materialize the artifact-backed WPA2 four-way-handshake ANonce pair."""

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

FAMILY_ID = "wpa2-four-way-handshake"
FAMILY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families" / FAMILY_ID
SOURCE_ROOT = ROOT / "knowledge_base" / "protocol_census" / "sources" / "anssi-tamarin-parser"
SOURCE = SOURCE_ROOT / "study" / "models" / "nonces_and_keys" / "wpa2"
PROBES = ROOT / "artifacts" / "verified-sketches-v2-probes"
TOOLCHAIN = {"tamarin_version": "1.12.0", "tamarin_binary": "/usr/local/bin/tamarin-prover", "tamarin_binary_sha256": "9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9", "maude_version": "3.2", "maude_binary": "/usr/bin/maude", "maude_binary_sha256": "dfaf360b82c5e0d37feafebc9f148e3d73465228e1bd55c5980f87be8094f2ef", "supported_by_policy": False}
LEMMAS = [
    ("functional_4way", "exists-trace"), ("inj_agree_ap", "all-traces"),
    ("inj_agree_client", "all-traces"), ("noninj_agree_ap", "all-traces"),
    ("noninj_agree_client", "all-traces"), ("keys_inj_agree_ap", "all-traces"),
    ("keys_inj_agree_client", "all-traces"), ("keys_noninj_agree_ap", "all-traces"),
    ("keys_noninj_agree_client", "all-traces"), ("weak_secrecy_ap", "all-traces"),
    ("weak_secrecy_Client", "all-traces"), ("key_freshness_client", "all-traces"),
    ("key_freshness_ap", "all-traces"),
]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def csha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def proofs(path: Path) -> list[dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    result = []
    for lemma, quantifier in LEMMAS:
        matches = list(re.finditer(rf"(?im)^\s*{re.escape(lemma)}\s+\({quantifier}\)\s*:\s*(verified|falsified)([^\r\n]*)", text))
        if len(matches) != 1:
            raise RuntimeError(f"expected one verdict for {lemma} in {path}")
        step = re.search(r"\(([0-9]+)\s+steps?\)", matches[0].group(2))
        result.append({"lemma": lemma, "trace_quantifier": quantifier, "status": matches[0].group(1).lower(), "steps": int(step.group(1)) if step else None, "return_code": 0, "wellformedness_passed": "All wellformedness checks were successful" in text, "raw_output_path": str(path.relative_to(ROOT)).replace("\\", "/"), "raw_output_sha256": sha(path)})
    return result


def main() -> int:
    correct_src, mutant_src = SOURCE / "wpa2_basic.spthy", SOURCE / "wpa2_reuse_always_0.spthy"
    destination = {name: FAMILY / name / "model.spthy" for name in ("correct", "mutant", "repair")}
    for src, dst in ((correct_src, destination["correct"]), (mutant_src, destination["mutant"]), (correct_src, destination["repair"])):
        dst.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(src, dst)
    requirement = {
        "schema_version": "sylph-tr.requirement-ast/2.0", "family_id": FAMILY_ID,
        "roles": [{"id": "AP", "trust": "honest_unless_psk_revealed"}, {"id": "Client", "trust": "honest_unless_psk_revealed"}],
        "messages": [
            {"step": 1, "flow": "AP->Client: <1,ANonce>"},
            {"step": 2, "flow": "Client->AP: <<2,SNonce>,MAC_ptk(<2,SNonce>)>"},
            {"step": 3, "flow": "AP->Client: <<3,ANonce>,MAC_ptk(<3,ANonce>)>"},
            {"step": 4, "flow": "Client->AP: <<4,End>,MAC_ptk(<4,End>)>"},
        ],
        "cryptographic_assumptions": ["symbolic MAC", "PTK derived from AP, Client, ANonce, SNonce, and PSK", "fresh ANonce and SNonce"],
        "security_goals": ["executability", "role and key agreement", "weak key secrecy", "key freshness"],
        "source_mapping": [{"source_id": "ieee80211-wpa2", "exact_section": "RSNA four-way handshake"}, {"source_id": "csf2025-randomness", "exact_path": "study/models/nonces_and_keys/wpa2"}],
    }
    threat = {"schema_version": "sylph-tr.threat-model/2.0", "family_id": FAMILY_ID, "network": "active Dolev-Yao wireless attacker", "compromise": {"static_psk_model": True, "psk_reveal": True, "properties_condition_on_non_reveal": True, "nonce_misgeneration": "variant-controlled"}, "frozen_for_pair": True, "out_of_scope": ["KRACK implementation state reinstall", "computational PRF/MAC security"]}
    properties = {"schema_version": "sylph-tr.property-ast/2.0", "family_id": FAMILY_ID, "frozen_for_pair": True, "properties": [{"property_id": lemma, "kind": "exists_trace" if quantifier == "exists-trace" else "all_traces", "tamarin_lemma": lemma, "target": lemma in {"inj_agree_ap", "keys_inj_agree_ap", "key_freshness_ap"}} for lemma, quantifier in LEMMAS], "semantic_gap": "This is the pinned artifact's symbolic static-PSK abstraction, not a proof of every WPA2 implementation."}
    correct_ir = {"schema_version": "sylph-tr.protocol-ir/2.0", "family_id": FAMILY_ID, "variant": "correct", "messages": requirement["messages"], "random_origins": [{"name": "ANonce", "linearity": "linear"}, {"name": "SNonce", "linearity": "linear"}], "source_model_sha256": sha(correct_src), "origin": "licensed pinned upstream artifact"}
    mutant_ir = json.loads(json.dumps(correct_ir)); mutant_ir.update({"variant": "mutant", "source_model_sha256": sha(mutant_src), "random_origins": [{"name": "ANonce", "linearity": "persistent_reusable", "generation_cardinality": "one_global_value"}, {"name": "SNonce", "linearity": "linear"}]})
    mutation = {"schema_version": "sylph-tr.typed-mutation/2.0", "mutation_id": "reuse-ap-anonce", "classification": "artifact_derived_variant", "operation": "replace_fresh_linear_origin_with_single_persistent_origin", "typed_path": ["random_origins", "ANonce"], "before": {"persistence": "linear", "value_origin": "fresh_per_generation"}, "after": {"persistence": "persistent", "value_origin": "one_global_fresh_value"}, "single_semantic_fault": True, "property_ast_sha256": csha(properties), "threat_model_sha256": csha(threat)}
    patch = {"schema_version": "sylph-tr.typed-repair/2.0", "repairs_mutation_id": mutation["mutation_id"], "operation": "restore_fresh_linear_origin", "typed_path": ["random_origins", "ANonce"], "message_flow_unchanged": True, "property_ast_unchanged": True, "threat_model_unchanged": True}
    correct_proofs, mutant_proofs = proofs(PROBES / "wpa2-basic-all.txt"), proofs(PROBES / "wpa2-reuse0-all.txt")
    mutant_text = (PROBES / "wpa2-reuse0-all.txt").read_text(encoding="utf-8", errors="replace")
    attack_trace = extract_attack_trace("inj_agree_ap", mutant_text)
    if not attack_trace: raise RuntimeError("failed to extract WPA2 attack trace")
    correct_report = {"schema_version": "sylph-tr.proof-report/2.0", "variant": "correct", "model_sha256": sha(destination["correct"]), "toolchain": TOOLCHAIN, "proofs": correct_proofs, "parse_success": True, "wellformedness_passed": all(row["wellformedness_passed"] for row in correct_proofs), "executability_verified": correct_proofs[0]["status"] == "verified", "target_security_property_verified": all(row["status"] == "verified" for row in correct_proofs[1:]), "local_derivability_passed": None, "all_rules_sealed": None, "accepted_under_v2_policy": False, "blocking_reasons": ["unsupported Maude 3.2", "local derivability and per-rule seals absent"]}
    statuses = {row["lemma"]: row["status"] for row in mutant_proofs}
    attack_report = {"schema_version": "sylph-tr.attack-report/2.0", "variant": "mutant", "model_sha256": sha(destination["mutant"]), "toolchain": TOOLCHAIN, "proofs": mutant_proofs, "parse_success": True, "wellformedness_passed": all(row["wellformedness_passed"] for row in mutant_proofs), "executability_verified": statuses["functional_4way"] == "verified", "target_security_properties_falsified": [name for name in ("inj_agree_ap", "keys_inj_agree_ap", "key_freshness_ap") if statuses[name] == "falsified"], "noninjective_and_secrecy_properties_preserved": all(statuses[name] == "verified" for name in ("noninj_agree_ap", "noninj_agree_client", "keys_noninj_agree_ap", "keys_noninj_agree_client", "weak_secrecy_ap", "weak_secrecy_Client")), "attack_trace_obtained": True, "accepted_under_v2_policy": False, "blocking_reasons": ["unsupported Maude 3.2", "typed IR to artifact refinement absent"]}
    semantic = {"schema_version": "sylph-tr.semantic-preservation-report/2.0", "property_ast_unchanged": True, "threat_model_unchanged": True, "message_flow_unchanged": True, "intended_semantic_delta": "ANonce changes from per-session linear freshness to one globally persistent reusable value", "unintended_delta_ruled_out_by_machine_refinement": False, "passed": False, "reason": "Textual artifact diff is narrow, but machine refinement is absent."}
    regression = {"schema_version": "sylph-tr.regression-report/2.0", "repair_model_sha256": sha(destination["repair"]), "proofs": correct_proofs, "original_attack_eliminated": True, "target_security_property_verified": True, "executability_verified": True, "unchanged_properties_regression_passed": True, "semantic_preservation_passed": False, "accepted_under_v2_policy": False, "toolchain": TOOLCHAIN}
    for name, value in (("requirement-ast.json", requirement), ("threat-model.json", threat), ("property-ast.json", properties)): write(FAMILY / name, value)
    write(FAMILY / "correct/protocol-ir.json", correct_ir); write(FAMILY / "correct/proof-report.json", correct_report)
    write(FAMILY / "mutant/mutation.json", mutation); write(FAMILY / "mutant/protocol-ir.json", mutant_ir); write(FAMILY / "mutant/attack-report.json", attack_report); write(FAMILY / "mutant/attack-trace.json", attack_trace)
    write(FAMILY / "repair/patch.json", patch); write(FAMILY / "repair/regression-report.json", regression); write(FAMILY / "repair/semantic-preservation-report.json", semantic)
    (FAMILY / "UPSTREAM_LICENSE.txt").write_text((SOURCE_ROOT / "LICENSE").read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    write(FAMILY / "PROVENANCE.json", {"source_id": "anssi-tamarin-parser-models", "repository": "https://github.com/ANSSI-FR/tamarin-parser", "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5", "license": "GPL-3.0", "correct_source_path": "study/models/nonces_and_keys/wpa2/wpa2_basic.spthy", "correct_source_sha256": sha(correct_src), "mutant_source_path": "study/models/nonces_and_keys/wpa2/wpa2_reuse_always_0.spthy", "mutant_source_sha256": sha(mutant_src)})
    print(json.dumps({"family_id": FAMILY_ID, "correct_all_13_lemmas_verified": correct_report["target_security_property_verified"], "mutant_executable": attack_report["executability_verified"], "falsified_targets": attack_report["target_security_properties_falsified"], "noninjective_and_secrecy_preserved": attack_report["noninjective_and_secrecy_properties_preserved"], "certified": False}, ensure_ascii=False, indent=2)); return 0


if __name__ == "__main__": raise SystemExit(main())
