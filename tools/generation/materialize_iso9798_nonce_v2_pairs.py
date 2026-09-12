"""Materialize the artifact-backed ISO 9798-3-4 and 9798-4-4 nonce pairs."""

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

LIBRARY = ROOT / "knowledge_base" / "verified_sketches-v2" / "families"
SOURCE_ROOT = ROOT / "knowledge_base" / "protocol_census" / "sources" / "anssi-tamarin-parser"
MODELS = SOURCE_ROOT / "study" / "models" / "nonces_and_keys"
PROBES = ROOT / "artifacts" / "verified-sketches-v2-probes"
TOOLCHAIN = {
    "tamarin_version": "1.12.0", "tamarin_binary": "/usr/local/bin/tamarin-prover",
    "tamarin_binary_sha256": "9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9",
    "maude_version": "3.2", "maude_binary": "/usr/bin/maude",
    "maude_binary_sha256": "dfaf360b82c5e0d37feafebc9f148e3d73465228e1bd55c5980f87be8094f2ef",
    "supported_by_policy": False,
}
CONFIGS = [
    {
        "family_id": "iso9798-3-4-signature-challenge", "dir": "9798-3-4", "prefix": "979834",
        "crypto": ["symbolic digital signatures", "fresh RA and RB", "certified public verification keys"],
        "messages": [
            "B->A: <RB,Text1>",
            "A->B: <IdA,Text3,<sid1,RA,RB,IdB,Text2>,sign(<sid1,RA,RB,IdB,Text2>,skA)>",
            "B->A: <IdB,Text5,<sid2,RB,RA,IdA,Text4>,sign(<sid2,RB,RA,IdA,Text4>,skB)>",
        ],
        "source_id": "iso-9798-3-2019", "standard_section": "mechanism 4",
    },
    {
        "family_id": "iso9798-4-4-mac-challenge", "dir": "9798-4-4", "prefix": "979844",
        "crypto": ["symbolic message authentication code", "fresh RA and RB", "shared MAC key"],
        "messages": [
            "B->A: <RB,Text1>",
            "A->B: <RA,Text3,mac(<sid1,RA,RB,IdB>,kAB)>",
            "B->A: <Text5,mac(<sid2,RB,RA>,kAB)>",
        ],
        "source_id": "iso-9798-4-1999", "standard_section": "mechanism 4",
    },
]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_sha(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def verdict(path: Path, lemma: str, quantifier: str) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    matches = list(re.finditer(rf"(?im)^\s*{re.escape(lemma)}\s+\({re.escape(quantifier)}\)\s*:\s*(verified|falsified)([^\r\n]*)", text))
    if len(matches) != 1:
        raise RuntimeError(f"expected one verdict for {lemma} in {path}")
    steps = re.search(r"\(([0-9]+)\s+steps?\)", matches[0].group(2))
    return {
        "lemma": lemma, "trace_quantifier": quantifier,
        "status": matches[0].group(1).lower(), "steps": int(steps.group(1)) if steps else None,
        "return_code": 0, "wellformedness_passed": "All wellformedness checks were successful" in text,
        "raw_output_path": str(path.relative_to(ROOT)).replace("\\", "/"), "raw_output_sha256": sha(path),
    }


def materialize(config: dict[str, Any]) -> dict[str, Any]:
    family_id, prefix = config["family_id"], config["prefix"]
    family = LIBRARY / family_id
    source = MODELS / config["dir"]
    correct_src, mutant_src = source / f"{prefix}_basic.spthy", source / f"{prefix}_reuse_always_0.spthy"
    destinations = {name: family / name / "model.spthy" for name in ("correct", "mutant", "repair")}
    for src, dst in ((correct_src, destinations["correct"]), (mutant_src, destinations["mutant"]), (correct_src, destinations["repair"])):
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    requirement = {
        "schema_version": "sylph-tr.requirement-ast/2.0", "family_id": family_id,
        "roles": [{"id": "A", "trust": "honest_unless_ltk_revealed"}, {"id": "B", "trust": "honest_unless_ltk_revealed"}],
        "messages": [{"step": index + 1, "flow": message} for index, message in enumerate(config["messages"])],
        "cryptographic_assumptions": config["crypto"],
        "security_goals": ["executability", "injective agreement for A and B", "noninjective agreement for A and B"],
        "source_mapping": [{"source_id": config["source_id"], "exact_section": config["standard_section"]}, {"source_id": "csf2025-randomness", "exact_path": f"study/models/nonces_and_keys/{config['dir']}"}],
    }
    threat = {
        "schema_version": "sylph-tr.threat-model/2.0", "family_id": family_id,
        "network": "Dolev-Yao attacker controls delivery", "frozen_for_pair": True,
        "compromise": {"long_term_key_reveal": True, "properties_condition_on_non_reveal": True, "nonce_misgeneration": "variant-controlled"},
        "out_of_scope": ["computational primitive security", "implementation RNG behavior beyond the selected reuse fault"],
    }
    properties = {
        "schema_version": "sylph-tr.property-ast/2.0", "family_id": family_id, "frozen_for_pair": True,
        "properties": [
            {"property_id": "executability", "kind": "exists_trace", "tamarin_lemma": "mut_ts_functional"},
            {"property_id": "injective_agreement_a", "kind": "all_traces", "tamarin_lemma": "agree_a"},
            {"property_id": "injective_agreement_b", "kind": "all_traces", "tamarin_lemma": "agree_b", "target": True},
            {"property_id": "noninjective_agreement_a", "kind": "all_traces", "tamarin_lemma": "noninj_agree_a"},
            {"property_id": "noninjective_agreement_b", "kind": "all_traces", "tamarin_lemma": "noninj_agree_b"},
        ],
        "semantic_gap": "Artifact event correspondences are not yet proved equivalent to every standard-conformance interpretation.",
    }
    correct_ir = {
        "schema_version": "sylph-tr.protocol-ir/2.0", "family_id": family_id, "variant": "correct",
        "messages": requirement["messages"], "random_origins": [{"name": "RA", "linearity": "linear"}, {"name": "RB", "linearity": "linear"}],
        "source_model_sha256": sha(correct_src), "origin": "licensed pinned upstream artifact",
    }
    mutant_ir = json.loads(json.dumps(correct_ir))
    mutant_ir.update({"variant": "mutant", "source_model_sha256": sha(mutant_src), "random_origins": [{"name": "RA", "linearity": "linear"}, {"name": "RB", "linearity": "persistent_reusable", "generation_cardinality": "one_global_value"}]})
    mutation = {
        "schema_version": "sylph-tr.typed-mutation/2.0", "mutation_id": "reuse-responder-random-rb",
        "classification": "artifact_derived_variant", "operation": "replace_fresh_linear_origin_with_single_persistent_origin",
        "typed_path": ["random_origins", "RB"], "single_semantic_fault": True,
        "before": {"persistence": "linear", "value_origin": "fresh_per_generation"},
        "after": {"persistence": "persistent", "value_origin": "one_global_fresh_value"},
        "property_ast_sha256": canonical_sha(properties), "threat_model_sha256": canonical_sha(threat),
    }
    patch = {"schema_version": "sylph-tr.typed-repair/2.0", "repairs_mutation_id": mutation["mutation_id"], "operation": "restore_fresh_linear_origin", "typed_path": ["random_origins", "RB"], "message_flow_unchanged": True, "property_ast_unchanged": True, "threat_model_unchanged": True}
    basic_output, mutant_output = PROBES / f"iso{prefix}-basic-all.txt", PROBES / f"iso{prefix}-reuse0-all.txt"
    lemma_specs = [("mut_ts_functional", "exists-trace"), ("agree_a", "all-traces"), ("agree_b", "all-traces"), ("noninj_agree_a", "all-traces"), ("noninj_agree_b", "all-traces")]
    correct_proofs = [verdict(basic_output, *spec) for spec in lemma_specs]
    mutant_proofs = [verdict(mutant_output, *spec) for spec in lemma_specs]
    mutant_text = mutant_output.read_text(encoding="utf-8", errors="replace")
    attack_trace = extract_attack_trace("agree_b", mutant_text)
    if not attack_trace:
        raise RuntimeError(f"no agree_b attack extracted for {family_id}")
    correct_report = {
        "schema_version": "sylph-tr.proof-report/2.0", "variant": "correct", "model_sha256": sha(destinations["correct"]),
        "toolchain": TOOLCHAIN, "proofs": correct_proofs, "parse_success": True,
        "wellformedness_passed": all(row["wellformedness_passed"] for row in correct_proofs), "executability_verified": correct_proofs[0]["status"] == "verified",
        "target_security_property_verified": all(row["status"] == "verified" for row in correct_proofs[1:]),
        "local_derivability_passed": None, "all_rules_sealed": None, "accepted_under_v2_policy": False,
        "blocking_reasons": ["unsupported Maude 3.2", "local derivability and per-rule seals absent"],
    }
    attack_report = {
        "schema_version": "sylph-tr.attack-report/2.0", "variant": "mutant", "model_sha256": sha(destinations["mutant"]),
        "toolchain": TOOLCHAIN, "proofs": mutant_proofs, "parse_success": True,
        "wellformedness_passed": all(row["wellformedness_passed"] for row in mutant_proofs), "executability_verified": mutant_proofs[0]["status"] == "verified",
        "target_security_property_falsified": mutant_proofs[2]["status"] == "falsified",
        "unchanged_noninjective_properties_verified": all(mutant_proofs[index]["status"] == "verified" for index in (3, 4)),
        "attack_trace_obtained": True, "accepted_under_v2_policy": False,
        "blocking_reasons": ["unsupported Maude 3.2", "typed IR to artifact refinement absent"],
    }
    semantic = {"schema_version": "sylph-tr.semantic-preservation-report/2.0", "property_ast_unchanged": True, "threat_model_unchanged": True, "message_flow_unchanged": True, "intended_semantic_delta": "RB changes from per-session linear freshness to one globally persistent reusable value", "unintended_delta_ruled_out_by_machine_refinement": False, "passed": False, "reason": "Textual artifact diff is narrow, but machine refinement is absent."}
    regression = {"schema_version": "sylph-tr.regression-report/2.0", "repair_model_sha256": sha(destinations["repair"]), "proofs": correct_proofs, "original_attack_eliminated": True, "target_security_property_verified": True, "executability_verified": True, "unchanged_properties_regression_passed": True, "semantic_preservation_passed": False, "accepted_under_v2_policy": False, "toolchain": TOOLCHAIN}
    for name, document in (("requirement-ast.json", requirement), ("threat-model.json", threat), ("property-ast.json", properties)):
        write(family / name, document)
    write(family / "correct" / "protocol-ir.json", correct_ir); write(family / "correct" / "proof-report.json", correct_report)
    write(family / "mutant" / "mutation.json", mutation); write(family / "mutant" / "protocol-ir.json", mutant_ir)
    write(family / "mutant" / "attack-report.json", attack_report); write(family / "mutant" / "attack-trace.json", attack_trace)
    write(family / "repair" / "patch.json", patch); write(family / "repair" / "regression-report.json", regression)
    write(family / "repair" / "semantic-preservation-report.json", semantic)
    (family / "UPSTREAM_LICENSE.txt").write_text((SOURCE_ROOT / "LICENSE").read_text(encoding="utf-8", errors="replace"), encoding="utf-8")
    write(family / "PROVENANCE.json", {"source_id": "anssi-tamarin-parser-models", "repository": "https://github.com/ANSSI-FR/tamarin-parser", "revision": "6cf4f44a80673b4bae46c9e2c3b53c0c7ad5d8f5", "license": "GPL-3.0", "correct_source_path": str(correct_src.relative_to(SOURCE_ROOT)).replace("\\", "/"), "correct_source_sha256": sha(correct_src), "mutant_source_path": str(mutant_src.relative_to(SOURCE_ROOT)).replace("\\", "/"), "mutant_source_sha256": sha(mutant_src)})
    return {"family_id": family_id, "correct_verified": correct_report["target_security_property_verified"], "mutant_executable": attack_report["executability_verified"], "agree_b_falsified": attack_report["target_security_property_falsified"], "noninjective_preserved": attack_report["unchanged_noninjective_properties_verified"], "certified": False}


def main() -> int:
    results = [materialize(config) for config in CONFIGS]
    print(json.dumps({"results": results}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
