"""Run fail-closed structural admission for long-running first-wave models.

This command is intentionally weaker than certification.  It produces typed
IR/refinement evidence, property-free full-context Rule Seals, and selected
executability evidence.  It never writes a certificate or makes a model
LLM-eligible.  The distinction is needed for Bluetooth, whose upstream target
proof is hours long even though structural admission is tractable.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
CERTIFIER_PATH = ROOT / "tools" / "generation" / "certify_verified_sketches_v2.py"


def _load_certifier() -> Any:
    spec = importlib.util.spec_from_file_location("sylph_tr_v2_certifier", CERTIFIER_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load v2 certifier")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--family", default="bluetooth-secure-connections-passkey")
    parser.add_argument("--static-timeout", type=float, default=600.0)
    parser.add_argument("--seal-timeout", type=float, default=600.0)
    parser.add_argument("--proof-timeout", type=float, default=900.0)
    args = parser.parse_args()
    cert = _load_certifier()
    family = cert.LIBRARY / "families" / args.family
    toolchain = cert._toolchain()
    variants: dict[str, Any] = {}
    commands: list[list[str]] = []
    for variant in ("correct", "mutant"):
        model = family / variant / "model.spthy"
        ir, refinement, seals, invoked = cert._build_ir_and_seals(
            args.family,
            variant,
            model,
            toolchain=toolchain,
            static_timeout=args.static_timeout,
            seal_timeout=args.seal_timeout,
        )
        commands.extend(invoked)
        variants[variant] = {
            "model_sha256": cert._sha(model),
            "ir_sha256": ir["ir_sha256"],
            "refinement_report_sha256": refinement["report_sha256"],
            "rule_seals_report_sha256": seals["report_sha256"],
            "rule_count": seals["sealed_rule_count"],
            "accepted": bool(refinement["passed"] and seals["all_rules_sealed"]),
        }
    properties = cert._json(family / "property-ast.json")["properties"]
    executable = [row for row in properties if row.get("kind") == "exists_trace"]
    execution_proofs: dict[str, Any] = {}
    for variant in ("correct", "mutant"):
        proof = cert._prove(
            family / variant / "model.spthy",
            executable,
            output_path=(
                cert.ARTIFACTS / args.family / variant / "admission-executability.txt"
            ),
            timeout=args.proof_timeout,
        )
        commands.extend(proof["commands"])
        execution_proofs[variant] = {
            "accepted": cert._proof_acceptance(proof, executable, variant),
            "raw_output_path": proof["raw_output_path"],
            "raw_output_sha256": proof["raw_output_sha256"],
            "proofs": proof["proofs"],
        }
    repair_equal = cert._sha(family / "repair" / "model.spthy") == cert._sha(
        family / "correct" / "model.spthy"
    )
    target_properties = [
        row["tamarin_lemma"] for row in properties if row.get("target") is True
    ]
    admitted = all(row["accepted"] for row in variants.values()) and all(
        row["accepted"] for row in execution_proofs.values()
    )
    report = {
        "schema_version": "sylph-tr.structural-admission-report/2.0",
        "family_id": args.family,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": (
            "structurally_admitted_target_proof_pending" if admitted else "rejected"
        ),
        "toolchain": toolchain,
        "variants": variants,
        "execution_proofs": execution_proofs,
        "repair_model_byte_equal_to_correct": repair_equal,
        "pending_target_properties": target_properties,
        "certified": False,
        "llm_eligible": False,
        "commands": commands,
        "claim_boundary": (
            "Structural admission proves canonical IR round-trip, conservative local "
            "derivability, strict Tamarin wellformedness of every bound rule, and the "
            "selected honest execution lemma. It does not establish the long-running "
            "security target and is not a verified-sketch certificate."
        ),
    }
    _write(family / "structural-admission-report.json", report)
    metadata = cert._json(family / "family.json")
    metadata.update(
        {
            "status": report["status"],
            "certified": False,
            "llm_eligible": False,
            "maturity": "typed_ir_rule_sealed_executable_target_proof_pending",
            "known_limitations": [
                "data_steal_from_A full patched proof remains pending because the upstream run is hours long",
                "Bluetooth DH normalization has rule/message mapping evidence but no computational equivalence claim",
            ],
        }
    )
    _write(family / "family.json", metadata)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if admitted else 1


if __name__ == "__main__":
    raise SystemExit(main())
