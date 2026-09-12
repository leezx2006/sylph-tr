"""Run all v3 semantic families and evidence-backed diagnostics through Tamarin."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.generation.protocol_rule_sealer import (  # noqa: E402
    RuleSealConfig,
    seal_compiled_protocol_rules,
)
from sylph_tr.generation.semantic_protocol_sketch import (  # noqa: E402
    compile_semantic_protocol_sketch,
    default_semantic_decision,
    get_semantic_protocol_sketch,
    list_semantic_protocol_sketches,
)
from sylph_tr.verification.checker import CheckConfig, check_file, resolve_tamarin_binary  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


INTENTS = ("generation", "attack_evaluation", "repair")


def _variant(intent: str) -> str:
    return {"generation": "correct", "attack_evaluation": "mutant", "repair": "repair"}[intent]


def _expected(
    prop: Mapping[str, Any],
    variant: str,
    mutation_expectation: Mapping[str, Any],
) -> str:
    lemma = str(prop.get("tamarin_lemma") or prop.get("id"))
    if variant == "mutant" and lemma in mutation_expectation:
        value = mutation_expectation[lemma]
    else:
        value = prop.get(f"expected_{variant}")
    if value is None and variant == "repair":
        value = prop.get("expected_correct")
    if value not in {"verified", "falsified"}:
        raise ValueError(f"property {prop.get('property_id')} has no expected {variant} verdict")
    return str(value)


def _safe(value: str) -> str:
    return value.replace("/", "__").replace("-", "_")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tamarin", default=str(ROOT / "tools/environment/tamarin-wsl.cmd"))
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument(
        "--intent",
        action="append",
        choices=INTENTS,
        help="limit the matrix to one or more intents; default runs all three",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "semantic-sketch-v3-pilots",
    )
    args = parser.parse_args()
    tamarin = resolve_tamarin_binary(args.tamarin)
    args.output.mkdir(parents=True, exist_ok=True)
    check_args = ("--derivcheck-timeout=120",)
    proof_args = ("--derivcheck-timeout=120",)
    results: list[dict[str, Any]] = []
    selected_intents = tuple(args.intent or INTENTS)

    for pilot in list_semantic_protocol_sketches(public_only=True):
        pilot_id = str(pilot["pilot_id"])
        private = get_semantic_protocol_sketch(pilot_id, public_only=False)
        cases: list[tuple[str, str | None]] = []
        if "generation" in selected_intents:
            cases.append(("generation", None))
        for diagnostic in private["diagnostic_profiles"]:
            diagnostic_id = str(diagnostic["diagnostic_id"])
            if "attack_evaluation" in selected_intents:
                cases.append(("attack_evaluation", diagnostic_id))
            if "repair" in selected_intents:
                cases.append(("repair", diagnostic_id))
        for intent, diagnostic_id in cases:
            variant = _variant(intent)
            suffix = "" if diagnostic_id is None else "_" + _safe(diagnostic_id)
            artifact_id = "V3_" + _safe(pilot_id).replace("__v3", "") + "_" + variant + suffix
            decision = default_semantic_decision(
                pilot_id,
                intent=intent,
                artifact_id=artifact_id[:80],
                diagnostic_id=diagnostic_id,
            )
            compiled = compile_semantic_protocol_sketch(
                decision,
                benchmark_mode=intent == "attack_evaluation",
            )
            stem = f"{_safe(pilot_id)}__{variant}" + (f"__{_safe(diagnostic_id)}" if diagnostic_id else "")
            case_dir = args.output / stem
            case_dir.mkdir(parents=True, exist_ok=True)
            model_path = case_dir / "model.spthy"
            model_path.write_text(compiled["model_spthy"], encoding="utf-8", newline="\n")
            (case_dir / "semantic-decision.json").write_text(
                json.dumps(decision, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            (case_dir / "typed-ir.json").write_text(
                json.dumps(compiled["scoped_ir"], ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            seals = seal_compiled_protocol_rules(
                compiled,
                RuleSealConfig(
                    tamarin=tamarin,
                    artifact_dir=case_dir / "rule-seals",
                    timeout_seconds=args.timeout,
                    extra_args=check_args,
                ),
            )
            static = check_file(
                model_path,
                CheckConfig(tamarin=tamarin, timeout_seconds=args.timeout, extra_args=check_args),
            )
            proofs: list[dict[str, Any]] = []
            if seals["passed"] and static.status == "passed":
                for prop in compiled["property_ast"]["properties"]:
                    lemma = str(prop.get("tamarin_lemma") or prop.get("id"))
                    quantifier = "exists-trace" if prop.get("kind") == "exists_trace" else "all-traces"
                    proof = asdict(run_proof(
                        model_path,
                        lemma,
                        quantifier,
                        ProofConfig(tamarin=tamarin, timeout_seconds=args.timeout, extra_args=proof_args),
                    ))
                    proof["expected_status"] = _expected(
                        prop,
                        variant,
                        compiled.get("mutation_expectation") or {},
                    )
                    proof["matches_expected"] = proof["status"] == proof["expected_status"]
                    proofs.append(proof)
            passed = (
                compiled["local_derivability"].get("passed") is True
                and seals["passed"] is True
                and static.status == "passed"
                and len(proofs) == len(compiled["property_ast"]["properties"])
                and all(row["matches_expected"] for row in proofs)
            )
            case = {
                "pilot_id": pilot_id,
                "intent": intent,
                "variant": variant,
                "diagnostic_id": diagnostic_id,
                "instance_sha256": compiled["instance_sha256"],
                "decision_sha256": compiled["semantic_validation"]["decision_sha256"],
                "typed_ir_sha256": compiled["scoped_ir"]["ir_sha256"],
                "model_sha256": compiled["model_sha256"],
                "model_path": str(model_path.resolve()),
                "semantic_validation": compiled["semantic_validation"],
                "repair_construction": compiled["scoped_ir"].get("repair_construction"),
                "local_derivability": compiled["local_derivability"],
                "rule_seals": seals,
                "static_check": asdict(static),
                "proofs": proofs,
                "passed": passed,
            }
            (case_dir / "verification-report.json").write_text(
                json.dumps(case, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            results.append(case)
            print(json.dumps({
                "pilot_id": pilot_id,
                "variant": variant,
                "diagnostic_id": diagnostic_id,
                "sealed": seals["passed"],
                "static": static.status,
                "proofs": {row["lemma"]: row["status"] for row in proofs},
                "passed": passed,
            }, ensure_ascii=False), flush=True)

    report = {
        "schema_version": "sylph-tr.semantic-sketch-v3-verification/2.0",
        "built_at": datetime.now(timezone.utc).isoformat(),
        "tamarin": tamarin,
        "timeout_seconds_per_call": args.timeout,
        "pilot_count": len({row["pilot_id"] for row in results}),
        "case_count": len(results),
        "diagnostic_count": len({
            (row["pilot_id"], row["diagnostic_id"])
            for row in results if row.get("diagnostic_id") is not None
        }),
        "intents": list(selected_intents),
        "real_tamarin_invoked": True,
        "results": results,
        "passed": all(row["passed"] for row in results),
    }
    report_path = args.output / "verification-matrix.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"report": str(report_path.resolve()), "passed": report["passed"]}, ensure_ascii=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
