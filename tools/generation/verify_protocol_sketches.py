"""Compile finite-hole sketches and record real per-lemma Tamarin evidence."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.generation.protocol_sketch import (  # noqa: E402
    compile_protocol_sketch,
    get_protocol_sketch,
    list_protocol_sketches,
)
from sylph_tr.generation.protocol_rule_sealer import RuleSealConfig, seal_compiled_protocol_rules  # noqa: E402
from sylph_tr.verification.checker import CheckConfig, check_file, resolve_tamarin_binary  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


def _safe_name(sketch_id: str) -> str:
    return sketch_id.replace("/", "__").replace("-", "_")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run real Tamarin on protocol sketches")
    parser.add_argument("sketch_ids", nargs="*")
    parser.add_argument("--tamarin", default=str(ROOT / "tools/environment/tamarin-wsl.cmd"))
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--auto-sources", action="store_true", help="ask Tamarin to synthesize source lemmas")
    parser.add_argument("--completion-file", type=Path, help="JSON mapping from sketch_id to finite-hole completion")
    parser.add_argument(
        "--instance-label",
        help="deterministically create a second bijective alpha-renaming instance (for example B)",
    )
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/protocol-sketch-validation")
    args = parser.parse_args()
    completions = {}
    if args.completion_file:
        completions = json.loads(args.completion_file.read_text(encoding="utf-8"))
        if not isinstance(completions, dict):
            raise ValueError("completion file must be a JSON object keyed by sketch_id")
    tamarin = resolve_tamarin_binary(args.tamarin)
    args.output.mkdir(parents=True, exist_ok=True)
    selected = args.sketch_ids or [row["sketch_id"] for row in list_protocol_sketches()]
    results: list[dict] = []
    for sketch_id in selected:
        completion = completions.get(sketch_id, {})
        if not isinstance(completion, dict):
            raise ValueError(f"completion for {sketch_id} must be a JSON object")
        if args.instance_label and not completion:
            label = "".join(ch for ch in args.instance_label if ch.isalnum())
            if not label or not label[0].isalpha():
                raise ValueError("instance label must contain an alphabetic identifier")
            sketch = get_protocol_sketch(sketch_id)
            completion = {}
            role_index = 0
            for hole in sketch.get("holes", []):
                if hole.get("id") == "theory_name":
                    stem = _safe_name(sketch_id).replace("__", "_")
                    completion["theory_name"] = f"Sylph{label}_{stem}"[:80]
                elif hole.get("kind") == "public_role_variable":
                    role_index += 1
                    completion[str(hole["id"])] = f"{label}Role{role_index}"
        compiled = compile_protocol_sketch(sketch_id, completion)
        stem = _safe_name(sketch_id)
        model_path = args.output / f"{stem}.spthy"
        model_path.write_text(compiled["model_spthy"], encoding="utf-8", newline="\n")
        scoped_path = args.output / f"{stem}.scoped-ir.json"
        scoped_path.write_text(
            json.dumps(compiled["scoped_ir"], ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        proof_extra_args = (
            ("--auto-sources", "--derivcheck-timeout=120")
            if args.auto_sources
            else ("--derivcheck-timeout=120",)
        )
        check_extra_args = ("--derivcheck-timeout=120",)
        rule_seals = seal_compiled_protocol_rules(
            compiled,
            RuleSealConfig(
                tamarin=tamarin,
                artifact_dir=args.output / f"{stem}.rule-seals",
                timeout_seconds=args.timeout,
                extra_args=check_extra_args,
            ),
        )
        static = check_file(model_path, CheckConfig(tamarin=tamarin, timeout_seconds=args.timeout, extra_args=check_extra_args))
        proofs = []
        for prop in compiled["property_ast"]["properties"] if rule_seals["passed"] else []:
            trace_quantifier = "exists-trace" if prop["kind"] == "exists_trace" else "all-traces"
            lemma = str(prop.get("tamarin_lemma") or prop.get("id"))
            proof = run_proof(
                model_path,
                lemma,
                trace_quantifier,
                ProofConfig(tamarin=tamarin, timeout_seconds=args.timeout, extra_args=proof_extra_args),
            )
            proofs.append(asdict(proof))
        accepted = (
            compiled["local_derivability"]["passed"]
            and rule_seals["passed"]
            and static.status == "passed"
            and len(proofs) == len(compiled["property_ast"]["properties"])
            and all(row["status"] == "verified" for row in proofs)
        )
        results.append({
            "sketch_id": sketch_id,
            "sketch_sha256": compiled["sketch_sha256"],
            "instance_sha256": compiled["instance_sha256"],
            "model_sha256": compiled["model_sha256"],
            "model_path": str(model_path.resolve()),
            "scoped_ir_path": str(scoped_path.resolve()),
            "scoped_ir_sha256": compiled["scoped_ir"]["scoped_ir_sha256"],
            "local_derivability": compiled["local_derivability"],
            "rule_seals": rule_seals,
            "static_check": asdict(static),
            "proofs": proofs,
            "accepted": accepted,
        })
    report = {
        "schema_version": "sylph-tr.protocol-sketch-validation/1.0",
        "built_at": datetime.now(timezone.utc).isoformat(),
        "tamarin": tamarin,
        "timeout_seconds_per_call": args.timeout,
        "auto_sources": args.auto_sources,
        "instance_label": args.instance_label,
        "results": results,
        "accepted": all(row["accepted"] for row in results),
    }
    report_path = args.output / "validation_report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "report": str(report_path.resolve()),
        "accepted": report["accepted"],
        "results": [
            {
                "sketch_id": row["sketch_id"],
                "local_derivability": row["local_derivability"]["passed"],
                "sealed_rules": row["rule_seals"].get("sealed_rule_count", 0),
                "static": row["static_check"]["status"],
                "proofs": {proof["lemma"]: proof["status"] for proof in row["proofs"]},
                "accepted": row["accepted"],
            }
            for row in results
        ],
    }, ensure_ascii=False, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
