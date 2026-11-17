"""Compile a hash-bound public schedule and separately stored private oracle."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Mapping

from sylph_tr.adequacy.extended import semantic_drift_extended_cases
from sylph_tr.adequacy.research import build_semantic_feedback_experiment


def _read_requirements(path: Path) -> list[Mapping[str, Any]]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(payload, Mapping):
        payload = payload.get("requirements")
    if not isinstance(payload, list) or not all(
        isinstance(row, Mapping) for row in payload
    ):
        raise ValueError("requirements file must contain an object list")
    return payload


def _development_requirements() -> list[Mapping[str, Any]]:
    rows: list[Mapping[str, Any]] = []
    for case in semantic_drift_extended_cases():
        contract = case["requirement_contract"]
        goals = [
            str(prop["goal"])
            for prop in case["protocol_dsl"].get("security_properties", [])
            if isinstance(prop, Mapping)
            and isinstance(prop.get("goal"), str)
            and prop["goal"].strip()
        ]
        rows.append(
            {
                "case_id": case["case_id"],
                "family": case["family"],
                "split": "development",
                "input_packet": {
                    "natural_language": contract["requirement_text"],
                    "threat_model": "Active Dolev-Yao attacker with declared compromise capabilities.",
                    "security_goals": goals or [contract["requirement_text"]],
                    "modeling_notes": "Emit explicit progress actions and an honest trace.",
                },
                "contract": contract,
            }
        )
    return rows


def _atomic_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--requirements", type=Path)
    source.add_argument("--development-suite", action="store_true")
    parser.add_argument("--model", action="append", required=True)
    parser.add_argument("--seed", action="append", type=int, required=True)
    parser.add_argument("--design-seed", type=int, default=20260821)
    parser.add_argument("--model-call-budget", type=int, default=12)
    parser.add_argument("--initialization-model-call-budget", type=int)
    parser.add_argument("--tamarin-call-budget", type=int, default=12)
    parser.add_argument("--max-rounds", type=int, default=4)
    parser.add_argument("--confirmatory", action="store_true")
    parser.add_argument("--public-output", type=Path, required=True)
    parser.add_argument("--private-output", type=Path, required=True)
    parser.add_argument("--commitment-output", type=Path, required=True)
    args = parser.parse_args()

    for left, right in (
        (args.public_output, args.private_output),
        (args.public_output, args.commitment_output),
        (args.private_output, args.commitment_output),
    ):
        if left.resolve() == right.resolve():
            raise ValueError("public, private, and commitment outputs must differ")

    requirements = (
        _development_requirements()
        if args.development_suite
        else _read_requirements(args.requirements)
    )
    if args.confirmatory and args.development_suite:
        raise ValueError("the development suite cannot be declared confirmatory")
    design = build_semantic_feedback_experiment(
        requirements,
        models=args.model,
        seeds=args.seed,
        design_seed=args.design_seed,
        model_call_budget=args.model_call_budget,
        tamarin_call_budget=args.tamarin_call_budget,
        max_rounds=args.max_rounds,
        initialization_model_call_budget=args.initialization_model_call_budget,
        confirmatory=args.confirmatory,
    )
    public = design["public_design"]
    private = design["private_oracle"]
    commitment = {
        "schema_version": "sylph-tr.semantic-feedback-commitment/1.0",
        "status": public["status"],
        "requirements": len(public["requirements"]),
        "paired_blocks": len(public["blocks"]),
        "condition_runs": len(public["blocks"]) * len(public["conditions"]),
        "public_design_sha256": public["public_design_sha256"],
        "private_oracle_sha256": private["private_oracle_sha256"],
        "experiment_design_sha256": design["experiment_design_sha256"],
    }
    _atomic_json(args.public_output, public)
    _atomic_json(args.private_output, private)
    _atomic_json(args.commitment_output, commitment)
    print(json.dumps(commitment, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
