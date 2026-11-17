#!/usr/bin/env python3
"""Prepare and analyze a hash-linked native Tamarin 2x2 drift family."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.adequacy.native_observation import assess_native_tamarin_adequacy, observe_native_tamarin  # noqa: E402


CELLS = {
    "control": (False, False),
    "model-only": (True, False),
    "property-only": (False, True),
    "joint": (True, True),
}


def _hash_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _hash(value: Any) -> str:
    return _hash_bytes(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def _mutate(source: str, model_changed: bool, property_changed: bool) -> str:
    marker = "lemma honest_execution:"
    if source.count(marker) != 1:
        raise ValueError("frozen source has an unexpected lemma boundary")
    model, properties = source.split(marker, 1)
    original = "AliceAccept(challenge)"
    drifted = "AliceAccept(<challenge, 'ctx'>)"
    if model.count(original) != 1 or properties.count(original) != 3:
        raise ValueError("frozen source no longer matches the declared mutation witness")
    if model_changed:
        model = model.replace(original, drifted)
    if property_changed:
        properties = properties.replace(original, drifted)
    return model + marker + properties


def _interface(observation: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(
        (
            {"name": action["name"], "arity": len(action["arguments"])}
            for rule in observation["rules"]
            for action in rule["actions"]
        ),
        key=lambda row: (row["name"], row["arity"]),
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts/research/paper-a-native-factorial-v1",
    )
    parser.add_argument("--tamarin-results", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    candidate_dir = output / "candidates"
    source_design = ROOT / "benchmarks/semantic-drift/preconfirmatory-main-v2-public.json"
    public = json.loads(source_design.read_text(encoding="utf-8"))
    public_row = next(row for row in public["requirements"] if row["case_id"] == "extended-one-time-challenge")
    parent_path = ROOT / "artifacts/research/paper-a-native-adequacy-pilot-v1/frozen/extended-one-time-challenge.spthy"
    parent = parent_path.read_text(encoding="utf-8")
    parent_hash = _hash_bytes(parent.encode("utf-8"))
    frozen_manifest = json.loads((ROOT / "artifacts/research/paper-a-native-adequacy-pilot-v1/FROZEN-MANIFEST.json").read_text(encoding="utf-8"))
    frozen_row = next(row for row in frozen_manifest["records"] if row["case_id"] == "extended-one-time-challenge")
    if parent_hash != frozen_row["candidate_source_sha256"]:
        raise SystemExit("parent does not match frozen manifest")

    rows: list[dict[str, Any]] = []
    for cell, (model_changed, property_changed) in CELLS.items():
        derived = _mutate(parent, model_changed, property_changed)
        filename = f"extended-one-time-challenge--{cell}.spthy"
        path = candidate_dir / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.read_text(encoding="utf-8") != derived:
            raise SystemExit(f"refusing to overwrite changed derived source: {path}")
        path.write_text(derived, encoding="utf-8", newline="\n")
        rows.append(
            {
                "case_id": f"extended-one-time-challenge--{cell}",
                "requirement_case_id": "extended-one-time-challenge",
                "family": "replay_resistant_challenge",
                "filename": filename,
                "public_requirement_sha256": public_row["input_packet_sha256"],
                "source_sha256": _hash_bytes(derived.encode("utf-8")),
                "parent_sha256": parent_hash,
                "mutation_id": "accept_argument_context_pair-v1",
                "cell": cell,
                "model_changed": model_changed,
                "property_changed": property_changed,
            }
        )
    generation_manifest = {
        "schema_version": "sylph-tr.native-factorial-generation/1.0",
        "model": "controlled-mutation-not-a-generative-model",
        "generation_mode": "controlled_native_mutation",
        "source_design": {
            "path": source_design.relative_to(ROOT).as_posix(),
            "file_sha256": _hash_bytes(source_design.read_bytes()),
            "requirement_count": 1,
            "split": "development",
        },
        "candidate_blind_attestation": {
            "controlled_mutation": True,
            "generated_candidate_claim": False,
            "private_oracle_accessed": True,
            "private_contract_accessed": True,
            "contract_content_used": True,
            "protocol_dsl_used": False,
            "statement": "These are explicitly contract-guided synthetic mutants, not natural candidate-blind generations.",
        },
        "candidates": rows,
    }
    generation_manifest["manifest_sha256"] = _hash(generation_manifest)
    _write(output / "generation-manifest.json", generation_manifest)

    if args.tamarin_results is None:
        print(json.dumps({"prepared": len(rows), "manifest": str(output / "generation-manifest.json")}, indent=2))
        return 0

    private = json.loads((ROOT / "artifacts/research/preconfirmatory-main-v2-private.json").read_text(encoding="utf-8"))
    contract = private["contracts"]["extended-one-time-challenge"]
    result_rows: list[dict[str, Any]] = []
    observations: dict[str, dict[str, Any]] = {}
    for row in rows:
        source = (candidate_dir / row["filename"]).read_text(encoding="utf-8")
        observation = observe_native_tamarin(source)
        observations[row["cell"]] = observation
        job_path = args.tamarin_results.resolve() / "jobs" / f"{row['case_id']}.json"
        if not job_path.exists():
            result_rows.append({**row, "tamarin_pipeline_passed": False, "adequacy_verdict": "unknown", "certificate_sha256": None, "diagnostic": "missing Tamarin job retained fail closed"})
            continue
        job = json.loads(job_path.read_text(encoding="utf-8"))
        record = next((item for item in json.loads((args.tamarin_results.resolve() / "records.json").read_text(encoding="utf-8")) if item["case_id"] == row["case_id"]), {})
        certificate = assess_native_tamarin_adequacy(case_id="extended-one-time-challenge", source=source, requirement_contract=contract, proof_job=job, expected_source_sha256=row["source_sha256"])
        _write(output / "certificates" / f"{row['cell']}.json", certificate)
        result_rows.append({**row, "tamarin_pipeline_passed": record.get("pipeline_passed") is True, "tamarin_record_sha256": record.get("record_sha256"), "adequacy_verdict": certificate["verdict"], "certificate_sha256": certificate["certificate_sha256"]})
    control = next(row for row in result_rows if row["cell"] == "control")
    joint = next(row for row in result_rows if row["cell"] == "joint")
    e_control = {
        "rule_count": len(observations["control"]["rules"]),
        "lemma_count": len(observations["control"]["lemmas"]),
        "action_interface": _interface(observations["control"]),
        "verifier_result": control["tamarin_pipeline_passed"],
    }
    e_joint = {
        "rule_count": len(observations["joint"]["rules"]),
        "lemma_count": len(observations["joint"]["lemmas"]),
        "action_interface": _interface(observations["joint"]),
        "verifier_result": joint["tamarin_pipeline_passed"],
    }
    report = {
        "schema_version": "sylph-tr.native-factorial-report/1.0",
        "status": "development_synthetic_mutation_not_natural_prevalence",
        "parent_sha256": parent_hash,
        "mutation_id": "accept_argument_context_pair-v1",
        "cells": result_rows,
        "coarse_observation": {"control": e_control, "joint": e_joint},
        "e_equivalent": e_control == e_joint,
        "adequacy_different": control["adequacy_verdict"] != joint["adequacy_verdict"],
        "counterexample_established": bool(e_control == e_joint and control["adequacy_verdict"] == "pass" and joint["adequacy_verdict"] == "fail"),
        "limitations": [
            "E is explicitly limited to rule/lemma counts, action names/arities, and the Boolean full-pipeline verifier result.",
            "This controlled mutation does not estimate natural-error prevalence or mutation completeness.",
        ],
    }
    report["report_sha256"] = _hash(report)
    _write(output / "FACTORIAL-SUMMARY.json", report)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
