"""Freeze a reproducible manifest and compact LLM catalog for protocol sketches."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.generation.protocol_sketch_library import (  # noqa: E402
    protocol_sketch_selection_contract,
    verified_sketch_library,
)
from sylph_tr.generation.protocol_sketch import list_protocol_sketches  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402


def _write_verification_status(report_paths: list[Path], output: Path) -> None:
    current = {row["sketch_id"]: row for row in list_protocol_sketches()}
    observations: list[dict] = []
    for report_path in report_paths:
        report = json.loads(report_path.resolve().read_text(encoding="utf-8"))
        report_sha = canonical_sha256(report)
        for row in report.get("results", []):
            sketch_id = str(row.get("sketch_id", ""))
            if sketch_id not in current:
                continue
            raw_tamarin = str(report.get("tamarin", ""))
            try:
                tamarin_driver = str(Path(raw_tamarin).resolve().relative_to(ROOT))
            except (OSError, ValueError):
                tamarin_driver = Path(raw_tamarin).name
            observations.append({
                "sketch_id": sketch_id,
                "sketch_sha256": row.get("sketch_sha256"),
                "model_sha256": row.get("model_sha256"),
                "accepted": row.get("accepted") is True,
                "proof_statuses": {str(proof.get("lemma")): proof.get("status") for proof in row.get("proofs", [])},
                "tamarin_driver": tamarin_driver,
                "timeout_seconds_per_call": report.get("timeout_seconds_per_call"),
                "auto_sources": report.get("auto_sources") is True,
                "report_path": str(report_path.resolve().relative_to(ROOT)),
                "report_sha256": report_sha,
            })
    certifications = []
    for sketch_id, sketch in sorted(current.items()):
        accepted = [
            row for row in observations
            if row["sketch_id"] == sketch_id
            and row["accepted"]
            and row["sketch_sha256"] == sketch["sketch_sha256"]
        ]
        if not accepted:
            continue
        evidence = accepted[-1]
        certifications.append({
            "sketch_id": sketch_id,
            "sketch_sha256": sketch["sketch_sha256"],
            "status": "reference_instance_verified",
            "evidence": evidence,
            "claim_boundary": "Only this reference completion was proved; every LLM-selected completion requires a fresh canonical Tamarin run.",
        })
    status_evidence = {
        "schema_version": "sylph-tr.sketch-reference-verification/1.0",
        "certifications": certifications,
        "observations": observations,
    }
    status = {
        **status_evidence,
        "built_at": datetime.now(timezone.utc).isoformat(),
        "evidence_sha256": canonical_sha256(status_evidence),
    }
    (output / "verification_status.json").write_text(
        json.dumps(status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the verified protocol-sketch catalog")
    parser.add_argument("--output", type=Path, default=ROOT / "knowledge_base" / "verified_sketches")
    parser.add_argument("--validation-report", type=Path, action="append", default=[])
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    if args.validation_report:
        _write_verification_status(args.validation_report, args.output)
    library = verified_sketch_library()
    manifest = {
        **library,
        "built_at": datetime.now(timezone.utc).isoformat(),
        "generated_files_are_authoritative_proof": False,
    }
    compact = {
        "schema_version": "sylph-tr.llm-sketch-catalog/1.0",
        "library_sha256": library["library_sha256"],
        "authority_separation": library["authority_separation"],
        "sketches": [{
            "sketch_id": row["sketch_id"],
            "title": row["title"],
            "summary": row["summary"],
            "family": row["family"],
            "frozen_skeleton": row["frozen_skeleton"],
            "holes": row["holes"],
        } for row in library["executable_sketches"]],
        "security_patterns": [{
            "pattern_id": row["pattern_id"],
            "title": row["title"],
            "summary": row["summary"],
            "supports": row["supports"],
            "prevents": row["prevents"],
            "authority": "design_evidence_only",
        } for row in library["security_patterns"]],
        "selection_contract": protocol_sketch_selection_contract(),
    }
    (args.output / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.output / "llm_catalog.json").write_text(
        json.dumps(compact, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({
        "library_sha256": library["library_sha256"],
        "executable_sketches": library["counts"]["executable_sketches"],
        "security_patterns": library["counts"]["security_patterns"],
        "output": str(args.output.resolve()),
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
