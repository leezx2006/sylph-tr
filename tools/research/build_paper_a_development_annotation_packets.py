#!/usr/bin/env python3
"""Build two independently ordered candidate-blind annotation packet sets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
from typing import Any, Mapping

from sylph_tr.adequacy.annotation import (
    make_blind_annotation_packet,
    make_family_annotation_template,
)


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DESIGN = ROOT / "benchmarks/semantic-drift/paper-a-development-32-v1-public.json"
DEFAULT_OUTPUT = ROOT / "artifacts/research/paper-a-development-annotation-v1"
SEEDS = {"a": 2026082501, "b": 2026082502}
TEMPLATE_KINDS = (
    "tamarin_action_producer_coverage",
    "tamarin_positive_trace",
    "action_signature",
    "property_present",
    "state_linearity",
    "compromise_scope",
    "contract_component_policy",
    "native_action_argument",
    "native_formula_action",
    "native_formula_action_absent",
)
INTERPRETATION_RULES = (
    "T+ records at least one complete honest execution reaching each acceptance trigger.",
    "T- records each explicitly forbidden attacker outcome or unauthorized acceptance alternative.",
    "B records identity, session, payload, and freshness bindings named by the requirement.",
    "X records permitted compromise subjects and timing, or an explicit not-applicable rationale.",
    "Every component must be marked covered or not_applicable; omission is not a negative judgment.",
)


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(value, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def build_packets(design_path: Path, output: Path) -> dict[str, Any]:
    design = json.loads(design_path.read_text(encoding="utf-8"))
    requirements = design.get("requirements") if isinstance(design, Mapping) else None
    if not isinstance(requirements, list) or len(requirements) != 32:
        raise ValueError("exactly 32 frozen development requirements are required")
    templates = {
        str(row["family"]): make_family_annotation_template(
            template_id=f"paper-a-dev32-{row['family']}-v1",
            protocol_family=str(row["family"]),
            allowed_obligation_kinds=TEMPLATE_KINDS,
            interpretation_rules=INTERPRETATION_RULES,
        )
        for row in requirements
    }
    write_json(output / "family-templates.json", templates)
    indexes: dict[str, list[dict[str, Any]]] = {}
    for annotator, seed in SEEDS.items():
        order = list(requirements)
        random.Random(seed).shuffle(order)
        rows: list[dict[str, Any]] = []
        for position, requirement in enumerate(order, start=1):
            blinded_id = f"{annotator.upper()}-{position:03d}"
            packet = make_blind_annotation_packet(
                packet_id=f"paper-a-dev32-v1-{requirement['case_id']}",
                protocol_id=str(requirement["protocol_id"]),
                split="development",
                requirement_text=str(requirement["input_packet"]["natural_language"]),
                protocol_family=str(requirement["family"]),
                family_template=templates[str(requirement["family"])],
            )
            target = output / f"annotator-{annotator}" / "packets" / f"{blinded_id}.packet.json"
            write_json(target, packet)
            rows.append({
                "blinded_id": blinded_id,
                "packet_id": packet["packet_id"],
                "packet_sha256": packet["packet_sha256"],
                "path": target.relative_to(output).as_posix(),
            })
        write_json(output / f"annotator-{annotator}" / "packet-index.json", rows)
        (output / f"annotator-{annotator}" / "submissions").mkdir(parents=True, exist_ok=True)
        indexes[annotator] = rows
    a_order = [row["packet_id"] for row in indexes["a"]]
    b_order = [row["packet_id"] for row in indexes["b"]]
    if a_order == b_order:
        raise AssertionError("annotator packet orders must be independently randomized")
    status = {
        "schema_version": "sylph-tr.paper-a-development-annotation-status/1.0",
        "status": "BLOCKED_PENDING_TWO_HUMANS",
        "scope": "development_gold_standard",
        "design_path": design_path.resolve().relative_to(ROOT).as_posix(),
        "design_file_sha256": file_hash(design_path),
        "design_sha256": design.get("design_sha256"),
        "requirements": 32,
        "annotator_packet_sets": 2,
        "completed_submissions": {"annotator_a": 0, "annotator_b": 0},
        "adjudicated_contracts": 0,
        "candidate_artifacts_in_packets": False,
        "same_agent_impersonation_permitted": False,
        "family_templates": len(templates),
        "information_flow_attestation_required": True,
        "error_independence_claimed": False,
        "unlock_condition": (
            "Two distinct humans independently submit all packets with candidate access attested false; "
            "conflicts are then adjudicated under the frozen workflow."
        ),
    }
    status["status_sha256"] = canonical_hash(status)
    write_json(output / "ANNOTATION-STATUS.json", status)
    write_text(output / "README.md", """# Paper A development annotation pack v1

Status: **BLOCKED_PENDING_TWO_HUMANS**.

Each annotator receives only their own `packets/` directory. Packets contain the
natural-language requirement, protocol label, allowed obligation kinds, and a
hash; they contain no generated Tamarin source, candidate property, proof
result, reference candidate, private oracle, or other annotator response.

For every packet, write an obligation JSON list independently. Submit it with
`tools/research/annotation_workflow.py submit --attest-candidate-blind`. The
attestation means the annotator did not inspect any candidate artifact. Two
distinct annotator codes are mandatory. Adjudication happens only after both
complete submissions are frozen.

This directory intentionally contains no synthetic or model-authored human
responses. Until two real people finish the workflow, it cannot support a
natural-prevalence or gold false-rejection claim.
""")
    hashes = {
        path.relative_to(output).as_posix(): file_hash(path)
        for path in sorted(output.rglob("*"))
        if path.is_file() and path.name != "HASHES.json"
    }
    write_json(output / "HASHES.json", hashes)
    return status


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--design", type=Path, default=DEFAULT_DESIGN)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    status = build_packets(args.design.resolve(), args.output.resolve())
    print(json.dumps(status, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
