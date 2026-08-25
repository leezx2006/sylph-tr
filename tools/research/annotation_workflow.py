"""Prepare, submit, and adjudicate candidate-blind requirement contracts."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from sylph_tr.adequacy.annotation import (
    adjudicate_annotations,
    make_blind_annotation_packet,
    make_family_annotation_template,
    submit_blind_annotation,
)


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _packet(args: argparse.Namespace) -> int:
    requirements = _read(args.requirements)
    if not isinstance(requirements, list):
        raise ValueError("requirements JSON must be a list")
    index = []
    for row in requirements:
        if not isinstance(row, dict):
            raise ValueError("each requirement must be an object")
        family_template = None
        if row.get("protocol_family"):
            family_template = make_family_annotation_template(
                template_id=str(row.get("template_id") or f"{row['protocol_family']}-v1"),
                protocol_family=str(row["protocol_family"]),
                allowed_obligation_kinds=[str(item) for item in row.get("allowed_obligation_kinds", [])],
                interpretation_rules=[str(item) for item in row.get("interpretation_rules", [])],
            )
        packet = make_blind_annotation_packet(
            packet_id=str(row["packet_id"]),
            protocol_id=str(row["protocol_id"]),
            split=str(row["split"]),
            requirement_text=str(row["requirement_text"]),
            protocol_family=str(row["protocol_family"]) if row.get("protocol_family") else None,
            family_template=family_template,
        )
        target = args.output_dir / f"{packet['packet_id']}.packet.json"
        _write(target, packet)
        index.append({"packet_id": packet["packet_id"], "packet_sha256": packet["packet_sha256"], "path": target.name})
    _write(args.output_dir / "packet-index.json", index)
    print(json.dumps({"packets": len(index), "output_dir": str(args.output_dir)}, indent=2))
    return 0


def _submit(args: argparse.Namespace) -> int:
    if not args.attest_candidate_blind:
        raise ValueError("--attest-candidate-blind is required")
    packet = _read(args.packet)
    obligations = _read(args.obligations)
    if not isinstance(obligations, list):
        raise ValueError("obligations JSON must be a list")
    dispositions = _read(args.component_dispositions) if args.component_dispositions else None
    access_attestation = {
        "candidate_artifacts_accessed": False,
        "generator_context_accessed": not args.attest_no_generator_context,
        "other_annotation_accessed": not args.attest_no_other_annotation,
        "direct_annotator_coordination": not args.attest_no_coordination,
    }
    submission = submit_blind_annotation(
        packet,
        annotator_code=args.annotator_code,
        obligations=obligations,
        candidate_access_attestation=False,
        component_dispositions=dispositions,
        access_attestation=access_attestation,
    )
    _write(args.output, submission)
    print(json.dumps({"submission_sha256": submission["submission_sha256"], "output": str(args.output)}, indent=2))
    return 0


def _adjudicate(args: argparse.Namespace) -> int:
    if not args.attest_candidate_blind:
        raise ValueError("--attest-candidate-blind is required")
    packet = _read(args.packet)
    left = _read(args.left)
    right = _read(args.right)
    obligations = _read(args.resolved_obligations)
    rationale = args.rationale_file.read_text(encoding="utf-8")
    result = adjudicate_annotations(
        packet,
        left,
        right,
        adjudicator_code=args.adjudicator_code,
        resolved_obligations=obligations,
        adjudication_rationale=rationale,
    )
    _write(args.output, result)
    print(json.dumps({"contract_sha256": result["contract_sha256"], "agreement": result["agreement"], "output": str(args.output)}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    packet = subparsers.add_parser("packet")
    packet.add_argument("--requirements", type=Path, required=True)
    packet.add_argument("--output-dir", type=Path, required=True)
    packet.set_defaults(handler=_packet)

    submit = subparsers.add_parser("submit")
    submit.add_argument("--packet", type=Path, required=True)
    submit.add_argument("--annotator-code", required=True)
    submit.add_argument("--obligations", type=Path, required=True)
    submit.add_argument("--output", type=Path, required=True)
    submit.add_argument("--attest-candidate-blind", action="store_true")
    submit.add_argument("--component-dispositions", type=Path)
    submit.add_argument("--attest-no-generator-context", action="store_true")
    submit.add_argument("--attest-no-other-annotation", action="store_true")
    submit.add_argument("--attest-no-coordination", action="store_true")
    submit.set_defaults(handler=_submit)

    adjudicate = subparsers.add_parser("adjudicate")
    adjudicate.add_argument("--packet", type=Path, required=True)
    adjudicate.add_argument("--left", type=Path, required=True)
    adjudicate.add_argument("--right", type=Path, required=True)
    adjudicate.add_argument("--resolved-obligations", type=Path, required=True)
    adjudicate.add_argument("--rationale-file", type=Path, required=True)
    adjudicate.add_argument("--adjudicator-code", required=True)
    adjudicate.add_argument("--output", type=Path, required=True)
    adjudicate.add_argument("--attest-candidate-blind", action="store_true")
    adjudicate.set_defaults(handler=_adjudicate)

    args = parser.parse_args()
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
