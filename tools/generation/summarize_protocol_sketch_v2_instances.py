"""Merge independently generated v2 instance reports into an auditable matrix."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any


def _load_group(paths: list[Path]) -> dict[str, dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        for row in document.get("results", []):
            merged[str(row["sketch_id"])] = row
    return merged


def _summarize(rows: dict[str, dict[str, Any]]) -> dict[str, Any]:
    details = []
    for sketch_id, row in sorted(rows.items()):
        proofs = row.get("proofs", [])
        exists = [p for p in proofs if p.get("trace_quantifier") == "exists-trace"]
        security = [p for p in proofs if p.get("trace_quantifier") != "exists-trace"]
        details.append({
            "sketch_id": sketch_id,
            "model_sha256": row.get("model_sha256"),
            "local_derivability_passed": row.get("local_derivability", {}).get("passed") is True,
            "sealed_rules": row.get("rule_seals", {}).get("sealed_rule_count", 0),
            "expected_rules": row.get("rule_seals", {}).get("expected_rule_count", 0),
            "rule_seal_passed": row.get("rule_seals", {}).get("passed") is True,
            "wellformedness_passed": row.get("static_check", {}).get("status") == "passed",
            "executability_proved": bool(exists) and all(p.get("status") == "verified" for p in exists),
            "security_goal_proved": bool(security) and all(p.get("status") == "verified" for p in security),
            "proofs": {str(p.get("lemma")): p.get("status") for p in proofs},
            "accepted": row.get("accepted") is True,
        })
    return {
        "family_count": len(details),
        "accepted_count": sum(row["accepted"] for row in details),
        "local_derivability_count": sum(row["local_derivability_passed"] for row in details),
        "rule_seal_count": sum(row["rule_seal_passed"] for row in details),
        "wellformedness_count": sum(row["wellformedness_passed"] for row in details),
        "executability_count": sum(row["executability_proved"] for row in details),
        "security_goal_count": sum(row["security_goal_proved"] for row in details),
        "sealed_rules": sum(int(row["sealed_rules"]) for row in details),
        "details": details,
    }


def _markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Certified executable sketch v2 instance report",
        "",
        "This report records fresh instance-level Tamarin evidence. Signed template certificates are not counted as instance proofs.",
        "",
        "| Instance | Families | Accepted | Rule Seal | Wellformed | Executability | Security goals | Sealed rules |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for label, group in report["instances"].items():
        lines.append(
            f"| {label} | {group['family_count']} | {group['accepted_count']} | "
            f"{group['rule_seal_count']} | {group['wellformedness_count']} | "
            f"{group['executability_count']} | {group['security_goal_count']} | {group['sealed_rules']} |"
        )
    lines.extend(["", "## Per-family endpoint", "", "| Instance | Sketch | Seal | Wellformed | Exec | Security | Accepted |", "|---|---|---:|---:|---:|---:|---:|"])
    for label, group in report["instances"].items():
        for row in group["details"]:
            mark = lambda value: "yes" if value else "no"
            lines.append(
                f"| {label} | `{row['sketch_id']}` | {mark(row['rule_seal_passed'])} | "
                f"{mark(row['wellformedness_passed'])} | {mark(row['executability_proved'])} | "
                f"{mark(row['security_goal_proved'])} | {mark(row['accepted'])} |"
            )
    lines.extend([
        "",
        "## Claim boundary",
        "",
        "These results establish syntax/wellformedness and the declared symbolic trace properties for the exact generated models under their fixed Dolev-Yao threat models. They do not establish full-standard conformance, computational security, implementation security, or natural-language semantic fidelity.",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--instance-a", type=Path, nargs="+", required=True)
    parser.add_argument("--instance-b", type=Path, nargs="+", required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    args = parser.parse_args()
    inputs = {"A": args.instance_a, "B": args.instance_b}
    report = {
        "schema_version": "sylph-tr.certified-sketch-instance-matrix/2.0",
        "built_at": datetime.now(timezone.utc).isoformat(),
        "inputs": {
            label: [
                {"path": str(path.resolve()), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                for path in paths
            ]
            for label, paths in inputs.items()
        },
        "instances": {label: _summarize(_load_group(paths)) for label, paths in inputs.items()},
        "template_certificate_used_as_instance_proof": False,
    }
    report["accepted"] = all(
        group["family_count"] == 15 and group["accepted_count"] == 15
        for group in report["instances"].values()
    )
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_md.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    args.output_md.write_text(_markdown(report), encoding="utf-8")
    print(json.dumps({"accepted": report["accepted"], "instances": {k: {x: v for x, v in g.items() if x != "details"} for k, g in report["instances"].items()}, "output_json": str(args.output_json.resolve()), "output_md": str(args.output_md.resolve())}, ensure_ascii=False, indent=2))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
