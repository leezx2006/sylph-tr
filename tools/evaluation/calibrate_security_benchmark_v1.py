#!/usr/bin/env python3
"""Calibrate every seed reference/mutation with the real Tamarin backend."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.security_benchmark import canonical_sha256  # noqa: E402
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


BENCHMARK = ROOT / "benchmarks" / "paper-b" / "security-benchmark-v1"
OUTPUT = ROOT / "artifacts" / "paper-b-full" / "v8-security-benchmark-calibration"
FINAL_END = re.compile(r"(?im)^\s*end\s*$")


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def _inject(source: str, includes: list[str]) -> str:
    matches = list(FINAL_END.finditer(source))
    if not matches:
        raise ValueError("model has no final end marker")
    marker = matches[-1]
    return source[:marker.start()].rstrip() + "\n\n" + "\n\n".join(text.strip() for text in includes) + "\n\nend\n"


def _proof_record(result: Any) -> dict[str, Any]:
    row = asdict(result)
    stdout, stderr = row.pop("stdout"), row.pop("stderr")
    row["stdout_sha256"] = hashlib.sha256(stdout.encode("utf-8")).hexdigest()
    row["stderr_sha256"] = hashlib.sha256(stderr.encode("utf-8")).hexdigest()
    row["stdout_tail"] = "\n".join(stdout.splitlines()[-30:])
    row["stderr_tail"] = "\n".join(stderr.splitlines()[-30:])
    return row


def _legacy_obligations(private: Path) -> tuple[list[dict[str, str]], list[str]]:
    oracle = yaml.safe_load((private / "oracle.yaml").read_text(encoding="utf-8"))
    obligations: list[dict[str, str]] = []
    includes: list[str] = []
    for section in ("executability", "properties"):
        include = str(oracle[section]["hidden_lemmas"])
        includes.append((private / include).read_text(encoding="utf-8"))
        for item in oracle[section]["obligations"]:
            obligations.append({
                "lemma": str(item["lemma"]),
                "trace_quantifier": "exists-trace" if section == "executability" else "all-traces",
                "expected": str(item["expected"]),
                "category": str(item["category"]),
            })
    return obligations, includes


def _run_case(
    *,
    case_id: str,
    model_source: str,
    obligations: list[dict[str, str]],
    includes: list[str],
    output_path: Path,
    tamarin: str,
    timeout: float,
) -> dict[str, Any]:
    proof_source = _inject(model_source, includes) if includes else model_source
    proof_path = output_path.with_suffix(".spthy")
    proof_path.parent.mkdir(parents=True, exist_ok=True)
    proof_path.write_text(proof_source, encoding="utf-8", newline="\n")
    proofs = []
    for obligation in obligations:
        result = run_proof(
            proof_path,
            obligation["lemma"],
            obligation["trace_quantifier"],
            ProofConfig(tamarin=tamarin, timeout_seconds=timeout),
        )
        row = _proof_record(result)
        row.update({"expected": obligation["expected"], "category": obligation["category"]})
        row["expected_match"] = row["status"] == obligation["expected"]
        proofs.append(row)
    body = {
        "schema_version": "sylph-tr.security-benchmark-calibration-case/1.0",
        "case_id": case_id,
        "model_sha256": hashlib.sha256(model_source.encode("utf-8")).hexdigest(),
        "proof_source_sha256": hashlib.sha256(proof_source.encode("utf-8")).hexdigest(),
        "all_expected_verdicts_matched": all(row["expected_match"] for row in proofs),
        "executability_proved": all(row["status"] == "verified" for row in proofs if row["category"] == "executability"),
        "security_goal_proved": all(row["status"] == "verified" for row in proofs if row["category"] != "executability"),
        "proofs": proofs,
        "attack_traces": [row["attack_trace"] for row in proofs if row.get("attack_trace")],
    }
    record = {**body, "record_sha256": canonical_sha256(body)}
    _write_json(output_path, record)
    return record


def calibrate(benchmark: Path, output: Path, tamarin: str, timeout: float) -> dict[str, Any]:
    if output.exists():
        shutil.rmtree(output)
    generation_records = []
    for private in sorted((benchmark / "generation" / "private").iterdir()):
        if not private.is_dir():
            continue
        property_doc = json.loads((private / "property-ast.json").read_text(encoding="utf-8"))
        obligations = [
            {
                "lemma": row["lemma_name"],
                "trace_quantifier": row["trace_quantifier"],
                "expected": row["expected_reference_verdict"],
                "category": row["category"],
            }
            for row in property_doc["properties"]
        ]
        includes: list[str] = []
        if (private / "oracle.yaml").is_file():
            obligations, includes = _legacy_obligations(private)
        elif (private / "hidden_properties.spthy.inc").is_file():
            includes = [(private / "hidden_properties.spthy.inc").read_text(encoding="utf-8")]
        generation_records.append(_run_case(
            case_id=private.name,
            model_source=(private / "reference.spthy").read_text(encoding="utf-8"),
            obligations=obligations,
            includes=includes,
            output_path=output / "generation" / f"{private.name}.json",
            tamarin=tamarin,
            timeout=timeout,
        ))

    repair_records = []
    public_rows = {
        row["task_id"]: row
        for row in (
            json.loads(line)
            for line in (benchmark / "repair" / "public" / "tasks.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    }
    for private in sorted(path for path in (benchmark / "repair" / "private").iterdir() if path.is_dir()):
        truth = json.loads((private / "ground-truth.json").read_text(encoding="utf-8"))
        expected = truth["expected_tamarin_verdicts"]
        includes: list[str] = []
        if (private / "oracle.yaml").is_file():
            obligations, includes = _legacy_obligations(private)
            for row in obligations:
                row["expected"] = expected[row["lemma"]]
            model_source = (benchmark / public_rows[private.name]["defective_model_path"]).read_text(encoding="utf-8")
        else:
            model_source = (private / "defective-with-oracle.spthy").read_text(encoding="utf-8")
            includes = [(private / "hidden_properties.spthy.inc").read_text(encoding="utf-8")]
            obligations = [
                {"lemma": "SylphTR_NSL_ResponderAuthentication", "trace_quantifier": "all-traces", "expected": expected["SylphTR_NSL_ResponderAuthentication"], "category": "authentication"},
                {"lemma": "honest_execution_possible", "trace_quantifier": "exists-trace", "expected": expected["honest_execution_possible"], "category": "executability"},
            ]
        repair_records.append(_run_case(
            case_id=private.name,
            model_source=model_source,
            obligations=obligations,
            includes=includes,
            output_path=output / "repair" / f"{private.name}.json",
            tamarin=tamarin,
            timeout=timeout,
        ))

    body = {
        "schema_version": "sylph-tr.security-benchmark-calibration-report/1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tamarin_command": tamarin,
        "generation_cases": len(generation_records),
        "repair_cases": len(repair_records),
        "generation_expected_match_count": sum(row["all_expected_verdicts_matched"] for row in generation_records),
        "repair_expected_match_count": sum(row["all_expected_verdicts_matched"] for row in repair_records),
        "all_expected_verdicts_matched": all(row["all_expected_verdicts_matched"] for row in generation_records + repair_records),
        "repair_attack_trace_count": sum(len(row["attack_traces"]) for row in repair_records),
        "generation_records": [{"case_id": row["case_id"], "record_sha256": row["record_sha256"], "executability_proved": row["executability_proved"], "security_goal_proved": row["security_goal_proved"]} for row in generation_records],
        "repair_records": [{"case_id": row["case_id"], "record_sha256": row["record_sha256"], "executability_proved": row["executability_proved"], "security_goal_proved": row["security_goal_proved"], "attack_trace_count": len(row["attack_traces"])} for row in repair_records],
        "claim_boundary": "Seed-set calibration only; expert review and held-out model evaluation have not been performed.",
    }
    report = {**body, "report_sha256": canonical_sha256(body)}
    _write_json(output / "REPORT.json", report)
    lines = [
        "# Security benchmark v1 calibration",
        "",
        f"- Generation references matching expected verdicts: {report['generation_expected_match_count']}/{report['generation_cases']}",
        f"- Repair mutations matching expected verdicts: {report['repair_expected_match_count']}/{report['repair_cases']}",
        f"- Extracted real Tamarin attack traces: {report['repair_attack_trace_count']}",
        f"- All expected verdicts matched: `{str(report['all_expected_verdicts_matched']).lower()}`",
        f"- Report SHA-256: `{report['report_sha256']}`",
        "",
        "This is calibration evidence, not an LLM benchmark result. Independent expert review remains pending.",
        "",
    ]
    (output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark", type=Path, default=BENCHMARK)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--tamarin", default=str(ROOT / "tools" / "environment" / "tamarin-wsl.cmd"))
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()
    report = calibrate(args.benchmark.resolve(), args.output.resolve(), args.tamarin, args.timeout)
    print(json.dumps({key: report[key] for key in ("generation_cases", "repair_cases", "generation_expected_match_count", "repair_expected_match_count", "repair_attack_trace_count", "all_expected_verdicts_matched", "report_sha256")}, ensure_ascii=False, indent=2))
    return 0 if report["all_expected_verdicts_matched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
