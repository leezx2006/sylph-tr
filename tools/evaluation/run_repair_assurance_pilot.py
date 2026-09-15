#!/usr/bin/env python3
"""Run the six-case semantic-preservation and counterfactual repair pilot."""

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
from typing import Any, Mapping

import yaml


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.repair_assurance import (  # noqa: E402
    build_conservative_relevance_range,
    build_counterfactual_repair_evidence,
    build_semantic_preservation_certificate,
)
from sylph_tr.benchmark.semantic import parse_semantic_model  # noqa: E402
from sylph_tr.benchmark.security_benchmark import (  # noqa: E402
    canonical_sha256,
    file_sha256,
    load_public_tasks,
)
from sylph_tr.verification.proofs import ProofConfig, run_proof  # noqa: E402


BENCHMARK = ROOT / "benchmarks" / "paper-b" / "security-benchmark-v1"
OUTPUT = ROOT / "artifacts" / "paper-b-full" / "v9-repair-assurance-pilot"
FINAL_END = re.compile(r"(?im)^\s*end\s*$")


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def _inject(source: str, includes: list[str]) -> str:
    matches = list(FINAL_END.finditer(source))
    if not matches:
        raise ValueError("model has no final end marker")
    marker = matches[-1]
    return source[:marker.start()].rstrip() + "\n\n" + "\n\n".join(row.strip() for row in includes) + "\n\nend\n"


def _proof_record(result: Any, obligation: Mapping[str, str]) -> dict[str, Any]:
    row = asdict(result)
    stdout, stderr = row.pop("stdout"), row.pop("stderr")
    row.update(
        {
            "category": obligation["category"],
            "expected": obligation["expected"],
            "expected_match": row["status"] == obligation["expected"],
            "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
            "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
            "stdout_tail": "\n".join(stdout.splitlines()[-20:]),
            "stderr_tail": "\n".join(stderr.splitlines()[-20:]),
        }
    )
    return row


def _obligations(private: Path, expected: Mapping[str, str]) -> tuple[list[dict[str, str]], list[str]]:
    oracle = yaml.safe_load((private / "oracle.yaml").read_text(encoding="utf-8"))
    obligations, includes = [], []
    for section in ("executability", "properties"):
        include_name = str(oracle[section]["hidden_lemmas"])
        includes.append((private / include_name).read_text(encoding="utf-8"))
        for item in oracle[section]["obligations"]:
            lemma = str(item["lemma"])
            obligations.append(
                {
                    "lemma": lemma,
                    "trace_quantifier": "exists-trace" if section == "executability" else "all-traces",
                    "category": str(item["category"]),
                    "expected": str(expected.get(lemma, "verified")),
                }
            )
    return obligations, includes


def _run_model(
    source: str,
    *,
    obligations: list[dict[str, str]],
    includes: list[str],
    output_path: Path,
    tamarin: str,
    timeout: float,
) -> list[dict[str, Any]]:
    proof_source = _inject(source, includes)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(proof_source, encoding="utf-8", newline="\n")
    config = ProofConfig(tamarin=tamarin, timeout_seconds=timeout)
    return [
        _proof_record(
            run_proof(output_path, row["lemma"], row["trace_quantifier"], config),
            row,
        )
        for row in obligations
    ]


def _changed_rules(before: str, after: str) -> list[str]:
    def rows(source: str) -> dict[str, Any]:
        model = parse_semantic_model([source])
        return {rule.name: asdict(rule) for rule in model.rules}

    left, right = rows(before), rows(after)
    return sorted(name for name in set(left) | set(right) if left.get(name) != right.get(name))


def _artifact_bundle_sha256(paths: list[Path]) -> str:
    return canonical_sha256(
        [{"name": path.name, "sha256": file_sha256(path)} for path in paths]
    )


def run(benchmark: Path, output: Path, tamarin: str, timeout: float) -> dict[str, Any]:
    if output.exists():
        shutil.rmtree(output)
    tasks = load_public_tasks(benchmark, "repair")
    records = []
    for task in tasks:
        task_id = str(task["task_id"])
        private = benchmark / "repair" / "private" / task_id
        defective_path = benchmark / str(task["defective_model_path"])
        fixed_path = private / "reference-fix.spthy"
        defective = defective_path.read_text(encoding="utf-8")
        fixed = fixed_path.read_text(encoding="utf-8")
        truth = json.loads((private / "ground-truth.json").read_text(encoding="utf-8"))
        expected_before = dict(truth["expected_tamarin_verdicts"])
        before_obligations, includes = _obligations(private, expected_before)
        after_obligations, _ = _obligations(private, {})
        case_output = output / "cases" / task_id
        before_proofs = _run_model(
            defective,
            obligations=before_obligations,
            includes=includes,
            output_path=case_output / "defective-with-hidden-oracle.spthy",
            tamarin=tamarin,
            timeout=timeout,
        )
        after_proofs = _run_model(
            fixed,
            obligations=after_obligations,
            includes=includes,
            output_path=case_output / "repaired-with-hidden-oracle.spthy",
            tamarin=tamarin,
            timeout=timeout,
        )
        semantic_contract_path = private / "semantic_contract.yaml"
        property_paths = [
            private / "oracle.yaml",
            private / "hidden_reachability.spthy.inc",
            private / "hidden_properties.spthy.inc",
            private / "property-ast.json",
        ]
        threat_path = private / "threat-model.json"
        semantic_contract = semantic_contract_path.read_text(encoding="utf-8")
        packet_body = {
            "public_task": task,
            "semantic_contract_sha256": file_sha256(semantic_contract_path),
            "property_oracle_sha256": _artifact_bundle_sha256(property_paths),
            "threat_model_sha256": file_sha256(threat_path),
        }
        requirement_packet_sha256 = canonical_sha256(packet_body)
        preservation = build_semantic_preservation_certificate(
            defective,
            fixed,
            semantic_contract_source=semantic_contract,
            required_actions=list(task["visible_event_interface"]),
            requirement_packet_sha256=requirement_packet_sha256,
            property_oracle_sha256=packet_body["property_oracle_sha256"],
            threat_model_sha256=packet_body["threat_model_sha256"],
            after_proof_results=after_proofs,
        )
        attack_traces = [row["attack_trace"] for row in before_proofs if row.get("attack_trace")]
        relevance = [
            build_conservative_relevance_range(defective, trace)
            for trace in attack_traces
        ]
        changed = _changed_rules(defective, fixed)
        counterfactual = build_counterfactual_repair_evidence(
            mutation_ground_truth=truth,
            relevance_ranges=relevance,
            before_proof_results=before_proofs,
            after_proof_results=after_proofs,
            actual_changed_rule_names=changed,
            preservation_certificate=preservation,
        )
        body = {
            "schema_version": "sylph-tr.repair-assurance-pilot-case/1.0",
            "task_id": task_id,
            "requirement_packet": packet_body,
            "requirement_packet_sha256": requirement_packet_sha256,
            "defective_source_sha256": hashlib.sha256(defective.encode("utf-8")).hexdigest(),
            "repaired_source_sha256": hashlib.sha256(fixed.encode("utf-8")).hexdigest(),
            "before_proofs": before_proofs,
            "after_proofs": after_proofs,
            "semantic_preservation_certificate": preservation,
            "conservative_relevance_ranges": relevance,
            "counterfactual_repair_evidence": counterfactual,
        }
        record = {**body, "record_sha256": canonical_sha256(body)}
        _write_json(case_output / "result.json", record)
        records.append(record)

    total = len(records)
    preservation_count = sum(row["semantic_preservation_certificate"]["passed"] for row in records)
    counterfactual_count = sum(row["counterfactual_repair_evidence"]["passed"] for row in records)
    range_count = sum(
        row["counterfactual_repair_evidence"]["checks"]["patch_lies_within_conservative_relevance_range"]
        for row in records
    )
    attack_elimination_count = sum(
        row["counterfactual_repair_evidence"]["checks"]["all_observed_attacks_eliminated_after_intervention"]
        for row in records
    )
    localization_scores = [
        row["counterfactual_repair_evidence"]["localization_score"]
        for row in records
    ]
    macro_rule_precision = round(
        sum(row["precision"] for row in localization_scores) / total, 6
    )
    macro_rule_recall = round(
        sum(row["recall"] for row in localization_scores) / total, 6
    )
    macro_rule_f1 = round(
        sum(row["f1"] for row in localization_scores) / total, 6
    )
    exact_rule_set_match_count = sum(
        row["exact_rule_set_match"] for row in localization_scores
    )
    body = {
        "schema_version": "sylph-tr.repair-assurance-pilot-report/1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "case_count": total,
        "semantic_preservation_pass_count": preservation_count,
        "counterfactual_evidence_pass_count": counterfactual_count,
        "patch_within_conservative_range_count": range_count,
        "attack_elimination_count": attack_elimination_count,
        "macro_fault_rule_precision": macro_rule_precision,
        "macro_fault_rule_recall": macro_rule_recall,
        "macro_fault_rule_f1": macro_rule_f1,
        "exact_fault_rule_set_match_count": exact_rule_set_match_count,
        "real_tamarin_expected_match": all(
            proof["expected_match"]
            for row in records
            for proof in row["before_proofs"] + row["after_proofs"]
        ),
        "cases": [
            {
                "task_id": row["task_id"],
                "semantic_preservation": row["semantic_preservation_certificate"]["passed"],
                "counterfactual_evidence": row["counterfactual_repair_evidence"]["passed"],
                "changed_rules": row["counterfactual_repair_evidence"]["actual_changed_rule_names"],
                "relevance_rules": row["counterfactual_repair_evidence"]["conservative_relevance_rule_names"],
                "attacked_lemmas": row["counterfactual_repair_evidence"]["attacked_lemmas"],
                "fault_rule_precision": row["counterfactual_repair_evidence"]["localization_score"]["precision"],
                "fault_rule_recall": row["counterfactual_repair_evidence"]["localization_score"]["recall"],
                "record_sha256": row["record_sha256"],
            }
            for row in records
        ],
        "claim_boundary": (
            "Six injected-mutation counterfactuals over the calibrated seed fragment; "
            "not evidence of unique/minimal causes or unrestricted semantic equivalence."
        ),
    }
    report = {**body, "report_sha256": canonical_sha256(body)}
    _write_json(output / "REPORT.json", report)
    table = [
        "# Repair assurance pilot",
        "",
        f"- Cases: {total}",
        f"- Bounded semantic preservation: {preservation_count}/{total}",
        f"- Attack eliminated by counterfactual repair: {attack_elimination_count}/{total}",
        f"- Patch inside conservative relevance range: {range_count}/{total}",
        f"- Complete counterfactual evidence: {counterfactual_count}/{total}",
        f"- Macro fault-rule precision: {macro_rule_precision:.3f}",
        f"- Macro fault-rule recall: {macro_rule_recall:.3f}",
        f"- Macro fault-rule F1: {macro_rule_f1:.3f}",
        f"- Exact fault-rule set match: {exact_rule_set_match_count}/{total}",
        f"- All real Tamarin verdicts matched: `{str(report['real_tamarin_expected_match']).lower()}`",
        f"- Report SHA-256: `{report['report_sha256']}`",
        "",
        "| Task | Semantic preservation | Attack eliminated | In range | Precision | Recall | Counterfactual |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in records:
        evidence = row["counterfactual_repair_evidence"]
        table.append(
            f"| `{row['task_id']}` | {row['semantic_preservation_certificate']['passed']} | "
            f"{evidence['checks']['all_observed_attacks_eliminated_after_intervention']} | "
            f"{evidence['checks']['patch_lies_within_conservative_relevance_range']} | "
            f"{evidence['localization_score']['precision']:.3f} | "
            f"{evidence['localization_score']['recall']:.3f} | {evidence['passed']} |"
        )
    table.extend(
        [
            "",
            "The slice is reported only as a conservative may-relevance range. Recall is complete in this seed pilot, but low precision and zero exact matches show systematic over-approximation. The counterfactual establishes sufficiency for the injected mutation after bounded semantic preservation; it does not establish necessity, uniqueness, or minimality.",
            "",
        ]
    )
    (output / "REPORT.md").write_text("\n".join(table), encoding="utf-8", newline="\n")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark", type=Path, default=BENCHMARK)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--tamarin", default=str(ROOT / "tools" / "environment" / "tamarin-wsl.cmd"))
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()
    report = run(args.benchmark.resolve(), args.output.resolve(), args.tamarin, args.timeout)
    summary = {key: report[key] for key in (
        "case_count",
        "semantic_preservation_pass_count",
        "attack_elimination_count",
        "macro_fault_rule_precision",
        "macro_fault_rule_recall",
        "macro_fault_rule_f1",
        "exact_fault_rule_set_match_count",
        "patch_within_conservative_range_count",
        "counterfactual_evidence_pass_count",
        "real_tamarin_expected_match",
        "report_sha256",
    )}
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if (
        report["real_tamarin_expected_match"]
        and report["semantic_preservation_pass_count"] == report["case_count"]
        and report["counterfactual_evidence_pass_count"] == report["case_count"]
    ) else 1


if __name__ == "__main__":
    raise SystemExit(main())
