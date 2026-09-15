"""Calibrate the Paper-B security endpoint v2 against real Tamarin."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_security_endpoint import (  # noqa: E402
    evaluate_paper_b_security_endpoint,
    load_semantic_fidelity_trust_store,
    make_semantic_fidelity_evidence,
    paper_b_property_bundle,
    paper_b_required_actions_v2,
)


CASES = (
    ("auth-positive", ("authentication",), True),
    ("auth-negative", ("authentication",), False),
    ("secrecy-positive", ("secrecy",), True),
    ("secrecy-negative", ("secrecy",), False),
    ("forward-secrecy-positive", ("secrecy", "forward_secrecy"), True),
    ("forward-secrecy-negative", ("secrecy", "forward_secrecy"), False),
)


def canonical_hash(value: object) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "security-endpoint-v2-fixtures",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "v7-security-endpoint" / "calibration",
    )
    parser.add_argument(
        "--tamarin",
        type=Path,
        default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd",
    )
    parser.add_argument("--timeout-seconds", type=float, default=120.0)
    parser.add_argument("--evaluator", default="frozen-v2-fixture-oracle/1")
    parser.add_argument("--evaluator-private-key", type=Path, required=True)
    parser.add_argument("--semantic-fidelity-trust-store", type=Path, required=True)
    args = parser.parse_args()

    fixtures = args.fixtures.resolve()
    output = args.output_dir.resolve()
    proof_sources = output / "proof-sources"
    proof_sources.mkdir(parents=True, exist_ok=True)
    private_key = args.evaluator_private_key.resolve().read_bytes()
    trusted_evaluators = load_semantic_fidelity_trust_store(
        args.semantic_fidelity_trust_store.resolve()
    )
    if args.evaluator not in trusted_evaluators:
        raise ValueError("calibration evaluator is not allowlisted by the trust store")
    rows = []
    for case_name, properties, expected_security in CASES:
        task = {
            "task_id": case_name,
            "security_interface_version": "2.0",
            "security_properties": ["executability", *properties],
        }
        task["required_actions"] = paper_b_required_actions_v2(task)
        source = (fixtures / f"{case_name}.spthy").read_text(encoding="utf-8")
        bundle = paper_b_property_bundle(task)
        checks = {name: True for name in bundle["required_fidelity_checks"]}
        evaluation_report_sha256 = canonical_hash(
            {
                "schema_version": "sylph-tr.fixture-fidelity-report/1.0",
                "case": case_name,
                "candidate_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
                "checks": checks,
            }
        )
        evidence = make_semantic_fidelity_evidence(
            source,
            bundle,
            checks=checks,
            evaluator=args.evaluator,
            signing_private_key=private_key,
            evaluation_report_sha256=evaluation_report_sha256,
        )
        result = evaluate_paper_b_security_endpoint(
            source,
            task,
            output_path=proof_sources / f"{case_name}.spthy",
            tamarin=str(args.tamarin.resolve()),
            timeout_seconds=args.timeout_seconds,
            semantic_fidelity_evidence=evidence,
            trusted_semantic_fidelity_evaluators=trusted_evaluators,
        )
        passed = (
            result["executability_proved"] is True
            and result["security_goal_proved"] is expected_security
        )
        rows.append(
            {
                "case": case_name,
                "properties": list(properties),
                "expected_security_goal_proved": expected_security,
                "observed_status": result["status"],
                "executability_proved": result["executability_proved"],
                "security_goal_proved": result["security_goal_proved"],
                "primary_endpoint_passed": result["primary_endpoint_passed"],
                "proof_verdicts": [
                    {
                        "lemma": proof["lemma"],
                        "status": proof["status"],
                        "steps": proof["steps"],
                    }
                    for proof in result["proofs"]
                ],
                "calibration_passed": passed,
            }
        )
    report = {
        "schema_version": "sylph-tr.paper-b-v7-endpoint-calibration/1.0",
        "case_count": len(rows),
        "all_passed": all(row["calibration_passed"] for row in rows),
        "rows": rows,
    }
    report["report_sha256"] = canonical_hash(report)
    (output / "summary.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    lines = [
        "# Paper B V7 security endpoint calibration",
        "",
        f"- Real Tamarin cases: {len(rows)}",
        f"- All expected verdicts matched: `{str(report['all_passed']).lower()}`",
        f"- Report SHA-256: `{report['report_sha256']}`",
        "",
        "| Case | Executability | Security expected/observed | Calibration |",
        "|---|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| `{row['case']}` | {row['executability_proved']} | "
            f"{row['expected_security_goal_proved']}/{row['security_goal_proved']} | "
            f"{row['calibration_passed']} |"
        )
    (output / "REPORT.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
