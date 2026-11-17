"""Retrospectively audit existing accepted LLM outputs without new model calls."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from sylph_tr.adequacy.api import requirement_contract
from sylph_tr.adequacy.legacy import assess_semantic_adequacy
from sylph_tr.generation import normalize_protocol_dsl_representation


ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "benchmarks/effectiveness/typed-dsl-evaluation-v1.json"
WORKFLOWS = (
    ROOT / "artifacts/kb-rag-production-20260816/effectiveness-pilot-postfix/workflows/tdsl-01-01__closed_book.json",
    ROOT / "artifacts/kb-rag-production-20260816/effectiveness-pilot-postfix/workflows/tdsl-01-01__hybrid.json",
)


def _contract(case: dict[str, Any]) -> dict[str, Any]:
    case_input = case["input"]
    executable, agreement, secrecy = case_input["security_goals"]
    requirement_text = "\n".join(
        [
            case_input["natural_language"],
            case_input["threat_model"],
            *case_input["security_goals"],
            case_input["modeling_notes"],
        ]
    )
    return requirement_contract(
        contract_id="retrospective-tdsl-01-01-v1",
        protocol_id="symmetric_transport",
        requirement_text=requirement_text,
        independence_level="structural_only",
        # This audit was designed after the stored candidates existed.  It is
        # useful engineering evidence but cannot be publication ground truth.
        candidate_model_access=True,
        obligations=[
            {"id": "goal_executable", "kind": "goal_property", "goal": executable, "kind_equals": "exists_trace"},
            {"id": "goal_agreement", "kind": "goal_property", "goal": agreement, "minimum_kind": "noninjective_agreement"},
            {"id": "goal_secrecy", "kind": "goal_property", "goal": secrecy, "kind_equals": "secrecy"},
            {
                "id": "fresh_protected_session_secret",
                "kind": "semantic_slot",
                "selector": {"type": "nonce", "owner": "Alice", "fresh_at_role": "Alice"},
                "transition_bindings": [
                    {"role": "Alice", "field": "send", "operator": "symmetric_encrypt"},
                    {"role": "Bob", "field": "receive", "operator": "symmetric_encrypt"},
                ],
                "property_bindings": [
                    {"goal": executable, "mode": "all_events"},
                    {"goal": agreement, "mode": "all_events"},
                    {"goal": secrecy, "mode": "secret"},
                ],
                "cardinality": 1,
            },
        ],
    )


def run() -> dict[str, Any]:
    dataset = json.loads(DATASET.read_text(encoding="utf-8"))
    case = next(row for row in dataset["cases"] if row["id"] == "tdsl-01-01")
    contract = _contract(case)
    rows: list[dict[str, Any]] = []
    for path in WORKFLOWS:
        workflow = json.loads(path.read_text(encoding="utf-8"))
        normalized = workflow.get("dsl_validation", {}).get("protocol_dsl")
        candidate = normalized if isinstance(normalized, dict) else workflow["protocol_dsl"]
        candidate, normalization_records = normalize_protocol_dsl_representation(candidate)
        certificate = assess_semantic_adequacy(candidate, contract)
        rows.append(
            {
                "workflow": path.relative_to(ROOT).as_posix(),
                "condition": path.stem.split("__", 1)[-1],
                "accepted_by_original_pipeline": bool(workflow.get("accepted")),
                "recorded_tamarin_return_code": workflow.get("verification", {}).get("return_code"),
                "model_calls": workflow.get("model_calls"),
                "total_tokens": workflow.get("model_usage_summary", {}).get("total_tokens"),
                "adequacy_passed": certificate["adequacy_passed"],
                "publication_eligible": certificate["publication_eligible"],
                "failed_obligation_ids": certificate["failed_obligation_ids"],
                "normalization_codes": [row["code"] for row in normalization_records],
                "certificate_sha256": certificate["certificate_sha256"],
            }
        )
    report = {
        "schema_version": "sylph-tr.natural-output-retrospective/1.0",
        "audit_id": "natural-output-retrospective-v1",
        "scope": "existing accepted development outputs; no new model calls; candidate-informed retrospective contract",
        "case_id": case["id"],
        "case_sha256": case["case_sha256"],
        "contract_oracle_provenance": contract["oracle_provenance"],
        "summary": {
            "accepted_outputs": len(rows),
            "adequacy_passed": sum(row["adequacy_passed"] for row in rows),
            "publication_eligible": sum(row["publication_eligible"] for row in rows),
        },
        "rows": rows,
    }
    report["report_sha256"] = hashlib.sha256(
        json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts/research/natural-output-retrospective-v1.json",
    )
    args = parser.parse_args()
    report = run()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
