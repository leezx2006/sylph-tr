"""Run a small adversarial regression matrix for the semantic-theory fixes."""

from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Callable

from sylph_tr.benchmark.repair_assurance import build_counterfactual_repair_evidence
from sylph_tr.generation import compile_protocol_dsl, compile_protocol_sketch
from sylph_tr.generation.scoped_protocol_ir import _receive_bindings
from sylph_tr.verification.proofs import (
    ProofConfig,
    classify_proof_output,
    run_proof,
)


ROOT = Path(__file__).resolve().parents[2]


def _canonical_sha256(value: Any) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _var(name: str, term_type: str) -> dict[str, str]:
    return {"kind": "variable", "name": name, "type": term_type}


def _agent(role: str) -> dict[str, str]:
    return {"kind": "agent", "role": role}


def _cross_role_state_dsl() -> dict[str, Any]:
    nonce = _var("Nonce", "nonce")
    return {
        "schema_version": "1.0",
        "protocol_id": "CrossRoleState",
        "roles": [
            {"id": "Alice", "initial_knowledge": []},
            {"id": "Bob", "initial_knowledge": []},
        ],
        "terms": [{"id": "Nonce", "type": "nonce", "owner": "Alice"}],
        "long_term_keys": [],
        "shared_keys": [],
        "states": [
            {
                "id": "AliceOwned",
                "owner": "Alice",
                "access_roles": ["Bob"],
                "persistent": False,
                "initial": False,
                "terminal": False,
                "fields": [{"name": "Nonce", "type": "nonce"}],
            }
        ],
        "transitions": [
            {
                "id": "alice_produce",
                "role": "Alice",
                "pre_state": None,
                "receive": None,
                "fresh": [{"name": "Nonce", "type": "nonce", "owner": "Alice"}],
                "requires_knowledge": [],
                "let_bindings": [],
                "send": None,
                "post_state": {"state": "AliceOwned", "arguments": [nonce]},
                "knowledge_effects": [{"term": "Nonce", "origin": "fresh"}],
                "emitted_actions": [
                    {"name": "Produced", "arguments": [_agent("Alice"), nonce]}
                ],
            },
            {
                "id": "bob_consume",
                "role": "Bob",
                "pre_state": {"state": "AliceOwned", "arguments": [nonce]},
                "receive": None,
                "fresh": [],
                "requires_knowledge": [],
                "let_bindings": [],
                "send": None,
                "post_state": None,
                "knowledge_effects": [],
                "emitted_actions": [
                    {"name": "Consumed", "arguments": [_agent("Bob"), nonce]}
                ],
            },
        ],
        "compromise_capabilities": [],
        "honest_trace": ["alice_produce", "bob_consume"],
        "security_properties": [
            {
                "id": "cross_role_state_executable",
                "kind": "exists_trace",
                "goal": "authorized Bob consumption of Alice-owned state is executable",
                "events": [
                    {"action": "Produced", "arguments": [_agent("Alice"), nonce]},
                    {"action": "Consumed", "arguments": [_agent("Bob"), nonce]},
                ],
                "compromise_exceptions": [],
            }
        ],
        "ambiguities": [],
    }


def _proof_observation(result: Any) -> dict[str, Any]:
    row = asdict(result)
    return {
        "lemma": row["lemma"],
        "status": row["status"],
        "return_code": row["return_code"],
        "steps": row["steps"],
        "duration_seconds": row["duration_seconds"],
        "diagnostic": row["diagnostic"],
        "attack_trace_present": row.get("attack_trace") is not None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--tamarin",
        default=str(ROOT / "tools" / "environment" / "tamarin-wsl.cmd"),
    )
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "semantic-regression-small",
    )
    args = parser.parse_args(argv)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    models = output / "models"
    models.mkdir(parents=True, exist_ok=True)
    config = ProofConfig(tamarin=str(Path(args.tamarin).resolve()), timeout_seconds=args.timeout)
    samples: list[dict[str, Any]] = []

    def record(
        sample_id: str,
        category: str,
        expected: Any,
        observed: Any,
        passed: bool,
        engine: str,
        **details: Any,
    ) -> None:
        samples.append(
            {
                "sample_id": sample_id,
                "category": category,
                "expected": expected,
                "observed": observed,
                "passed": bool(passed),
                "engine": engine,
                "details": details,
            }
        )

    fixture = ROOT / "tests" / "fixtures" / "theory_regressions" / "injective_reuse_counterexample.spthy"
    for lemma, expected in (
        ("noninjective_agreement_accepts_reuse", "verified"),
        ("injective_agreement_rejects_reuse", "falsified"),
    ):
        result = run_proof(fixture, lemma, "all-traces", config)
        record(
            lemma,
            "authentication_semantics",
            expected,
            result.status,
            result.status == expected,
            "real_tamarin",
            proof=_proof_observation(result),
        )

    primitive_fixture = ROOT / "tests" / "fixtures" / "theory_regressions" / "compiler_primitives.spthy"
    for lemma in ("dh_share_executable", "binary_projection_has_pair_semantics"):
        result = run_proof(primitive_fixture, lemma, "exists-trace", config)
        record(
            lemma,
            "compiler_primitives",
            "verified",
            result.status,
            result.status == "verified",
            "real_tamarin",
            proof=_proof_observation(result),
        )

    sketch_cases = (
        ("signed_default_noninjective", "signed_delivery/v1", {}, {"delivery_authentication": "verified"}),
        ("signed_explicit_injective", "signed_delivery/v1", {"authentication_kind": "injective_agreement"}, {"delivery_authentication": "falsified"}),
        ("symmetric_default_noninjective", "symmetric_confidential_delivery/v1", {}, {"delivery_authentication": "verified", "payload_secrecy": "verified"}),
        ("symmetric_explicit_injective", "symmetric_confidential_delivery/v1", {"authentication_kind": "injective_agreement"}, {"delivery_authentication": "falsified", "payload_secrecy": "verified"}),
    )
    for sample_id, sketch_id, completion, expected in sketch_cases:
        compiled = compile_protocol_sketch(sketch_id, completion)
        path = models / f"{sample_id}.spthy"
        path.write_text(compiled["model_spthy"], encoding="utf-8")
        observed: dict[str, str] = {}
        proofs: list[dict[str, Any]] = []
        for lemma, expected_status in expected.items():
            result = run_proof(path, lemma, "all-traces", config)
            observed[lemma] = result.status
            proofs.append(_proof_observation(result))
        record(
            sample_id,
            "protocol_security",
            expected,
            observed,
            observed == expected,
            "typed_dsl_and_real_tamarin",
            model_sha256=compiled["model_sha256"],
            proofs=proofs,
        )

    cross_role = compile_protocol_dsl(_cross_role_state_dsl())
    cross_role_path = models / "cross_role_state.spthy"
    cross_role_path.write_text(cross_role["model_spthy"], encoding="utf-8")
    cross_role_proof = run_proof(
        cross_role_path, "cross_role_state_executable", "exists-trace", config
    )
    state_lines = [
        line.strip()
        for line in cross_role["model_spthy"].splitlines()
        if "State_AliceOwned" in line
    ]
    record(
        "cross_role_state_owner_stable",
        "state_refinement",
        {"proof": "verified", "owner_constant": "Alice"},
        {
            "proof": cross_role_proof.status,
            "owner_constant": "Alice" if all("State_AliceOwned('Alice'," in line for line in state_lines) else "mismatch",
        },
        cross_role_proof.status == "verified"
        and len(state_lines) == 2
        and all("State_AliceOwned('Alice'," in line for line in state_lines),
        "typed_dsl_and_real_tamarin",
        proof=_proof_observation(cross_role_proof),
        state_lines=state_lines,
    )

    message = {"kind": "variable", "name": "payload", "type": "message"}
    key = {"kind": "long_term_private_key", "key_id": "signer"}
    for sample_id, kind, expected_readable in (
        ("ordinary_signing_is_opaque", "signature", False),
        ("revealing_signing_is_explicit", "revealing_signature", True),
    ):
        readable, hidden = _receive_bindings(
            {"kind": kind, "message": message, "key": key},
            path="receive",
            already_bound=set(),
            available_keys=set(),
        )
        observed_readable = any(row[0] == "payload" for row in readable)
        record(
            sample_id,
            "local_derivability",
            {"payload_readable": expected_readable},
            {"payload_readable": observed_readable},
            observed_readable is expected_readable,
            "scoped_ir_abstract_interpreter",
            readable=readable,
            hidden=hidden,
        )

    parser_cases: tuple[tuple[str, int, str, str], ...] = (
        ("nonzero_exit_rejected", 1, "Goal (all-traces): verified (3 steps)", "fatal error"),
        ("duplicate_summary_rejected", 0, "Goal (all-traces): verified (3 steps)\nGoal (all-traces): verified (3 steps)", ""),
    )
    for sample_id, return_code, stdout, stderr in parser_cases:
        status, _, diagnostic = classify_proof_output(
            "Goal", "all-traces", return_code, stdout, stderr
        )
        record(
            sample_id,
            "proof_evidence_fail_closed",
            "tool_error",
            status.value,
            status.value == "tool_error",
            "proof_output_parser",
            diagnostic=diagnostic,
        )

    relevance = {
        "implicated_rule_names": ["RepairRule"],
        "relevance_sha256": "1" * 64,
    }
    before = [
        {"lemma": "Attacked", "status": "falsified"},
        {"lemma": "Unaffected", "status": "verified"},
    ]
    for sample_id, unaffected_after, expected_pass in (
        ("counterfactual_preserves_unmodified_goal", "verified", True),
        ("counterfactual_rejects_regression", "falsified", False),
    ):
        evidence = build_counterfactual_repair_evidence(
            mutation_ground_truth={"fault_rule_names": ["RepairRule"]},
            relevance_ranges=[relevance],
            before_proof_results=before,
            after_proof_results=[
                {"lemma": "Attacked", "status": "verified"},
                {"lemma": "Unaffected", "status": unaffected_after},
            ],
            actual_changed_rule_names=["RepairRule"],
            preservation_certificate={
                "passed": True,
                "certificate_sha256": "2" * 64,
            },
        )
        record(
            sample_id,
            "counterfactual_causal_evidence",
            expected_pass,
            evidence["passed"],
            evidence["passed"] is expected_pass,
            "counterfactual_repair_gate",
            checks=evidence["checks"],
            claim=evidence["claim"],
            unique_root_cause_established=evidence["unique_root_cause_established"],
        )

    passed = sum(1 for row in samples if row["passed"])
    report = {
        "schema_version": "sylph-tr.semantic-regression-small/1.0",
        "built_at": datetime.now(timezone.utc).isoformat(),
        "workspace": str(ROOT),
        "tamarin": config.tamarin,
        "timeout_seconds_per_proof": config.timeout_seconds,
        "method": (
            "fixed adversarial positive/negative regression matrix; no LLM calls; "
            "real Tamarin is authoritative for protocol properties"
        ),
        "sample_count": len(samples),
        "passed_count": passed,
        "failed_count": len(samples) - passed,
        "all_expected_outcomes_matched": passed == len(samples),
        "samples": samples,
    }
    report["report_sha256"] = _canonical_sha256(report)
    report_path = output / "REPORT.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# Small Semantic Regression Experiment",
        "",
        f"- Samples: {len(samples)}",
        f"- Expected outcomes matched: {passed}/{len(samples)}",
        f"- Real-Tamarin samples: {sum(row['engine'] in {'real_tamarin', 'typed_dsl_and_real_tamarin'} for row in samples)}",
        f"- All passed: `{str(report['all_expected_outcomes_matched']).lower()}`",
        f"- Report SHA-256: `{report['report_sha256']}`",
        "",
        "| Sample | Category | Engine | Expected | Observed | Match |",
        "|---|---|---|---|---|---:|",
    ]
    for row in samples:
        expected = json.dumps(row["expected"], ensure_ascii=False, sort_keys=True)
        observed = json.dumps(row["observed"], ensure_ascii=False, sort_keys=True)
        lines.append(
            f"| {row['sample_id']} | {row['category']} | {row['engine']} | "
            f"`{expected}` | `{observed}` | {'yes' if row['passed'] else 'no'} |"
        )
    lines.extend(
        [
            "",
            "The experiment validates the repaired bounded semantics and negative controls. ",
            "It does not establish unrestricted DSL-to-Tamarin refinement, computational security, ",
            "or statistical LLM generation improvement.",
        ]
    )
    (output / "REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps({
        "report": str(report_path),
        "samples": len(samples),
        "passed": passed,
        "all_expected_outcomes_matched": report["all_expected_outcomes_matched"],
        "report_sha256": report["report_sha256"],
    }, ensure_ascii=False, indent=2))
    return 0 if report["all_expected_outcomes_matched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
