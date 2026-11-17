from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.adequacy import (
    adjudicate_annotations,
    build_semantic_feedback_experiment,
    certify_tamarin_specification,
    certify_generation_workflow,
    make_blind_annotation_packet,
    render_firewall_audit_markdown,
    run_tamarin_drift_factorial,
    submit_blind_annotation,
    validate_requirement_contract,
    validate_semantic_feedback_experiment,
    verify_firewall_certificate,
    verify_generation_workflow_bridge,
    verify_tamarin_drift_factorial,
)
from tests.test_verified_tamarin_bridge import _evidence, _source, _typed_units
from sylph_tr.adequacy.firewall_cli import main as firewall_cli_main


def _freshness_formula_pattern() -> dict[str, object]:
    any_value = {"$any": True}
    fresh_value = {"$bind": "fresh_value", "$pattern": {"kind": "variable"}}
    return {
        "kind": "quantifier",
        "quantifier": "all",
        "body": {
            "kind": "implies",
            "left": {
                "kind": "action",
                "fact": {
                    "name": "Commit",
                    "arguments": [any_value, any_value, any_value, fresh_value],
                },
                "timepoint": {"$bind": "commit_time"},
            },
            "right": {
                "kind": "quantifier",
                "quantifier": "exists",
                "body": {
                    "kind": "and",
                    "operands": [
                        {
                            "kind": "action",
                            "fact": {
                                "name": "FreshOrigin",
                                "arguments": [{"$ref": "fresh_value"}],
                            },
                            "timepoint": {"$bind": "origin_time"},
                        },
                        {
                            "kind": "order",
                            "left": {"$ref": "origin_time"},
                            "right": {"$ref": "commit_time"},
                            "operator": "<",
                        },
                    ],
                },
            },
        },
    }


def _obligations() -> list[dict[str, object]]:
    return [
        {
            "id": "action_producers",
            "kind": "tamarin_action_producer_coverage",
            "actions": ["Commit", "FreshOrigin"],
        },
        {
            "id": "formal_t7_t8",
            "kind": "tamarin_formal_certificate",
            "required_slots": ["identity", "session", "payload", "freshness"],
            "positive_lemma": "exists_commit",
            "universal_lemmas": ["freshness_origin"],
            "commit_action": "Commit",
            "freshness_action": "FreshOrigin",
            "freshness_lemma": "freshness_origin",
            "freshness_commit_argument": 3,
            "freshness_action_argument": 0,
        },
        {
            "id": "freshness_forbidden_trace",
            "kind": "tamarin_formula_pattern",
            "component": "forbidden_traces",
            "lemma": "freshness_origin",
            "trace_quantifier": "all-traces",
            "pattern": _freshness_formula_pattern(),
            "require_verified": True,
        },
        {
            "id": "no_compromise_exception_requirement",
            "kind": "contract_component_policy",
            "component": "exceptions",
            "predicate": "true",
            "rationale": "This minimal freshness requirement declares no compromise exception.",
        },
    ]


def _adjudicated_artifacts() -> dict[str, object]:
    requirement = (
        "Acceptance binds identity, session, payload, and a fresh value; every "
        "accepted freshness value must originate earlier from generation."
    )
    packet = make_blind_annotation_packet(
        packet_id="firewall-001",
        protocol_id="verified-bridge",
        split="test",
        requirement_text=requirement,
    )
    obligations = _obligations()
    left = submit_blind_annotation(
        packet,
        annotator_code="ann-left",
        obligations=obligations,
        candidate_access_attestation=False,
    )
    right = submit_blind_annotation(
        packet,
        annotator_code="ann-right",
        obligations=copy.deepcopy(obligations),
        candidate_access_attestation=False,
    )
    return adjudicate_annotations(
        packet,
        left,
        right,
        adjudicator_code="ann-adjudicator",
        resolved_obligations=obligations,
        adjudication_rationale="The independent drafts agree on all four components.",
    )


def _adjudicated_contract() -> dict[str, object]:
    return _adjudicated_artifacts()["contract"]


def _raw_verification(source: str) -> dict[str, object]:
    source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    binary = "/opt/tamarin/tamarin-prover"
    binary_hash = "c" * 64
    version = "tamarin-prover 1.12.0"
    declared = [
        {"name": "executable", "trace_quantifier": "exists-trace"},
        {"name": "agreement", "trace_quantifier": "all-traces"},
    ]
    stages = []
    for name, obligations in (
        ("syntax_wellformed", []),
        ("executability", [("executable", "exists-trace")]),
        ("property_verification", [("agreement", "all-traces")]),
    ):
        stdout = "\n".join(
            f"  {lemma} ({quantifier}): verified (5 steps)"
            for lemma, quantifier in obligations
        ) or "All wellformedness checks were successful."
        stages.append(
            {
                "name": name,
                "outcome": "passed",
                "return_code": 0,
                "command": [binary, "candidate.spthy"],
                "stdout": stdout,
                "stderr": "",
                "details": {
                    "source_sha256": source_hash,
                    "output_truncated": False,
                    "obligations": [
                        {
                            "lemma": lemma,
                            "expected": "verified",
                            "observed": "verified",
                            "matched": True,
                            "return_code": 0,
                            "output_truncated": False,
                        }
                        for lemma, _ in obligations
                    ],
                },
            }
        )
    checker = {
        "name": "tamarin-prover",
        "version": version,
        "binary_sha256": binary_hash,
        "command": f"{binary} candidate.spthy",
    }
    verification = {
        "model_sha256": source_hash,
        "tamarin_version": version,
        "tamarin_binary_sha256": binary_hash,
        "return_code": 0,
        "summary": {
            "metadata": {"declared_lemmas": declared},
            "summary": {"pipeline_pass_rate": 1.0},
        },
        "results": [
            {
                "source_sha256": source_hash,
                "overall_outcome": "passed",
                "stages": stages,
            }
        ],
        "stdout": "complete transcript",
        "stderr": "",
        "checker": checker,
    }
    projection = {
        key: verification[key]
        for key in (
            "model_sha256",
            "tamarin_version",
            "tamarin_binary_sha256",
            "return_code",
            "summary",
            "results",
            "stdout",
            "stderr",
            "checker",
        )
    }
    verification["tamarin_evidence_sha256"] = hashlib.sha256(
        json.dumps(
            projection, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    return verification


def _reverse_freshness_order(units: list[dict[str, object]]) -> None:
    freshness = next(row for row in units if row.get("name") == "freshness_origin")
    order = freshness["formula"]["body"]["right"]["body"]["operands"][1]
    order["left"], order["right"] = order["right"], order["left"]


class SemanticFirewallTests(unittest.TestCase):
    def test_experiment_design_hash_binds_replayable_oracle_evidence(self) -> None:
        adjudicated = _adjudicated_artifacts()
        contract = adjudicated["contract"]
        design = build_semantic_feedback_experiment(
            [
                {
                    "case_id": "evidence-bound-case",
                    "family": "challenge_response",
                    "split": "development",
                    "input_packet": {
                        "natural_language": contract["requirement_text"],
                        "threat_model": "Active Dolev-Yao attacker.",
                        "security_goals": ["Authenticate the payload."],
                        "modeling_notes": "Use explicit actions.",
                    },
                    "contract": contract,
                    "oracle_evidence": adjudicated["oracle_evidence"],
                }
            ],
            models=["model-a"],
            seeds=[7],
            design_seed=11,
            model_call_budget=4,
            tamarin_call_budget=4,
            max_rounds=2,
            initialization_model_call_budget=8,
        )
        self.assertTrue(validate_semantic_feedback_experiment(design)["passed"])
        self.assertEqual(
            8,
            design["public_design"]["budgets"][
                "initialization_model_call_budget"
            ],
        )
        public_row = design["public_design"]["requirements"][0]
        evidence = design["private_oracle"]["oracle_evidence"][
            "evidence-bound-case"
        ]
        expected = evidence["oracle_evidence_sha256"]
        self.assertEqual(expected, public_row["oracle_evidence_sha256"])

        tampered = copy.deepcopy(design)
        tampered["private_oracle"]["oracle_evidence"]["evidence-bound-case"][
            "adjudicator_code"
        ] = "forged"
        self.assertFalse(validate_semantic_feedback_experiment(tampered)["passed"])

    def test_paper_b_workflow_is_recertified_by_paper_a_strict_success(self) -> None:
        from sylph_tr.adequacy import semantic_drift_extended_cases

        case = semantic_drift_extended_cases()[0]
        contract = case["requirement_contract"]
        workflow = {
            "workflow_id": "a" * 24,
            "state": "succeeded",
            "accepted": True,
            "protocol_dsl": case["protocol_dsl"],
            "model_spthy": "theory WorkflowBridge begin end",
            "verification": _raw_verification(
                "theory WorkflowBridge begin end"
            ),
            "model_usage_summary": {"call_count": 2, "total_tokens": 321},
            "tamarin_call_usage": 1,
            "round_index": 1,
        }
        packet = {"natural_language": contract["requirement_text"]}
        bridge = certify_generation_workflow(
            workflow,
            input_packet=packet,
            contract=contract,
            condition="adequacy_detect",
            initial_candidate_sha256="b" * 64,
        )
        self.assertTrue(bridge["posthoc_prover_passed"])
        self.assertTrue(bridge["raw_tamarin_evidence_verified"])
        self.assertTrue(bridge["posthoc_adequacy_passed"])
        self.assertTrue(bridge["strict_success"])
        self.assertTrue(verify_generation_workflow_bridge(bridge)["passed"])

        tampered = copy.deepcopy(bridge)
        tampered["accepted_by_condition"] = False
        verification = verify_generation_workflow_bridge(tampered)
        self.assertFalse(verification["passed"])
        self.assertIn("bridge.hash", verification["violations"])
        self.assertIn("bridge.acceptance", verification["violations"])

        transcript_tampered = copy.deepcopy(workflow)
        transcript_tampered["verification"]["results"][0]["stages"][1][
            "stdout"
        ] = "executable (exists-trace): falsified"
        rejected = certify_generation_workflow(
            transcript_tampered,
            input_packet=packet,
            contract=contract,
            condition="prover_only",
            initial_candidate_sha256="b" * 64,
        )
        self.assertFalse(rejected["posthoc_prover_passed"])
        self.assertIn(
            "tamarin.evidence_hash", rejected["raw_tamarin_evidence_violations"]
        )
        self.assertIn(
            "tamarin.transcript_verdict.executable",
            rejected["raw_tamarin_evidence_violations"],
        )

    def test_gold_raw_tamarin_candidate_receives_self_verifying_certificate(self) -> None:
        units = _typed_units()
        source = _source(units)
        adjudicated = _adjudicated_artifacts()
        contract = adjudicated["contract"]
        certificate = certify_tamarin_specification(
            requirement_text=contract["requirement_text"],
            contract=contract,
            source=source,
            formal_evidence=_evidence(source, units),
            oracle_evidence=adjudicated["oracle_evidence"],
        )
        self.assertEqual("pass", certificate["decision"])
        self.assertTrue(certificate["accepted"])
        self.assertTrue(certificate["publication_eligible"])
        self.assertTrue(verify_firewall_certificate(certificate)["passed"])
        self.assertEqual(
            {
                "contract_anchor",
                "candidate_independence",
                "artifact_binding",
                "required_traces",
                "forbidden_traces",
                "bindings",
                "exceptions",
                "vacuity",
                "declared_obligations",
            },
            set(certificate["components"]),
        )
        self.assertEqual(
            [f"T{index}" for index in range(1, 10)],
            [row["id"] for row in certificate["theorem_coverage"]],
        )
        markdown = render_firewall_audit_markdown(certificate)
        self.assertIn("Decision: `pass`", markdown)
        self.assertIn("## Formal boundary", markdown)

    def test_joint_payload_drift_is_a_semantic_fail_with_precise_feedback(self) -> None:
        units = _typed_units(drift_payload=True)
        source = _source(units)
        adjudicated = _adjudicated_artifacts()
        contract = adjudicated["contract"]
        certificate = certify_tamarin_specification(
            requirement_text=contract["requirement_text"],
            contract=contract,
            source=source,
            formal_evidence=_evidence(source, units),
            oracle_evidence=adjudicated["oracle_evidence"],
        )
        self.assertEqual("fail", certificate["decision"])
        self.assertFalse(certificate["accepted"])
        self.assertEqual("fail", certificate["components"]["bindings"]["verdict"])
        feedback = {row["code"]: row for row in certificate["feedback"]}
        self.assertIn("formal.binding_mismatch", feedback)
        self.assertEqual("bindings.payload", feedback["formal.binding_mismatch"]["path"])
        self.assertTrue(feedback["formal.binding_mismatch"]["semantic_impact"])

    def test_unsupported_equations_are_unknown_and_fail_closed(self) -> None:
        units = _typed_units()
        source = _source(units, equations=True)
        adjudicated = _adjudicated_artifacts()
        contract = adjudicated["contract"]
        certificate = certify_tamarin_specification(
            requirement_text=contract["requirement_text"],
            contract=contract,
            source=source,
            formal_evidence=_evidence(source, units),
            oracle_evidence=adjudicated["oracle_evidence"],
        )
        self.assertEqual("unknown", certificate["decision"])
        self.assertFalse(certificate["accepted"])
        self.assertIn(
            "formal.unsupported_tamarin_surface",
            {row["code"] for row in certificate["diagnostics"]},
        )

    def test_requirement_and_certificate_tampering_are_detected(self) -> None:
        units = _typed_units()
        source = _source(units)
        adjudicated = _adjudicated_artifacts()
        contract = adjudicated["contract"]
        mismatch = certify_tamarin_specification(
            requirement_text=contract["requirement_text"] + " changed",
            contract=contract,
            source=source,
            formal_evidence=_evidence(source, units),
            oracle_evidence=adjudicated["oracle_evidence"],
        )
        self.assertEqual("provenance_error", mismatch["decision"])

        certificate = certify_tamarin_specification(
            requirement_text=contract["requirement_text"],
            contract=contract,
            source=source,
            formal_evidence=_evidence(source, units),
            oracle_evidence=adjudicated["oracle_evidence"],
        )
        tampered = copy.deepcopy(certificate)
        tampered["components"]["bindings"]["verdict"] = "fail"
        verification = verify_firewall_certificate(tampered)
        self.assertFalse(verification["passed"])
        self.assertIn("certificate.hash", verification["violations"])
        self.assertIn("certificate.verdict_hash", verification["violations"])

    def test_dual_annotation_label_without_provenance_is_not_independent(self) -> None:
        contract = _adjudicated_contract()
        forged = copy.deepcopy(contract)
        forged["oracle_provenance"] = {
            "independence_level": "dual_annotator_adjudicated",
            "candidate_model_access": False,
        }
        validation = validate_requirement_contract(forged)
        self.assertFalse(validation["passed"])
        self.assertFalse(validation["oracle_independence_verified"])
        self.assertIn(
            "contract.dual_provenance_hash",
            {row["code"] for row in validation["violations"]},
        )

    def test_missing_oracle_evidence_is_unknown_and_not_publication_eligible(self) -> None:
        units = _typed_units()
        source = _source(units)
        contract = _adjudicated_contract()
        certificate = certify_tamarin_specification(
            requirement_text=contract["requirement_text"],
            contract=contract,
            source=source,
            formal_evidence=_evidence(source, units),
        )
        self.assertEqual("unknown", certificate["decision"])
        self.assertFalse(certificate["accepted"])
        self.assertFalse(certificate["publication_eligible"])
        self.assertIsNone(certificate["input_bindings"]["oracle_evidence_sha256"])
        self.assertIn(
            "firewall.candidate_independence_unverified",
            {row["code"] for row in certificate["diagnostics"]},
        )

    def test_cli_writes_certificate_and_read_only_audit_report(self) -> None:
        units = _typed_units()
        source = _source(units)
        adjudicated = _adjudicated_artifacts()
        contract = adjudicated["contract"]
        request = {
            "requirement_text": contract["requirement_text"],
            "contract": contract,
            "candidate_source": source,
            "formal_evidence": _evidence(source, units),
            "oracle_evidence": adjudicated["oracle_evidence"],
            "candidate_label": "cli-candidate.spthy",
        }
        with tempfile.TemporaryDirectory(prefix="sylph-firewall-cli-") as directory:
            root = Path(directory)
            request_path = root / "request.json"
            certificate_path = root / "certificate.json"
            audit_path = root / "audit.md"
            request_path.write_text(json.dumps(request), encoding="utf-8")
            result = firewall_cli_main(
                [
                    "--request",
                    str(request_path),
                    "--certificate",
                    str(certificate_path),
                    "--audit-report",
                    str(audit_path),
                ]
            )
            self.assertEqual(0, result)
            certificate = json.loads(certificate_path.read_text(encoding="utf-8"))
            self.assertTrue(certificate["accepted"])
            self.assertTrue(verify_firewall_certificate(certificate)["passed"])
            self.assertIn("Semantic Adequacy Firewall Audit", audit_path.read_text(encoding="utf-8"))

    def test_no_filter_raw_tamarin_factorial_records_all_four_cells(self) -> None:
        adjudicated = _adjudicated_artifacts()
        contract = adjudicated["contract"]
        gold_units = _typed_units()
        model_units = _typed_units(drift_payload=True)
        property_units = _typed_units()
        _reverse_freshness_order(property_units)
        joint_units = _typed_units(drift_payload=True)
        _reverse_freshness_order(joint_units)

        def cell(units: list[dict[str, object]]) -> dict[str, object]:
            source = _source(units)
            return {
                "source": source,
                "formal_evidence": _evidence(source, units),
                "upstream_verifier_passed": True,
                "generation_status": "completed",
            }

        gold_source = _source(gold_units)
        report = run_tamarin_drift_factorial(
            requirement_text=contract["requirement_text"],
            contract=contract,
            cells={
                "none": cell(gold_units),
                "model_only": cell(model_units),
                "property_only": cell(property_units),
                "joint": cell(joint_units),
            },
            frozen_candidate_sha256=hashlib.sha256(gold_source.encode("utf-8")).hexdigest(),
            oracle_evidence=adjudicated["oracle_evidence"],
        )
        self.assertTrue(verify_tamarin_drift_factorial(report)["passed"])
        self.assertEqual(4, report["summary"]["retained_cells"])
        self.assertEqual(1, report["summary"]["strict_successes"])
        self.assertEqual(
            ["pass", "fail", "fail", "fail"],
            [row["firewall_decision"] for row in report["cells"]],
        )

        missing_cells = {
            row["cell"]: {
                "source": _source(gold_units),
                "formal_evidence": _evidence(gold_source, gold_units),
                "upstream_verifier_passed": False,
            }
            for row in report["cells"]
        }
        missing_cells["property_only"] = {
            "generation_status": "error",
            "upstream_verifier_passed": False,
        }
        retained = run_tamarin_drift_factorial(
            requirement_text=contract["requirement_text"],
            contract=contract,
            cells=missing_cells,
            frozen_candidate_sha256=hashlib.sha256(gold_source.encode("utf-8")).hexdigest(),
            oracle_evidence=adjudicated["oracle_evidence"],
        )
        self.assertEqual(4, retained["summary"]["retained_cells"])
        self.assertEqual("unknown", retained["cells"][2]["firewall_decision"])


if __name__ == "__main__":
    unittest.main()
