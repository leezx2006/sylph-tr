from __future__ import annotations

import copy
import unittest

from sylph_tr.adequacy import (
    assess_tamarin_source_adequacy,
    build_tamarin_proof_evidence,
    guarded_acceptance,
    lean_proof_manifest_sha256,
    requirement_contract,
)
from sylph_tr.generation.tamarin_ast import render_tamarin_unit


def _var(name: str, sort: str = "message") -> dict[str, str]:
    return {"kind": "variable", "name": name, "sort": sort}


def _const(value: str) -> dict[str, str]:
    return {"kind": "constant", "value": f"'{value}'"}


def _fact(name: str, arguments: list[object]) -> dict[str, object]:
    return {"name": name, "arguments": arguments, "persistent": False}


def _typed_units(*, drift_payload: bool = False, fresh_fact: str = "Fr") -> list[dict[str, object]]:
    identity = _const("alice")
    session = _const("session1")
    payload = _const("payload1")
    generated_freshness = _var("N", "fresh")
    received_freshness = _var("N", "message")
    generated_key = _var("SK", "fresh")
    active_key = _var("sk", "message")
    generated_signed_body = {
        "kind": "tuple",
        "items": [identity, session, payload, generated_freshness],
    }
    received_signed_body = {
        "kind": "tuple",
        "items": [identity, session, payload, received_freshness],
    }
    generated_signed = {
        "kind": "function",
        "name": "sign",
        "arguments": [generated_signed_body, active_key],
    }
    received_signed = {
        "kind": "function",
        "name": "sign",
        "arguments": [received_signed_body, active_key],
    }
    generated_wire_message = {
        "kind": "tuple",
        "items": [generated_signed_body, generated_signed],
    }
    received_wire_message = {
        "kind": "tuple",
        "items": [received_signed_body, received_signed],
    }
    commit_payload = session if drift_payload else payload
    commit = _fact("Commit", [identity, session, commit_payload, received_freshness])
    register = {
        "kind": "rule",
        "name": "RegisterKey",
        "premises": [_fact("Fr", [generated_key])],
        "actions": [],
        "conclusions": [
            {"name": "SigningKey", "arguments": [generated_key], "persistent": True},
            _fact("Out", [{"kind": "function", "name": "pk", "arguments": [generated_key]}]),
        ],
        "let_bindings": [],
    }
    generate = {
        "kind": "rule",
        "name": "GenerateSignedMessage",
        "premises": [
            {"name": "SigningKey", "arguments": [active_key], "persistent": True},
            _fact(fresh_fact, [generated_freshness]),
        ],
        "actions": [_fact("FreshOrigin", [generated_freshness])],
        "conclusions": [_fact("Out", [generated_wire_message])],
        "let_bindings": [],
    }
    accept = {
        "kind": "rule",
        "name": "Accept",
        "premises": [
            {"name": "SigningKey", "arguments": [active_key], "persistent": True},
            _fact("In", [received_wire_message]),
        ],
        "actions": [commit],
        "conclusions": [],
        "let_bindings": [],
    }
    positive = {
        "kind": "lemma",
        "name": "exists_commit",
        "attributes": [],
        "trace_quantifier": "exists-trace",
        "formula": {
            "kind": "quantifier",
            "quantifier": "exists",
            "variables": [
                {"name": "N", "sort": "message"},
                {"name": "i", "sort": "time"},
            ],
            "body": {
                "kind": "action",
                "fact": _fact("Commit", [identity, session, payload, received_freshness]),
                "timepoint": "#i",
            },
        },
    }
    universal = {
        "kind": "lemma",
        "name": "freshness_origin",
        "attributes": [],
        "trace_quantifier": "all-traces",
        "formula": {
            "kind": "quantifier",
            "quantifier": "all",
            "variables": [
                {"name": "N", "sort": "message"},
                {"name": "i", "sort": "time"},
            ],
            "body": {
                "kind": "implies",
                "left": {
                    "kind": "action",
                    "fact": _fact("Commit", [identity, session, payload, received_freshness]),
                    "timepoint": "#i",
                },
                "right": {
                    "kind": "quantifier",
                    "quantifier": "exists",
                    "variables": [{"name": "j", "sort": "time"}],
                    "body": {
                        "kind": "and",
                        "operands": [
                            {
                                "kind": "action",
                                "fact": _fact("FreshOrigin", [received_freshness]),
                                "timepoint": "#j",
                            },
                            {
                                "kind": "order",
                                "left": "#j",
                                "right": "#i",
                                "operator": "<",
                            },
                        ],
                    },
                },
            },
        },
    }
    return [register, generate, accept, positive, universal]


def _source(units: list[dict[str, object]], *, equations: bool = False) -> str:
    sections = ["theory VerifiedBridge", "begin", "builtins: signing"]
    if equations:
        sections.extend(["functions: f/1", "equations: f(x) = x"])
    sections.extend(render_tamarin_unit(unit) for unit in units)
    sections.append("end")
    return "\n\n".join(sections) + "\n"


def _contract() -> dict[str, object]:
    return requirement_contract(
        contract_id="verified-bridge-contract",
        protocol_id="verified-bridge",
        requirement_text=(
            "Acceptance agrees on identity, session, payload, and a fresh value; "
            "the payload agreement lemma must hold on all traces."
        ),
        independence_level="structural_only",
        candidate_model_access=False,
        obligations=[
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
            }
        ],
    )


def _proof(source: str, lemma: str, quantifier: str) -> dict[str, object]:
    stdout = f"{lemma} ({quantifier}): verified (3 steps)\n"
    return build_tamarin_proof_evidence(
        source=source,
        result={
            "lemma": lemma,
            "trace_quantifier": quantifier,
            "status": "verified",
            "return_code": 0,
            "steps": 3,
            "command": ["tamarin-prover", "candidate.spthy", f"--prove={lemma}", "--quit-on-warning"],
            "stdout": stdout,
            "stderr": "",
            "output_truncated": False,
        },
        tamarin_version="1.10.0-test-fixture",
        prover_sha256="a" * 64,
    )


def _evidence(source: str, units: list[dict[str, object]]) -> dict[str, object]:
    base = {
        "rule_index": 2,
        "receive_premise_index": 1,
        "receive_argument_index": 0,
        "signed_container_path": ["pair_right"],
        "commit_action_index": 0,
    }
    bindings = {
        "identity": {
            **base,
            "signed_field_path": ["pair_left"],
            "commit_argument_index": 0,
        },
        "session": {
            **base,
            "signed_field_path": ["pair_right", "pair_left"],
            "commit_argument_index": 1,
        },
        "payload": {
            **base,
            "signed_field_path": ["pair_right", "pair_right", "pair_left"],
            "commit_argument_index": 2,
        },
        "freshness": {
            **base,
            "signed_field_path": ["pair_right", "pair_right", "pair_right"],
            "commit_argument_index": 3,
        },
    }
    return {
        "candidate_source_sha256": __import__("hashlib").sha256(source.encode("utf-8")).hexdigest(),
        "lean_manifest_sha256": lean_proof_manifest_sha256(),
        "typed_units": copy.deepcopy(units),
        "bindings": bindings,
        "fresh_origin": {
            "rule_index": 1,
            "fresh_premise_index": 1,
            "fresh_argument_index": 0,
            "fresh_action_index": 0,
            "fresh_action_argument_index": 0,
        },
        "proofs": [
            _proof(source, "exists_commit", "exists-trace"),
            _proof(source, "freshness_origin", "all-traces"),
        ],
    }


class VerifiedTamarinBridgeTests(unittest.TestCase):
    def test_exact_source_fr_four_slots_and_proofs_pass(self) -> None:
        units = _typed_units()
        source = _source(units)
        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=_evidence(source, units),
        )
        self.assertTrue(certificate["adequacy_passed"])
        bridge = certificate["formal_bridge_reports"][0]
        self.assertEqual(bridge["verdict"], "pass")
        self.assertTrue(all(row["passed"] for row in bridge["slot_results"].values()))
        self.assertTrue(bridge["formal_claim"]["unrestricted_tamarin_soundness_in_tcb"])

        guarded = guarded_acceptance(
            original_accepted=True,
            candidate={
                "model_spthy": source,
                "formal_evidence": _evidence(source, units),
            },
            contract=_contract(),
        )
        self.assertTrue(guarded["accepted"])

    def test_joint_payload_redirection_is_rejected_after_translation(self) -> None:
        units = _typed_units(drift_payload=True)
        source = _source(units)
        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=_evidence(source, units),
        )
        self.assertFalse(certificate["adequacy_passed"])
        bridge = certificate["formal_bridge_reports"][0]
        self.assertEqual(bridge["verdict"], "fail")
        self.assertFalse(bridge["slot_results"]["payload"]["passed"])
        self.assertIn("formal.binding_mismatch", {row["code"] for row in bridge["diagnostics"]})

    def test_source_or_transcript_tampering_is_provenance_error(self) -> None:
        units = _typed_units()
        source = _source(units)
        evidence = _evidence(source, units)
        evidence["proofs"][0]["stdout"] += "tampered"
        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=evidence,
        )
        bridge = certificate["formal_bridge_reports"][0]
        self.assertFalse(certificate["adequacy_passed"])
        self.assertEqual(bridge["verdict"], "provenance_error")
        codes = {row["code"] for row in bridge["diagnostics"]}
        self.assertIn("formal.proof_output_hash", codes)
        self.assertIn("formal.proof_record_hash", codes)

    def test_self_consistent_status_without_tamarin_summary_is_rejected(self) -> None:
        units = _typed_units()
        source = _source(units)
        evidence = _evidence(source, units)
        evidence["proofs"][0] = build_tamarin_proof_evidence(
            source=source,
            result={
                "lemma": "exists_commit",
                "trace_quantifier": "exists-trace",
                "status": "verified",
                "return_code": 0,
                "steps": None,
                "command": ["tamarin-prover", "candidate.spthy", "--prove=exists_commit"],
                "stdout": "no prover summary here",
                "stderr": "",
                "output_truncated": False,
            },
            tamarin_version="1.10.0-test-fixture",
            prover_sha256="a" * 64,
        )
        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=evidence,
        )
        bridge = certificate["formal_bridge_reports"][0]
        self.assertFalse(certificate["adequacy_passed"])
        self.assertEqual(bridge["verdict"], "provenance_error")
        self.assertIn("formal.proof_transcript_verdict", {row["code"] for row in bridge["diagnostics"]})

    def test_property_drift_with_same_action_names_is_rejected(self) -> None:
        units = _typed_units()
        freshness_lemma = next(row for row in units if row.get("name") == "freshness_origin")
        order = freshness_lemma["formula"]["body"]["right"]["body"]["operands"][1]
        order["left"], order["right"] = order["right"], order["left"]
        source = _source(units)
        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=_evidence(source, units),
        )
        bridge = certificate["formal_bridge_reports"][0]
        self.assertFalse(certificate["adequacy_passed"])
        self.assertEqual(bridge["verdict"], "fail")
        self.assertIn("formal.freshness_formula_shape", {row["code"] for row in bridge["diagnostics"]})

    def test_commented_gold_rule_cannot_mask_drifted_source(self) -> None:
        gold_units = _typed_units()
        drifted_units = _typed_units(drift_payload=True)
        source = _source(drifted_units) + "\n/*\n" + render_tamarin_unit(gold_units[2]) + "\n*/\n"
        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=_evidence(source, gold_units),
        )
        bridge = certificate["formal_bridge_reports"][0]
        self.assertFalse(certificate["adequacy_passed"])
        self.assertEqual(bridge["verdict"], "provenance_error")
        self.assertIn("formal.typed_unit_source_mismatch", {row["code"] for row in bridge["diagnostics"]})

    def test_missing_evidence_and_non_fr_source_fail_closed(self) -> None:
        units = _typed_units(fresh_fact="FreshState")
        source = _source(units)
        missing = assess_tamarin_source_adequacy(source, _contract(), formal_evidence=None)
        self.assertFalse(missing["adequacy_passed"])
        self.assertEqual(missing["formal_bridge_reports"][0]["verdict"], "provenance_error")

        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=_evidence(source, units),
        )
        bridge = certificate["formal_bridge_reports"][0]
        self.assertFalse(certificate["adequacy_passed"])
        self.assertEqual(bridge["verdict"], "fail")
        self.assertTrue(bridge["slot_results"]["freshness"]["passed"])
        self.assertFalse(bridge["fresh_origin_result"]["passed"])

    def test_custom_equations_are_unknown_not_silently_accepted(self) -> None:
        units = _typed_units()
        source = _source(units, equations=True)
        certificate = assess_tamarin_source_adequacy(
            source,
            _contract(),
            formal_evidence=_evidence(source, units),
        )
        bridge = certificate["formal_bridge_reports"][0]
        self.assertFalse(certificate["adequacy_passed"])
        self.assertEqual(bridge["verdict"], "unknown")
        self.assertIn("formal.unsupported_tamarin_surface", {row["code"] for row in bridge["diagnostics"]})


if __name__ == "__main__":
    unittest.main()
