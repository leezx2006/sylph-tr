from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.adequacy import (
    assess_native_fragment_adequacy,
    build_native_fragment_adequacy_gate,
    build_tamarin_frontend_attestation,
    observe_native_fragment,
    requirement_contract,
)
from sylph_tr.adequacy.tamarin_attestation import validate_tamarin_frontend_attestation
from sylph_tr.adequacy.include_resolver import resolve_source_closure
from sylph_tr.adequacy.native_syntax import parse_native_theory, parse_term
from sylph_tr.adequacy.native_ir import canonical_hash


SOURCE = """theory MultiProducer
begin
builtins: hashing, signing
functions: tag/1

rule Fresh:
  [ Fr(~m), Fr(~sid) ]
  --[ Accept('Alice', ~sid, ~m) ]->
  [ St(~sid, ~m), Out(<~sid, h(~m)>) ]

rule Resume:
  [ St(sid, m), In(tag(sid)) ]
  --[ Accept('Alice', sid, m) ]->
  [ Out(m) ]

lemma executable: exists-trace
  "Ex m #i. Accept('Alice', m, m) @ i"

lemma agreement:
  "All a sid m #i. Accept(a, sid, m) @ i ==> (Ex #j. Accept(a, sid, m) @ j & j < i)"
end
"""


def contract(*obligations):
    return requirement_contract(
        contract_id="native-fragment-test",
        protocol_id="multi-producer",
        requirement_text="Every acceptance producer binds identity, session, and payload.",
        obligations=list(obligations),
        independence_level="structural_only",
        candidate_model_access=False,
    )


def attestation(source: str):
    stage = {
        "outcome": "pass",
        "return_code": 0,
        "timed_out": False,
        "command": ["tamarin-prover", "candidate.spthy", "--parse-only"],
        "transcript": {"uncompressed_sha256": "1" * 64, "gzip_sha256": "2" * 64},
    }
    wellformed = dict(stage)
    wellformed["command"] = ["tamarin-prover", "candidate.spthy", "--quit-on-warning", "--precompute-only"]
    return build_tamarin_frontend_attestation(
        source=source,
        tamarin_version="1.12.0-test",
        executable_sha256="3" * 64,
        parse_stage=stage,
        wellformed_stage=wellformed,
    )


class NativeFragmentV1Tests(unittest.TestCase):
    def test_typed_frontend_keeps_all_producers_and_formula_structure(self) -> None:
        observation = observe_native_fragment(SOURCE)
        self.assertTrue(observation["supported"], observation["diagnostics"])
        producers = observation["binding_graph"]["action_producers"]["Accept"]
        self.assertEqual(2, len(producers))
        self.assertEqual({"Fresh", "Resume"}, {row["rule"] for row in producers})
        formula = observation["syntax"]["lemmas"][1]["formula"]
        self.assertEqual("forall", formula["kind"])
        self.assertEqual("implies", formula["body"]["kind"])

    def test_free_functions_supported_but_custom_equations_are_unknown(self) -> None:
        free = parse_native_theory(SOURCE)
        self.assertEqual("supported", free["equational_profile"]["status"])
        rewritten = SOURCE.replace("functions: tag/1", "functions: tag/1, untag/1\nequations: untag(tag(x)) = x")
        custom = parse_native_theory(rewritten)
        self.assertEqual("unknown", custom["status"])
        self.assertIn("equations.custom_unregistered", [row["code"] for row in custom["diagnostics"]])

    def test_first_safe_second_unsafe_producer_is_rejected(self) -> None:
        drifted = SOURCE.replace("Accept('Alice', sid, m) ]->", "Accept('Alice', sid, sid) ]->")
        obligation = {
            "id": "payload",
            "kind": "native_action_argument",
            "action": "Accept",
            "index": 2,
            "term": parse_term("m"),
        }
        certificate = assess_native_fragment_adequacy(drifted, contract(obligation), tamarin_attestation=attestation(drifted))
        self.assertEqual("fail", certificate["verdict"])
        self.assertFalse(certificate["accepted"])
        self.assertEqual(2, len(certificate["obligations"][0]["evidence"]["producer_arguments"]))

    def test_missing_verifier_evidence_is_unknown_and_gate_rejects(self) -> None:
        obligation = {
            "id": "positive",
            "kind": "tamarin_positive_trace",
            "required_action": "Accept",
            "require_verified": True,
        }
        gate = build_native_fragment_adequacy_gate(source=SOURCE, contract=contract(obligation), tamarin_attestation=attestation(SOURCE))
        self.assertEqual("unknown", gate["verdict"])
        self.assertFalse(gate["passed"])

    def test_source_hash_mismatch_is_provenance_error(self) -> None:
        obligation = {"id": "producers", "kind": "tamarin_action_producer_coverage", "actions": ["Accept"]}
        result = assess_native_fragment_adequacy(SOURCE, contract(obligation), expected_source_sha256="0" * 64)
        self.assertEqual("provenance_error", result["verdict"])

    def test_include_closure_is_hash_bound(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            included = root / "rules.inc"
            included.write_text("rule R: [ Fr(~x) ] --[ A(~x) ]-> [ Out(~x) ]\n", encoding="utf-8")
            entry = root / "main.spthy"
            entry.write_text('theory I\nbegin\n#include "rules.inc"\nlemma e: exists-trace "Ex x #i. A(x)@i"\nend\n', encoding="utf-8")
            closure = resolve_source_closure(entry, allowed_root=root)
            self.assertEqual("supported", closure["status"])
            self.assertEqual(2, len(closure["files"]))
            self.assertIn(hashlib.sha256(included.read_bytes()).hexdigest(), {row["sha256"] for row in closure["files"]})
            observation = observe_native_fragment(source_path=entry, allowed_root=root)
            self.assertTrue(observation["supported"], observation["diagnostics"])

    def test_include_cycle_and_root_escape_are_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.spthy").write_text('#include "b.spthy"\n', encoding="utf-8")
            (root / "b.spthy").write_text('#include "a.spthy"\n', encoding="utf-8")
            cycle = resolve_source_closure(root / "a.spthy", allowed_root=root)
            self.assertEqual("unknown", cycle["status"])
            self.assertIn("native.include_cycle", [row["code"] for row in cycle["diagnostics"]])
            outside = root.parent / "native-fragment-outside.spthy"
            outside.write_text("rule X: [] --> []\n", encoding="utf-8")
            try:
                (root / "escape.spthy").write_text(f'#include "../{outside.name}"\n', encoding="utf-8")
                escaped = resolve_source_closure(root / "escape.spthy", allowed_root=root)
                self.assertIn("native.include_root_escape", [row["code"] for row in escaped["diagnostics"]])
            finally:
                outside.unlink(missing_ok=True)

    def test_unknown_obligation_fails_closed(self) -> None:
        result = assess_native_fragment_adequacy(SOURCE, contract({"id": "x", "kind": "goal_property"}), tamarin_attestation=attestation(SOURCE))
        self.assertEqual("unknown", result["verdict"])
        self.assertFalse(result["accepted"])

    def test_missing_tamarin_frontend_attestation_is_unknown(self) -> None:
        obligation = {"id": "producers", "kind": "tamarin_action_producer_coverage", "actions": ["Accept"]}
        result = assess_native_fragment_adequacy(SOURCE, contract(obligation))
        self.assertEqual("unknown", result["verdict"])
        self.assertFalse(result["accepted"])
        self.assertIn("native.tamarin_attestation_missing", [row["code"] for row in result["diagnostics"]])

    def test_attestation_tampering_is_provenance_error(self) -> None:
        evidence = attestation(SOURCE)
        evidence["parse_stage"]["return_code"] = 1
        result = validate_tamarin_frontend_attestation(SOURCE, evidence)
        self.assertEqual("provenance_error", result["verdict"])
        self.assertFalse(result["passed"])

    def test_forbidden_formula_action_detects_weakened_acceptance_alternative(self) -> None:
        weakened = SOURCE.replace(
            "(Ex #j. Accept(a, sid, m) @ j & j < i)",
            "((Ex #j. Accept(a, sid, m) @ j & j < i) | (Ex #j. AlternateCreated(m) @ j & j < i))",
        )
        certificate = assess_native_fragment_adequacy(
            weakened,
            contract(
                {
                    "id": "no-alternate",
                    "kind": "native_formula_action_absent",
                    "lemma": "agreement",
                    "action": "AlternateCreated",
                }
            ),
            expected_source_sha256=hashlib.sha256(weakened.encode("utf-8")).hexdigest(),
            tamarin_attestation=attestation(weakened),
        )
        self.assertEqual("fail", certificate["verdict"])
        self.assertIn("native.formula_forbidden_action", {row["code"] for row in certificate["diagnostics"]})

    def test_frozen_differential_has_zero_post_attestation_false_support(self) -> None:
        path = Path(__file__).resolve().parents[1] / "artifacts/research/native-fragment-v1-tamarin-differential/differential-report.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(297, report["total"])
        self.assertEqual(0, report["false_supported_count"])
        self.assertEqual(82, report["certification_supported"])
        supplied = report.pop("report_sha256")
        self.assertEqual(supplied, canonical_hash(report))
        for row in report["rows"]:
            if not row["certification_supported"]:
                continue
            source = (Path(__file__).resolve().parents[1] / row["path"]).read_text(encoding="utf-8")
            self.assertTrue(validate_tamarin_frontend_attestation(source, row["tamarin_frontend_attestation"])["passed"], row["path"])

    def test_frozen_native_mutation_suite_has_eight_real_counterexample_families(self) -> None:
        root = Path(__file__).resolve().parents[1]
        path = root / "artifacts/research/native-mutation-suite-v1/mutation-suite-report.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        supplied = report.pop("report_sha256")
        self.assertEqual(supplied, canonical_hash(report))
        self.assertEqual(8, len(report["families"]))
        self.assertEqual(32, sum(len(row["cells"]) for row in report["families"]))
        self.assertEqual(8, report["counterexample_family_count"])
        self.assertTrue(report["no_candidate_filtering"])
        for family in report["families"]:
            self.assertTrue(family["counterexample_established"], family["family"])
            self.assertEqual(["control", "model-only", "property-only", "joint"], [row["cell"] for row in family["cells"]])
            for row in family["cells"]:
                source_path = root / row["path"]
                self.assertEqual(row["source_sha256"], hashlib.sha256(source_path.read_bytes()).hexdigest())
                certificate = json.loads((root / row["certificate_path"]).read_text(encoding="utf-8"))
                self.assertEqual(row["certificate_sha256"], certificate["certificate_sha256"])


if __name__ == "__main__":
    unittest.main()
