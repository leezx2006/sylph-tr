from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import os
import stat
import sys
import tempfile
import unittest

from sylph_tr.generation.direct_tamarin_actions import (
    DIRECT_ACTION_SCHEMA,
    DecisionStatus,
    apply_direct_action,
    ready_to_finish,
)
from sylph_tr.generation.direct_tamarin_state import (
    DirectTamarinState,
    new_direct_tamarin_state,
)
from sylph_tr.generation.direct_tamarin_types import (
    BinderDecl,
    DirectTamarinError,
    FactKind,
    FactOccurrence,
    FactSignature,
    PublicConstantTerm,
    RuleFragment,
    RulePosition,
    TamSort,
    VariableTerm,
)
from sylph_tr.generation.online_constraint_engine import (
    ProofBackedConstraintEngine,
    check_with_constraints,
    direct_action_schema,
    generate_dynamic_constraints,
)
from sylph_tr.generation.lean_kernel_client import LeanKernelClient
from sylph_tr.generation.canonical_spthy import render_canonical_spthy
from sylph_tr.generation.tamarin_sealer import (
    checkpoint_evidence_matches,
    run_tamarin_checkpoint,
)
from sylph_tr.generation.direct_tamarin_store import DirectTamarinStore
from sylph_tr.generation.stable_certificates import (
    StableCertificate,
    StableCertificateKind,
    find_stable_certificates,
    verify_stable_certificate,
)


def action(operation_kind: str, **parameters):
    return {
        "schema_version": DIRECT_ACTION_SCHEMA,
        "kind": operation_kind,
        "parameters": parameters,
    }


class DirectTamarinOnlineTests(unittest.TestCase):
    def apply_ok(self, state: DirectTamarinState, operation_kind: str, **parameters):
        result = apply_direct_action(state, action(operation_kind, **parameters))
        self.assertEqual(result.status, DecisionStatus.ACCEPT, result.to_data())
        return result.state

    def test_closed_structured_term_boundary_rejects_raw_scalar(self) -> None:
        state = new_direct_tamarin_state("ClosedTerms")
        state = self.apply_ok(
            state,
            "DeclareFact",
            fact_id=1,
            name="Evt",
            arity=1,
            persistent=False,
            kind="ordinary",
        )
        state = self.apply_ok(state, "OpenRule", rule_id=1, name="R")
        before_hash = state.state_sha256
        decision = apply_direct_action(
            state,
            action("AddAction", fact_id=1, arguments=["x"]),
        )
        self.assertEqual(decision.status, DecisionStatus.PROPOSAL_REJECTED)
        self.assertIn("rejects scalar/raw", decision.reason)
        self.assertEqual(decision.state.state_sha256, before_hash)
        self.assertFalse(find_stable_certificates(decision.state))

    def test_dynamic_json_schema_exposes_only_current_operations(self) -> None:
        state = new_direct_tamarin_state(
            "DynamicSchema", obligations=("protocol.rule",)
        )
        initial = direct_action_schema(state)
        initial_kinds = {
            row["properties"]["kind"]["const"] for row in initial["oneOf"]
        }
        self.assertIn("OpenRule", initial_kinds)
        self.assertNotIn("AddPremise", initial_kinds)
        self.assertNotIn("Finish", initial_kinds)

        state = self.apply_ok(state, "OpenRule", rule_id=1, name="R")
        draft = direct_action_schema(state)
        draft_kinds = {
            row["properties"]["kind"]["const"] for row in draft["oneOf"]
        }
        self.assertIn("AddPremise", draft_kinds)
        self.assertIn("SealRule", draft_kinds)
        self.assertNotIn("OpenRule", draft_kinds)
        term_schema = draft["$defs"]["term"]
        self.assertTrue(all(row.get("type") == "object" for row in term_schema["oneOf"]))

    def test_formula_only_time_is_rejected_and_nat_enables_builtin(self) -> None:
        state = new_direct_tamarin_state("SortBoundary")
        state = self.apply_ok(
            state, "DeclareFact", fact_id=1, name="In", arity=1,
            persistent=False, kind="input",
        )
        state = self.apply_ok(
            state, "DeclareFact", fact_id=2, name="Done", arity=0,
            persistent=False, kind="ordinary",
        )
        state = self.apply_ok(state, "RequireAction", fact_id=2, arity=0)
        state = self.apply_ok(state, "OpenRule", rule_id=1, name="Counter")
        rejected = apply_direct_action(
            state,
            action("DeclareBinder", binder_id=1, name="i", sort="time"),
        )
        self.assertEqual(rejected.status, DecisionStatus.PROPOSAL_REJECTED)
        self.assertIn("formula-only", rejected.reason)

        state = self.apply_ok(
            state, "DeclareBinder", binder_id=1, name="ctr", sort="nat"
        )
        nat = {"kind": "variable", "binder_id": 1, "sort": "nat"}
        state = self.apply_ok(state, "AddPremise", fact_id=1, arguments=[nat])
        state = self.apply_ok(state, "AddAction", fact_id=2, arguments=[])
        state = self.apply_ok(state, "SealRule")
        state = apply_direct_action(state, action("Finish")).state
        rendered = render_canonical_spthy(state)
        self.assertIn("builtins: natural-numbers", rendered.source)
        self.assertIn("In(%ctr)", rendered.source)

    def test_unbound_draft_is_provisional_and_seal_is_candidate_local(self) -> None:
        state = new_direct_tamarin_state("DraftBoundary")
        state = self.apply_ok(
            state,
            "DeclareFact",
            fact_id=1,
            name="Evt",
            arity=1,
            persistent=False,
            kind="ordinary",
        )
        state = self.apply_ok(
            state,
            "DeclareFact",
            fact_id=2,
            name="In",
            arity=1,
            persistent=False,
            kind="input",
        )
        state = self.apply_ok(state, "OpenRule", rule_id=7, name="Draft")
        state = self.apply_ok(
            state,
            "AddAction",
            fact_id=1,
            arguments=[{"kind": "variable", "binder_id": 9, "sort": "message"}],
        )
        constraints = generate_dynamic_constraints(state).to_data()
        self.assertIn("direct.variable.unbound", constraints["blocking_obligations"])
        self.assertFalse(constraints["provisional_diagnostics"][0]["stable"])

        rejected = apply_direct_action(state, action("SealRule"))
        self.assertEqual(rejected.status, DecisionStatus.PROPOSAL_REJECTED)
        self.assertFalse(rejected.certificates)
        self.assertEqual(rejected.state.state_sha256, state.state_sha256)

        state = self.apply_ok(
            state,
            "DeclareBinder",
            binder_id=9,
            name="x",
            sort="message",
        )
        state = self.apply_ok(
            state,
            "AddPremise",
            fact_id=2,
            arguments=[{"kind": "variable", "binder_id": 9, "sort": "message"}],
        )
        sealed = apply_direct_action(state, action("SealRule"))
        self.assertEqual(sealed.status, DecisionStatus.ACCEPT, sealed.to_data())
        self.assertEqual(sealed.state.sealed_rule_ids, frozenset({7}))
        self.assertFalse(find_stable_certificates(sealed.state))

    def test_full_online_flow_reaches_proved_finish_boundary(self) -> None:
        state = new_direct_tamarin_state("OnlineFlow")
        declarations = [
            (1, "Fr", 1, False, "fresh"),
            (2, "Out", 1, False, "output"),
            (3, "Completed", 1, False, "ordinary"),
        ]
        for fact_id, name, arity, persistent, kind in declarations:
            state = self.apply_ok(
                state,
                "DeclareFact",
                fact_id=fact_id,
                name=name,
                arity=arity,
                persistent=persistent,
                kind=kind,
            )
        state = self.apply_ok(state, "RequireAction", fact_id=3, arity=1)
        state = self.apply_ok(state, "OpenRule", rule_id=1, name="Generate")
        state = self.apply_ok(
            state,
            "DeclareBinder",
            binder_id=1,
            name="n",
            sort="fresh",
        )
        variable = {"kind": "variable", "binder_id": 1, "sort": "fresh"}
        state = self.apply_ok(state, "AddPremise", fact_id=1, arguments=[variable])
        state = self.apply_ok(state, "AddAction", fact_id=3, arguments=[variable])
        state = self.apply_ok(state, "AddConclusion", fact_id=2, arguments=[variable])
        state = self.apply_ok(state, "SealRule")

        self.assertTrue(ready_to_finish(state))
        constraints = generate_dynamic_constraints(state)
        self.assertTrue(constraints.finish_ready)
        self.assertIn("Finish", constraints.allowed_operations)
        result = check_with_constraints(state, action("Finish"))
        self.assertEqual(result["status"], "finish_ready")
        self.assertTrue(result["state"]["completed"])
        self.assertEqual(result["constraints"]["allowed_operations"], [])

        restored = DirectTamarinState.from_data(result["state"])
        self.assertEqual(restored.state_sha256, result["state"]["state_sha256"])

    def test_sealed_corruption_yields_verified_branch_certificate(self) -> None:
        signature = FactSignature(1, "Evt", 1, False, FactKind.ORDINARY)
        occurrence = FactOccurrence(
            1,
            RulePosition.ACTION,
            signature,
            (VariableTerm(99, TamSort.MESSAGE),),
        )
        state = DirectTamarinState(
            theory_name="Corrupt",
            fact_signatures=(signature,),
            sealed_rules=(RuleFragment(1, "Bad", (), (occurrence,)),),
        )
        certificates = find_stable_certificates(state)
        self.assertEqual(certificates[0].kind, StableCertificateKind.UNBOUND_VARIABLE)
        self.assertTrue(verify_stable_certificate(state, certificates[0]))
        decision = apply_direct_action(state, action("OpenRule", rule_id=2, name="Other"))
        self.assertEqual(decision.status, DecisionStatus.BRANCH_REJECTED)
        self.assertTrue(decision.certificates)

    def test_missing_fresh_origin_is_stable_only_after_seal(self) -> None:
        signature = FactSignature(1, "Evt", 1, False, FactKind.ORDINARY)
        binder = BinderDecl(2, "n", TamSort.FRESH)
        occurrence = FactOccurrence(
            3,
            RulePosition.ACTION,
            signature,
            (VariableTerm(2, TamSort.FRESH),),
        )
        draft_state = DirectTamarinState(
            theory_name="FreshBoundary",
            fact_signatures=(signature,),
            draft_rule=RuleFragment(3, "Draft", (binder,), (occurrence,)),
            holes=1,
        )
        self.assertFalse(find_stable_certificates(draft_state))
        rejected = apply_direct_action(draft_state, action("SealRule"))
        self.assertEqual(rejected.status, DecisionStatus.PROPOSAL_REJECTED)
        self.assertIn("missing_fresh_origin", rejected.diagnostics[0].code)

        sealed_state = replace(
            draft_state,
            draft_rule=None,
            holes=0,
            sealed_rules=(draft_state.draft_rule,),
        )
        certificate = find_stable_certificates(sealed_state)[0]
        self.assertEqual(certificate.kind, StableCertificateKind.MISSING_FRESH_ORIGIN)
        self.assertTrue(verify_stable_certificate(sealed_state, certificate))

    def test_state_hash_detects_serialized_tampering(self) -> None:
        state = new_direct_tamarin_state("HashBound")
        serialized = state.to_data()
        serialized["revision"] = 1
        with self.assertRaisesRegex(DirectTamarinError, "state_sha256"):
            DirectTamarinState.from_data(serialized)

    def test_missing_producer_is_repairable_and_blocks_only_finish(self) -> None:
        state = new_direct_tamarin_state("ProducerRepair")
        for fact_id, name in ((1, "State"), (2, "Done")):
            state = self.apply_ok(
                state,
                "DeclareFact",
                fact_id=fact_id,
                name=name,
                arity=0,
                persistent=False,
                kind="ordinary",
            )
        state = self.apply_ok(state, "RequireAction", fact_id=2, arity=0)
        state = self.apply_ok(state, "OpenRule", rule_id=1, name="Consume")
        state = self.apply_ok(state, "AddPremise", fact_id=1, arguments=[])
        state = self.apply_ok(state, "AddAction", fact_id=2, arguments=[])
        sealed_consumer = apply_direct_action(state, action("SealRule"))
        self.assertEqual(sealed_consumer.status, DecisionStatus.ACCEPT)
        state = sealed_consumer.state
        self.assertFalse(find_stable_certificates(state))
        self.assertFalse(ready_to_finish(state))
        constraints = generate_dynamic_constraints(state)
        self.assertIn("producer:fact:1", constraints.blocking_obligations)
        self.assertIn("OpenRule", constraints.allowed_operations)

        state = self.apply_ok(state, "OpenRule", rule_id=2, name="Produce")
        state = self.apply_ok(state, "AddConclusion", fact_id=1, arguments=[])
        state = self.apply_ok(state, "SealRule")
        self.assertTrue(ready_to_finish(state))
        self.assertNotIn(
            "producer:fact:1",
            generate_dynamic_constraints(state).blocking_obligations,
        )

    @unittest.skipUnless(Path(r"D:\Lean4\elan\bin\lake.exe").is_file(), "Lean toolchain is unavailable")
    def test_all_nine_stable_certificates_agree_with_lean(self) -> None:
        kernel = LeanKernelClient.discover(
            formal_root=Path(__file__).resolve().parents[2] / "formal",
            lake_path=r"D:\Lean4\elan\bin\lake.exe",
        )

        def occurrence(
            rule_id: int,
            signature: FactSignature,
            position: RulePosition,
            *arguments,
        ) -> FactOccurrence:
            return FactOccurrence(
                rule_id,
                position,
                signature,
                tuple(arguments),
            )

        arity_left = FactSignature(10, "Arity", 1, False, FactKind.ORDINARY)
        arity_right = FactSignature(10, "Arity", 2, False, FactKind.ORDINARY)
        arity_state = DirectTamarinState(
            "ArityCert",
            sealed_rules=(RuleFragment(1, "R1", (), (
                occurrence(1, arity_left, RulePosition.PREMISE, PublicConstantTerm(1)),
            )), RuleFragment(2, "R2", (), (
                occurrence(2, arity_right, RulePosition.CONCLUSION,
                           PublicConstantTerm(1), PublicConstantTerm(2)),
            ))),
        )

        persistent_left = FactSignature(11, "Persistent", 0, False, FactKind.ORDINARY)
        persistent_right = FactSignature(11, "Persistent", 0, True, FactKind.ORDINARY)
        persistence_state = DirectTamarinState(
            "PersistenceCert",
            sealed_rules=(RuleFragment(3, "R3", (), (
                occurrence(3, persistent_left, RulePosition.PREMISE),
                occurrence(3, persistent_right, RulePosition.CONCLUSION),
            )),),
        )

        mismatch_signature = FactSignature(12, "Mismatch", 1, False, FactKind.ORDINARY)
        mismatch_state = DirectTamarinState(
            "MismatchCert",
            sealed_rules=(RuleFragment(4, "R4", (), (
                occurrence(4, mismatch_signature, RulePosition.PREMISE),
            )),),
        )

        fresh_signature = FactSignature(13, "Fr", 1, False, FactKind.FRESH)
        illegal_position_state = DirectTamarinState(
            "PositionCert",
            sealed_rules=(RuleFragment(5, "R5", (), (
                occurrence(5, fresh_signature, RulePosition.CONCLUSION,
                           PublicConstantTerm(1)),
            )),),
        )

        persistent_action = FactSignature(14, "BadAction", 0, True, FactKind.ORDINARY)
        action_shape_state = DirectTamarinState(
            "ActionCert",
            sealed_rules=(RuleFragment(6, "R6", (), (
                occurrence(6, persistent_action, RulePosition.ACTION),
            )),),
        )

        malformed_fresh = FactSignature(18, "Fr", 1, False, FactKind.FRESH)
        special_shape_state = DirectTamarinState(
            "SpecialShapeCert",
            sealed_rules=(RuleFragment(10, "R10", (), (
                occurrence(10, malformed_fresh, RulePosition.PREMISE,
                           PublicConstantTerm(1)),
            )),),
        )

        variable_signature = FactSignature(15, "Var", 1, False, FactKind.ORDINARY)
        unbound_state = DirectTamarinState(
            "UnboundCert",
            sealed_rules=(RuleFragment(7, "R7", (), (
                occurrence(7, variable_signature, RulePosition.PREMISE,
                           VariableTerm(70, TamSort.MESSAGE)),
            )),),
        )

        fresh_use_signature = FactSignature(16, "FreshUse", 1, False, FactKind.ORDINARY)
        missing_fresh_state = DirectTamarinState(
            "FreshCert",
            sealed_rules=(RuleFragment(8, "R8", (
                BinderDecl(80, "n", TamSort.FRESH),
            ), (
                occurrence(8, fresh_use_signature, RulePosition.PREMISE,
                           VariableTerm(80, TamSort.FRESH)),
            )),),
        )

        output_signature = FactSignature(17, "OutputUse", 1, False, FactKind.ORDINARY)
        unconstructible_state = DirectTamarinState(
            "ConstructibilityCert",
            sealed_rules=(RuleFragment(9, "R9", (
                BinderDecl(90, "x", TamSort.MESSAGE),
            ), (
                occurrence(9, output_signature, RulePosition.CONCLUSION,
                           VariableTerm(90, TamSort.MESSAGE)),
            )),),
        )

        expected = (
            (arity_state, StableCertificateKind.ARITY_CONFLICT),
            (persistence_state, StableCertificateKind.PERSISTENCE_CONFLICT),
            (mismatch_state, StableCertificateKind.ARGUMENT_ARITY_MISMATCH),
            (illegal_position_state, StableCertificateKind.ILLEGAL_SPECIAL_POSITION),
            (action_shape_state, StableCertificateKind.ILLEGAL_ACTION_SHAPE),
            (special_shape_state, StableCertificateKind.ILLEGAL_SPECIAL_SHAPE),
            (unbound_state, StableCertificateKind.UNBOUND_VARIABLE),
            (missing_fresh_state, StableCertificateKind.MISSING_FRESH_ORIGIN),
            (unconstructible_state, StableCertificateKind.UNCONSTRUCTIBLE_VARIABLE),
        )
        for state, kind in expected:
            with self.subTest(kind=kind.value):
                certificate = next(
                    row for row in find_stable_certificates(state) if row.kind is kind
                )
                self.assertTrue(verify_stable_certificate(state, certificate))
                self.assertTrue(kernel.verify_certificate(state, certificate))

                if certificate.occurrence_index is not None:
                    bad = StableCertificate(
                        kind,
                        occurrence_index=certificate.occurrence_index,
                        binder_id=(certificate.binder_id + 1000)
                        if certificate.binder_id is not None
                        else certificate.binder_id,
                    )
                    if certificate.binder_id is not None:
                        self.assertFalse(verify_stable_certificate(state, bad))
                        self.assertFalse(kernel.verify_certificate(state, bad))

    @unittest.skipUnless(Path(r"D:\Lean4\elan\bin\lake.exe").is_file(), "Lean toolchain is unavailable")
    def test_real_lean_kernel_guards_seal_and_finish(self) -> None:
        kernel = LeanKernelClient.discover(
            formal_root=Path(__file__).resolve().parents[2] / "formal",
            lake_path=r"D:\Lean4\elan\bin\lake.exe",
        )
        engine = ProofBackedConstraintEngine(kernel)
        state = new_direct_tamarin_state("LeanGuarded")
        state = self.apply_ok(
            state,
            "DeclareFact",
            fact_id=1,
            name="Completed",
            arity=0,
            persistent=False,
            kind="ordinary",
        )
        state = self.apply_ok(state, "RequireAction", fact_id=1, arity=0)
        state = self.apply_ok(state, "OpenRule", rule_id=1, name="R")
        state = self.apply_ok(state, "AddAction", fact_id=1, arguments=[])

        sealed = engine.check(state, action("SealRule"))
        self.assertEqual(sealed["status"], "accept", sealed)
        self.assertTrue(sealed["proof_boundary"]["lean_checked"])
        state = DirectTamarinState.from_data(sealed["state"])

        finished = engine.check(state, action("Finish"))
        self.assertEqual(finished["status"], "finish_ready", finished)
        self.assertTrue(finished["proof_boundary"]["lean_checked"])

    def test_canonical_renderer_and_hash_bound_checkpoint(self) -> None:
        state = new_direct_tamarin_state("Rendered")
        state = self.apply_ok(
            state,
            "DeclareFact",
            fact_id=1,
            name="Completed",
            arity=0,
            persistent=False,
            kind="ordinary",
        )
        state = self.apply_ok(state, "RequireAction", fact_id=1, arity=0)
        state = self.apply_ok(state, "OpenRule", rule_id=1, name="R")
        state = self.apply_ok(state, "AddAction", fact_id=1, arguments=[])
        state = self.apply_ok(state, "SealRule")
        finished = apply_direct_action(state, action("Finish"))
        self.assertEqual(finished.status, DecisionStatus.FINISH_READY)
        state = finished.state

        first = render_canonical_spthy(state)
        second = render_canonical_spthy(state)
        self.assertEqual(first, second)
        self.assertEqual(
            first.source,
            "theory Rendered\nbegin\n\nrule R:\n  [  ]\n  --[ Completed() ]->\n  [  ]\n\nend\n",
        )

        fake = Path(__file__).resolve().parents[1] / "fake_tamarin.py"
        with tempfile.TemporaryDirectory() as temporary:
            if os.name == "nt":
                adapter = Path(temporary) / "fake-tamarin.cmd"
                adapter.write_text(
                    f'@"{sys.executable}" "{fake}" %*\n',
                    encoding="utf-8",
                )
            else:
                adapter = Path(temporary) / "fake-tamarin"
                adapter.write_text(
                    f'#!/bin/sh\nexec "{sys.executable}" "{fake}" "$@"\n',
                    encoding="utf-8",
                )
                adapter.chmod(adapter.stat().st_mode | stat.S_IXUSR)
            rendered, evidence, report = run_tamarin_checkpoint(
                state,
                tamarin=str(adapter),
                timeout_seconds=5,
            )
        self.assertTrue(checkpoint_evidence_matches(state, rendered, evidence))
        self.assertTrue(evidence.accepted)
        self.assertFalse(report["security_goal_proved"])

    @unittest.skipUnless(Path(r"D:\Lean4\elan\bin\lake.exe").is_file(), "Lean toolchain is unavailable")
    def test_content_addressed_workflow_replays_proof_boundaries(self) -> None:
        kernel = LeanKernelClient.discover(
            formal_root=Path(__file__).resolve().parents[2] / "formal",
            lake_path=r"D:\Lean4\elan\bin\lake.exe",
        )
        engine = ProofBackedConstraintEngine(kernel)
        with tempfile.TemporaryDirectory() as temporary:
            store = DirectTamarinStore(temporary, engine=engine)
            state = new_direct_tamarin_state("Replay")
            store.create("workflow", state)
            actions = [
                action(
                    "DeclareFact",
                    fact_id=1,
                    name="Completed",
                    arity=0,
                    persistent=False,
                    kind="ordinary",
                ),
                action("RequireAction", fact_id=1, arity=0),
                action("OpenRule", rule_id=1, name="R"),
                action("AddAction", fact_id=1, arguments=[]),
                action("SealRule"),
                action("Finish"),
            ]
            for operation in actions:
                result = store.apply_and_persist("workflow", state, operation)
                self.assertIn(result["status"], {"accept", "finish_ready"})
                state = DirectTamarinState.from_data(result["state"])
            replay = store.verify_and_replay("workflow")
            self.assertTrue(replay["passed"])
            self.assertEqual(replay["transition_count"], len(actions))
            self.assertEqual(replay["seal_count"], 1)
            self.assertEqual(replay["lean_checked_boundaries"], 2)


if __name__ == "__main__":
    unittest.main()
