from __future__ import annotations

import json
import unittest
from pathlib import Path

from sylph_tr.generation.direct_tamarin_actions import (
    DIRECT_ACTION_SCHEMA,
    DecisionStatus,
    apply_direct_action,
    contract_covered,
)
from sylph_tr.generation.direct_tamarin_generator import (
    RequiredActionSpec,
    ScriptedDirectModel,
    model_action_schema,
    run_direct_generation,
)
from sylph_tr.generation.online_constraint_engine import ProofBackedConstraintEngine
from sylph_tr.generation.lean_kernel_client import LeanKernelClient
from sylph_tr.generation.producer_consumer_graph import linear_premises_produced
from sylph_tr.generation.stable_certificates import static_good, verify_stable_certificate
from sylph_tr.generation.verifier_conditioned_rag import VerifierConditionedRag


class FakeRetrievalBackend:
    def __init__(self):
        self.calls = []

    def retrieve(self, **kwargs):
        self.calls.append(kwargs)
        return {
            "schema_version": "test/1.0",
            "retriever": "fake",
            "corpus_hash": "c" * 64,
            "hits": [{
                "chunk_id": "unit-1",
                "source_path": "knowledge/rule-template.spthy",
                "source_sha256": "a" * 64,
                "context_type": "code_example",
                "title": "Safe action template",
                "text": "declare a fact before adding an action",
                "governance": {"generation_allowed": True},
            }],
        }


def action(operation_kind: str, **parameters):
    return {
        "schema_version": DIRECT_ACTION_SCHEMA,
        "kind": operation_kind,
        "parameters": parameters,
    }


class PythonOracleKernel:
    """Fast test double with the same Boolean boundary as the Lean projection."""

    def commit_allowed(self, state, fragment):
        return apply_direct_action(state, action("SealRule")).status is DecisionStatus.ACCEPT

    def ready_to_finish(self, state):
        return (
            state.draft_rule is None
            and state.holes == 0
            and not state.open_obligations
            and static_good(state)
            and linear_premises_produced(state)
        )

    def contract_covered(self, state):
        return contract_covered(state)

    def verify_certificate(self, state, certificate):
        return verify_stable_certificate(state, certificate)


def successful_script():
    return [
        action(
            "DeclareFact",
            fact_id=1,
            name="Completed",
            arity=0,
            persistent=False,
            kind="ordinary",
        ),
        action("OpenRule", rule_id=1, name="Complete"),
        action("AddAction", fact_id=1, arguments=[]),
        action("SealRule"),
        action("Finish"),
    ]


class DirectTamarinGeneratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = ProofBackedConstraintEngine(PythonOracleKernel())
        self.contract = [RequiredActionSpec("Completed", 0)]

    def test_bounded_loop_completes_and_registers_host_contract(self) -> None:
        model = ScriptedDirectModel(successful_script())
        result = run_direct_generation(
            theory_name="Generated",
            natural_language_requirement="Emit Completed when the protocol run completes.",
            required_actions=self.contract,
            model=model,
            engine=self.engine,
        )
        payload = result.to_data()
        self.assertEqual(result.status, "completed", payload)
        self.assertEqual(result.model_calls, 5)
        self.assertEqual(result.accepted_proposals, 5)
        self.assertEqual(result.rejected_proposals, 0)
        self.assertEqual(result.lean_checks, 2)
        self.assertEqual(len(result.state.required_actions), 1)
        self.assertIn("theory Generated", result.rendered["source"])
        self.assertEqual(
            [row["event"] for row in result.trace].count("host_contract_registration"),
            1,
        )
        prompt = model.calls[0]["messages"][1]["content"]
        self.assertIn("required_output_json_schema", prompt)
        self.assertIn("sylph-tr.direct-tamarin-action/1.0", prompt)
        self.assertEqual(
            model.calls[0]["response_schema"]["x-sylph-tr-recommended-operation"],
            "DeclareFact",
        )
        self.assertEqual(
            model.calls[1]["response_schema"]["x-sylph-tr-recommended-operation"],
            "OpenRule",
        )

    def test_rejected_raw_term_is_repaired_without_state_rollback(self) -> None:
        script = successful_script()
        script.insert(3, action("AddAction", fact_id=1, arguments=["raw-term"]))
        model = ScriptedDirectModel(script)
        result = run_direct_generation(
            theory_name="Recovered",
            natural_language_requirement="Complete safely.",
            required_actions=self.contract,
            model=model,
            engine=self.engine,
        )
        self.assertEqual(result.status, "completed", result.to_data())
        self.assertEqual(result.rejected_proposals, 1)
        rejected = next(row for row in result.trace if row["status"] == "proposal_rejected")
        self.assertEqual(rejected["state_before_sha256"], rejected["state_after_sha256"])
        feedback = model.calls[4]["messages"][1]["content"]
        self.assertIn("last_rejection_feedback", feedback)
        self.assertIn("dynamic JSON Schema", feedback)

    def test_model_cannot_register_or_weaken_host_contract(self) -> None:
        script = [action("RequireAction", fact_id=999, arity=0), *successful_script()]
        result = run_direct_generation(
            theory_name="HostOwned",
            natural_language_requirement="Complete safely.",
            required_actions=self.contract,
            model=ScriptedDirectModel(script),
            engine=self.engine,
        )
        self.assertEqual(result.status, "completed", result.to_data())
        self.assertEqual(result.rejected_proposals, 1)
        self.assertIn("host-owned", result.trace[0]["reason"])
        self.assertEqual(len(result.state.required_actions), 1)

    def test_finish_is_hidden_until_contract_fact_is_declared(self) -> None:
        from sylph_tr.generation.direct_tamarin_state import new_direct_tamarin_state

        schema = model_action_schema(new_direct_tamarin_state("Schema"), self.contract)
        kinds = {
            row["properties"]["kind"]["const"]
            for row in schema["oneOf"]
        }
        self.assertNotIn("RequireAction", kinds)
        self.assertNotIn("Finish", kinds)

    def test_budget_exhaustion_fails_closed(self) -> None:
        result = run_direct_generation(
            theory_name="Bounded",
            natural_language_requirement="Complete safely.",
            required_actions=self.contract,
            model=ScriptedDirectModel(successful_script()[:2]),
            engine=self.engine,
            max_model_calls=2,
        )
        self.assertEqual(result.status, "failed")
        self.assertFalse(result.state.completed)
        self.assertIn("budget exhausted", result.error)

    def test_verifier_conditioned_rag_is_in_prompt_trace_and_never_authorizes(self) -> None:
        backend = FakeRetrievalBackend()
        model = ScriptedDirectModel(successful_script())
        callbacks = []
        result = run_direct_generation(
            theory_name="RagBound",
            natural_language_requirement="Emit Completed.",
            required_actions=self.contract,
            model=model,
            engine=self.engine,
            retriever=VerifierConditionedRag(backend),
            on_retrieval=callbacks.append,
        )
        payload = result.to_data()
        self.assertEqual(result.status, "completed", payload)
        self.assertEqual(payload["metrics"]["retrieval_calls"], 5)
        self.assertEqual(payload["metrics"]["retrieval_units"], 5)
        self.assertEqual(len(callbacks), 5)
        prompt = json.loads(model.calls[0]["messages"][1]["content"])
        retrieval = prompt["verifier_conditioned_retrieval"]
        self.assertEqual(retrieval["knowledge_units"][0]["unit_id"], "unit-1")
        self.assertIn("retrieval cannot authorize", retrieval["usage_policy"][2])
        self.assertTrue(all(
            row.get("retrieval", {}).get("authority") == "advisory_only"
            for row in result.trace
            if row["event"] == "model_proposal"
        ))

    @unittest.skipUnless(Path(r"D:\Lean4\elan\bin\lake.exe").is_file(), "Lean toolchain is unavailable")
    def test_full_generation_loop_uses_real_lean_kernel(self) -> None:
        kernel = LeanKernelClient.discover(
            formal_root=Path(__file__).resolve().parents[2] / "formal",
            lake_path=r"D:\Lean4\elan\bin\lake.exe",
        )
        result = run_direct_generation(
            theory_name="RealLeanGenerated",
            natural_language_requirement="Emit Completed when the protocol run completes.",
            required_actions=self.contract,
            model=ScriptedDirectModel(successful_script()),
            engine=ProofBackedConstraintEngine(kernel),
        )
        self.assertEqual(result.status, "completed", result.to_data())
        self.assertEqual(result.lean_checks, 2)
        self.assertTrue(all(
            row["proof_boundary"].get("lean_checked")
            for row in result.trace
            if row.get("action", {}).get("kind") in {"SealRule", "Finish"}
        ))


if __name__ == "__main__":
    unittest.main()
