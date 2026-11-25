from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.benchmark.server import (
    BenchmarkApiRuntime,
    DeepSeekIntegrationError,
    _tamarin_feedback_from_report,
)
from sylph_tr.generation.vost import (
    apply_typed_patch,
    candidate_score,
    patch_signature,
    proof_state,
    source_sha256,
    typed_ast_patch_contract,
    validate_typed_patch,
)
from sylph_tr.generation.vost_store import VostSearchStore
from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor
from unit.test_deterministic_codegen import codegen_units
from unit.test_structured_cot import GOAL, PACKET, valid_analysis, valid_ir, valid_plan


BASE = """theory Demo
begin

rule Send:
  [ Fr(~n) ]
  --[ Sent(~n) ]->
  [ Out(~n) ]

lemma executable:
  exists-trace
  \"Ex n #i. Sent(n) @ i\"

end
"""


class VostTests(unittest.TestCase):
    @staticmethod
    def _verification_report(*, verified: bool, lemma: str = "executable") -> dict:
        observed = "verified" if verified else "falsified"
        outcome = "passed" if verified else "failed"
        return {
            "return_code": 0 if verified else 1,
            "message": None if verified else f"{lemma}: falsified",
            "summary": {},
            "results": [
                {
                    "stages": [
                        {
                            "name": "syntax_wellformed",
                            "outcome": "passed",
                            "details": {"obligations": []},
                        },
                        {
                            "name": "executability",
                            "outcome": outcome,
                            "details": {
                                "obligations": [
                                    {
                                        "lemma": lemma,
                                        "category": "executability",
                                        "observed": observed,
                                        "diagnostic": None,
                                        "return_code": 0 if verified else 1,
                                        "steps": 2,
                                    }
                                ]
                            },
                        },
                        {
                            "name": "property_verification",
                            "outcome": "passed" if verified else "skipped",
                            "details": {"obligations": []},
                        },
                    ]
                }
            ],
            "stdout": "",
            "stderr": "",
        }

    def test_tamarin_report_is_converted_to_lemma_scoped_feedback(self) -> None:
        feedback = _tamarin_feedback_from_report(
            self._verification_report(verified=False)
        )
        self.assertEqual(feedback[0]["obligation_id"], "lemma:executable")
        self.assertEqual(feedback[0]["code"], "LEMMA_FALSIFIED")
        self.assertEqual(feedback[0]["facts"]["failure_type"], "LEMMA_FALSIFIED")
        self.assertNotIn("stderr", json.dumps(feedback, ensure_ascii=False))

    def test_synchronous_vost_uses_tamarin_to_rank_candidates(self) -> None:
        runtime = object.__new__(BenchmarkApiRuntime)
        runtime.tamarin = None
        runtime._vost_store = None
        property_ast = {"schema_version": "1.0", "properties": []}
        candidates = [
            {
                "model_spthy": BASE + "// bad\n",
                "source_sha256": source_sha256(BASE + "// bad\n"),
                "source_constraint_report": {"passed": True, "violations": []},
                "property_ast": property_ast,
                "property_ast_validation": {"passed": True},
                "patch_signature": "bad",
                "score": [],
            },
            {
                "model_spthy": BASE + "// good\n",
                "source_sha256": source_sha256(BASE + "// good\n"),
                "source_constraint_report": {"passed": True, "violations": []},
                "property_ast": property_ast,
                "property_ast_validation": {"passed": True},
                "patch_signature": "good",
                "score": [],
            },
        ]
        runtime._vost_cot_deepseek_result = lambda **_kwargs: {
            **candidates[0],
            "candidates": candidates,
            "requirement_analysis": {},
            "confirmed_ir": {},
            "ir_validation": {"protocol_ir_sha256": "a" * 64},
            "tamarin_plan": {},
            "tamarin_plan_validation": {"tamarin_plan_sha256": "b" * 64},
            "generation_pipeline": {"stages": []},
        }
        checked: list[str] = []

        def verifier(source: str, **_kwargs):
            checked.append(source)
            return self._verification_report(verified="// good" in source)

        runtime._workflow_verifier = verifier
        result = runtime._vost_tamarin_in_loop_result(
            request_id="1" * 24,
            input_packet=PACKET,
            retrieval_context={},
            model="deepseek-test",
            temperature=0,
            max_tokens=2_000,
            timeout_seconds=30,
            verification_timeout_seconds=20,
            extra_instruction="",
            candidate_count=2,
            max_repair_rounds=0,
            verifier_fingerprint_override="fake-tamarin-unit-v1",
        )
        self.assertEqual(len(checked), 2)
        self.assertIn("// good", result["model_spthy"])
        self.assertTrue(result["verified_closed"])
        self.assertEqual(result["tamarin_verification"]["return_code"], 0)
        self.assertEqual(
            result["generation_pipeline"]["mode"],
            "vost_cot_tamarin_in_loop",
        )

    def test_synchronous_vost_repairs_from_structured_tamarin_feedback(self) -> None:
        runtime = object.__new__(BenchmarkApiRuntime)
        runtime.tamarin = None
        runtime._vost_store = None
        bad_source = BASE + "// first\n"
        fixed_source = BASE + "// repaired\n"
        property_ast = {
            "schema_version": "1.0",
            "properties": [{"kind": "reachability", "lemma_name": "executable"}],
        }
        calls: list[dict] = []

        def generate(**kwargs):
            calls.append(kwargs)
            repaired = len(calls) == 2
            candidate = {
                "model_spthy": fixed_source if repaired else bad_source,
                "source_sha256": source_sha256(
                    fixed_source if repaired else bad_source
                ),
                "source_constraint_report": {"passed": True, "violations": []},
                "property_ast": None if repaired else property_ast,
                "property_ast_validation": None if repaired else {"passed": True},
                "patch_signature": "repair" if repaired else "initial",
                "score": [],
            }
            return {
                **candidate,
                "candidates": [candidate],
                "requirement_analysis": {},
                "confirmed_ir": {},
                "ir_validation": {"protocol_ir_sha256": "a" * 64},
                "tamarin_plan": {},
                "tamarin_plan_validation": {"tamarin_plan_sha256": "b" * 64},
                "generation_pipeline": {"stages": []},
            }

        runtime._vost_cot_deepseek_result = generate
        runtime._workflow_verifier = lambda source, **_kwargs: (
            self._verification_report(verified="// repaired" in source)
        )
        result = runtime._vost_tamarin_in_loop_result(
            request_id="2" * 24,
            input_packet=PACKET,
            retrieval_context={},
            model="deepseek-test",
            temperature=0,
            max_tokens=2_000,
            timeout_seconds=30,
            verification_timeout_seconds=20,
            extra_instruction="",
            candidate_count=1,
            max_repair_rounds=1,
            verifier_fingerprint_override="fake-tamarin-unit-v1",
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1]["previous_model"], bad_source)
        self.assertTrue(calls[1]["proof_state"]["property_ast_frozen"])
        self.assertIn(
            "executability_failure", calls[1]["repair_diagnosis"]["error_classes"]
        )
        self.assertIn("// repaired", result["model_spthy"])
        self.assertEqual(result["property_ast"], property_ast)
        self.assertEqual(len(result["verification_rounds"]), 2)

    def test_v3_ast_patch_is_rendered_deterministically(self) -> None:
        patch = {
            "schema_version": "2.0",
            "target_obligation": "O_live_theta",
            "base_source_sha256": source_sha256(BASE),
            "changes": [
                {
                    "operation": "replace_lemma",
                    "target_name": "executable",
                    "unit_ast": {
                        "kind": "lemma",
                        "name": "executable",
                        "trace_quantifier": "exists-trace",
                        "formula": {
                            "kind": "quantifier",
                            "quantifier": "exists",
                            "variables": [
                                {"name": "n", "sort": "message"},
                                {"name": "i", "sort": "time"},
                            ],
                            "body": {
                                "kind": "action",
                                "fact": {"name": "Sent", "arguments": ["n"]},
                                "timepoint": "#i",
                            },
                        },
                    },
                }
            ],
            "expected_effects": ["restore an executable witness"],
        }
        validation = validate_typed_patch(
            patch, base_source=BASE, allowed_obligations=["O_live_theta"]
        )
        self.assertTrue(validation["passed"], validation["violations"])
        rendered = apply_typed_patch(BASE, patch)
        self.assertIn('"Ex n #i. Sent(n) @ #i"', rendered)
        self.assertNotIn("unit_ast", rendered)
        self.assertNotIn("content", patch["changes"][0])

    def test_v3_contract_and_validator_forbid_source_text_changes(self) -> None:
        contract = typed_ast_patch_contract(
            base_source_sha256=source_sha256(BASE), obligation_id="O_proof"
        )
        self.assertEqual(contract["schema_version"], "2.0")
        patch = {
            "schema_version": "2.0",
            "target_obligation": "O_proof",
            "base_source_sha256": source_sha256(BASE),
            "changes": [
                {
                    "operation": "replace_lemma",
                    "target_name": "executable",
                    "content": "lemma executable: ...",
                    "unit_ast": {
                        "kind": "lemma",
                        "name": "executable",
                        "formula": {"kind": "boolean", "value": True},
                    },
                }
            ],
            "expected_effects": ["test"],
        }
        validation = validate_typed_patch(patch, base_source=BASE)
        codes = {item["code"] for item in validation["violations"]}
        self.assertIn("vost.patch.ast_text_forbidden", codes)

    def test_v3_inserts_source_lemma_and_restriction_units(self) -> None:
        action_formula = {
            "kind": "quantifier",
            "quantifier": "all",
            "variables": [
                {"name": "n", "sort": "message"},
                {"name": "i", "sort": "time"},
            ],
            "body": {
                "kind": "action",
                "fact": {"name": "Sent", "arguments": ["n"]},
                "timepoint": "#i",
            },
        }
        patch = {
            "schema_version": "2.0",
            "target_obligation": "O_proof",
            "base_source_sha256": source_sha256(BASE),
            "changes": [
                {
                    "operation": "insert_source_lemma",
                    "target_name": "sources_sent",
                    "unit_ast": {
                        "kind": "source_lemma",
                        "name": "sources_sent",
                        "formula": action_formula,
                    },
                },
                {
                    "operation": "insert_restriction",
                    "target_name": "sent_restriction",
                    "unit_ast": {
                        "kind": "restriction",
                        "name": "sent_restriction",
                        "formula": action_formula,
                    },
                },
            ],
            "expected_effects": ["add source guidance", "add trace restriction"],
        }
        validation = validate_typed_patch(patch, base_source=BASE)
        self.assertTrue(validation["passed"], validation["violations"])
        rendered = apply_typed_patch(BASE, patch)
        self.assertIn("lemma sources_sent [sources]:", rendered)
        self.assertIn("restriction sent_restriction:", rendered)

    def test_v2_store_merges_states_caches_certificates_and_retrieves_v4_trajectory(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            store = VostSearchStore(Path(temp_name) / "vost.sqlite3")
            workflow_id = "a" * 24
            store.register_workflow(
                workflow_id,
                protocol_ir_sha256="b" * 64,
                required_obligations=["O_proof"],
            )
            state = {
                "node_id": "ignored",
                "parent_id": None,
                "depth": 1,
                "phase": "properties",
                "protocol_ir_sha256": "b" * 64,
                "source_sha256": source_sha256(BASE),
                "open_obligations": ["O_proof"],
                "failure_codes": ["lemma.falsified"],
                "score": [1, 0],
            }
            before = {"O_proof": {"status": "open", "observed": "failed"}}
            node_id, merged = store.upsert_node(
                workflow_id=workflow_id,
                proof_state=state,
                source=BASE,
                obligation_status=before,
            )
            duplicate_id, merged = store.upsert_node(
                workflow_id=workflow_id,
                proof_state=state,
                source=BASE,
                obligation_status=before,
            )
            self.assertEqual(node_id, duplicate_id)
            self.assertTrue(merged)

            verified = {"return_code": 0, "results": []}
            store.put_cached_verification(
                source_sha256=source_sha256(BASE), verifier_key="tamarin-test", report=verified
            )
            self.assertEqual(
                store.get_cached_verification(
                    source_sha256=source_sha256(BASE), verifier_key="tamarin-test"
                )["return_code"],
                0,
            )

            repaired = BASE.replace("restore", "restore") + "// repaired\n"
            child_state = {
                **state,
                "source_sha256": source_sha256(repaired),
                "open_obligations": [],
                "phase": "closed",
                "depth": 2,
                "parent_id": node_id,
            }
            after = {"O_proof": {"status": "closed", "observed": "verified"}}
            child_id, _ = store.upsert_node(
                workflow_id=workflow_id,
                proof_state=child_state,
                source=repaired,
                obligation_status=after,
            )
            typed_patch = {
                "schema_version": "2.0",
                "target_obligation": "O_proof",
                "base_source_sha256": source_sha256(BASE),
                "changes": [
                    {
                        "operation": "replace_lemma",
                        "target_name": "executable",
                        "unit_ast": {
                            "kind": "lemma",
                            "name": "executable",
                            "formula": {"kind": "boolean", "value": True},
                        },
                    }
                ],
                "expected_effects": ["close O_proof"],
            }
            store.record_trajectory(
                workflow_id=workflow_id,
                parent_node_id=node_id,
                child_node_id=child_id,
                patch=typed_patch,
                patch_signature=patch_signature(typed_patch),
                failure_codes=["lemma.falsified"],
                before_status=before,
                after_status=after,
                after_source=repaired,
            )
            hits = store.search_trajectories(
                "lemma falsified", obligation_ids=["O_proof"],
                failure_codes=["lemma.falsified"], top_k=2,
            )
            self.assertEqual(hits[0]["outcome"], "improved")
            self.assertEqual(hits[0]["context_type"], "repair_trajectory")
            snapshot = store.snapshot(workflow_id)
            self.assertEqual(snapshot["algorithm"], "persistent_and_or_dag")
            self.assertGreaterEqual(snapshot["transposition_merges"], 1)

    def test_hash_bound_local_patch_is_applied_without_regenerating_theory(self) -> None:
        patch = {
            "schema_version": "1.0",
            "target_obligation": "O_live_theta",
            "base_source_sha256": source_sha256(BASE),
            "changes": [
                {
                    "operation": "replace_lemma",
                    "target_name": "executable",
                    "content": 'lemma executable:\n  exists-trace\n  "Ex n #i. Sent(n) @ i"',
                }
            ],
            "expected_effects": ["restore the witness timepoint"],
        }
        report = validate_typed_patch(
            patch, base_source=BASE, allowed_obligations=["O_live_theta"]
        )
        self.assertTrue(report["passed"], report["violations"])
        result = apply_typed_patch(BASE, patch)
        self.assertEqual(result.count("theory Demo"), 1)
        self.assertEqual(result.count("lemma executable"), 1)
        self.assertIn("rule Send", result)
        self.assertEqual(len(patch_signature(patch)), 64)

    def test_patch_rejects_wrong_parent_and_whole_theory_repair(self) -> None:
        patch = {
            "schema_version": "1.0",
            "target_obligation": "O_proof",
            "base_source_sha256": "0" * 64,
            "changes": [
                {
                    "operation": "initialize_theory",
                    "target_name": "Demo",
                    "content": BASE,
                }
            ],
            "expected_effects": ["replace everything"],
        }
        report = validate_typed_patch(patch, base_source=BASE)
        codes = {item["code"] for item in report["violations"]}
        self.assertIn("vost.patch.base_hash", codes)
        self.assertIn("vost.patch.initialize_parent", codes)

    def test_verifier_score_dominates_length_and_static_only_progress(self) -> None:
        static = {"passed": True, "violations": []}
        failed = {"return_code": 1, "results": []}
        passed = {"return_code": 0, "results": []}
        self.assertGreater(
            candidate_score(source=BASE * 2, static_report=static, verification=passed),
            candidate_score(source=BASE, static_report=static, verification=failed),
        )
        state = proof_state(
            node_id="n1",
            parent_id=None,
            protocol_ir_sha256="a" * 64,
            source=BASE,
            static_report=static,
            verification=failed,
            feedback=[{"obligation_id": "Tamarin_check", "facts": {}}],
            depth=1,
        )
        self.assertEqual(state["phase"], "verification")
        self.assertEqual(state["open_obligations"], ["Tamarin_check"])

    def test_backend_builds_one_shared_plan_and_a_three_candidate_beam(self) -> None:
        runtime = object.__new__(BenchmarkApiRuntime)
        runtime._task_executor = BoundedTaskExecutor(max_workers=1, max_queue=0)
        self.addCleanup(runtime._task_executor.close)
        analysis = valid_analysis()
        ir = valid_ir()
        plan = valid_plan()
        runtime._validated_requirement_analysis = lambda **_kwargs: (
            analysis,
            {"passed": True, "requirement_analysis_sha256": "a" * 64},
            0,
        )
        runtime._planned_retrieval_context = lambda **_kwargs: {
            "schema_version": "1.0",
            "corpus_hash": "b" * 64,
            "planned_queries": [],
            "hits": [],
        }
        runtime._validated_protocol_ir = lambda **_kwargs: (
            ir,
            {
                "passed": True,
                "protocol_ir_sha256": "c" * 64,
                "input_packet_sha256": "d" * 64,
            },
            0,
        )
        runtime._validated_tamarin_plan = lambda **_kwargs: (
            plan,
            {"passed": True, "tamarin_plan_sha256": "e" * 64},
            0,
        )
        calls = 0

        def fake_chat(**_kwargs):
            nonlocal calls
            calls += 1
            units = codegen_units(plan)[:2]
            units[0]["let_bindings"].append(
                {"name": "beam_tag", "term": f"'beam_{calls}'"}
            )
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "codegen_units": units,
                                    "property_ast": {
                                        "schema_version": "1.0",
                                        "properties": [
                                            {
                                                "kind": "reachability",
                                                "lemma_name": "executable",
                                                "goal": None,
                                                "events": [
                                                    {"action": "AliceSend", "arguments": ["alice", "nonce"]},
                                                    {"action": "BobAccept", "arguments": ["bob", "nonce"]},
                                                ],
                                                "ordered": True,
                                            },
                                            {
                                                "kind": "correspondence",
                                                "lemma_name": "authentication",
                                                "goal": GOAL,
                                                "trigger": {"action": "BobAccept", "arguments": ["bob", "nonce"]},
                                                "witness": {"action": "AliceSend", "arguments": ["alice", "nonce"]},
                                                "strictly_before": True,
                                            },
                                        ],
                                    },
                                    "explanation": f"beam {calls}",
                                    "diagnostics": [],
                                    "assumptions": [],
                                }
                            )
                        }
                    }
                ]
            }

        runtime._call_deepseek_chat = fake_chat
        result = runtime._vost_cot_deepseek_result(
            input_packet=PACKET,
            retrieval_context={},
            model="deepseek-test",
            temperature=0,
            max_tokens=2_000,
            timeout_seconds=30,
            extra_instruction="",
            candidate_count=3,
            enforce_source_gate=False,
        )
        self.assertEqual(calls, 3)
        self.assertEqual(result["generation_pipeline"]["mode"], "vost_cot")
        self.assertEqual(len(result["candidates"]), 3)
        self.assertEqual(
            len({item["source_sha256"] for item in result["candidates"]}), 3
        )

    def test_backend_repair_rejects_free_form_patch_without_parent_ast(self) -> None:
        runtime = object.__new__(BenchmarkApiRuntime)
        runtime._validated_requirement_analysis = lambda **_kwargs: (
            valid_analysis(), {"passed": True, "requirement_analysis_sha256": "a" * 64}, 0
        )
        runtime._planned_retrieval_context = lambda **_kwargs: {
            "schema_version": "1.0", "corpus_hash": "b" * 64,
            "planned_queries": [], "hits": [],
        }
        runtime._validated_protocol_ir = lambda **_kwargs: (
            valid_ir(),
            {"passed": True, "protocol_ir_sha256": "c" * 64, "input_packet_sha256": "d" * 64},
            0,
        )
        runtime._validated_tamarin_plan = lambda **_kwargs: (
            valid_plan(), {"passed": True, "tamarin_plan_sha256": "e" * 64}, 0
        )
        ast_patch = {
            "schema_version": "2.0",
            "target_obligation": "O_live_theta",
            "base_source_sha256": source_sha256(BASE),
            "changes": [
                {
                    "operation": "replace_lemma",
                    "target_name": "executable",
                    "unit_ast": {
                        "kind": "lemma",
                        "name": "executable",
                        "trace_quantifier": "exists-trace",
                        "formula": {
                            "kind": "quantifier",
                            "quantifier": "exists",
                            "variables": [
                                {"name": "n", "sort": "message"},
                                {"name": "i", "sort": "time"},
                            ],
                            "body": {
                                "kind": "action",
                                "fact": {"name": "Sent", "arguments": ["n"]},
                                "timepoint": "#i",
                            },
                        },
                    },
                }
            ],
            "expected_effects": ["repair witness"],
        }
        runtime._call_deepseek_chat = lambda **_kwargs: {
            "choices": [{"message": {"content": json.dumps({
                "typed_patch": ast_patch,
                "explanation": "AST-only repair",
                "diagnostics": [],
                "assumptions": [],
            })}}]
        }
        with self.assertRaisesRegex(DeepSeekIntegrationError, "repair.parent_ast.required"):
            runtime._vost_cot_deepseek_result(
                input_packet=PACKET,
                retrieval_context={},
                model="deepseek-test",
                temperature=0,
                max_tokens=2_000,
                timeout_seconds=30,
                extra_instruction="",
                previous_model=BASE,
                proof_state={"open_obligations": ["O_live_theta"]},
                candidate_count=1,
                enforce_source_gate=False,
            )

    def test_v4_trajectory_channel_is_injected_into_backend_retrieval(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            store = VostSearchStore(Path(temp_name) / "vost.sqlite3")
            workflow_id = "4" * 24
            store.register_workflow(
                workflow_id,
                protocol_ir_sha256="c" * 64,
                required_obligations=["O_proof"],
            )
            state = {
                "parent_id": None,
                "depth": 1,
                "phase": "properties",
                "protocol_ir_sha256": "c" * 64,
                "source_sha256": source_sha256(BASE),
                "open_obligations": ["O_proof"],
                "failure_codes": ["lemma.falsified"],
                "score": [],
            }
            before = {"O_proof": {"status": "open", "observed": "failed"}}
            parent, _ = store.upsert_node(
                workflow_id=workflow_id, proof_state=state, source=BASE,
                obligation_status=before,
            )
            repaired = BASE + "// fixed\n"
            child_state = {
                **state, "parent_id": parent, "depth": 2, "phase": "closed",
                "source_sha256": source_sha256(repaired), "open_obligations": [],
            }
            after = {"O_proof": {"status": "closed", "observed": "verified"}}
            child, _ = store.upsert_node(
                workflow_id=workflow_id, proof_state=child_state, source=repaired,
                obligation_status=after,
            )
            patch = {
                "schema_version": "2.0", "target_obligation": "O_proof",
                "base_source_sha256": source_sha256(BASE),
                "changes": [{
                    "operation": "replace_lemma", "target_name": "executable",
                    "unit_ast": {"kind": "lemma", "name": "executable",
                                 "formula": {"kind": "boolean", "value": True}},
                }],
                "expected_effects": ["close proof"],
            }
            store.record_trajectory(
                workflow_id=workflow_id, parent_node_id=parent, child_node_id=child,
                patch=patch, patch_signature=patch_signature(patch),
                failure_codes=["lemma.falsified"], before_status=before,
                after_status=after, after_source=repaired,
            )

            class FakeRag:
                def retrieve(self, **_kwargs):
                    return {
                        "schema_version": "3.0", "retriever": "fake",
                        "hits": [{"chunk_id": "base:1", "text": "base"}],
                        "channels": {"base": 1},
                    }

            runtime = object.__new__(BenchmarkApiRuntime)
            runtime._vost_store = store
            runtime._rag = FakeRag()
            retrieved = runtime._workflow_retriever(
                {
                    "input_packet": {"natural_language": "repair proof"},
                    "feedback": [{"obligation_id": "O_proof", "facts": {}}],
                    "proof_state": {
                        "failure_codes": ["lemma.falsified"],
                        "open_obligations": ["O_proof"],
                    },
                }
            )
            self.assertEqual(retrieved["schema_version"], "4.0")
            self.assertEqual(retrieved["hits"][0]["context_type"], "repair_trajectory")
            self.assertEqual(retrieved["channels"]["repair_trajectory"], 1)


if __name__ == "__main__":
    unittest.main()
