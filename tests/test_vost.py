from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.benchmark.server import (
    BenchmarkApiRuntime,
    _tamarin_feedback_from_report,
    generation_workflow_beam_width,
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

    def test_parallel_private_vost_entrypoints_are_removed(self) -> None:
        self.assertFalse(hasattr(BenchmarkApiRuntime, "_vost_cot_deepseek_result"))
        self.assertFalse(hasattr(BenchmarkApiRuntime, "_vost_tamarin_in_loop_result"))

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
        self.assertIn('"(Ex n #i. Sent(n) @ #i)"', rendered)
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

    def test_canonical_workflow_owns_the_bounded_beam_policy(self) -> None:
        self.assertEqual(
            3,
            generation_workflow_beam_width(
                search_ablation="full_verifier_guided_search"
            ),
        )
        self.assertEqual(
            1,
            generation_workflow_beam_width(search_ablation="single_generation"),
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
