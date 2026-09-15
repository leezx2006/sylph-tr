from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def _runner():
    path = ROOT / "tools" / "generation" / "run_phase4_ablation.py"
    spec = importlib.util.spec_from_file_location("phase4_ablation_runner", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _builder():
    path = ROOT / "tools" / "generation" / "build_phase4_search_benchmark.py"
    spec = importlib.util.spec_from_file_location("phase4_benchmark_builder", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _report_builder():
    path = ROOT / "tools" / "generation" / "build_phase4_report.py"
    spec = importlib.util.spec_from_file_location("phase4_report_builder", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Phase4AblationRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _runner()
        cls.dataset = json.loads(cls.module.DATASET.read_text(encoding="utf-8"))

    def test_all_frozen_tasks_produce_a_distinct_blinded_broken_source(self) -> None:
        observed: set[str] = set()
        for task in self.dataset["tasks"]:
            controlled = self.module.task_input(task)
            self.assertNotEqual(
                controlled["broken_source_sha256"],
                controlled["reference_source_sha256"],
            )
            self.assertNotIn(str(task["verified_reference_path"]), controlled["broken_source"])
            observed.add(controlled["broken_source_sha256"])
        self.assertEqual(len(observed), 15)

    def test_mutations_are_deterministic_and_reference_hashes_fail_closed(self) -> None:
        for task in self.dataset["tasks"]:
            first = self.module.task_input(task)
            second = self.module.task_input(task)
            self.assertEqual(first, second)
        changed = dict(self.dataset["tasks"][0])
        changed["verified_reference_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "reference hash drift"):
            self.module.task_input(changed)

    def test_v2_contract_properties_come_from_real_obligations(self) -> None:
        self.assertEqual(self.dataset["schema_version"], "sylph-tr.verifier-search-benchmark/2.0")
        self.assertEqual(
            self.dataset["build_version"], "phase4-benchmark-builder/2.1"
        )
        self.assertEqual(list(self.module.CONDITIONS), self.dataset["conditions"])
        for task in self.dataset["tasks"]:
            self.assertNotIn("security_properties", task)
            self.assertNotIn("initial_failure_code", task)
            self.assertTrue(task["expected_failure_codes"])
            observed = sorted({row["category"] for row in task["verification_obligations"]})
            self.assertEqual(sorted(task["required_properties"]), observed)
            self.assertTrue(task["verification_sources"])
            self.assertEqual(len(task["verified_reference_normalized_ast_sha256"]), 64)
            for artifact in task["verification_artifacts"]:
                self.assertEqual(len(artifact["source_sha256"]), 64)
                self.assertEqual(len(artifact["normalized_ast_sha256"]), 64)

    def test_legacy_hidden_oracles_are_used_only_for_verification(self) -> None:
        legacy = [task for task in self.dataset["tasks"] if task["verification_artifacts"]]
        self.assertEqual(len(legacy), 5)
        for task in legacy:
            controlled = self.module.task_input(task)
            hidden_lemmas = [
                row["lemma"] for row in task["verification_obligations"]
            ]
            for lemma in hidden_lemmas:
                self.assertIn(lemma, controlled["reference_verification_source"])
                self.assertNotIn(lemma, controlled["broken_source"])
            payload = self.module.workflow_payload(
                task, controlled, condition="rag_retry",
                model_call_budget=1, tamarin_call_budget=1,
            )
            for lemma in hidden_lemmas:
                self.assertNotIn(lemma, payload["natural_language"])

    def test_rag_authorization_is_enforced_at_runner_boundary(self) -> None:
        task = dict(self.dataset["tasks"][0])
        controlled = self.module.task_input(task)
        closed = self.module.workflow_payload(
            task, controlled, condition="rag_retry",
            model_call_budget=1, tamarin_call_budget=1,
        )
        self.assertEqual(closed["retrieval_mode"], "closed_book")
        task["rag_authorized"] = True
        opened = self.module.workflow_payload(
            task, controlled, condition="rag_retry",
            model_call_budget=1, tamarin_call_budget=1,
        )
        self.assertEqual(opened["retrieval_mode"], "hybrid")
        closed_no_graph = self.module.workflow_payload(
            dict(self.dataset["tasks"][0]),
            controlled,
            condition="full_search_no_graphrag",
            model_call_budget=1,
            tamarin_call_budget=1,
        )
        self.assertEqual(closed_no_graph["retrieval_mode"], "closed_book")
        opened_no_graph = self.module.workflow_payload(
            task,
            controlled,
            condition="full_search_no_graphrag",
            model_call_budget=1,
            tamarin_call_budget=1,
        )
        self.assertEqual(opened_no_graph["retrieval_mode"], "hybrid_no_graph")

    def test_mutations_have_no_false_or_comment_fallbacks(self) -> None:
        for task in self.dataset["tasks"]:
            controlled = self.module.task_input(task)
            broken = controlled["broken_source"]
            self.assertNotIn('lemma phase4_falsified_security_property', broken)
            self.assertNotIn('task intentionally lacks', broken)
            if task["expected_failure_codes"] != ["parse_error"]:
                self.assertRegex(broken, r"(?m)^end\s*$")

    def test_generation_governance_has_zero_phase4_leakage(self) -> None:
        builder = _builder()
        self.assertEqual(builder.generation_leakage_violations(self.dataset), [])

    def test_normalized_ast_near_copy_is_a_leakage_violation(self) -> None:
        builder = _builder()
        task = self.dataset["tasks"][0]
        document = {
            "document_id": "model:renamed-near-copy",
            "content_sha256": "0" * 64,
            "normalized_ast_sha256": task["verified_reference_normalized_ast_sha256"],
            "allowed_capabilities": ["generation"],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "documents.jsonl"
            path.write_text(json.dumps(document) + "\n", encoding="utf-8")
            violations = builder.generation_leakage_violations(self.dataset, path)
        self.assertEqual(violations[0]["match"], "normalized_ast_sha256")
        self.assertEqual(violations[0]["task_id"], task["task_id"])

    def test_record_counts_recoverable_duplicate_events(self) -> None:
        record = self.module.record_for(
            {
                "workflow_id": "a" * 24,
                "state": "rejected",
                "accepted": False,
                "round_index": 2,
                "search_dag": {
                    "nodes": [
                        {"source_sha256": "1" * 64, "phase": "candidate"},
                        {"source_sha256": "1" * 64, "phase": "audit"},
                        {"source_sha256": "1" * 64, "phase": "closed"},
                    ]
                },
                "search_metrics": {"candidate_generation_count": 3},
                "duplicate_candidates": [
                    {
                        "candidate_event_id": "candidate-1",
                        "source_sha256": "1" * 64,
                        "category": "model_generation_duplicate",
                        "reason": "previously_rejected_source",
                    },
                    {
                        "candidate_event_id": "candidate-1",
                        "source_sha256": "1" * 64,
                        "category": "search_state_duplicate",
                        "reason": "transposition_table_merge",
                    },
                    {
                        "candidate_event_id": "candidate-2",
                        "source_sha256": "2" * 64,
                        "category": "ast_equivalent_duplicate",
                        "reason": "same_generation_ast",
                    },
                ],
                "patch_request_count": 2,
                "patch_attempt_events": [
                    {
                        "outcome": "failed",
                        "category": "patch_schema_validation_failure",
                        "failure_code": "protocol_dsl_patch.schema_validation_failed",
                    },
                    {
                        "outcome": "failed",
                        "category": "patch_no_op",
                        "failure_code": "protocol_dsl_patch.no_op",
                    },
                ],
                "model_usage_summary": {"usage_record_count": 1},
            },
            task={"task_id": "fixture", "content_sha256": "f" * 64},
            condition="full_verifier_guided_search",
            elapsed=1.0,
            initial_source_sha256="0" * 64,
        )

        self.assertEqual(record["duplicate_candidate_count"], 2)
        self.assertAlmostEqual(record["duplicate_state_rate"], 2 / 3, places=6)
        self.assertEqual(record["model_generation_duplicate_count"], 1)
        self.assertEqual(record["ast_equivalent_duplicate_count"], 1)
        self.assertEqual(record["search_state_duplicate_count"], 1)
        self.assertEqual(record["patch_no_op_count"], 1)
        self.assertEqual(record["patch_schema_validation_failure_count"], 1)
        self.assertEqual(record["repair_rounds"], 2)
        self.assertIn(
            "protocol_dsl_patch.schema_validation_failed",
            record["failure_codes"],
        )

    def test_audit_and_closure_nodes_do_not_create_duplicate_metrics(self) -> None:
        record = self.module.record_for(
            {
                "search_dag": {
                    "nodes": [
                        {"source_sha256": "1" * 64, "phase": "candidate"},
                        {"source_sha256": "1" * 64, "phase": "audit"},
                        {"source_sha256": "1" * 64, "phase": "closed"},
                    ]
                },
                "search_metrics": {"candidate_generation_count": 1},
                "duplicate_candidates": [],
                "model_usage_summary": {},
            },
            task={"task_id": "fixture", "content_sha256": "f" * 64},
            condition="full_verifier_guided_search",
            elapsed=0.0,
            initial_source_sha256="0" * 64,
        )
        self.assertEqual(record["duplicate_candidate_count"], 0)
        self.assertEqual(record["duplicate_state_rate"], 0.0)

    def test_resume_contract_rejects_prompt_or_budget_drift(self) -> None:
        task = self.dataset[0] if isinstance(self.dataset, list) else self.dataset["tasks"][0]
        controlled = self.module.task_input(task)
        schedule = [(task, "single_generation")]
        health = {
            "status": "ok",
            "generation_contract": {
                "prompt_version": "prompt/v1",
                "model": "deepseek-test",
                "runtime_code_sha256": "1" * 64,
                "rag_index_version": "2" * 64,
                "search_ablation_schema_version": "2.0",
                "search_ablations": list(self.module.CONDITIONS),
                "rag_corpus_hash": "3" * 64,
            },
            "release": {
                "verified": True,
                "build_id": "build-1",
                "source_tree_sha256": "4" * 64,
                "manifest_sha256": "5" * 64,
            },
            "checks": {"tamarin": {"ok": True, "version": "tamarin-test"}},
            "generation_provider": {
                "active": "deepseek",
                "deepseek_configured": True,
            },
        }
        contract = self.module.build_experiment_contract(
            dataset=self.dataset,
            health=health,
            schedule=schedule,
            task_inputs={str(task["task_id"]): controlled},
            base_url="http://127.0.0.1:8788",
            model_call_budget=8,
            tamarin_call_budget=8,
            deadline_seconds=600,
            max_provider_attempts=1,
            max_total_tokens=1000,
        )
        run_key = self.module.run_key_for(
            experiment_fingerprint=contract["experiment_fingerprint"],
            task=task,
            condition="single_generation",
            initial_source_sha256=controlled["broken_source_sha256"],
        )
        self.assertEqual(contract["search"]["conditions"], ["single_generation"])
        changed_budget = self.module.build_experiment_contract(
            dataset=self.dataset,
            health=health,
            schedule=schedule,
            task_inputs={str(task["task_id"]): controlled},
            base_url="http://127.0.0.1:8788",
            model_call_budget=7,
            tamarin_call_budget=8,
            deadline_seconds=600,
            max_provider_attempts=1,
            max_total_tokens=1000,
        )
        self.assertNotEqual(
            contract["experiment_fingerprint"],
            changed_budget["experiment_fingerprint"],
        )
        expected = {
            run_key: {
                "task_id": task["task_id"],
                "task_sha256": task["content_sha256"],
                "initial_source_sha256": controlled["broken_source_sha256"],
                "condition": "single_generation",
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contract_path = root / "EXPERIMENT-CONTRACT.json"
            records_path = root / "records.jsonl"
            contract_path.write_text(json.dumps(contract), encoding="utf-8")
            records_path.write_text(
                json.dumps(
                    {
                        **expected[run_key],
                        "run_key": run_key,
                        "experiment_fingerprint": contract[
                            "experiment_fingerprint"
                        ],
                        "state": "rejected",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            rows = self.module.load_resume_records(
                records_path=records_path,
                contract_path=contract_path,
                expected_contract=contract,
                expected_runs=expected,
            )
            self.assertEqual(len(rows), 1)
            changed = json.loads(json.dumps(contract))
            changed["generation"]["prompt_version"] = "prompt/v2"
            with self.assertRaisesRegex(ValueError, "contract drift"):
                self.module.load_resume_records(
                    records_path=records_path,
                    contract_path=contract_path,
                    expected_contract=changed,
                    expected_runs=expected,
                )

    def test_report_requires_the_full_unique_frozen_matrix(self) -> None:
        report_builder = _report_builder()
        records = [
            {
                "task_id": task["task_id"],
                "condition": condition,
                "effect_eligible": True,
            }
            for task in self.dataset["tasks"]
            for condition in self.dataset["conditions"]
        ]
        ablation = {
            "dataset_sha256": self.dataset["dataset_sha256"],
            "schedule_size": len(records),
        }
        self.assertTrue(
            report_builder.effect_matrix_complete(
                self.dataset, ablation, records
            )
        )
        self.assertFalse(
            report_builder.effect_matrix_complete(
                self.dataset, {**ablation, "schedule_size": 1}, records[:1]
            )
        )
        self.assertFalse(
            report_builder.effect_matrix_complete(
                self.dataset, ablation, [*records[:-1], records[0]]
            )
        )
        self.assertFalse(
            report_builder.effect_matrix_complete(
                self.dataset,
                {**ablation, "dataset_sha256": "0" * 64},
                records,
            )
        )


if __name__ == "__main__":
    unittest.main()
