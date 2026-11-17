from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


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


def _preflight():
    path = ROOT / "tools" / "generation" / "preflight_phase4_benchmark.py"
    spec = importlib.util.spec_from_file_location("phase4_benchmark_preflight", path)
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

    def test_preflight_does_not_classify_task_name_as_tamarin_failure(self) -> None:
        module = _preflight()
        task = {
            "expected_failure_codes": ["missing_source", "well_formedness_error"],
            "repair_mutation": "remove_long_term_key_source",
            "verification_obligations": [
                {
                    "id": "reachability",
                    "lemma": "Reachable",
                    "expected": "verified",
                    "category": "executability",
                    "mandatory": True,
                }
            ],
        }
        codes, diagnostic = module._classify(
            task,
            "theory Shared_Key end",
            return_code=0,
            output=(
                "analyzed: /tmp/shared_key_unbound--reference.spthy\n"
                "summary of summaries\nReachable (exists-trace): verified"
            ),
            results={"Reachable": "verified"},
        )
        self.assertEqual(codes, [])
        self.assertEqual(diagnostic["failed_obligations"], [])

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
                "patch_attempt_events": [
                    {
                        "classification_status": "classified",
                        "outcome": "failed",
                        "category": "patch_schema_validation_failure",
                        "failure_code": "protocol_dsl_patch.schema_validation_failed",
                        "termination_reason": "protocol_dsl_patch.schema_validation_failed",
                        "blocked_before_tamarin": True,
                        "tamarin_invoked": False,
                    },
                    {
                        "classification_status": "classified",
                        "outcome": "failed",
                        "category": "patch_no_op",
                        "failure_code": "protocol_dsl_patch.no_op",
                        "termination_reason": "protocol_dsl_patch.no_op",
                        "blocked_before_tamarin": True,
                        "tamarin_invoked": False,
                    },
                    {
                        "classification_status": "classified",
                        "outcome": "accepted",
                        "category": "patch_applied",
                        "failure_code": None,
                    },
                ],
                "patch_request_count": 3,
                "patch_prompt_usage": {
                    "prompt_tokens": 120,
                    "compaction": [
                        {
                            "baseline_prompt_chars": 4_000,
                            "compact_prompt_chars": 1_000,
                        }
                    ],
                },
                "candidate_verification_events": [
                    {
                        "round": 1,
                        "source_sha256": "9" * 64,
                        "parser_accepted": True,
                        "executability_passed": True,
                    }
                ],
                "model_usage_summary": {
                    "call_count": 2,
                    "usage_record_count": 1,
                    "total_tokens": 20,
                },
            },
            task={"task_id": "fixture", "content_sha256": "f" * 64},
            condition="full_verifier_guided_search",
            elapsed=1.0,
            initial_source_sha256="0" * 64,
            initial_candidate={
                "candidate_sha256": "8" * 64,
                "source_sha256": "9" * 64,
                "initialization_workflow_id": "b" * 24,
                "generation_attempt_events": [
                    {
                        "category": "initial_candidate_generation",
                        "parser_accepted": True,
                    }
                ],
                "model_usage_summary": {
                    "call_count": 2,
                    "usage_record_count": 2,
                    "total_tokens": 30,
                },
            },
        )

        self.assertEqual(record["duplicate_candidate_count"], 2)
        self.assertAlmostEqual(record["duplicate_state_rate"], 2 / 3, places=6)
        self.assertEqual(record["model_generation_duplicate_count"], 1)
        self.assertEqual(record["ast_equivalent_duplicate_count"], 1)
        self.assertEqual(record["search_state_duplicate_count"], 1)
        self.assertEqual(record["patch_no_op_count"], 1)
        self.assertEqual(record["patch_schema_validation_failure_count"], 1)
        self.assertEqual(record["patch_response_classification_rate"], 1.0)
        self.assertEqual(record["patch_failure_terminal_reason_coverage"], 1.0)
        self.assertEqual(record["patch_pre_tamarin_rejection_count"], 2)
        self.assertEqual(record["patch_prompt_tokens"], 120)
        self.assertEqual(record["patch_prompt_char_reduction_ratio"], 0.75)
        self.assertEqual(record["repair_rounds"], 3)
        self.assertTrue(record["first_parsable"])
        self.assertTrue(record["first_structured_output_schema_valid"])
        self.assertTrue(record["first_executable"])
        self.assertTrue(record["paired_initial_candidate_replayed"])
        self.assertEqual(record["patch_applied_count"], 1)
        self.assertAlmostEqual(record["patch_application_rate"], 1 / 3, places=6)
        self.assertEqual(record["model_calls"], 4)
        self.assertEqual(record["tokens"], 50)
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
        seeds = [101, 102, 103]
        schedule = self.module.build_paired_schedule(
            tasks=[task],
            conditions=["single_generation"],
            seeds=seeds,
            task_inputs={str(task["task_id"]): controlled},
            design_seed=77,
        )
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
                "paired_experiment_seed_support": "prompt_and_evidence",
                "paired_initial_candidate_support": (
                    "validated_requirement_analysis_and_typed_dsl_replay"
                ),
            },
            "release": {
                "verified": True,
                "build_id": "build-1",
                "source_tree_sha256": "4" * 64,
                "manifest_sha256": "5" * 64,
            },
            "checks": {
                "tamarin": {
                    "ok": True,
                    "version": "tamarin-prover 1.12.0",
                    "binary_sha256": "6" * 64,
                }
            },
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
            condition_provider_attempt_budget=1,
            condition_token_budget=1000,
            design_seed=77,
            baseline_condition="single_generation",
        )
        first_spec = schedule[0]
        run_key = self.module.run_key_for(
            experiment_fingerprint=contract["experiment_fingerprint"],
            task=task,
            condition="single_generation",
            initial_source_sha256=controlled["broken_source_sha256"],
            replicate_seed=first_spec["replicate_seed"],
            pair_id=first_spec["pair_id"],
        )
        self.assertEqual(contract["search"]["conditions"], ["single_generation"])
        self.assertTrue(contract["design"]["paired"])
        self.assertFalse(contract["design"]["shared_global_budget"])
        self.assertIn(
            "replayed_within_each_task_seed_pair",
            contract["design"]["initial_candidate_policy"],
        )
        self.assertFalse(
            contract["budget"]["shared_global_token_or_attempt_budget"]
        )
        self.assertEqual(
            contract["runtime"]["tamarin_binary_sha256"], "6" * 64
        )
        self.assertNotIn("max_total_tokens", contract["budget"])
        fake_health = json.loads(json.dumps(health))
        fake_health["checks"]["tamarin"]["version"] = "tamarin-prover fake-1.0"
        with self.assertRaisesRegex(ValueError, "refuses a fake"):
            self.module.build_experiment_contract(
                dataset=self.dataset,
                health=fake_health,
                schedule=schedule,
                task_inputs={str(task["task_id"]): controlled},
                base_url="http://127.0.0.1:8788",
                model_call_budget=8,
                tamarin_call_budget=8,
                deadline_seconds=600,
                condition_provider_attempt_budget=1,
                condition_token_budget=1000,
                design_seed=77,
                baseline_condition="single_generation",
            )
        changed_budget = self.module.build_experiment_contract(
            dataset=self.dataset,
            health=health,
            schedule=schedule,
            task_inputs={str(task["task_id"]): controlled},
            base_url="http://127.0.0.1:8788",
            model_call_budget=7,
            tamarin_call_budget=8,
            deadline_seconds=600,
            condition_provider_attempt_budget=1,
            condition_token_budget=1000,
            design_seed=77,
            baseline_condition="single_generation",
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
                "replicate_seed": first_spec["replicate_seed"],
                "pair_id": first_spec["pair_id"],
                "condition_position": first_spec["condition_position"],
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
        seeds = [11, 12, 13]
        records = [
            {
                "task_id": task["task_id"],
                "replicate_seed": seed,
                "condition": condition,
                "effect_eligible": True,
                "pair_id": self.module.canonical_sha256(
                    {"task": task["task_id"], "seed": seed}
                )[:24],
                "initial_source_sha256": self.module.canonical_sha256(
                    {"input": task["task_id"], "seed": seed}
                ),
                "paired_initial_candidate_sha256": self.module.canonical_sha256(
                    {"candidate": task["task_id"], "seed": seed}
                ),
                "paired_initial_candidate_source_sha256": self.module.canonical_sha256(
                    {"source": task["task_id"], "seed": seed}
                ),
                "paired_initial_candidate_replayed": True,
            }
            for task in self.dataset["tasks"]
            for seed in seeds
            for condition in self.dataset["conditions"]
        ]
        ablation = {
            "schema_version": self.module.RUNNER_SCHEMA_VERSION,
            "dataset_sha256": self.dataset["dataset_sha256"],
            "schedule_size": len(records),
            "replicate_seeds": seeds,
            "experimental_design": {
                "schema_version": self.module.EXPERIMENT_DESIGN_SCHEMA_VERSION,
                "paired": True,
                "condition_order_policy": "randomized_cyclic_latin_square",
                "shared_global_budget": False,
            },
            "paired_analysis": {
                "schema_version": self.module.STATISTICS_SCHEMA_VERSION,
                "baseline_condition": "full_verifier_guided_search",
                "complete_pair_count": len(self.dataset["tasks"]) * len(seeds),
                "comparisons": {
                    condition: {
                        "final_property_pass_rate": {
                            "n_pairs": len(self.dataset["tasks"]) * len(seeds),
                            "paired_bootstrap_confidence_interval_95": [0.0, 0.0],
                        }
                    }
                    for condition in self.dataset["conditions"]
                    if condition != "full_verifier_guided_search"
                },
            },
            "paired_initial_candidates": {
                "expected_pair_count": len(self.dataset["tasks"]) * len(seeds),
                "candidate_ready_count": len(self.dataset["tasks"]) * len(seeds),
                "failed_count": 0,
            },
            "capability_conclusion_eligible": True,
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
                self.dataset,
                {
                    **ablation,
                    "schema_version": "sylph-tr.verifier-search-ablation/1.0",
                },
                records,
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

    def test_paired_schedule_is_shared_and_cross_balanced(self) -> None:
        seeds = [201, 202, 203]
        task_inputs = {
            str(task["task_id"]): self.module.task_input(task)
            for task in self.dataset["tasks"]
        }
        schedule = self.module.build_paired_schedule(
            tasks=self.dataset["tasks"],
            conditions=list(self.module.CONDITIONS),
            seeds=seeds,
            task_inputs=task_inputs,
            design_seed=9001,
        )
        blocks: dict[str, list[dict]] = {}
        for spec in schedule:
            blocks.setdefault(spec["pair_id"], []).append(spec)
        self.assertEqual(len(blocks), len(self.dataset["tasks"]) * len(seeds))
        for rows in blocks.values():
            self.assertEqual(
                {row["condition"] for row in rows}, set(self.module.CONDITIONS)
            )
            self.assertEqual(len({row["initial_source_sha256"] for row in rows}), 1)
            self.assertEqual(len({row["replicate_seed"] for row in rows}), 1)
        counts = self.module.condition_position_counts(
            schedule, list(self.module.CONDITIONS)
        )
        for positions in counts.values():
            self.assertEqual(positions, [5] * len(self.module.CONDITIONS))
        changed = self.module.build_paired_schedule(
            tasks=self.dataset["tasks"],
            conditions=list(self.module.CONDITIONS),
            seeds=seeds,
            task_inputs=task_inputs,
            design_seed=9002,
        )
        self.assertNotEqual(
            [row["condition"] for row in schedule[: len(self.module.CONDITIONS)]],
            [row["condition"] for row in changed[: len(self.module.CONDITIONS)]],
        )

    def test_paired_design_rejects_fewer_than_three_seeds(self) -> None:
        with self.assertRaisesRegex(ValueError, "at least 3"):
            self.module.resolve_replicate_seeds(
                [], replicates=2, base_seed=1
            )
        with self.assertRaisesRegex(ValueError, "at least 3"):
            self.module.resolve_replicate_seeds(
                [1, 2], replicates=3, base_seed=1
            )

    def test_primary_metrics_include_confidence_intervals_and_paired_differences(self) -> None:
        records = []
        for index, seed in enumerate((301, 302, 303)):
            pair_id = f"{index + 1:024x}"
            for condition in ("full_verifier_guided_search", "naive_retry"):
                success = condition == "full_verifier_guided_search" or index == 2
                records.append(
                    {
                        "task_id": f"task-{index}",
                        "pair_id": pair_id,
                        "condition": condition,
                        "replicate_seed": seed,
                        "effect_eligible": True,
                        "accepted": success,
                        "repair_success": success,
                        "final_property_pass": success,
                        "first_parsable": True,
                        "first_executable": success,
                        "patch_applied_count": 1 if success else 0,
                        "patch_request_count": 1,
                        "model_calls": 2,
                        "tamarin_calls": 1,
                        "model_generation_duplicate_count": 0,
                        "candidate_generation_count": 1,
                        "tokens": 100,
                        "repair_rounds": 1,
                        "duplicate_state_rate": 0.0,
                        "latency_seconds": 1.0,
                        "failure_codes": [],
                    }
                )
        summary = self.module.summarize(
            records,
            conditions=["full_verifier_guided_search", "naive_retry"],
        )
        self.assertIsNotNone(
            summary["full_verifier_guided_search"]["primary_metrics"]
            ["final_property_pass_rate"]["confidence_interval_95"]
        )
        paired = self.module.paired_metric_analysis(
            records,
            conditions=["full_verifier_guided_search", "naive_retry"],
            baseline_condition="full_verifier_guided_search",
            seed_material="fixture",
        )
        metric = paired["comparisons"]["naive_retry"][
            "final_property_pass_rate"
        ]
        self.assertEqual(metric["n_pairs"], 3)
        self.assertEqual(metric["n_task_clusters"], 3)
        self.assertLess(metric["condition_minus_baseline"], 0)
        self.assertIsNotNone(
            metric["paired_bootstrap_confidence_interval_95"]
        )
        self.assertIn("mcnemar_exact_two_sided_p", metric)
        self.assertEqual(
            paired["bootstrap_unit"],
            "task_cluster_preserving_seed_pairs",
        )

    def test_initial_candidate_manifest_is_resume_bound_and_tamper_evident(self) -> None:
        pair_id = "a" * 24
        fingerprint = "b" * 64
        row = {
            "schema_version": self.module.INITIAL_CANDIDATE_MANIFEST_SCHEMA_VERSION,
            "state": "candidate_ready",
            "experiment_fingerprint": fingerprint,
            "task_id": "fixture",
            "task_sha256": "c" * 64,
            "initial_input_sha256": "d" * 64,
            "replicate_seed": 404,
            "pair_id": pair_id,
            "initialization_workflow_id": "e" * 24,
            "source_sha256": "f" * 64,
            "requirement_analysis": {},
            "protocol_intent": {},
            "protocol_dsl": {},
            "generation_attempt_events": [],
            "model_usage_summary": {},
        }
        row["candidate_sha256"] = self.module.canonical_sha256(
            self.module._initial_candidate_wire(row)
        )
        expected = {
            pair_id: {
                "task_id": "fixture",
                "task_sha256": "c" * 64,
                "initial_input_sha256": "d" * 64,
                "replicate_seed": 404,
                "pair_id": pair_id,
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "paired-initial-candidates.jsonl"
            path.write_text(json.dumps(row) + "\n", encoding="utf-8")
            loaded = self.module.load_initial_candidate_records(
                path,
                experiment_fingerprint=fingerprint,
                expected_pairs=expected,
                completed_records=[{"pair_id": pair_id}],
            )
            self.assertEqual(loaded[0]["candidate_sha256"], row["candidate_sha256"])
            changed = {**row, "source_sha256": "0" * 64}
            path.write_text(json.dumps(changed) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "content hash drift"):
                self.module.load_initial_candidate_records(
                    path,
                    experiment_fingerprint=fingerprint,
                    expected_pairs=expected,
                    completed_records=[{"pair_id": pair_id}],
                )

    def test_initialization_workflow_extracts_one_evidence_bound_candidate(self) -> None:
        source = "theory Fixture\nbegin\nend\n"
        digest = self.module.sha256_text(source)
        row = self.module.initial_candidate_from_workflow(
            {
                "workflow_id": "1" * 24,
                "state": "rejected",
                "options": {
                    "experiment_seed": 505,
                    "search_ablation": "single_generation",
                    "retrieval_mode": "closed_book",
                },
                "model_spthy": source,
                "requirement_analysis": {"schema_version": "1.0"},
                "protocol_intent": {"schema_version": "1.0"},
                "protocol_dsl": {"schema_version": "1.0"},
                "generation_attempt_events": [
                    {
                        "category": "initial_candidate_generation",
                        "parser_accepted": True,
                        "candidate_compiled": True,
                        "result_source_sha256": digest,
                    }
                ],
                "model_usage_summary": {
                    "call_count": 2,
                    "usage_record_count": 2,
                    "total_tokens": 50,
                },
                "tamarin_call_usage": 1,
            },
            task={"task_id": "fixture", "content_sha256": "2" * 64},
            initial_input_sha256="3" * 64,
            replicate_seed=505,
            pair_id="4" * 24,
            experiment_fingerprint="5" * 64,
        )
        self.assertEqual(row["state"], "candidate_ready")
        self.assertEqual(row["source_sha256"], digest)
        self.assertTrue(row["effect_eligible"])
        self.assertEqual(
            row["candidate_sha256"],
            self.module.canonical_sha256(
                self.module._initial_candidate_wire(row)
            ),
        )

    def test_v1_results_are_historical_only(self) -> None:
        inventory = self.module.historical_v1_inventory(
            self.module.ROOT / "artifacts"
        )
        self.assertEqual(inventory["status"], "retained_historical_only")
        self.assertEqual(inventory["label_zh"], "不可用于能力结论")
        self.assertFalse(inventory["capability_conclusion_eligible"])
        self.assertTrue(
            all(
                row["capability_conclusion_eligible"] is False
                for row in inventory["artifacts"]
            )
        )


if __name__ == "__main__":
    unittest.main()
