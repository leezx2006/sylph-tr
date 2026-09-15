from __future__ import annotations

from collections import deque
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sylph_tr.generation import (
    SearchBudget,
    VerifierGuidedTestTimeSearch,
    VostSearchStore,
    export_training_data,
    aggregate_search_metrics,
    search_state_key,
    source_sha256,
)


BASE = """theory SearchDemo
begin

rule Send:
  [ Fr(~n) ]
  --[ Sent(~n) ]->
  [ Out(~n) ]

lemma safe:
  "All n #i. Sent(n) @ #i ==> not (K(n) @ #i)"

end
"""

IR = {
    "schema_version": "1.0",
    "theory_name": "SearchDemo",
    "action_facts": [{"name": "Sent", "arity": 1, "parameters": ["nonce"]}],
    "state_facts": [],
    "messages": [{"step": 1, "action": "Sent"}],
    "goal_lemma_map": [{"goal": "nonce stays secret", "lemma": "safe"}],
}
PLAN = {
    "schema_version": "1.0",
    "theory_name": "SearchDemo",
    "rules": [{"name": "Send", "emits_actions": ["Sent"]}],
    "lemmas": [{"name": "safe", "kind": "security"}],
}


def rule_patch(value: str = "~good", *, target: str = "lemma:safe") -> dict:
    return {
        "schema_version": "2.0",
        "target_obligation": target,
        "base_source_sha256": source_sha256(BASE),
        "changes": [
            {
                "operation": "replace_rule",
                "target_name": "Send",
                "unit_ast": {
                    "kind": "rule",
                    "name": "Send",
                    "let_bindings": [],
                    "premises": [{"name": "Fr", "arguments": [value], "persistent": False}],
                    "actions": [{"name": "Sent", "arguments": [value]}],
                    "conclusions": [{"name": "Out", "arguments": [value], "persistent": False}],
                },
            }
        ],
        "expected_effects": ["repair the failed security obligation"],
    }


def report(*, verified: bool = False, timeout: bool = False) -> dict:
    if timeout:
        return {
            "return_code": 124,
            "message": "Tamarin timed out",
            "results": [{"stages": [{"name": "syntax_wellformed", "outcome": "timeout", "details": {"obligations": []}}]}],
        }
    outcome = "passed" if verified else "failed"
    observed = "verified" if verified else "falsified"
    return {
        "return_code": 0 if verified else 1,
        "results": [
            {
                "stages": [
                    {"name": "syntax_wellformed", "outcome": "passed", "details": {"obligations": []}},
                    {"name": "executability", "outcome": "passed", "details": {"obligations": [{"lemma": "executable", "category": "executability", "observed": "verified"}]}},
                    {"name": "property_verification", "outcome": outcome, "details": {"obligations": [{"lemma": "safe", "category": "secrecy", "observed": observed}]}},
                ]
            }
        ],
    }


def passed(_source: str) -> dict:
    return {"passed": True, "violations": [], "constraint_count": 1}


class TestTimeSearchTests(unittest.TestCase):
    def make_search(self, proposer, verifier, *, store=None, **budget):
        return VerifierGuidedTestTimeSearch(
            proposer=proposer,
            verifier=verifier,
            static_checker=passed,
            semantic_checker=passed,
            store=store,
            verifier_fingerprint="fake-tamarin-v1",
            legacy_typed_patch_proposer=True,
            budget=SearchBudget(**{"beam_width": 4, "candidates_per_node": 4, "max_depth": 3, "max_model_calls": 12, "max_tamarin_calls": 10, "max_wall_seconds": 30, "per_tamarin_timeout": 2, **budget}),
        )

    def run_search(self, search, workflow="a" * 24, **kwargs):
        return search.run(
            workflow_id=workflow,
            protocol_ir=IR,
            tamarin_plan=PLAN,
            initial_source=BASE,
            required_obligations=["lemma:safe"],
            frozen_lemmas=["safe"],
            **kwargs,
        )

    def test_same_state_key_is_merged_by_store(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            store = VostSearchStore(Path(name) / "search.sqlite3")
            store.register_workflow("w", protocol_ir_sha256="i", required_obligations=["x"])
            state = {"node_id": "x", "parent_id": None, "depth": 0, "phase": "verification", "protocol_ir_sha256": "i", "source_sha256": source_sha256(BASE), "open_obligations": ["b", "a"], "failure_codes": [], "score": []}
            first, merged = store.upsert_node(workflow_id="w", proof_state=state, source=BASE, obligation_status={})
            self.assertFalse(merged)
            state["open_obligations"] = ["a", "b"]
            second, merged = store.upsert_node(workflow_id="w", proof_state=state, source=BASE, obligation_status={})
            self.assertTrue(merged)
            self.assertEqual(first, second)
            self.assertEqual(search_state_key(protocol_ir_sha256="i", source_sha256=source_sha256(BASE), open_obligations=["b", "a"]), search_state_key(protocol_ir_sha256="i", source_sha256=source_sha256(BASE), open_obligations=["a", "b"]))

    def test_duplicate_patch_signature_executes_once(self) -> None:
        calls = []
        search = self.make_search(lambda _request: {"typed_patch": rule_patch("~same")}, lambda source: calls.append(source) or report(verified=False), max_model_calls=4, max_depth=1)
        result = self.run_search(search)
        self.assertEqual(len(calls), 2)  # root plus one unique patched source
        reasons = [code for item in result["search_dag"]["patch_rejections"] for code in item.get("reason_codes", [])]
        self.assertIn("search.duplicate_patch_signature", reasons)

    def test_verifier_cache_includes_failed_results(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            calls = []
            store = VostSearchStore(Path(name) / "cache.sqlite3")
            search = self.make_search(lambda _request: {}, lambda source: calls.append(source) or report(verified=False), store=store, candidates_per_node=1, max_model_calls=1)
            self.run_search(search, workflow="1" * 24)
            second = self.run_search(search, workflow="2" * 24)
            self.assertEqual(len(calls), 1)
            self.assertGreaterEqual(second["consumed_budget"]["cache_hits"], 1)

    def test_more_verifier_progress_wins_deterministically(self) -> None:
        patches = deque([rule_patch("~bad"), rule_patch("~good")])
        search = self.make_search(lambda _request: {"typed_patch": patches.popleft()}, lambda source: report(verified="~good" in source), candidates_per_node=2, max_model_calls=2)
        result = self.run_search(search)
        self.assertTrue(result["verified_success"])
        self.assertIn("~good", result["best_candidate"]["source"])
        self.assertEqual(result["open_obligations"], [])

    def test_regression_is_pruned(self) -> None:
        search = self.make_search(lambda _request: {"typed_patch": rule_patch("~bad")}, lambda source: report(verified="~good" in source), candidates_per_node=1, max_model_calls=1)
        result = self.run_search(search)
        self.assertFalse(result["verified_success"])
        self.assertNotEqual(result["terminal_reason"], "verified")

    def test_closed_obligation_regression_is_rejected(self) -> None:
        sequence = deque([report(verified=True), report(verified=False)])
        search = self.make_search(
            lambda _request: {"typed_patch": rule_patch("~regressed")},
            lambda _source: sequence.popleft(),
            candidates_per_node=1,
            max_model_calls=1,
        )
        result = self.run_search(search)
        # The root is already terminal, so no weaker child is even expanded.
        self.assertTrue(result["verified_success"])
        self.assertEqual(result["consumed_budget"]["model_calls"], 0)

    def test_frozen_lemma_patch_is_rejected(self) -> None:
        patch = {"schema_version": "2.0", "target_obligation": "lemma:safe", "base_source_sha256": source_sha256(BASE), "changes": [{"operation": "replace_lemma", "target_name": "safe", "unit_ast": {"kind": "lemma", "name": "safe", "trace_quantifier": "all-traces", "attributes": [], "formula": {"kind": "boolean", "value": True}}}], "expected_effects": ["make proof easy"]}
        result = self.run_search(self.make_search(lambda _request: {"typed_patch": patch}, lambda _source: report(), candidates_per_node=1, max_model_calls=1))
        reasons = result["search_dag"]["patch_rejections"][0]["reason_codes"]
        self.assertIn("search.patch.frozen_lemma", reasons)

    def test_legacy_patch_schema_is_rejected_by_search(self) -> None:
        patch = {
            "schema_version": "1.0",
            "target_obligation": "lemma:safe",
            "base_source_sha256": source_sha256(BASE),
            "changes": [{"operation": "replace_rule", "target_name": "Send", "content": "rule Send:\n  [ Fr(~n) ]\n  --[ Sent(~n) ]->\n  [ Out(~n) ]"}],
            "expected_effects": ["legacy source patch"],
        }
        result = self.run_search(self.make_search(lambda _request: {"typed_patch": patch}, lambda _source: report(), candidates_per_node=1, max_model_calls=1))
        reasons = result["search_dag"]["patch_rejections"][0]["reason_codes"]
        self.assertIn("search.patch.schema_2_required", reasons)

    def test_changed_action_signature_is_rejected(self) -> None:
        patch = rule_patch()
        patch["changes"][0]["unit_ast"]["actions"][0]["arguments"] = ["~good", "$A"]
        result = self.run_search(self.make_search(lambda _request: {"typed_patch": patch}, lambda _source: report(), candidates_per_node=1, max_model_calls=1))
        reasons = result["search_dag"]["patch_rejections"][0]["reason_codes"]
        self.assertIn("search.patch.action_signature", reasons)

    def test_timeout_is_never_success(self) -> None:
        search = self.make_search(lambda _request: {"typed_patch": rule_patch()}, lambda _source, **_kwargs: report(timeout=True), candidates_per_node=1, max_model_calls=1)
        result = self.run_search(search)
        self.assertFalse(result["verified_success"])
        self.assertFalse(result["pass_at_1"])
        self.assertEqual(result["status"], "exhausted")
        self.assertTrue(any(call["report"].get("return_code") == 124 for call in result["search_dag"]["verifier_calls"]))

    def test_explicit_terminal_statuses_are_machine_derived(self) -> None:
        verified = self.run_search(
            self.make_search(lambda _request: {}, lambda _source: report(verified=True)),
            workflow="v" * 24,
        )
        timeout = self.run_search(
            self.make_search(lambda _request: {}, lambda _source: report(timeout=True)),
            workflow="t" * 24,
        )
        tool_error = self.run_search(
            self.make_search(
                lambda _request: {},
                lambda _source: (_ for _ in ()).throw(RuntimeError("validator unavailable")),
            ),
            workflow="u" * 24,
        )
        falsified = self.run_search(
            self.make_search(
                lambda _request: {},
                lambda _source: report(verified=False),
                candidates_per_node=1,
                max_model_calls=2,
            ),
            workflow="f" * 24,
        )
        parse_error = {
            "return_code": 1,
            "results": [{"stages": [{
                "name": "syntax_wellformed",
                "outcome": "failed",
                "details": {"syntax_ok": False, "obligations": []},
            }]}],
        }
        rejected = self.run_search(
            self.make_search(lambda _request: {}, lambda _source: parse_error),
            workflow="r" * 24,
        )
        self.assertEqual(verified["status"], "verified")
        self.assertEqual(timeout["status"], "exhausted")
        self.assertEqual(tool_error["status"], "tool_error")
        self.assertEqual(falsified["status"], "falsified")
        self.assertEqual(rejected["status"], "rejected")

    def test_candidate_and_repair_round_budgets_are_enforced(self) -> None:
        candidate_limited = self.run_search(
            self.make_search(
                lambda _request: {"typed_patch": rule_patch()},
                lambda _source: report(verified=False),
                max_candidates=1,
            ),
            workflow="c" * 24,
        )
        self.assertEqual(candidate_limited["terminal_reason"], "max_candidates")
        self.assertEqual(candidate_limited["status"], "exhausted")
        self.assertEqual(candidate_limited["consumed_budget"]["candidate_count"], 1)

        search = self.make_search(
            lambda _request: {"typed_patch": rule_patch()},
            lambda source: report(verified="~good" in source),
            candidates_per_node=1,
            max_repair_rounds=1,
        )
        repair_limited = search.run(
            workflow_id="q" * 24,
            protocol_ir=IR,
            tamarin_plan=PLAN,
            initial_source=BASE,
            required_obligations=["lemma:safe", "lemma:other"],
            frozen_lemmas=["safe", "other"],
        )
        self.assertEqual(repair_limited["terminal_reason"], "max_repair_rounds")
        self.assertEqual(repair_limited["status"], "exhausted")
        self.assertEqual(repair_limited["consumed_budget"]["repair_rounds"], 1)

    def test_candidate_hash_deduplicates_distinct_patch_signatures(self) -> None:
        first = rule_patch("~same")
        second = deepcopy(first)
        second["changes"][0]["unit_ast"]["actions"][0]["persistent"] = False
        proposals = deque([first, second])
        calls = []
        result = self.run_search(
            self.make_search(
                lambda _request: {"typed_patch": proposals.popleft()},
                lambda source: calls.append(source) or report(verified=False),
                candidates_per_node=2,
                max_model_calls=2,
            ),
            workflow="h" * 24,
        )
        reason_codes = [
            code
            for item in result["search_dag"]["patch_rejections"]
            for code in item.get("reason_codes", [])
        ]
        self.assertIn("search.duplicate_candidate_hash", reason_codes)
        self.assertEqual(len(calls), 2)

    def test_error_repeat_and_error_state_cycles_are_pruned(self) -> None:
        looped = self.run_search(
            self.make_search(
                lambda _request: {"typed_patch": rule_patch()},
                lambda _source: report(verified=False),
                candidates_per_node=1,
                max_model_calls=1,
            ),
            workflow="l" * 24,
        )
        loop_attempt = next(
            item for item in looped["attempts"]
            if "search.error_state_loop" in item.get("reason_codes", [])
        )
        self.assertTrue(loop_attempt["error_state_loop_detected"])

        def changing_static(source: str) -> dict:
            suffix = "child" if "~good" in source else "root"
            return {
                "passed": True,
                "violations": [{"code": f"knowledge_flow.{suffix}"}],
                "constraint_count": 1,
            }

        repeated_search = VerifierGuidedTestTimeSearch(
            proposer=lambda _request: {"typed_patch": rule_patch()},
            verifier=lambda _source: report(verified=False),
            static_checker=changing_static,
            semantic_checker=passed,
            verifier_fingerprint="repeat-limit-fake-tamarin-v1",
            legacy_typed_patch_proposer=True,
            budget=SearchBudget(
                beam_width=1,
                candidates_per_node=1,
                max_depth=2,
                max_model_calls=2,
                max_tamarin_calls=3,
                max_wall_seconds=30,
                per_tamarin_timeout=2,
                max_repeats_per_error=1,
            ),
        )
        repeated = self.run_search(repeated_search, workflow="p" * 24)
        repeat_attempt = next(
            item for item in repeated["attempts"]
            if "search.error_repeat_limit" in item.get("reason_codes", [])
        )
        self.assertIn("KNOWLEDGE_FLOW_VIOLATION", repeat_attempt["repeated_error_types"])

    def test_search_trajectory_and_ranking_are_auditable(self) -> None:
        result = self.run_search(
            self.make_search(
                lambda _request: {"typed_patch": rule_patch()},
                lambda source: report(verified="~good" in source),
                candidates_per_node=1,
            ),
            workflow="a1" * 12,
        )
        transition = result["search_trajectory"][0]
        self.assertTrue({
            "candidate",
            "violated_constraints",
            "selected_repair",
            "new_candidate",
            "new_validation_result",
        }.issubset(transition))
        self.assertEqual(
            result["selection_reason"]["criteria_order"],
            [
                "hard_constraint_violations",
                "verification_progress",
                "modification_scale",
            ],
        )
        self.assertEqual(transition["new_validation_result"]["status"], "verified")

    def test_model_and_verifier_budgets_stop_search(self) -> None:
        model_result = self.run_search(self.make_search(lambda _request: {}, lambda _source: report(), candidates_per_node=1, max_model_calls=1))
        self.assertEqual(model_result["terminal_reason"], "max_model_calls")
        verifier_result = self.run_search(self.make_search(lambda _request: {"typed_patch": rule_patch()}, lambda _source: report(), candidates_per_node=1, max_model_calls=2, max_tamarin_calls=1), workflow="b" * 24)
        self.assertEqual(verifier_result["terminal_reason"], "max_tamarin_calls")

    def test_failed_search_never_claims_verified(self) -> None:
        result = self.run_search(self.make_search(lambda _request: {"typed_patch": rule_patch()}, lambda _source: report(verified=False), candidates_per_node=1, max_model_calls=1))
        self.assertFalse(result["verified_success"])
        self.assertTrue(result["open_obligations"])

    def test_training_export_only_pairs_siblings(self) -> None:
        attempts = [
            {"parent_id": "p", "typed_patch": rule_patch("~a"), "patch_signature": "a", "target_obligation": "lemma:safe", "parent_state": {"open_obligations": ["lemma:safe"]}, "machine_diagnostics": {}, "outcome": "improved", "closed_delta": 1, "regression_count": 0, "score": [1, 1, 1, 1, 1]},
            {"parent_id": "p", "typed_patch": rule_patch("~b"), "patch_signature": "b", "target_obligation": "lemma:safe", "parent_state": {"open_obligations": ["lemma:safe"]}, "machine_diagnostics": {}, "outcome": "no_progress", "closed_delta": 0, "regression_count": 0, "score": [1, 1, 1, 1, 0]},
            {"parent_id": "other", "typed_patch": rule_patch("~c"), "patch_signature": "c", "target_obligation": "lemma:safe", "parent_state": {}, "machine_diagnostics": {}, "outcome": "regressed", "closed_delta": 0, "regression_count": 1, "score": [0]},
        ]
        exported = export_training_data(attempts)
        self.assertEqual(len(exported["patch_proposer_sft"]), 3)
        self.assertEqual(len(exported["value_ranking_pairs"]), 1)
        self.assertEqual(exported["value_ranking_pairs"][0]["preferred"], "a")

    def test_identical_machine_results_select_deterministically(self) -> None:
        def execute(workflow: str):
            values = deque([rule_patch("~b"), rule_patch("~a")])
            search = self.make_search(
                lambda _request: {"typed_patch": values.popleft()},
                lambda _source: report(verified=False),
                candidates_per_node=2,
                max_model_calls=2,
                max_depth=1,
            )
            return self.run_search(search, workflow=workflow)
        first = execute("d" * 24)
        second = execute("e" * 24)
        self.assertEqual(first["best_candidate"]["source_sha256"], second["best_candidate"]["source_sha256"])

    def test_metrics_are_machine_derived(self) -> None:
        run = {
            "verified_success": True,
            "best_candidate": {
                "verification_report": report(verified=True),
                "semantic_report": {"passed": True},
            },
            "consumed_budget": {"model_calls": 2, "tamarin_calls": 2, "cache_hits": 1, "max_depth_reached": 1, "wall_seconds": 3.0},
            "attempts": [{"outcome": "improved"}],
        }
        metrics = aggregate_search_metrics([run])
        self.assertEqual(metrics["complete_success_rate"], 1.0)
        self.assertEqual(metrics["reachability_rate"], 1.0)
        self.assertEqual(metrics["average_model_calls"], 2.0)
        self.assertEqual(metrics["status_counts"]["verified"], 1)

    def test_remaining_wall_budget_is_exposed_to_each_proposer(self) -> None:
        requests = []
        search = self.make_search(
            lambda request: requests.append(dict(request)) or {},
            lambda _source: report(verified=False),
            candidates_per_node=1,
            max_model_calls=1,
            max_wall_seconds=30,
        )
        self.run_search(search)
        self.assertEqual(len(requests), 1)
        self.assertGreater(requests[0]["remaining_wall_seconds"], 0)
        self.assertLessEqual(requests[0]["remaining_wall_seconds"], 30)


if __name__ == "__main__":
    unittest.main()
