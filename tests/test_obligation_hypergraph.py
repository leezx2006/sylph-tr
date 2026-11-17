from __future__ import annotations

import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sylph_tr.obligations import (
    ArtifactBindings,
    CheckerAuthorizationError,
    EvidenceBindingError,
    EvidenceConflictError,
    Hyperedge,
    HypergraphValidationError,
    Obligation,
    ObligationHypergraph,
    ObligationKind,
    ObligationService,
    build_tamarin_certificate_graph,
)
from sylph_tr.obligations.proofs import (
    audit_closure_laws,
    audit_least_closed_superset,
)
from sylph_tr.obligations.langgraph_adapter import (
    initialize_attempt_node,
    record_checker_node,
    refresh_attempt_node,
    route_after_audit,
    submit_candidate_node,
)


def digest(character: str) -> str:
    return character * 64


def small_graph(*, reverse_order: bool = False) -> ObligationHypergraph:
    nodes = [
        Obligation("root", ObligationKind.CERTIFICATE, "root certificate"),
        Obligation("a", ObligationKind.SEMANTIC, "semantic premise"),
        Obligation("b", ObligationKind.TOOL, "tool premise"),
        Obligation("c", ObligationKind.PROPERTY, "property premise"),
    ]
    edges = [
        Hyperedge("edge_root", frozenset({"a", "b"}), "root"),
        Hyperedge("edge_a", frozenset({"c"}), "a"),
    ]
    if reverse_order:
        nodes.reverse()
        edges.reverse()
    return ObligationHypergraph(tuple(nodes), tuple(edges))


class ObligationHypergraphMathTests(unittest.TestCase):
    def test_reverse_closure_has_expected_rounds_and_bound(self) -> None:
        result = small_graph().reverse_closure(["root"])
        self.assertEqual(result.required, ("a", "b", "c", "root"))
        self.assertEqual(result.rounds, (("root",), ("a", "b"), ("c",)))
        self.assertEqual(result.iterations, 2)
        self.assertLessEqual(result.iterations, 3)

    def test_exhaustive_closure_laws_and_least_closed_superset(self) -> None:
        graph = small_graph()
        audit = audit_closure_laws(graph)
        self.assertTrue(audit.passed, audit.counterexamples)
        self.assertEqual(audit.subset_count, 16)
        # The number of ordered pairs A subseteq B is 3^|O|.
        self.assertEqual(audit.comparable_pair_count, 81)
        least = audit_least_closed_superset(graph, ["root"])
        self.assertTrue(least["closure_is_closed"])
        self.assertTrue(least["least"])
        self.assertEqual(least["closure"], ["a", "b", "c", "root"])

    def test_forward_certification_does_not_confuse_required_with_proved(self) -> None:
        graph = small_graph()
        partial = graph.forward_certify(root="root", directly_discharged=["b"])
        self.assertFalse(partial.accepted)
        self.assertEqual(partial.certified, ("b",))
        complete = graph.forward_certify(
            root="root", directly_discharged=["b", "c"]
        )
        self.assertTrue(complete.accepted)
        self.assertEqual(complete.certified, ("a", "b", "c", "root"))
        self.assertEqual(
            [step.head for step in complete.steps],
            ["a", "root"],
        )

    def test_graph_hash_is_canonical(self) -> None:
        self.assertEqual(
            small_graph().graph_hash,
            small_graph(reverse_order=True).graph_hash,
        )

    def test_default_graph_exhaustive_instance_audit(self) -> None:
        graph = build_tamarin_certificate_graph()
        audit = audit_closure_laws(graph, max_nodes=12)
        self.assertTrue(audit.passed, audit.counterexamples)
        self.assertEqual(audit.subset_count, 2**12)
        self.assertEqual(audit.comparable_pair_count, 3**12)
        least = audit_least_closed_superset(graph, ["C_sys"], max_nodes=12)
        self.assertTrue(least["closure_is_closed"])
        self.assertTrue(least["least"])

    def test_duplicate_heads_are_rejected_to_preserve_and_semantics(self) -> None:
        graph = small_graph()
        with self.assertRaises(HypergraphValidationError):
            ObligationHypergraph(
                graph.nodes,
                graph.edges
                + (Hyperedge("second_root", frozenset({"c"}), "root"),),
            )

    def test_cycles_terminate_and_are_reported_but_do_not_self_certify(self) -> None:
        graph = ObligationHypergraph(
            nodes=(
                Obligation("a", ObligationKind.CERTIFICATE, "a"),
                Obligation("b", ObligationKind.CERTIFICATE, "b"),
            ),
            edges=(
                Hyperedge("a_requires_b", frozenset({"b"}), "a"),
                Hyperedge("b_requires_a", frozenset({"a"}), "b"),
            ),
        )
        self.assertEqual(graph.reverse_closure(["a"]).required, ("a", "b"))
        self.assertEqual(graph.dependency_cycles(), (("a", "b"),))
        self.assertFalse(
            graph.forward_certify(root="a", directly_discharged=[]).accepted
        )

    def test_revised_default_graph_has_correct_two_layer_boundary(self) -> None:
        graph = build_tamarin_certificate_graph()
        closure = set(graph.reverse_closure(["C_sys"]).required)
        self.assertEqual(len(closure), 11)
        self.assertNotIn("O_pres_cmp", closure)
        self.assertEqual(
            set(graph.leaves_for(["C_sys"])),
            {
                "O_anchor",
                "O_sim",
                "O_pres_snd",
                "O_proof",
                "O_live_theta",
                "O_cov",
                "O_runtime",
                "O_provenance",
            },
        )


class ObligationRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.storage = Path(self.temp.name)
        self.token = "trusted-checker-secret"
        self.service = ObligationService(self.storage, checker_token=self.token)
        self.artifacts = ArtifactBindings(digest("a"), digest("b"), digest("c"))
        self.attempt = self.service.create_attempt(
            {
                "goal": "prove the generated protocol model",
                "artifacts": self.artifacts.to_dict(),
            }
        )
        self.attempt_id = self.attempt["attempt_id"]
        self.graph_hash = self.attempt["graph_hash"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def evidence_payload(
        self,
        obligation_id: str,
        *,
        request_id: str | None = None,
        verdict: str = "discharged",
        artifacts: dict[str, str] | None = None,
    ) -> dict:
        return {
            "request_id": request_id or f"check-{obligation_id}",
            "obligation_id": obligation_id,
            "verdict": verdict,
            "graph_hash": self.graph_hash,
            "artifacts": artifacts or self.artifacts.to_dict(),
            "checker": "unit-test-checker",
            "checker_version": "1.0",
            "command": f"check {obligation_id}",
            "evidence_sha256": [digest("d")],
            "assumptions": ["unit-test fixture"],
        }

    def test_candidate_is_untrusted_and_cannot_close_an_obligation(self) -> None:
        state = self.service.submit_candidate(
            self.attempt_id,
            {
                "obligation_id": "O_sim",
                "content": "LLM says simulation is valid",
                "summary": "untrusted proposal",
            },
        )
        item = next(x for x in state["obligations"] if x["id"] == "O_sim")
        self.assertEqual(item["status"], "candidate")
        self.assertFalse(state["accepted"])

    def test_all_bound_leaf_evidence_derives_composites_and_accepts(self) -> None:
        state = None
        for obligation_id in self.service.graph.leaves_for(["C_sys"]):
            state, replay = self.service.record_evidence(
                self.attempt_id,
                self.evidence_payload(obligation_id),
                checker_token=self.token,
            )
            self.assertFalse(replay)
        assert state is not None
        self.assertTrue(state["accepted"])
        self.assertEqual(state["missing_leaf_obligations"], [])
        statuses = {item["id"]: item["status"] for item in state["obligations"]}
        self.assertEqual(statuses["O_live_rob"], "discharged")
        self.assertEqual(statuses["C_sem"], "discharged")
        self.assertEqual(statuses["C_sys"], "discharged")

    def test_unknown_is_fail_closed_but_a_new_successful_check_can_progress(self) -> None:
        state, _ = self.service.record_evidence(
            self.attempt_id,
            self.evidence_payload(
                "O_proof", request_id="proof-timeout", verdict="unknown"
            ),
            checker_token=self.token,
        )
        status = next(x for x in state["obligations"] if x["id"] == "O_proof")
        self.assertEqual(status["status"], "unknown")
        self.assertFalse(state["accepted"])
        state, _ = self.service.record_evidence(
            self.attempt_id,
            self.evidence_payload(
                "O_proof", request_id="proof-retry-success", verdict="discharged"
            ),
            checker_token=self.token,
        )
        status = next(x for x in state["obligations"] if x["id"] == "O_proof")
        self.assertEqual(status["status"], "discharged")

    def test_artifact_drift_and_untrusted_checker_are_rejected(self) -> None:
        drifted = self.artifacts.to_dict()
        drifted["model_sha256"] = digest("e")
        with self.assertRaises(EvidenceBindingError):
            self.service.record_evidence(
                self.attempt_id,
                self.evidence_payload("O_sim", artifacts=drifted),
                checker_token=self.token,
            )
        with self.assertRaises(CheckerAuthorizationError):
            self.service.record_evidence(
                self.attempt_id,
                self.evidence_payload("O_sim"),
                checker_token="not-the-token",
            )
        self.assertEqual(self.service.get_attempt(self.attempt_id)["evidence_count"], 0)

    def test_idempotent_replay_and_conflicting_reuse_of_request_id(self) -> None:
        payload = self.evidence_payload("O_sim", request_id="stable-request")
        state, replay = self.service.record_evidence(
            self.attempt_id, payload, checker_token=self.token
        )
        self.assertFalse(replay)
        state, replay = self.service.record_evidence(
            self.attempt_id, payload, checker_token=self.token
        )
        self.assertTrue(replay)
        self.assertEqual(state["evidence_count"], 1)

        changed = {**payload, "command": "different command"}
        with self.assertRaises(EvidenceConflictError) as caught:
            self.service.record_evidence(
                self.attempt_id, changed, checker_token=self.token
            )
        status = next(
            x for x in caught.exception.attempt["obligations"] if x["id"] == "O_sim"
        )
        self.assertEqual(status["status"], "conflict")

    def test_concurrent_duplicate_delivery_is_linearizable_and_idempotent(self) -> None:
        payload = self.evidence_payload("O_anchor", request_id="concurrent-request")

        def submit() -> bool:
            _, replay = self.service.record_evidence(
                self.attempt_id, payload, checker_token=self.token
            )
            return replay

        with ThreadPoolExecutor(max_workers=8) as executor:
            replays = list(executor.map(lambda _: submit(), range(24)))
        self.assertEqual(replays.count(False), 1)
        self.assertEqual(replays.count(True), 23)
        self.assertEqual(self.service.get_attempt(self.attempt_id)["evidence_count"], 1)

    def test_append_only_ledger_reloads_with_hash_verification(self) -> None:
        self.service.record_evidence(
            self.attempt_id,
            self.evidence_payload("O_runtime"),
            checker_token=self.token,
        )
        reloaded = ObligationService(self.storage, checker_token=self.token)
        state = reloaded.get_attempt(self.attempt_id)
        self.assertIsNotNone(state)
        self.assertEqual(state["evidence_count"], 1)
        status = next(x for x in state["obligations"] if x["id"] == "O_runtime")
        self.assertEqual(status["status"], "discharged")

    def test_reload_rejects_cross_attempt_evidence_even_with_a_valid_record_hash(
        self,
    ) -> None:
        self.service.record_evidence(
            self.attempt_id,
            self.evidence_payload("O_runtime"),
            checker_token=self.token,
        )
        other = self.service.create_attempt(
            {
                "goal": "different artifact binding",
                "artifacts": {
                    "source_sha256": digest("d"),
                    "ir_sha256": digest("e"),
                    "model_sha256": digest("f"),
                },
            }
        )
        source_ledger = self.storage / self.attempt_id / "events.jsonl"
        other_ledger = self.storage / other["attempt_id"] / "events.jsonl"
        other_ledger.write_text(
            source_ledger.read_text(encoding="utf-8"), encoding="utf-8"
        )

        reloaded = ObligationService(self.storage, checker_token=self.token)
        self.assertIsNone(reloaded.get_attempt(other["attempt_id"]))
        self.assertTrue(
            any("artifact binding mismatch" in error for error in reloaded.load_errors)
        )

    def test_record_hash_covers_generated_identity_and_timestamp(self) -> None:
        self.service.record_evidence(
            self.attempt_id,
            self.evidence_payload("O_runtime"),
            checker_token=self.token,
        )
        ledger = self.storage / self.attempt_id / "events.jsonl"
        event = json.loads(ledger.read_text(encoding="utf-8"))
        event["recorded_at"] = "1970-01-01T00:00:00+00:00"
        ledger.write_text(json.dumps(event) + "\n", encoding="utf-8")

        reloaded = ObligationService(self.storage, checker_token=self.token)
        self.assertIsNone(reloaded.get_attempt(self.attempt_id))
        self.assertTrue(any("record hash mismatch" in x for x in reloaded.load_errors))

    def test_langgraph_adapter_keeps_llm_and_checker_transitions_separate(self) -> None:
        state = initialize_attempt_node(
            self.service,
            {
                "goal": "LangGraph adapter test",
                "artifacts": self.artifacts.to_dict(),
            },
        )
        self.assertEqual(route_after_audit(state), "generate")
        state.update(
            submit_candidate_node(
                self.service,
                state,
                obligation_id="O_sim",
                content="candidate simulation argument",
            )
        )
        self.assertEqual(route_after_audit(state), "check")

        adapter_attempt = self.service.get_attempt(state["attempt_id"])
        evidence = self.evidence_payload(
            "O_sim", request_id="adapter-check", verdict="unknown"
        )
        evidence["graph_hash"] = adapter_attempt["graph_hash"]
        evidence["artifacts"] = adapter_attempt["artifacts"]
        state.update(
            record_checker_node(
                self.service,
                state,
                evidence=evidence,
                checker_token=self.token,
            )
        )
        self.assertEqual(route_after_audit(state), "retry_or_repair")
        state["remaining_budget"] = 0
        self.assertEqual(route_after_audit(state), "reject")

        drifted = dict(state)
        drifted["graph_hash"] = digest("f")
        with self.assertRaises(EvidenceBindingError):
            refresh_attempt_node(self.service, drifted)


if __name__ == "__main__":
    unittest.main()
