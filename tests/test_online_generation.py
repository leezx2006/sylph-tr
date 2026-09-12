from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.online_actions import (
    FORBIDDEN_OPERATION_KINDS,
    OBLIGATION_LEGAL_OPERATIONS,
    OPERATION_REGISTRY,
    REQUIRED_OPERATION_KINDS,
    OperationAuthorizationError,
    OperationPreconditionError,
    allowed_operation_kinds,
    apply_and_persist_online_operation,
    apply_online_operation,
    build_authorized_operation,
    can_finish,
    diagnose_stuck,
    operation_registry_contract,
    recompute_online_bindings,
    verify_online_bindings,
    verify_persisted_online_workflow,
)
from sylph_tr.generation.online_state import (
    OnlineStateIntegrityError,
    OnlineStateStore,
    build_online_evidence,
    new_online_state,
    online_state_sha256,
)


GOALS = (
    {
        "id": "secret_na",
        "kind": "secrecy",
        "goal": "The nonce Na remains secret between Alice and Bob.",
    },
)


class OnlineOperationRegistryTests(unittest.TestCase):
    def test_registry_is_finite_typed_signed_and_contains_no_escape_hatch(self) -> None:
        self.assertEqual(tuple(OPERATION_REGISTRY), REQUIRED_OPERATION_KINDS)
        self.assertFalse(FORBIDDEN_OPERATION_KINDS & set(OPERATION_REGISTRY))
        contract = operation_registry_contract()
        body = {key: value for key, value in contract.items() if key != "registry_sha256"}
        self.assertEqual(contract["registry_sha256"], canonical_sha256(body))
        for operation in contract["operations"]:
            self.assertTrue(operation["definition_signature"])
            self.assertEqual(operation["schema_version"], "sylph-tr.operation-definition/1.0")
            self.assertEqual(operation["parameter_schema"]["type"], "object")
            self.assertTrue(operation["preconditions"])
            self.assertTrue(operation["postconditions"])
            self.assertTrue(operation["affected_obligations"])
            self.assertEqual(
                operation["preserves_closed_obligations"],
                ["all_except_declared_may_reopen"],
            )
            self.assertIn("gamma_transform", operation)
            self.assertIn("sigma_transform", operation)
            self.assertEqual(
                operation["generation_authorization"],
                "online-obligation-legal-action-v1",
            )

    def test_obligation_mapping_blocks_goal_cheating(self) -> None:
        self.assertEqual(
            set(OBLIGATION_LEGAL_OPERATIONS["variable.origin"]),
            {"BindFresh", "BindInput", "ApplyVerifiedTemplate", "ApplyRepairTemplate"},
        )
        self.assertEqual(
            set(OBLIGATION_LEGAL_OPERATIONS["state.payload"]),
            {"FillStatePayload", "ApplyVerifiedTemplate", "ApplyRepairTemplate"},
        )
        for obligation_id in ("security.secrecy", "security.authentication"):
            legal = set(OBLIGATION_LEGAL_OPERATIONS[obligation_id])
            self.assertNotIn("AddSecurityProperty", legal)
            self.assertFalse(legal & FORBIDDEN_OPERATION_KINDS)

    def test_forbidden_and_unmapped_operations_fail_closed(self) -> None:
        state = new_online_state("wf-forbidden", security_goals=GOALS)
        for operation_kind in sorted(FORBIDDEN_OPERATION_KINDS):
            with self.assertRaises(OperationAuthorizationError):
                build_authorized_operation(
                    state,
                    operation_kind,
                    {},
                    operation_id=f"forbidden-{operation_kind}",
                )

    def test_parameter_schema_rejects_free_fields(self) -> None:
        state = new_online_state("wf-schema", security_goals=GOALS)
        with self.assertRaisesRegex(Exception, "unknown field source"):
            build_authorized_operation(
                state,
                "AddRole",
                {"role_id": "Alice", "initial_knowledge": [], "source": "rule X: [] --> []"},
                operation_id="bad-source-field",
            )


class OnlineStatePersistenceTests(unittest.TestCase):
    def test_state_hash_and_evidence_root_are_canonical(self) -> None:
        evidence = build_online_evidence(
            bindings={"corpus_hash": "a" * 64, "graph_hash": "b" * 64},
            items=[{"evidence_id": "ev1", "source": "kb://entry/1", "content_sha256": "c" * 64}],
        )
        state = new_online_state(
            "wf-hash",
            security_goals=GOALS,
            evidence_bindings=evidence["bindings"],
            evidence_items=evidence["items"],
        )
        first = online_state_sha256(state)
        second = online_state_sha256(json.loads(json.dumps(state, ensure_ascii=False)))
        self.assertEqual(first, second)
        tampered = copy.deepcopy(state)
        tampered["E"]["items"][0]["source"] = "kb://entry/2"
        with self.assertRaises(OnlineStateIntegrityError):
            online_state_sha256(tampered)

    def test_restart_recovery_and_snapshot_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = OnlineStateStore(root)
            state = new_online_state("wf-restart", security_goals=GOALS)
            state_hash = store.create(state)
            restarted = OnlineStateStore(root)
            self.assertEqual(restarted.recover("wf-restart"), state)
            snapshot = root / "wf-restart" / "snapshots" / f"{state_hash}.json"
            envelope = json.loads(snapshot.read_text(encoding="utf-8"))
            envelope["state"]["A"]["protocol_id"] = "TamperedProtocol"
            snapshot.write_text(json.dumps(envelope), encoding="utf-8")
            with self.assertRaises(OnlineStateIntegrityError):
                restarted.recover("wf-restart")


class OnlineGenerationFlowTests(unittest.TestCase):
    def _apply(
        self,
        store: OnlineStateStore,
        state: dict,
        kind: str,
        parameters: dict,
        operation_id: str,
    ) -> dict:
        action = build_authorized_operation(
            state,
            kind,
            parameters,
            operation_id=operation_id,
            provenance={
                "actor_kind": "llm",
                "actor_id": "bounded-selector",
                "model_name": "deepseek-chat",
                "model_call_hash": canonical_sha256({"operation_id": operation_id}),
                "evidence_ids": [],
            },
        )
        return apply_and_persist_online_operation(store, state, action)

    def test_obligation_frontier_drives_deterministic_partial_ast(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = OnlineStateStore(temporary)
            state = new_online_state("wf-flow", protocol_id="NonceProtocol", security_goals=GOALS)
            store.create(state)

            state = self._apply(store, state, "AddRole", {"role_id": "Alice", "initial_knowledge": []}, "op-01")
            self.assertEqual(state["O"]["items"]["protocol.roles"]["status"], "open")
            state = self._apply(store, state, "AddRole", {"role_id": "Bob", "initial_knowledge": []}, "op-02")
            self.assertEqual(state["O"]["items"]["protocol.roles"]["status"], "closed")
            state = self._apply(store, state, "SelectPrimitive", {"primitive": "hash"}, "op-03")
            state = self._apply(store, state, "SelectEquationalTheory", {"theory": "hashing"}, "op-04")
            state = self._apply(
                store,
                state,
                "AddState",
                {
                    "state_id": "AliceDone",
                    "owner": "Alice",
                    "access_roles": [],
                    "persistent": False,
                    "initial": False,
                    "terminal": True,
                    "fields": [{"name": "Na", "type": "nonce"}],
                },
                "op-05",
            )
            state = self._apply(
                store,
                state,
                "AddTransition",
                {
                    "transition_id": "alice_start",
                    "role": "Alice",
                    "post_state_id": "AliceDone",
                    "requires_receive": False,
                    "requires_send": True,
                    "requires_action": True,
                    "required_variables": [
                        {"name": "Na", "type": "nonce", "allowed_origins": ["fresh"]}
                    ],
                    "honest_path": True,
                },
                "op-06",
            )
            self.assertEqual(
                state["O"]["items"]["variable.origin:Na"]["status"],
                "open",
            )
            legal = set(allowed_operation_kinds(state))
            self.assertIn("BindFresh", legal)
            self.assertIn("AddSendTerm", legal)
            self.assertNotIn("DeleteSecurityGoal", legal)

            state = self._apply(
                store,
                state,
                "BindFresh",
                {"transition_id": "alice_start", "variable": "Na", "type": "nonce", "owner": "Alice"},
                "op-07",
            )
            nonce = {"kind": "variable", "name": "Na", "type": "nonce"}
            state = self._apply(
                store,
                state,
                "AddSendTerm",
                {"transition_id": "alice_start", "term": nonce},
                "op-08",
            )
            state = self._apply(
                store,
                state,
                "EmitAction",
                {"transition_id": "alice_start", "name": "SendNonce", "arguments": [nonce]},
                "op-09",
            )
            state = self._apply(
                store,
                state,
                "FillStatePayload",
                {
                    "transition_id": "alice_start",
                    "direction": "post",
                    "state_id": "AliceDone",
                    "arguments": [nonce],
                },
                "op-10",
            )
            state = self._apply(
                store,
                state,
                "AddSecurityProperty",
                {
                    "property_id": "secret_na",
                    "kind": "secrecy",
                    "goal": GOALS[0]["goal"],
                    "events": [{"action": "SendNonce", "arguments": [nonce]}],
                    "secret": nonce,
                    "compromise_exceptions": [],
                },
                "op-11",
            )

            self.assertEqual(state["O"]["items"]["property.coverage"]["status"], "closed")
            self.assertEqual(state["O"]["items"]["security.secrecy:secret_na"]["status"], "open")
            self.assertTrue(verify_online_bindings(state)["passed"])
            recomputed = recompute_online_bindings(state)
            self.assertEqual(recomputed["Gamma"], state["Gamma"])
            self.assertEqual(recomputed["Sigma"], state["Sigma"])
            verification = store.verify("wf-flow")
            self.assertEqual(verification["transition_count"], 11)
            self.assertEqual(store.recover("wf-flow"), state)
            replay = verify_persisted_online_workflow(store, "wf-flow")
            self.assertTrue(replay["passed"])
            self.assertEqual(replay["transition_count"], 11)

    def test_shared_state_capability_and_terminal_metadata_use_shared_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = OnlineStateStore(temporary)
            state = new_online_state("wf-state-capability", security_goals=GOALS)
            store.create(state)
            state = self._apply(
                store, state, "AddRole",
                {"role_id": "Alice", "initial_knowledge": []}, "cap-01",
            )
            state = self._apply(
                store, state, "AddRole",
                {"role_id": "Bob", "initial_knowledge": []}, "cap-02",
            )
            state = self._apply(
                store,
                state,
                "AddState",
                {
                    "state_id": "Shared",
                    "owner": "Alice",
                    "access_roles": ["Bob"],
                    "persistent": False,
                    "initial": True,
                    "terminal": False,
                    "fields": [],
                },
                "cap-03",
            )
            state = self._apply(
                store,
                state,
                "AddTransition",
                {
                    "transition_id": "bob_reads_shared",
                    "role": "Bob",
                    "pre_state_id": "Shared",
                    "requires_receive": False,
                    "requires_send": False,
                    "requires_action": False,
                    "required_variables": [],
                    "honest_path": False,
                },
                "cap-04",
            )
            self.assertEqual(
                state["Sigma"]["linear_facts"]["Shared"]["access_roles"],
                ["Bob"],
            )
            self.assertFalse(state["Sigma"]["state_lifecycle"]["Shared"]["terminal"])

            state = self._apply(
                store,
                state,
                "AddState",
                {
                    "state_id": "OwnerOnly",
                    "owner": "Alice",
                    "access_roles": [],
                    "persistent": False,
                    "initial": True,
                    "terminal": False,
                    "fields": [],
                },
                "cap-05",
            )
            with self.assertRaisesRegex(OperationPreconditionError, "dsl.state.access_denied"):
                self._apply(
                    store,
                    state,
                    "AddTransition",
                    {
                        "transition_id": "bob_reads_owner_only",
                        "role": "Bob",
                        "pre_state_id": "OwnerOnly",
                        "requires_receive": False,
                        "requires_send": False,
                        "requires_action": False,
                        "required_variables": [],
                        "honest_path": False,
                    },
                    "cap-06",
                )

    def test_terminal_state_cannot_be_consumed_online(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = OnlineStateStore(temporary)
            state = new_online_state("wf-terminal", security_goals=GOALS)
            store.create(state)
            state = self._apply(
                store, state, "AddRole",
                {"role_id": "Alice", "initial_knowledge": []}, "terminal-01",
            )
            state = self._apply(
                store, state, "AddRole",
                {"role_id": "Bob", "initial_knowledge": []}, "terminal-02",
            )
            state = self._apply(
                store,
                state,
                "AddState",
                {
                    "state_id": "Finished",
                    "owner": "Alice",
                    "access_roles": [],
                    "persistent": False,
                    "initial": True,
                    "terminal": True,
                    "fields": [],
                },
                "terminal-03",
            )
            with self.assertRaisesRegex(
                OperationPreconditionError,
                "lifecycle.terminal_state_consumed",
            ):
                self._apply(
                    store,
                    state,
                    "AddTransition",
                    {
                        "transition_id": "consume_finished",
                        "role": "Alice",
                        "pre_state_id": "Finished",
                        "requires_receive": False,
                        "requires_send": False,
                        "requires_action": False,
                        "required_variables": [],
                        "honest_path": False,
                    },
                    "terminal-04",
                )

    def test_finish_is_available_only_after_batch_consistent_completion(self) -> None:
        goals = (
            {
                "id": "executes",
                "kind": "exists_trace",
                "goal": "Alice can complete the declared honest trace.",
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            store = OnlineStateStore(temporary)
            state = new_online_state("wf-finish", protocol_id="FinishProtocol", security_goals=goals)
            store.create(state)
            self.assertFalse(can_finish(state)["can_finish"])
            self.assertNotIn("Finish", allowed_operation_kinds(state))

            operations = [
                ("AddRole", {"role_id": "Alice", "initial_knowledge": []}),
                ("AddRole", {"role_id": "Bob", "initial_knowledge": []}),
                ("SelectPrimitive", {"primitive": "hash"}),
                ("SelectEquationalTheory", {"theory": "hashing"}),
                (
                    "AddState",
                    {
                        "state_id": "Finished",
                        "owner": "Alice",
                        "access_roles": [],
                        "persistent": False,
                        "initial": False,
                        "terminal": True,
                        "fields": [{"name": "Nonce", "type": "nonce"}],
                    },
                ),
                (
                    "AddTransition",
                    {
                        "transition_id": "alice_finish",
                        "role": "Alice",
                        "post_state_id": "Finished",
                        "requires_receive": False,
                        "requires_send": True,
                        "requires_action": True,
                        "required_variables": [
                            {
                                "name": "Na",
                                "type": "nonce",
                                "allowed_origins": ["fresh"],
                            }
                        ],
                        "honest_path": True,
                    },
                ),
                (
                    "BindFresh",
                    {
                        "transition_id": "alice_finish",
                        "variable": "Na",
                        "type": "nonce",
                        "owner": "Alice",
                    },
                ),
                (
                    "AddSendTerm",
                    {
                        "transition_id": "alice_finish",
                        "term": {"kind": "variable", "name": "Na", "type": "nonce"},
                    },
                ),
                (
                    "EmitAction",
                    {
                        "transition_id": "alice_finish",
                        "name": "Complete",
                        "arguments": [
                            {"kind": "variable", "name": "Na", "type": "nonce"}
                        ],
                    },
                ),
                (
                    "FillStatePayload",
                    {
                        "transition_id": "alice_finish",
                        "direction": "post",
                        "state_id": "Finished",
                        "arguments": [
                            {"kind": "variable", "name": "Na", "type": "nonce"}
                        ],
                    },
                ),
                (
                    "AddSecurityProperty",
                    {
                        "property_id": "executes",
                        "kind": "exists_trace",
                        "goal": goals[0]["goal"],
                        "events": [
                            {
                                "action": "Complete",
                                "arguments": [
                                    {"kind": "variable", "name": "Na", "type": "nonce"}
                                ],
                            }
                        ],
                        "compromise_exceptions": [],
                    },
                ),
            ]
            for index, (kind, parameters) in enumerate(operations, start=1):
                state = self._apply(
                    store,
                    state,
                    kind,
                    parameters,
                    f"finish-{index:02d}",
                )

            judgment = can_finish(state)
            self.assertTrue(judgment["can_finish"], judgment)
            self.assertTrue(judgment["batch_validation_passed"])
            self.assertIn("Finish", allowed_operation_kinds(state))

            state = self._apply(store, state, "Finish", {}, "finish-final")
            self.assertEqual(state["A"]["completion"]["status"], "finished")
            self.assertEqual(
                state["A"]["completion"]["protocol_dsl_sha256"],
                judgment["protocol_dsl_sha256"],
            )
            self.assertEqual(allowed_operation_kinds(state), ())
            diagnosis = diagnose_stuck(state)
            self.assertTrue(diagnosis["already_finished"])
            self.assertFalse(diagnosis["stuck"])
            self.assertTrue(verify_persisted_online_workflow(store, "wf-finish")["passed"])

    def test_stale_authorization_and_goal_rewrite_are_rejected(self) -> None:
        state = new_online_state("wf-stale", security_goals=GOALS)
        action = build_authorized_operation(
            state,
            "AddRole",
            {"role_id": "Alice", "initial_knowledge": []},
            operation_id="stale-op",
        )
        other = build_authorized_operation(
            state,
            "SelectPrimitive",
            {"primitive": "hash"},
            operation_id="other-op",
        )
        changed = apply_online_operation(state, other)
        with self.assertRaisesRegex(Exception, "different state"):
            apply_online_operation(changed, action)

        state = copy.deepcopy(state)
        state["A"]["roles"] = [
            {"id": "Alice", "initial_knowledge": []},
            {"id": "Bob", "initial_knowledge": []},
        ]
        state["Gamma"]["role_knowledge"] = {"Alice": [], "Bob": []}
        state["O"]["items"]["protocol.roles"]["status"] = "closed"
        bad_property = build_authorized_operation(
            state,
            "AddSecurityProperty",
            {
                "property_id": "weakened",
                "kind": "exists_trace",
                "goal": "Something runs.",
                "events": [{"action": "Fake", "arguments": []}],
                "compromise_exceptions": [],
            },
            operation_id="goal-rewrite",
        )
        with self.assertRaises(OperationPreconditionError):
            apply_online_operation(state, bad_property)


if __name__ == "__main__":
    unittest.main()
