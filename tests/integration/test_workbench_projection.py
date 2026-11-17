"""The UI contract is a read-only view, never an acceptance authority."""
from copy import deepcopy
import unittest

from sylph_tr.runtime.storage.workbench_projection import project_workbench
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob


class WorkbenchProjectionTests(unittest.TestCase):
    def test_coarse_node_does_not_complete_prior_stages(self):
        body = {"workflow_id": "run", "execution_state": "running",
                "current_node": "host_elaboration_and_tamarin",
                "semantic_action_plan": {"steps": [{"role": "Alice"}]}}
        before = deepcopy(body)
        view = project_workbench(body)
        self.assertEqual(body, before)
        self.assertEqual(view["activity"]["stage_id"], "verification")
        states = {row["id"]: row["status"] for row in view["stages"]}
        self.assertEqual(states["verification"], "active")
        self.assertEqual(states["sketch"], "available")
        self.assertEqual(states["requirements"], "pending")
        self.assertNotIn("accepted", view)

    def test_terminal_and_queue_states_never_animate_as_running(self):
        for state in ("queued", "awaiting_fidelity", "budget_exhausted", "failed", "cancelled"):
            with self.subTest(state=state):
                view = project_workbench({"workflow_id": "run", "state": state,
                    "current_node": "operator_search", "terminal_reason": "proof budget"})
                self.assertFalse(view["activity"]["live"])
                self.assertFalse(any(row["status"] == "active" for row in view["stages"]))
        view = project_workbench({"state": "awaiting_fidelity", "current_node": "verified"})
        self.assertEqual(view["activity"]["stage_id"], "result")
        self.assertIn("审核", view["activity"]["title"])

    def test_frozen_and_unknown_nodes_do_not_invent_activity(self):
        view = project_workbench({"state": "running", "current_node": "future_worker",
            "options": {"model_output_authority": "none_frozen_model"}})
        self.assertIsNone(view["activity"]["stage_id"])
        self.assertEqual(view["activity"]["node"], "future_worker")
        self.assertEqual(next(row for row in view["stages"] if row["id"] == "retrieval")["status"], "skipped")

    def test_nested_inputs_and_rendered_models_keep_their_artifact_locations(self):
        view = project_workbench({"state": "queued", "input": {
            "signature_goal": {"signer": "Alice", "verifier": "Bob"},
            "fixed_semantic_action_plan": {"steps": []}},
            "rendered": {"source": "theory Candidate begin end"}})
        states = {row["id"]: row["status"] for row in view["stages"]}
        self.assertEqual(states["requirements"], "available")
        self.assertEqual(states["sketch"], "available")
        self.assertEqual(states["compile"], "available")
        self.assertEqual(states["retrieval"], "skipped")

    def test_canonical_detail_exposes_the_same_contract_for_each_lane(self):
        class Payload:
            def public_dict(self):
                return {"workflow_id": "run", "state": "running", "execution_state": "running",
                        "current_node": "semantic_action_plan", "unified_verdict": {"accepted": False}}
        for kind in ("semantic_action", "sketch", "typed_dsl", "online", "semantic_v3"):
            body = CanonicalWorkflowJob(kind, Payload()).public_dict()
            self.assertEqual(body["workbench"]["schema_version"], "sylph-tr.workbench/1.0")
            self.assertEqual(body["workbench"]["workflow_id"], "run")
            self.assertEqual(body["unified_verdict"], {"accepted": False})


if __name__ == "__main__":
    unittest.main()
