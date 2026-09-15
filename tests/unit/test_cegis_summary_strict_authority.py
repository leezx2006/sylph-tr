"""Statistics consume a service verdict; they cannot reconstruct certification."""
from copy import deepcopy

import pytest

from tools.evaluation.run_signature_operator_canonical_cegis import _summarize_operator_workflow


def service_projection():
    endpoints = {"semantic_fidelity_passed": True, "executability_proved": True, "security_goal_proved": True}
    return {"workflow_id": "public-test", "state": "succeeded", "accepted": True, **endpoints,
            "unified_verdict": {"schema_version": "sylph-tr.strict-verdict/1.0", "status": "accepted",
                "accepted": True, "proof_status": "verified", **endpoints},
            "strict_acceptance": {"schema_version": "sylph-tr.strict-verdict/1.0", "status": "accepted", "passed": True}}


def test_three_diagnostic_booleans_without_service_verdict_are_not_strict_success():
    workflow = {"semantic_fidelity_passed": True, "executability_proved": True, "security_goal_proved": True}
    summary = _summarize_operator_workflow("unit", workflow)
    assert summary["machine_two_endpoint"] is True
    assert summary["strict_three_endpoint"] is False


@pytest.mark.parametrize("mutation", [
    "outer_reject", "core_reject", "rag_reject", "no_core", "old_schema", "no_schema",
    "paused", "tool_error", "core_endpoint_missing", "core_endpoint_false", "outer_endpoint_false",
    "missing_strict", "strict_reject", "truthy_outer", "truthy_core", "malformed_core",
])
def test_projection_contradictions_and_missing_authority_are_rejected(mutation):
    workflow = service_projection()
    if mutation == "outer_reject": workflow["accepted"] = False
    if mutation == "core_reject": workflow["unified_verdict"]["accepted"] = False
    if mutation == "rag_reject": workflow["unified_verdict"].update(status="rejected", reason="benchmark isolation unverified")
    if mutation == "no_core": workflow.pop("unified_verdict")
    if mutation == "old_schema": workflow["unified_verdict"]["schema_version"] = "legacy"
    if mutation == "no_schema": workflow["unified_verdict"].pop("schema_version")
    if mutation == "paused": workflow["unified_verdict"]["status"] = "paused"
    if mutation == "tool_error": workflow["unified_verdict"]["proof_status"] = "tool_error"
    if mutation == "core_endpoint_missing": workflow["unified_verdict"].pop("security_goal_proved")
    if mutation == "core_endpoint_false": workflow["unified_verdict"]["security_goal_proved"] = False
    if mutation == "outer_endpoint_false": workflow["security_goal_proved"] = False
    if mutation == "missing_strict": workflow.pop("strict_acceptance")
    if mutation == "strict_reject": workflow["strict_acceptance"]["passed"] = False
    if mutation == "truthy_outer": workflow["accepted"] = "true"
    if mutation == "truthy_core": workflow["unified_verdict"]["accepted"] = 1
    if mutation == "malformed_core": workflow["unified_verdict"] = []
    assert _summarize_operator_workflow("unit", workflow)["strict_three_endpoint"] is False


def test_consistent_service_acceptance_counts_once_without_modifying_input():
    workflow = service_projection()
    before = deepcopy(workflow)
    summary = _summarize_operator_workflow("unit", workflow)
    assert summary["strict_three_endpoint"] is True
    assert workflow == before
    assert summary["strict_acceptance_source"] == "service_unified_verdict"
    assert "not an independent" in summary["strict_acceptance_trust_boundary"]
