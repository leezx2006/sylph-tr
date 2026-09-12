"""Only a consistent current authority projection can count as strict success."""
from copy import deepcopy

import pytest

from tools.evaluation import run_signature_operator_canonical_cegis as cegis
from tools.evaluation import run_signature_operator_fixed_baseline as fixed
from tools.evaluation import run_signature_operator_llm_baseline as llm


SUMMARIZERS = (cegis._summarize_operator_workflow, fixed._summarize_pipeline, llm._summarize_workflow)


def current_projection():
    endpoints = {"semantic_fidelity_passed": True, "executability_proved": True, "security_goal_proved": True}
    return {"workflow_id": "synthetic-unit", "state": "succeeded", "status": "verified", "accepted": True, **endpoints,
            "unified_verdict": {"schema_version": "sylph-tr.strict-verdict/1.0", "status": "accepted",
                "accepted": True, "proof_status": "verified", **endpoints},
            "strict_acceptance": {"schema_version": "sylph-tr.strict-verdict/1.0", "status": "accepted", "passed": True}}


@pytest.mark.parametrize("summarize", SUMMARIZERS)
@pytest.mark.parametrize("mutation", [
    "no_authority", "no_strict", "no_schema", "unknown_schema", "strict_schema", "outer_false",
    "core_false", "strict_false", "needs_revalidation", "tool_error", "unknown", "timeout",
    "missing_target", "false_target", "truthy_target", "truthy_accepted", "malformed_authority",
    "nested_only", "outer_tool_error", "outer_timeout",
])
def test_legacy_or_contradictory_projection_never_counts(summarize, mutation):
    value = current_projection()
    if mutation == "no_authority": value.pop("unified_verdict")
    if mutation == "no_strict": value.pop("strict_acceptance")
    if mutation == "no_schema": value["unified_verdict"].pop("schema_version")
    if mutation == "unknown_schema": value["unified_verdict"]["schema_version"] = "future"
    if mutation == "strict_schema": value["strict_acceptance"]["schema_version"] = "legacy"
    if mutation == "outer_false": value["accepted"] = False
    if mutation == "core_false": value["unified_verdict"]["accepted"] = False
    if mutation == "strict_false": value["strict_acceptance"]["passed"] = False
    if mutation == "needs_revalidation": value["unified_verdict"]["status"] = mutation
    if mutation in {"tool_error", "unknown", "timeout"}: value["unified_verdict"]["proof_status"] = mutation
    if mutation == "missing_target": value["unified_verdict"].pop("security_goal_proved")
    if mutation == "false_target": value["unified_verdict"]["security_goal_proved"] = False
    if mutation == "truthy_target": value["unified_verdict"]["security_goal_proved"] = 1
    if mutation == "truthy_accepted": value["accepted"] = "true"
    if mutation == "malformed_authority": value["unified_verdict"] = []
    if mutation == "nested_only": value = {"result": value}
    if mutation == "outer_tool_error": value["status"] = "tool_error"
    if mutation == "outer_timeout": value["status"] = "timeout"
    before = deepcopy(value)
    assert summarize("unit", value)["strict_three_endpoint"] is False
    assert value == before


@pytest.mark.parametrize("summarize", SUMMARIZERS)
def test_current_projection_is_counted_and_documents_trust_boundary(summarize):
    value = current_projection()
    result = summarize("unit", value)
    assert result["strict_three_endpoint"] is True
    assert result["strict_acceptance_source"] == "service_unified_verdict"
    assert "not an independent" in result["strict_acceptance_trust_boundary"]


@pytest.mark.parametrize("summarize", SUMMARIZERS)
def test_proof_diagnostics_remain_visible_without_becoming_strict(summarize):
    value = {"semantic_fidelity_passed": True, "executability_proved": True, "security_goal_proved": True}
    result = summarize("unit", value)
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert result["strict_three_endpoint"] is False


def test_all_three_callers_share_one_counter():
    helper = getattr(cegis, "strict_projection_summary", None)
    assert callable(helper)
    assert llm.strict_projection_summary is helper
    assert fixed.strict_projection_summary is helper
