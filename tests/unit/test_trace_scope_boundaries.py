"""Independent review regressions for failure evidence and algebra scope.

Only compiler, parser and synthetic transport execute. These tests do not
claim a real Lean proof, an official Tamarin semantics, or a security result.
"""
from copy import deepcopy

import pytest

from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.evaluation.public_trace_pilot import persistent_target_fault
from sylph_tr.verification.canonical_kernel_bridge import (
    check_canonical_kernel, lower_candidate, verify_report_binding,
)
from sylph_tr.verification.canonical_trace_refinement import _rule_projection


class ForbiddenKernel:
    def evaluate_bool_checked(self, *args, **kwargs):
        pytest.fail("source/target rejection must precede kernel execution")


class UnfinishedRawKernel:
    def __init__(self, response):
        self.response = response

    def evaluate_bool_checked(self, *args, **kwargs):
        return deepcopy(self.response)


def _actual_source_rejection():
    environment, plan, original = fixture()
    mutated = persistent_target_fault(original, environment["protocol_id"])
    report = check_canonical_kernel(mutated, environment, plan, kernel=ForbiddenKernel())
    assert report["status"] == "rejected"
    assert report["diagnostics"][0]["code"] == "source.event_compilation"
    assert "event_compilation.state_routes" in report["diagnostics"][0]["message"]
    assert report["passed"] is False
    assert all(name not in report for name in ("witness", "trace_refinement", "local_refinement", "kernel_execution"))
    return environment, plan, mutated, report


def test_actual_source_rejection_is_independently_reproducible_without_kernel_authority():
    environment, plan, mutated, report = _actual_source_rejection()
    assert verify_report_binding(report, mutated, environment, plan)


@pytest.mark.parametrize("field,value", [("code", "source.unrelated"), ("message", "invented source failure")])
def test_independent_source_rejection_cannot_substitute_another_diagnostic(field, value):
    environment, plan, mutated, report = _actual_source_rejection()
    report["diagnostics"][0][field] = value
    with pytest.raises(ValueError, match="canonical kernel report binding rejected"):
        verify_report_binding(report, mutated, environment, plan)


def test_rehashed_negative_report_cannot_be_transplanted_to_a_supported_candidate():
    from sylph_tr.verification.canonical_kernel_bridge import _binding
    _, _, _, report = _actual_source_rejection()
    environment, plan, supported = fixture()
    report["binding"] = _binding(supported, environment, plan)
    with pytest.raises(ValueError, match="canonical kernel report binding rejected"):
        verify_report_binding(report, supported, environment, plan)


@pytest.mark.parametrize("response", [
    {"status": "unknown", "value": True},
    {"status": "timeout", "value": False},
    {"status": "checked", "value": "true"},
    {"status": "unknown", "value": True, "kernel_authority": "lean_kernel",
     "checker_identity": {}, "all_traces_correspond": True, "full_refinement_proved": True},
])
def test_unfinished_raw_kernel_reply_cannot_become_completed_refinement(response):
    environment, plan, projection = fixture()
    report = check_canonical_kernel(projection, environment, plan, kernel=UnfinishedRawKernel(response))
    assert report["status"] == "dependency_unavailable"
    assert not report["passed"]
    assert not report["trace_refinement"]["checked"]
    assert not report["trace_refinement"]["all_traces_correspond"]
    assert not report["trace_refinement"]["kernel_checked"]
    assert report["proof_authority"] == "none"
    assert report["full_refinement_proved"] is report["protocol_security_proved"] is False
    assert report.get("kernel_authority") != "lean_kernel"
    assert report["trace_refinement"]["discharged_blockers"] == []
    assert "value" not in report.get("kernel_execution", {})
    assert verify_report_binding(report, projection, environment, plan)


def test_only_top_level_verify_true_is_classified_as_a_verification_guard():
    environment, plan, projection = fixture()
    material = lower_candidate(environment, plan, projection=projection)
    witness = material["witness"]
    original = next(row for row in witness["surface"]["facts"]
        if row["signature"]["name"] == "Eq" and row["arguments"][0]["kind"] == "app3")
    root = _rule_projection(original["rule"], [original], witness["public_atoms"])
    assert root["guards"][0]["kind"] == "verify"
    nested = deepcopy(original)
    verify_term, true_term = nested["arguments"]
    nested["arguments"] = [
        {"kind": "pair", "left": verify_term, "right": true_term},
        {"kind": "pair", "left": true_term, "right": true_term},
    ]
    projected = _rule_projection(original["rule"], [nested], witness["public_atoms"])
    guard = projected["guards"][0]
    assert guard["kind"] == "equal"
    assert guard["left"] != guard["right"]
    assert guard["left"]["left"]["kind"] == "app3"
    # This is the declared constructor-core boundary: general equational
    # normalization has not silently been added or claimed by the projection.
    assert witness["trace_refinement"]["preconditions"]["official_Tamarin_connection"] == "unproved"
    assert "official_Tamarin_equational_and_builtin_semantics" in witness["trace_refinement"]["remaining"]
    assert witness["trace_refinement"]["discharged_blockers"] == []
