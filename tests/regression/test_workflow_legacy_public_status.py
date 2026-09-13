"""Execution completion must not resurrect a persisted legacy certification."""

from copy import deepcopy

from sylph_tr.benchmark.server import TypedDslWorkflowPayload


def legacy_job(state="succeeded"):
    return TypedDslWorkflowPayload(
        workflow_id="f" * 24, state=state, created_at="2026-09-05T00:00:00Z",
        updated_at="2026-09-05T00:00:00Z",
        input_packet={"natural_language": "Alice sends a nonce.", "security_goals": ["secrecy"]},
        max_rounds=1, timeout_seconds=180, model="gpt-5.6-sol",
        reasoning_mode="low", extra_instruction="",
        result={"accepted": True, "model_spthy": "theory Legacy\nbegin\nend\n",
                "attempt": {"accepted": True, "certification": {"accepted": True}},
                "verification": {"return_code": 1, "status": "tool_error"}},
    )


def assert_strictly_unverified(payload):
    verdict = payload["unified_verdict"]
    assert verdict["schema_version"] == "sylph-tr.strict-verdict/1.0"
    assert verdict["status"] == "needs_revalidation"
    assert verdict["proof_status"] == "unverified"
    assert payload["pipeline"]["unified_verdict"] == verdict
    assert payload["accepted"] is verdict["accepted"] is False
    assert payload["pipeline"]["accepted"] is False
    assert payload["strict_acceptance"] == {
        "schema_version": "sylph-tr.strict-verdict/1.0",
        "passed": False,
        "status": "needs_revalidation",
    }
    for endpoint in (
        "semantic_fidelity_passed", "executability_proved", "security_goal_proved"
    ):
        assert payload[endpoint] is verdict[endpoint] is False
    assert payload["certificate_semantics"]["proved"] == []


def test_persisted_legacy_completion_is_publicly_unverified_not_certified():
    job = legacy_job()
    original_result = deepcopy(job.result)
    original_input = deepcopy(job.input_packet)
    payload = job.public_dict()
    assert_strictly_unverified(payload)
    # Execution state is historical process information, not a security verdict.
    assert payload["state"] == payload["execution_state"] == "succeeded"
    assert payload["pipeline"]["state"] == "rejected"
    assert payload["acceptance_status"] == payload["pipeline"]["acceptance_status"] == "legacy_unverified"
    assert payload["needs_revalidation"] is True
    assert payload["model_spthy"] == original_result["model_spthy"]
    assert job.state == "succeeded"  # Read-only projection, not persisted migration.
    assert job.result == original_result
    assert job.input_packet == original_input


def test_missing_evidence_does_not_change_running_or_cancelled_execution_state():
    for state in ("running", "queued", "cancelled", "failed"):
        job = legacy_job(state)
        original_result = deepcopy(job.result)
        original_input = deepcopy(job.input_packet)
        payload = job.public_dict()
        assert payload["state"] == payload["execution_state"] == state
        assert_strictly_unverified(payload)
        assert payload["acceptance_status"] == payload["pipeline"]["acceptance_status"] == "legacy_unverified"
        assert job.state == state
        assert job.result == original_result
        assert job.input_packet == original_input


def test_untrusted_current_version_record_stays_readable_but_needs_revalidation():
    job = legacy_job()
    job.result["acceptance_evidence_schema_version"] = "sylph-tr.workflow-acceptance-evidence/1.0"
    original_result = deepcopy(job.result)
    original_input = deepcopy(job.input_packet)
    payload = job.public_dict()
    assert payload["state"] == payload["execution_state"] == "succeeded"
    assert_strictly_unverified(payload)
    assert payload["pipeline"]["state"] == "rejected"
    assert payload["acceptance_status"] == payload["pipeline"]["acceptance_status"] == "needs_revalidation"
    assert payload["needs_revalidation"] is True
    assert payload["model_spthy"] == original_result["model_spthy"]
    assert job.state == "succeeded"
    assert job.result == original_result
    assert job.input_packet == original_input
