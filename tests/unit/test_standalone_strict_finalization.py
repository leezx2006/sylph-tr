"""CLI/experiment terminal results cannot independently claim strict success."""
from copy import deepcopy

import pytest

from sylph_tr.benchmark.canonical_pipeline import _sealed_result
from sylph_tr.benchmark.semantic_action_pipeline import _terminal
from sylph_tr.benchmark.semantic_v3_workflow import _terminal as v3_terminal


@pytest.mark.parametrize("terminal", [
    _sealed_result,
    _terminal,
    lambda data: v3_terminal(run_id="unit", status="verified", body=data),
])
def test_terminal_success_without_host_context_is_diagnostic_not_strict(terminal):
    claimed = {"schema_version": "sylph-tr.semantic-action-pipeline-result/1.0", "run_id": "unit",
               "status": "verified", "accepted": True, "semantic_fidelity_passed": True,
               "executability_proved": True, "security_goal_proved": True,
               "proofs": [], "proof_obligations": []}
    result = terminal(deepcopy(claimed))
    assert result["accepted"] is False
    assert result["unified_verdict"]["status"] == "needs_revalidation"
    assert result["strict_acceptance"]["passed"] is False
    assert result["proof_diagnostics"]["executability_proved"] is True
    assert result["proof_diagnostics"]["security_goal_proved"] is True


def test_explicit_host_context_routes_to_shared_core_without_accepting_candidate_verdict(tmp_path):
    from unit.test_canonical_strict_authority import strict_unit_fixture
    import sylph_tr.benchmark.strict_verdict as module
    assert hasattr(module, "finalize_result_acceptance"), "shared finalizer is absent"
    store, result, context = strict_unit_fixture(tmp_path)
    host = module.HostAcceptanceContext(contract_store=store, workflow_id="job", queue=context["queue"],
        model_root=context["model_root"], trusted_fidelity_evaluators=context["trusted_fidelity_evaluators"])
    accepted = module.finalize_result_acceptance(result, host_context=host)
    assert accepted["accepted"] is True
    forged = module.finalize_result_acceptance(result, host_context={"accepted": True})
    assert forged["accepted"] is False


def test_current_legacy_certificate_cannot_bypass_host_acceptance_context():
    from sylph_tr.benchmark.workflow_projection import workflow_acceptance
    from integration.test_workflow_projection import CurrentWorkflowEvidenceTests
    packet, result, contract, trust, _ = CurrentWorkflowEvidenceTests().fixture()
    assert workflow_acceptance(result, packet, frozen_security_contract=contract,
                               trusted_fidelity_evaluators=trust) is False
