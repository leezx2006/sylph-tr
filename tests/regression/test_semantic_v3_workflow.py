"""Legacy v3 execution is retired; historical diagnostic results remain readable."""
from __future__ import annotations

from copy import deepcopy

import pytest

from sylph_tr.benchmark.legacy_v3 import LegacyV3RetiredError
from sylph_tr.benchmark.semantic_v3_workflow import (
    SemanticV3WorkflowConfig,
    _terminal,
    run_semantic_v3_workflow,
)


@pytest.mark.parametrize("mode", [
    {"cross_family_rag": True},
    {"blind_benchmark": True},
    {"online_feedback_enabled": True, "max_selection_rounds": 3},
])
def test_retired_v3_options_cannot_reenable_generation_or_repair(tmp_path, mode):
    # These were the old cross-family, blind and online-feedback execution tests.
    # The supported contract is now refusal, not a successful legacy run.
    def provider(_request):
        pytest.fail("retired workflow must not generate a selection")

    with pytest.raises(LegacyV3RetiredError) as refused:
        run_semantic_v3_workflow(
            run_id="historical-unit", pilot_id="public-unit/v3",
            natural_language_requirement="Public test requirement",
            selection_provider=provider,
            config=SemanticV3WorkflowConfig(
                tamarin="must-not-run", artifact_dir=tmp_path / "artifacts",
                proof_store_dir=tmp_path / "proofs", **mode,
            ),
        )
    assert refused.value.code == "legacy_v3_retired"
    assert list(tmp_path.iterdir()) == []


def test_historical_v3_finalizer_preserves_diagnostics_but_never_grants_strict_acceptance():
    # Old tests expected accepted=True without a host authority. That expectation
    # already contradicted the strict finalizer before execution was retired.
    original = {
        "accepted": True,
        "semantic_fidelity_passed": True,
        "executability_proved": True,
        "security_goal_proved": True,
        "selection": {"pilot_id": "public-unit/v3", "semantic_choices": {}},
        "static_check": {"status": "passed", "return_code": 0},
    }
    unchanged = deepcopy(original)
    result = _terminal(run_id="history", status="verified", body=original)
    assert original == unchanged
    assert result["accepted"] is False
    assert result["strict_acceptance"]["passed"] is False
    assert result["unified_verdict"]["status"] == "needs_revalidation"
    assert result["proof_diagnostics"] == {
        "semantic_fidelity_passed": True,
        "executability_proved": True,
        "security_goal_proved": True,
    }
    assert result["selection"] == unchanged["selection"]
    assert result["static_check"] == unchanged["static_check"]
