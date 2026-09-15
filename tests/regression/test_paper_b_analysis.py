from __future__ import annotations

from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools" / "evaluation"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from analyze_paper_b_results import (  # noqa: E402
    failure_category,
    mcnemar_exact,
    percentile,
    primary_success,
)


def test_mcnemar_exact_uses_discordant_pairs() -> None:
    result = mcnemar_exact([True, True, False, False], [False, True, True, False])
    assert result["left_only"] == 1
    assert result["right_only"] == 1
    assert result["discordant"] == 2
    assert result["p_value_two_sided_exact"] == 1.0


def test_percentile_is_linear_and_deterministic() -> None:
    assert percentile([0, 10], 0.25) == 2.5
    assert percentile([3], 0.5) == 3
    assert percentile([], 0.5) is None


def test_failure_taxonomy_separates_provider_and_semantic_failures() -> None:
    assert failure_category({"bounded_strict_completion": False, "error": "HTTP 402"}) == "provider_balance"
    assert failure_category({"bounded_strict_completion": False, "error": "action 2 rejected"}) == "posthoc_replay_rejection"
    assert failure_category({"bounded_strict_completion": True}) == "success"


def test_proof_endpoint_supersedes_structural_completion() -> None:
    row = {
        "primary_endpoint_passed": False,
        "bounded_strict_completion": True,
        "static_good": True,
        "contract_covered": True,
        "tamarin_accepted": True,
        "executability_proved": True,
        "security_goal_proved": False,
        "security_endpoint": {"status": "counterexample"},
    }
    assert primary_success(row) is False
    assert failure_category(row) == "security_counterexample"


def test_codex_cli_failure_is_provider_transport() -> None:
    row = {
        "primary_endpoint_passed": False,
        "static_good": False,
        "error": "RuntimeError: model call failed: Codex CLI exited with 1",
    }
    assert failure_category(row) == "provider_transport"
