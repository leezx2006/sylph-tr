from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "evaluation" / "run_autosm18_full_chain_comparison.py"
SPEC = importlib.util.spec_from_file_location("autosm18_full", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
UPSTREAM = ROOT / "benchmark" / "reproduction" / "evaluation" / "autosm_prompt_pilot" / "upstream" / "benchmark"


@pytest.mark.parametrize("rewriting_status, matches", [("verified", 2), ("falsified", 1)])
def test_published_baseline_compares_each_verdict_with_synthetic_summary(rewriting_status, matches):
    """Current arithmetic coverage without impersonating the unavailable release."""
    _, reference = next(iter(MODULE.BASE.CASES.values()))
    process = reference.replace("-R.spthy", "-P.spthy")
    summary = MODULE.published_summary(
        f"summary of summaries:\nanalyzed: {process}\n"
        "  UnitFirst (all-traces): verified (1 steps)\n"
        "  UnitSecond (exists-trace): verified (1 steps)\n"
        f"summary of summaries:\nanalyzed: {reference}\n"
        f"  UnitFirst (all-traces): {rewriting_status} (1 steps)\n"
        "  UnitSecond (exists-trace): verified (1 steps)\n"
    )
    baseline = MODULE.autosm_published_baseline(summary)
    assert baseline["task_count"] == 18
    assert baseline["security_scorable_count"] == 1
    assert baseline["exact_task_matches"] == int(matches == 2)
    assert baseline["matched_lemmas"] == matches
    assert baseline["shared_lemmas"] == 2
    assert "not a fresh rerun" in baseline["interpretation_boundary"]


def test_repair_schema_is_bound_to_exact_parent_hash() -> None:
    parent = "a" * 64
    schema = MODULE._repair_schema(parent)
    assert schema["properties"]["base_candidate_sha256"]["const"] == parent
    assert "base_candidate_sha256" in schema["required"]
    assert schema["additionalProperties"] is False


def test_preservation_fails_when_repair_breaks_static_check() -> None:
    before = {
        "static_check": {"passed": True},
        "fidelity": {"checks": {"required_action_interface_covered": True}},
        "expected_verdicts": {},
        "proof_results": [],
    }
    after = {
        "static_check": {"passed": False},
        "fidelity": {"checks": {"required_action_interface_covered": True}},
        "expected_verdicts": {},
        "proof_results": [],
    }
    audit = MODULE.preservation_audit(
        before,
        after,
        "theory A\nbegin\nend\n",
        "theory B\nbegin\nend\n",
        {"conservative_relevance_ranges": []},
    )
    assert audit["passed"] is False
    assert audit["checks"]["after_tamarin_static_check_passed"] is False


def test_stagnation_signature_ignores_candidate_rephrasing() -> None:
    evaluation = {
        "static_check": {"passed": True},
        "fidelity": {"checks": {"required_action_interface_covered": True}},
        "proof_results": [{"lemma": "L", "status": "timeout"}],
    }
    assert MODULE._evaluation_signature(evaluation) == MODULE._evaluation_signature(
        {**evaluation, "candidate_sha256": "f" * 64}
    )
