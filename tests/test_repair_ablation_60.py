from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "evaluation" / "run_repair_ablation_60.py"
SPEC = importlib.util.spec_from_file_location("run_repair_ablation_60", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def _task() -> dict:
    return {
        "schema_version": "sylph-tr.security-benchmark-public-task/1.0",
        "task_id": "repair-demo",
        "subset": "repair",
        "family": "demo",
        "title": "Demo",
        "requirements": ["A commit is reachable."],
        "roles": ["a", "b"],
        "message_flow": ["A -> B: m"],
        "cryptographic_operations": ["hashing"],
        "compromise_conditions": ["none"],
        "visible_event_interface": [{"name": "Commit", "arity": 1}],
        "deliverable": "model",
        "defective_model_path": "not/prompted.spthy",
    }


def _feedback() -> dict:
    return {
        "failed_security_categories": ["authentication"],
        "attack_summaries": [{"verdict": "falsified", "steps": 3, "rule_sequence": ["Send"]}],
        "conservative_rule_range": ["Send", "Accept"],
        "privacy_boundary": "private fields omitted",
    }


def test_matrix_factorization_is_exactly_sixty() -> None:
    rows = [
        (task, repetition, condition)
        for task in range(6)
        for repetition in (1, 2)
        for condition in MODULE.CONDITIONS
    ]
    assert len(rows) == 60
    assert len(set(rows)) == 60


def test_public_only_prompt_has_no_feedback_or_private_path() -> None:
    messages = MODULE.prompt_messages(
        _task(), "theory Demo\nbegin\nend\n", "c0_public_only", 1, _feedback()
    )
    rendered = messages[1]["content"]
    assert "not/prompted.spthy" not in rendered
    assert "rule_sequence" not in rendered
    assert "hidden_lemma" not in rendered


def test_conditions_are_nested_without_private_oracle_content() -> None:
    previous = 0
    for condition in MODULE.CONDITIONS:
        messages = MODULE.prompt_messages(
            _task(), "theory Demo\nbegin\nend\n", condition, 2, _feedback()
        )
        rendered = messages[1]["content"]
        assert len(rendered) >= previous
        assert "property-ast" not in rendered
        assert "reference-fix" not in rendered
        previous = len(rendered)


def test_exact_mcnemar_counts_discordant_pairs() -> None:
    result = MODULE.mcnemar_exact([False, False, True, True], [True, False, True, False])
    assert result["left_only_success"] == 1
    assert result["right_only_success"] == 1
    assert result["discordant_pairs"] == 2
    assert result["two_sided_exact_p"] == 1.0


def test_endpoint_requires_both_nonempty_categories() -> None:
    proofs = [
        {"category": "executability", "status": "verified"},
        {"category": "authentication", "status": "verified"},
    ]
    assert MODULE.endpoint_from_proofs(proofs) == {
        "executability_proved": True,
        "security_goal_proved": True,
    }
    assert MODULE.endpoint_from_proofs(proofs[:1])["security_goal_proved"] is False
