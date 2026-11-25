"""Actual experiment -> production pipeline with explicitly fake prover transport.

No real Tamarin/model result is claimed; strict acceptance remains false.
"""
from pathlib import Path
from types import SimpleNamespace

import pytest

from integration.test_semantic_action_pipeline import adapter
from sylph_tr.evaluation.experiment_contract import build_plan
from sylph_tr.evaluation.experiment_runner import execute_proof
from sylph_tr.execution.budget import ExecutionBudget, ExecutionBudgetExceeded, execution_budget_scope

ROOT = Path(__file__).resolve().parents[2]


def fixture_transport(monkeypatch, tmp_path):
    monkeypatch.setattr('sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint',
        lambda _: {'verified_identity':True, 'runtime':{'tamarin_version':'1.12.0', 'maude_version':'3.2.1'}})
    return str(adapter(tmp_path))


def test_existing_pipeline_counts_rule_static_and_property_calls_without_acceptance(tmp_path, monkeypatch):
    tamarin = fixture_transport(monkeypatch, tmp_path)
    plan = build_plan(ROOT)
    trial = next(t for t in plan['trials'] if t['trial_id'] == 'proof-signed-challenge')
    budget = ExecutionBudget('integration-double', **trial['limits'])
    with execution_budget_scope(budget):
        result = execute_proof(trial, plan, tmp_path/'result', root=tmp_path,
            store=SimpleNamespace(identity='fixture'), tamarin=tamarin, cancelled=lambda:False)
    canonical = result['canonical_result']
    expected_calls = canonical['rule_seal_report']['expected_rule_count']+1+len(canonical['proof_obligations'])
    assert result['expectation_met'] and canonical['analysis_complete']
    assert budget.tamarin_calls == expected_calls == 7
    assert canonical['canonical_kernel_check']['kernel_authority'] == 'test_double'
    assert canonical['accepted'] is False and canonical['semantic_fidelity_passed'] is False
    assert 'typed_signature_key_identity.concrete_refinement_unproved' in canonical['certification_blockers']
    assert budget.model_calls == 0


def test_outer_budget_stops_actual_pipeline_before_third_dispatch(tmp_path, monkeypatch):
    tamarin = fixture_transport(monkeypatch, tmp_path)
    plan = build_plan(ROOT)
    trial = next(t for t in plan['trials'] if t['trial_id'] == 'proof-signed-challenge')
    budget = ExecutionBudget('small-global-budget', max_wall_seconds=30, max_model_calls=0, max_tamarin_calls=2)
    with pytest.raises(ExecutionBudgetExceeded):
        with execution_budget_scope(budget):
            execute_proof(trial, plan, tmp_path/'result', root=tmp_path,
                store=SimpleNamespace(identity='fixture'), tamarin=tamarin, cancelled=lambda:False)
    assert budget.tamarin_calls == 2 and budget.model_calls == 0
