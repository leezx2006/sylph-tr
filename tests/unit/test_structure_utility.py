"""Meaningful controls for paired utility metrics and an independent attack."""
from copy import deepcopy
from pathlib import Path
import pytest

from sylph_tr.evaluation.structure_utility import (cases_for_run,schedules,replay_oracle,
    repair_variant,summarize,ARMS)
from sylph_tr.evaluation.compiler_v4_cases import target_variant,CONTROLS,FAULTS
from sylph_tr.evaluation.compiler_v4_experiment import Experiment
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.canonical_source_obligations import check_source_obligations


ROOT=Path(__file__).resolve().parents[2]


@pytest.fixture(scope='module')
def base():
    c=cases_for_run(ROOT)[0]
    p=compile_semantic_action_plan(c['plan'],c['environment'])
    return c,p,schedules(c,p['compiled_protocol']['model_spthy'])


def test_forged_signature_distinguishes_missing_guard_from_valid_execution(base):
    c,p,choices=base
    good=replay_oracle(c,p['compiled_protocol']['model_spthy'],choices)
    assert good['status']=='no_divergence_observed'
    q,_=target_variant(p,c['environment'],'verification_removed')
    observed=replay_oracle(c,q['compiled_protocol']['model_spthy'],{'forged-signature':choices['forged-signature']})
    assert observed['status']=='divergence' and observed['scenario']=='forged-signature'
    assert set(observed['replay']['errors'])=={'source'}


@pytest.mark.parametrize('variant',(*CONTROLS,*FAULTS))
def test_conditions_use_same_target_and_distinguish_syntax_from_source(base,variant):
    c,p,_=base
    q,meta=target_variant(p,c['environment'],variant)
    assert meta['metadata_rebound'] is (variant!='missing_end')
    if variant in CONTROLS:check_source_obligations(q,c['environment'],c['plan'])
    else:
        with pytest.raises(ValueError):check_source_obligations(q,c['environment'],c['plan'])


@pytest.mark.parametrize('cid',range(4))
@pytest.mark.parametrize('variant',('clean','missing_component','swapped_components','missing_verification'))
def test_repair_restores_original_behavior_without_weakening_input(cid,variant):
    c=cases_for_run(ROOT)[cid];original=deepcopy(c['environment'])
    p=compile_semantic_action_plan(c['plan'],c['environment'])
    choices=schedules(c,p['compiled_protocol']['model_spthy'])
    faulty=repair_variant(c['plan'],variant)
    if variant=='missing_verification':
        with pytest.raises(ValueError):Experiment.compile_with_correction(faulty,c['environment'],True)
    else:
        changed,projection,fixes=Experiment.compile_with_correction(faulty,c['environment'],True)
        assert replay_oracle(c,projection['compiled_protocol']['model_spthy'],choices)['status']=='no_divergence_observed'
        assert bool(fixes) is (variant!='clean')
    assert c['environment']==original


def test_missing_generation_does_not_turn_into_a_quality_failure():
    manifest={'case_ids':['case'],'model_trials':[{'representation':'direct_spthy'},{'representation':'action_plan'}]}
    result={'rows':[{'group':'generation','representation':'direct_spthy','status':'generation_unavailable'}]}
    summary=summarize(manifest,result)
    assert all(a['registered']==1 and a['kernel_passed']==0 and a['evaluated']==0 for a in summary['model_arms'])
    assert all(a['observed']==0 and a['registered']==18 for a in summary['guard_arms'])


def test_registration_does_not_inherit_authorization_usage_or_proxy_credentials(tmp_path):
    import json
    from sylph_tr.evaluation.structure_utility import register
    manifest, _ = register(ROOT, tmp_path/'registration',
        'https://fictional_user:fictional_password@proxy.invalid:8443/path?token=fictional_query#secret')
    encoded = json.dumps(manifest)
    assert 'fictional_user' not in encoded and 'fictional_password' not in encoded
    assert 'fictional_query' not in encoded and '#secret' not in encoded
    assert manifest['authorization'] is None
    assert manifest['connection']['connectivity_receipt'] is None
    assert manifest['connection']['probe_observed_tokens'] == 0
    assert manifest['connection']['proxy_origin'] == 'https://proxy.invalid:8443'


def test_unapproved_registration_cannot_execute_model_calls(tmp_path):
    from sylph_tr.evaluation.structure_utility import register, UtilityExperiment
    manifest, cases = register(ROOT, tmp_path/'registration', None)
    experiment = UtilityExperiment(ROOT, tmp_path/'registration', manifest, cases)
    with pytest.raises(ValueError, match='explicit invocation authorization'):
        experiment.execute()


def test_oracle_does_not_promote_invalid_or_empty_schedules(base):
    c, p, _ = base
    model = p['compiled_protocol']['model_spthy']
    for schedule in ([], [{'kind': 'action', 'step_id': 'DoesNotExist'}]):
        observed = replay_oracle(c, model, {'invalid-control': schedule})
        assert observed['status'] == 'invalid_schedule'
        assert observed['errors']


def test_oracle_requires_a_completed_nonempty_protocol_execution(base):
    c, p, choices = base
    observed = replay_oracle(c, p['compiled_protocol']['model_spthy'],
                             {'rejection-only': choices['forged-signature']})
    assert observed['status'] == 'inconclusive_no_completed_execution'
    assert observed['completed_protocol_schedules'] == 0
