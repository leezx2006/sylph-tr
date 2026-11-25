"""Public preparation is actual compilation, never an experiment authority."""
from copy import deepcopy
import json
from pathlib import Path
import pytest

from sylph_tr.evaluation import competition_readiness as readiness

ROOT = Path(__file__).resolve().parents[2]


def test_current_public_cases_reach_distinct_expected_layers():
    report = readiness.prepare(ROOT)
    cases = {row['case_id']: row for row in report['cases']}
    assert report['all_offline_expectations_met']
    assert report['independent_protocol_families'] == 1
    assert cases['signed-challenge']['source_target']['status'] == 'passed'
    assert cases['unsigned-challenge']['source_target']['status'] == 'passed'
    assert cases['unsigned-challenge']['security']['status'] == 'not_executed'
    assert cases['target-state-drift']['source_target']['status'] == 'rejected'
    assert cases['missing-comparison']['compilation']['status'] == 'rejected'
    assert cases['conditional-compromise']['requirement']['status'] == 'needs_clarification'
    assert cases['signature-forging']['requirement']['status'] == 'unsupported'
    assert all(not row['accepted'] and not row['user_confirmed'] for row in cases.values())
    assert report['actual_model_calls'] == report['actual_tamarin_calls'] == 0
    assert all(row['requirement_version'].endswith('/3.0') for row in cases.values())


def test_real_correction_ablation_rechecks_frozen_contract_without_proof_reuse():
    report = readiness.prepare(ROOT)
    pair = report['correction_control']
    assert pair['without_correction']['source_target_status'] == 'not_reached'
    assert pair['with_correction']['source_target_status'] == 'passed'
    assert pair['repair_contract_check']['checked']
    assert pair['repair_contract_check']['requires_complete_reverification']
    assert pair['repair_contract_check']['proof_authority'] == 'none'
    assert pair['frozen_environment_sha256_before'] == pair['frozen_environment_sha256_after']
    assert not pair['accepted'] and pair['independent_protocol_families'] == 1


def test_bundle_tamper_stale_source_and_output_preservation(tmp_path):
    output = tmp_path/'bundle'
    report = readiness.prepare(ROOT)
    readiness.write_bundle(report, output)
    assert readiness.verify_bundle(output, ROOT)['status'] == 'integrity_checked_not_proof'
    with pytest.raises(FileExistsError): readiness.write_bundle(report, output)
    path = output/'cases/signed-challenge/model.spthy'
    path.write_text(path.read_text()+'\n// changed\n', encoding='utf-8')
    with pytest.raises(ValueError, match='digest'): readiness.verify_bundle(output, ROOT)


def test_rehashed_observation_has_no_proof_authority_and_stale_snapshot_is_rejected(tmp_path,monkeypatch):
    from sylph_tr.hashing import text_sha256
    output=tmp_path/'bundle'
    report=readiness.prepare(ROOT)
    readiness.write_bundle(report,output)
    observation=json.loads((output/'public-observation.json').read_text(encoding='utf-8'))
    assert text_sha256(observation['payload'])==observation['payload_sha256']
    payload=json.loads(observation['payload'])
    assert not payload['accepted'] and payload['proof_authority']=='none'
    assert 'source_text' not in observation['payload'] and 'messages' not in observation['payload']
    identity=readiness.source_identity(ROOT)
    monkeypatch.setattr(readiness,'source_identity',lambda _: {**identity,'sha256':'0'*64})
    with pytest.raises(ValueError,match='stale_source'):readiness.verify_bundle(output,ROOT)


def test_trial_prompts_are_matched_and_limits_are_planning_only():
    report=readiness.prepare(ROOT)
    plan=report['experiment_plan']
    assert not plan['authorized'] and plan['strict_acceptance_unchanged']
    assert len(plan['trial_ids'])==12 and len(set(plan['trial_ids']))==12
    for case in {'signed-challenge','unsigned-challenge'}:
        rows=[r for r in plan['trials'] if r['case_id']==case]
        assert len({r['prompt_sha256'] for r in rows})==1
        assert all(r['status']=='not_executed' and not r['accepted'] for r in rows)
        assert all('model_spthy' not in json.loads(r['model_messages'][1]['content']) for r in rows)


def test_preparation_cannot_dispatch_network_models_or_tools(monkeypatch):
    import subprocess
    import urllib.request
    from sylph_tr.verification import canonical_kernel_bridge
    def forbidden(*args,**kwargs): raise AssertionError('offline preparation dispatched an external tool')
    monkeypatch.setattr(subprocess,'Popen',forbidden)
    monkeypatch.setattr(urllib.request,'urlopen',forbidden)
    monkeypatch.setattr(canonical_kernel_bridge,'discover_canonical_kernel',forbidden)
    assert readiness.prepare(ROOT)['all_offline_expectations_met']


@pytest.mark.real_lean
def test_current_public_instances_use_real_lean_without_claiming_protocol_security(tmp_path,monkeypatch):
    from sylph_tr.evaluation.competition_lean import check_public_instances
    report=readiness.prepare(ROOT)
    # A CLI relative output must become an absolute source before WSL changes cwd.
    monkeypatch.chdir(tmp_path)
    checked=check_public_instances(report,Path('lean'))
    assert checked['all_checks_passed'],checked
    assert checked['real_model_calls']==checked['real_tamarin_calls']==0
    assert all(row['kernel_authority']=='lean_kernel' and not row['protocol_security_proved']
        and not row['accepted'] and row['observations'] for row in checked['cases'])


def test_an_unrelated_error_does_not_satisfy_negative_expectations(monkeypatch):
    _,inputs=readiness.case_inputs(ROOT)
    declaration,request=next((d,r) for d,r in inputs if d['case_id']=='target-state-drift')
    def error(*a,**k): raise ValueError('unrelated development failure')
    monkeypatch.setattr(readiness,'lower_candidate',error)
    observed=readiness._observe(declaration,request)
    assert not observed['offline_expectation_met']


def test_records_keep_missing_failed_and_correlated_trials_in_denominator():
    from sylph_tr.evaluation.competition_records import summarize
    plan = {'trial_ids': ['a','b','c','d'], 'protocol_families': ['SignedChallenge']}
    rows = [dict(trial_id='a', status='timeout', analysis_correct=False),
            dict(trial_id='b', status='falsified', analysis_correct=True),
            dict(trial_id='c', status='unsupported', analysis_correct=False)]
    report = summarize(plan, rows)
    assert report['scheduled_trials'] == 4 and report['missing_trials'] == ['d']
    assert report['status_counts'] == {'timeout':1,'falsified':1,'unsupported':1,'not_executed':1}
    assert report['analysis_correct_count'] == 1 and report['safe_protocol_success_count'] == 0
    assert report['independent_protocol_families'] == 1
    with pytest.raises(ValueError, match='duplicate'): summarize(plan, rows+[rows[0]])


@pytest.mark.parametrize('row', [dict(trial_id='a',status='unknown',analysis_correct=True),
    dict(trial_id='a',status='verified',analysis_correct=True,accepted=True),
    dict(trial_id='a',status='falsified',analysis_correct='yes'),
    dict(trial_id='outside',status='cancelled',analysis_correct=False)])
def test_records_cannot_promote_unknown_or_self_reported_authority(row):
    from sylph_tr.evaluation.competition_records import summarize
    with pytest.raises(ValueError): summarize({'trial_ids':['a'],'protocol_families':['SignedChallenge']},[row])
