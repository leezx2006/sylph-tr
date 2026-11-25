"""Optional authentication certificates must not break older scoped bundles.

These tests inspect proposed theorem premises; they do not claim real protocol
attacks or Tamarin verification. The separate real_lean tests compile both paths.
"""
from copy import deepcopy

import pytest

from unit.test_actual_authentication import current
from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.verification.authentication_proposals import prepare_profiles, required_declarations
from sylph_tr.verification.source_stateful_v6 import export, prepare, render
from sylph_tr.verification.source_proof_bundle import check_bundle


def test_signature_only_legacy_candidate_retains_old_proofs_without_authentication_claim():
    environment, plan, projection = fixture()
    value = prepare(environment, plan, projection)
    profile, = value['authentication_profiles']
    assert profile['eligible'] is False
    assert profile['status'] == 'unsupported'
    assert profile['reason'] == 'authentication_commit_binding_profile_not_supported'
    assert required_declarations([profile]) == []
    source = render(value)
    assert 'theorem actualVerificationOrigin0' in source
    assert 'theorem actualOperationalExecutability' in source
    assert 'theorem actualAuthentication0' not in source
    assert value['discharged_blockers'] == []


def test_explicit_authentication_request_rejects_legacy_scope_before_tool_discovery(tmp_path, monkeypatch):
    environment, plan, projection = fixture()
    bundle = tmp_path / 'bundle'
    export(bundle, environment, plan, projection)

    class ForbiddenTool:
        def __init__(self):
            pytest.fail('unsupported authentication must reject before Lean discovery')

    monkeypatch.setattr('sylph_tr.verification.lean_development.LeanDevelopmentTool', ForbiddenTool)
    report = check_bundle(bundle, environment, plan, projection, output=tmp_path / 'check',
                          require_authentication=True)
    assert report['code'] == 'v6.authentication_scope'
    assert not report['kernel_checked'] and not report['custom_core_authentication_proved']
    assert report['required_authentication_declarations'] == []
    assert report['accepted'] is False


@pytest.mark.parametrize('mutation', [
    'missing_comparison', 'missing_running', 'running_challenge_mismatch',
    'untracked_signature_output', 'missing_signature_input', 'wrong_public_key_owner',
    'duplicate_linear_resource', 'extra_linear_state', 'wrong_fresh_producer',
    'commit_challenge_mismatch', 'retransmit_unavailable_binder',
])
def test_all_actual_rules_must_fit_origin_and_linear_consumption_profiles(mutation):
    environment, plan, projection = current()
    value = prepare(environment, plan, projection)
    original = value['authentication_profiles'][0]
    assert original['eligible']
    rules = value['actual_target']['target_rules']
    response = next(rule for rule in rules if any(event['signature'] == original['running'] for event in rule['events']))
    accept = next(rule for rule in rules if any(event['signature'] == original['commit'] for event in rule['events']))
    producer = next(rule for rule in rules if rule['linear_conclusions'])
    if mutation == 'missing_comparison':
        accept['equalities'] = [pair for pair in accept['equalities'] if pair[0]['kind'] == 'app3']
    elif mutation == 'missing_running':
        response['events'] = [event for event in response['events'] if event['signature'] != original['running']]
    elif mutation == 'running_challenge_mismatch':
        next(event for event in response['events'] if event['signature'] == original['running'])['arguments'][2] = {'kind': 'atom', 'slot': 999}
    elif mutation == 'untracked_signature_output':
        extra = deepcopy(response)
        extra['rule_id'] = 999
        extra['events'] = []
        rules.append(extra)
    elif mutation == 'missing_signature_input':
        accept['inputs'] = []
    elif mutation == 'wrong_public_key_owner':
        accept['persistent_premises'][0]['arguments'][0] = {'kind': 'atom', 'slot': 999}
    elif mutation == 'duplicate_linear_resource':
        accept['linear_premises'] *= 2
    elif mutation == 'extra_linear_state':
        extra = deepcopy(response)
        extra['rule_id'] = 999
        extra['linear_conclusions'] = [deepcopy(accept['linear_premises'][0])]
        rules.append(extra)
    elif mutation == 'wrong_fresh_producer':
        producer['fresh_binders'] = []
    elif mutation == 'commit_challenge_mismatch':
        next(event for event in accept['events'] if event['signature'] == original['commit'])['arguments'][2] = {'kind': 'var', 'binder': 999, 'sort': 'message'}
    else:
        response['outputs'].append({'kind': 'var', 'binder': 999, 'sort': 'message'})
    profile, = prepare_profiles(value, environment['security_goals'])
    assert not profile['eligible'], mutation
    assert profile['status'] == 'unsupported' and profile['reason']
    assert required_declarations([profile]) == []


def test_full_public_sample_and_repeated_registration_remain_in_scope():
    environment, plan, projection = current()
    value = prepare(environment, plan, projection)
    profile, = value['authentication_profiles']
    assert profile['eligible']
    rules = value['actual_target']['target_rules']
    setup = next(rule for rule in rules if rule['persistent_conclusions'])
    rules.append(deepcopy(setup))
    repeated, = prepare_profiles(value, environment['security_goals'])
    assert repeated['eligible']
    assert len(required_declarations([repeated])) == 4

