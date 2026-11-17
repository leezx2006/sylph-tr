"""Unselected session-creation alternatives do not impose unconditional facts.

All source interpretations and confirmations are synthetic development fixtures.
These cases exercise host consistency, not independent review or source fidelity.
"""
from copy import deepcopy

import pytest

from unit._session_source_fixture import specified
from unit.test_layer1_alignment import field, reseal
from unit.test_source_session_alignment import check, conditional_creation, fact, inputs


def test_protocol_scoped_creation_alternative_is_not_rejected_by_generic_operation():
    bundle, env, plan = inputs()
    for obj in bundle['structure']['objects']:
        if obj['id'] in {'requester', 'responder', 'nonce'}:
            obj['scope'] = specified('protocol')
    creation = fact(bundle, 'create_session_nonce')
    creation['fields']['scope'] = specified('protocol')
    creation['fields']['actor'] = specified('responder')
    conditional_creation(bundle)

    # Requester actually creates the nonce. The source has not selected the
    # alternative that would require responder to create it instead.
    assert plan['steps'][0]['role'] == 'requester'
    assert plan['steps'][0]['operations'][0] == {
        'kind': 'fresh_value', 'value_ref': 'nonce'}
    report = check(bundle, env, plan)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert report['status'] == 'needs_review'
    assert field(report, 'create_session_nonce', 'primitive')['status'] == 'pending'
    assert field(report, 'create_session_nonce', 'actor')['status'] == 'pending'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert report['logic_groups'][0]['output_status'] == 'pending'
    assert not report['semantic_fidelity_passed']


def missing_alternative_value_inputs():
    bundle, env, plan = inputs()
    original = next(obj for obj in bundle['structure']['objects'] if obj['id'] == 'nonce')
    alternative = deepcopy(original)
    alternative['id'] = 'alternative_nonce'
    alternative['scope'] = specified('protocol')
    bundle['structure']['objects'].append(alternative)
    fact(bundle, 'create_session_nonce')['fields']['outputs'] = specified(['alternative_nonce'])
    conditional_creation(bundle)
    assert all(value['id'] != 'alternative_nonce' for value in env['values'])
    return bundle, env, plan


@pytest.mark.parametrize('phase', ['environment', 'actions'])
def test_object_used_only_by_unselected_creation_does_not_become_required(phase):
    bundle, env, plan = missing_alternative_value_inputs()
    report = check(bundle, env, plan, phase)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert report['status'] == 'needs_review'
    # It remains absent; skipping the conditional requirement must not invent
    # a candidate object or turn absence into a successful identity mapping.
    assert next(row for row in report['objects'] if row['id'] == 'alternative_nonce')['status'] == 'unmapped'
    assert field(report, 'create_session_nonce', 'outputs')['status'] == 'pending'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert report['logic_groups'][0]['output_status'] == 'pending'
    assert not report['semantic_fidelity_passed']


@pytest.mark.parametrize('phase', ['environment', 'actions'])
def test_unconditional_reference_still_requires_an_object_also_used_by_an_alternative(phase):
    bundle, env, plan = missing_alternative_value_inputs()
    fact(bundle, 'session_definition')['fields']['identity_values'] = specified(['alternative_nonce'])
    reseal(bundle)
    report = check(bundle, env, plan, phase)

    assert report['has_definite_conflicts']
    diagnostic = next(row for row in report['diagnostics']
                      if row['code'] == 'layer1.output_object_unmapped'
                      and row['expected'] == 'alternative_nonce')
    assert 'session_definition' in diagnostic['fact_ids']
    assert diagnostic['actual'] is None
    assert not report['semantic_fidelity_passed']
