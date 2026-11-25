from copy import deepcopy
import pytest
from sylph_tr.domain.candidate_evidence import (
    build_candidate_evidence_manifest, validate_candidate_evidence_manifest, invalidated_evidence,
)


def candidate():
    return {'requirement_environment': {'source_semantics': {'version': '3.0'}},
        'semantic_action_plan': {'steps': []}, 'typed_action_ir': {'transitions': []},
        'model_sha256': 'a' * 64, 'proof_queue': {'state': 'unknown', 'tool': 'actual'},
        'canonical_kernel_check': {'passed': True, 'kernel_authority': 'test_double'},
        'certification_blockers': ['official_Tamarin_equational_and_builtin_semantics']}


@pytest.mark.parametrize('field', ['requirement_environment', 'semantic_action_plan', 'typed_action_ir',
                                  'model_sha256', 'proof_queue', 'canonical_kernel_check', 'certification_blockers'])
def test_actual_content_changes_invalidate_reference_even_with_old_passed(field):
    result = candidate()
    result['candidate_evidence_manifest'] = build_candidate_evidence_manifest(result, source_text='source', checker_identity='checker')
    assert validate_candidate_evidence_manifest(result, source_text='source', checker_identity='checker')
    result[field] = {'changed': True} if isinstance(result[field], dict) else ['changed']
    assert not validate_candidate_evidence_manifest(result, source_text='source', checker_identity='checker')


def test_source_checker_and_candidate_identity_cannot_cross_reuse():
    result = candidate()
    first = build_candidate_evidence_manifest(result, source_text='one', checker_identity='checker-v1')
    second = build_candidate_evidence_manifest(result, source_text='two', checker_identity='checker-v2')
    delta = invalidated_evidence(first, second)
    assert delta['changed_components'] == ['checker', 'source']
    assert delta['invalidated_records'] == sorted(first['records'])
    assert not delta['proof_reuse_authorized']


def test_recomputed_inventory_can_only_restate_claims_not_authorize_them():
    result = candidate()
    result['proof_queue']['state'] = 'verified'
    manifest = build_candidate_evidence_manifest(result, source_text='source', checker_identity='checker')
    assert manifest['proof_authority'] == 'none'
    assert manifest['certification_blockers']
    assert all(not row['authorizes_acceptance'] for row in manifest['records'].values())
    forged = deepcopy(manifest)
    forged['records']['proof_queue']['authorizes_acceptance'] = True
    result['candidate_evidence_manifest'] = forged
    assert not validate_candidate_evidence_manifest(result, source_text='source', checker_identity='checker')
