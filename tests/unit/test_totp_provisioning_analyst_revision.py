"""An analyst proposal for the frozen TOTP failure is not model success."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from tools.evaluation.prepare_totp_provisioning_revision import build


def test_frozen_totp_provisioning_revision_is_source_cited_and_structurally_valid():
    result = build()
    parent, candidate = result['parent'], result['candidate']
    source = result['source_text']
    evidence = result['change_evidence']
    checked = validate_manual_revision(parent, candidate, evidence, source)
    assert checked['full_reconstruction'] is False
    assert len(checked['changed_entities']) == 6
    assert {row['id'] for row in checked['changed_entities']} == {
        'fact_key_time_step_value_x', 'fact_key_initial_counter_time_t0',
        'fact_knowledge_provisioned_parameters_prover',
        'fact_knowledge_provisioned_parameters_verifier',
        'stmt_provisioning_params', 'logic_group_shared_secret_or_transformation'}
    inspection = inspect_candidate(candidate, source_text=source)
    assert inspection['schema_passed'] is True
    assert inspection['structural_conflicts'] == []
    assert inspection['diagnostics'] == []
    compile_anchored_extraction(candidate, source_text=source)
    assert result['report']['authority'] == 'analyst_proposal_not_independent_source_review'
    assert result['report']['semantic_fidelity_passed'] is False
    assert result['report']['model_calls'] == 0
    assert parent != candidate


def test_totp_analyst_revision_requires_evidence_for_every_changed_entity():
    result = build()
    evidence = deepcopy(result['change_evidence'])
    evidence.pop()
    with pytest.raises(ValueError, match='every changed entity'):
        validate_manual_revision(result['parent'], result['candidate'],
                                 evidence, result['source_text'])
