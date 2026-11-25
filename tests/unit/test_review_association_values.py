"""Declaration-only review providers must match the existing executable input."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from sylph_tr.requirements import structured_requirement_review as review
from sylph_tr.requirements.review_dependencies import known_association_outputs,dependency_model,dependency_digest,output_fields_for
from sylph_tr.requirements.review_partial_checks import partial_semantic_errors


def source_case():
    return json.loads((Path(__file__).resolve().parents[1]/'fixtures/derived_aead/association.json').read_text(encoding='utf8'))


def draft_for(plan):
    # Explicit source declaration text, with no generated answer or proof.
    source='Explicit authored review control. The network is controlled by an active Dolev-Yao attacker.\n'+json.dumps(plan,ensure_ascii=False)
    evidence=[dict(target=group+'/'+row[identity],quotes=[json.dumps(row,ensure_ascii=False)])
        for group,identity in review.IDS.items() for row in plan.get(group,[])]
    evidence.extend(dict(target=key,quotes=list(plan[key])) for key in ['threat_assumptions','modeling_abstractions'])
    request=dict(intent='extract_protocol_requirements',natural_language=source,protocol_id=plan['protocol_id'],task_mode='synthesize_new')
    proposal=dict(review_version=review.REVIEW_VERSION,semantic_plan=plan,issues=[],provenance=evidence)
    return review.build_review(request,proposal)


def test_real_association_and_recovered_values_are_known_without_granting_acceptance():
    plan=source_case()['requirement_semantic_plan'];before=deepcopy(plan);draft=draft_for(plan)
    assert plan==before
    assert draft['status']=='needs_outline_confirmation' and draft['ready_to_resolve']
    assert not any(i.get('code')=='review.reference_unknown' for i in draft['issues'])
    assert not any(i['target'].endswith('/session_ref') and i.get('blocking') for i in draft['issues'])
    assert not draft['accepted'] and not draft['semantic_fidelity_passed'] and not draft.get('generation_input')
    fields={r['target']:r for r in draft['editable_fields']}
    assert 'derived' in fields['authentications/AuthAB/verification_trust_source']['allowed_values']
    assert 'ABRecovered' in fields['authentications/AuthAB/message_ref']['allowed_values']
    assert 'association_key' in fields['authentications/AuthAB/message_ref']['allowed_values']


def test_unknown_references_are_still_errors_next_to_known_association_values():
    plan=source_case()['requirement_semantic_plan'];plan['transcripts'][0]['components'].append('actually_missing')
    draft=draft_for(plan)
    missing=[i for i in draft['issues'] if i.get('code')=='review.reference_unknown']
    assert missing and any('actually_missing' in i['question'] for i in missing)
    assert not any('association_key' in i['question'] or 'undeclared alice_id' in i['question'] for i in missing)
    assert not draft['ready_to_resolve'] and draft.get('elaboration') is None


def test_decrypted_alias_does_not_create_a_second_value_declaration():
    plan=source_case()['requirement_semantic_plan'];auth=plan['authentications'][0]
    original=auth['decrypted_ref'];auth['decrypted_ref']=auth['message_ref']
    for goal in plan['security_intents']:
        if 'received_agreement_fields' in goal:goal['received_agreement_fields']=[auth['message_ref'] if r==original else r for r in goal['received_agreement_fields']]
    for constraint in plan['behavior_constraints']:
        if constraint.get('left_ref')==original:constraint['left_ref']=auth['message_ref']
    assert 'decrypted_ref' not in output_fields_for('authentications',auth)
    assert not any(e.code=='requirement_plan.duplicate_value' for e in partial_semantic_errors(plan))


def test_recovered_transcript_type_is_not_a_structural_pair_capability():
    plan=source_case()['requirement_semantic_plan']
    plan['pair_projections']=[dict(output_ref='illegal_projection',pair_ref='ABRecovered',index=0)]
    plan['base_values'][0]['kind']='payload'  # Unrelated known error remains visible.
    errors=partial_semantic_errors(plan)
    assert {'type.pair_operand','requirement_plan.invalid_fresh_kind'}<={e.code for e in errors}


@pytest.mark.parametrize('raw',[None,'invalid',7,[None],[dict(association_id='Incomplete')]])
def test_malformed_association_cannot_manufacture_values(raw):
    outputs,complete=known_association_outputs(dict(shared_associations=raw))
    assert outputs==[] and not complete


@pytest.mark.parametrize('scope',[None,'session'])
def test_null_session_reference_is_not_globally_ignored(scope):
    plan=source_case()['requirement_semantic_plan']
    state=next(s for s in plan['states'] if s['state_id']=='StartAlice');state['initialization_scope']=scope
    draft=draft_for(plan)
    # ready_to_resolve grants access to the correction UI, not generation.
    # An unknown scope remains editable; its holes still block elaboration.
    assert draft.get('elaboration') is None
    assert not draft['accepted'] and not draft['semantic_fidelity_passed'] and not draft.get('generation_input')
    assert any(i.get('blocking') and i['target'].startswith('states/StartAlice/') for i in draft['issues'])


def test_dependency_map_and_invalidation_include_association_and_decrypted_providers():
    plan=source_case()['requirement_semantic_plan'];model=dependency_model(plan)
    assert 'shared_associations/RuntimeAB' in model['objects']
    assert any(e['source']=='shared_associations/RuntimeAB' and e['target']=='transcripts/CipherKeyInput' for e in model['edges'])
    assert any(e['source']=='authentications/AuthAB' and e['target']=='security_intents/ABInjective' and e['ref']=='ABRecovered' for e in model['edges'])
    before=dependency_digest(plan,'authentications/AuthAB')
    changed=deepcopy(plan);changed['shared_associations'][0]['disclosure']='per_identity_any_time'
    assert dependency_digest(changed,'authentications/AuthAB')!=before
