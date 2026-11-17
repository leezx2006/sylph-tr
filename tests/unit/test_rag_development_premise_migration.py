"""Source-bound card migration preserves uncertainty and pending review authority."""
from copy import deepcopy
import importlib
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_rag_parameterized_premises import card

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'output/rag-build-implementation-20260928'
LEDGER=ROOT/'knowledge_base/rag_sources/source_ledger_candidate-53.json'


def api():
    name='sylph_tr.rag.development_premise_migration'
    assert importlib.util.find_spec(name),'source-bound pending-card premise migration is not implemented'
    return importlib.import_module(name)


def inputs():
    catalog=json.loads((ROOT/'knowledge_base/rag_cards/development/candidate-53.json').read_text(encoding='utf-8'))
    hierarchy=json.loads((ROOT/'knowledge_base/rag_hierarchy/development/candidate-53-hierarchy-v1-20260930.json').read_text(encoding='utf-8'))
    proposals=json.loads((OUT/'review-machine-proposals-candidate-53.json').read_text(encoding='utf-8'))
    value=catalog['documents'][0]
    requirements=card()['knowledge']['requirements']
    for requirement in requirements:
        requirement['ref']['operation_kinds']=['verify_registered_signature']
        if 'role' in requirement:
            requirement['role']['operation_kinds']=['verify_registered_signature']
    condition_paths=['/knowledge/preconditions/0','/knowledge/preconditions/1',
        '/knowledge/negative_conditions/0','/knowledge/negative_conditions/1','/knowledge/abstractions/0']
    entry={'document_id':value['document_id'],'base_content_sha256':canonical_sha256(value),
        'requirements':requirements,'unresolved_condition_paths':condition_paths,
        'branch_notes':'Host registered-signature verification branch; local input checks do not prove JWS format or signer attribution.',
        'source_support':[{'requirement_index':index,'source_field_path':'/knowledge/preconditions/0',
            'source_passage_ids':value['knowledge']['provenance']['source_passage_ids'],
            'evidence_type':'application_condition',
            'notes':'Proposed current host input condition; source prose is not a proof that this task establishes signer identity.'}
            for index in range(3)]}
    recipe={'schema_version':'sylph-tr.development-card-premise-migration/1.0',
        'base_catalog_sha256':canonical_sha256(catalog),'base_hierarchy_sha256':canonical_sha256(hierarchy),
        'source_ledger_sha256':canonical_sha256(json.loads(LEDGER.read_text(encoding='utf-8'))),
        'base_claim_proposals_sha256':canonical_sha256(proposals),'machine_author_id':'machine:test-fixture',
        'entries':[entry]}
    return {'catalog':catalog,'hierarchy':hierarchy,'source_ledger_path':LEDGER,'repository_root':ROOT,
        'base_claim_proposals':proposals,'recipe':recipe}


def migrate(value):
    return api().migrate_pending_card_premises(**value,expected_recipe_sha256=canonical_sha256(value['recipe']))


def test_actual_source_card_migrates_without_facts_reviews_or_body_rewrites():
    value=inputs()
    before=deepcopy(value)
    result=migrate(value)
    assert value==before
    assert len(result['catalog']['documents'])==53
    assert result['catalog']['runtime_admission_granted'] is False
    changed=result['catalog']['documents'][0]
    assert changed['knowledge']['schema_version']=='sylph-tr.public-knowledge/1.1'
    assert changed['knowledge']['requirements'][0]['ref']['field']=='key_ref'
    assert (changed['knowledge']['unresolved_conditions'][1]==
        'Attributing a signature to a party requires authenticated origin of the public key.')
    restored=deepcopy(changed)
    restored['knowledge']['schema_version']='sylph-tr.public-knowledge/1.0'
    restored['knowledge'].pop('requirements')
    restored['knowledge'].pop('unresolved_conditions')
    assert restored==before['catalog']['documents'][0]
    assert result['catalog']['documents'][1:]==before['catalog']['documents'][1:]
    assert result['hierarchy']['classification_status']=='pending_independent_review'
    assert all(row['classification_review']['reviewer_id'] is None for row in result['hierarchy']['entries'])
    assert result['hierarchy']['entries'][0]['content_sha256']==canonical_sha256(changed)
    assert result['hierarchy']['catalog_sha256']==canonical_sha256(result['catalog'])
    assert result['migration_report']['typed_card_count']==1
    assert len(result['condition_inventory']['cards'])==53
    assert all(row['review_decision']=='unassessed' for row in result['machine_claim_proposals']['proposals'])


@pytest.mark.parametrize('field',['base_catalog_sha256','base_hierarchy_sha256',
    'source_ledger_sha256','base_claim_proposals_sha256'])
def test_stale_or_different_base_pin_is_rejected(field):
    value=inputs()
    value['recipe'][field]='0'*64
    with pytest.raises(ValueError):
        migrate(value)


def test_external_recipe_pin_cannot_be_replaced_by_recipe_self_claim():
    value=inputs()
    with pytest.raises(ValueError):
        api().migrate_pending_card_premises(**value,expected_recipe_sha256='0'*64)


def test_foreign_source_passage_cannot_support_an_unrelated_card_condition():
    value=inputs()
    value['recipe']['entries'][0]['source_support'][0]['source_passage_ids']=['rfc9449-section-4-2-proof-claims']
    with pytest.raises(ValueError):
        migrate(value)


def test_recipe_cannot_omit_an_unchecked_negative_condition():
    value=inputs()
    value['recipe']['entries'][0]['unresolved_condition_paths'].remove('/knowledge/negative_conditions/1')
    with pytest.raises(ValueError):
        migrate(value)


def test_current_role_or_object_ids_cannot_be_hardcoded_into_generic_migration():
    value=inputs()
    value['recipe']['entries'][0]['requirements'][0]['ref']='alice_pk'
    with pytest.raises(ValueError):
        migrate(value)


def test_host_predicate_proposal_cannot_claim_literal_source_authority():
    value=inputs()
    value['recipe']['entries'][0]['source_support'][0]['evidence_type']='source_direct'
    with pytest.raises(ValueError):
        migrate(value)


def test_pending_migration_cannot_be_used_to_promote_runtime_admission():
    value=inputs()
    value['catalog']['runtime_admission_granted']=True
    value['recipe']['base_catalog_sha256']=canonical_sha256(value['catalog'])
    with pytest.raises(ValueError):
        migrate(value)
