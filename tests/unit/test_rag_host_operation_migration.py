"""Versioned migration must preserve source conditions and reject false mappings."""
from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from unit.test_rag_development_premise_migration import inputs,migrate


def v2_inputs():
    value=inputs()
    value['recipe']['schema_version']='sylph-tr.development-card-premise-migration/2.0'
    entry=value['recipe']['entries'][0]
    entry['requirements'].insert(0,{'kind':'host_operation','operation_kinds':['verify_registered_signature'],'checked':True})
    for support in entry['source_support']:support['requirement_index']+=1
    entry['source_support'].insert(0,{'requirement_index':0,'source_field_path':'/knowledge/preconditions/0',
        'source_passage_ids':entry['source_support'][0]['source_passage_ids'],
        'evidence_type':'application_condition',
        'notes':'Host-local compile check of the selected registered-signature operation; signer identity remains unresolved.'})
    return value


def test_new_recipe_publishes_versioned_local_check_without_promoting_source_conditions():
    result=migrate(v2_inputs())
    value=result['catalog']['documents'][0]
    assert value['knowledge']['schema_version']=='sylph-tr.public-knowledge/1.2'
    assert value['knowledge']['requirements'][0]['kind']=='host_operation'
    assert len(value['knowledge']['requirements'])==4
    assert len(value['knowledge']['unresolved_conditions'])==5
    assert result['migration_report']['typed_card_count']==1
    assert result['migration_report']['migrated_card_count']==1
    assert result['migration_report']['host_checked_card_count']==1
    assert result['catalog']['runtime_admission_granted'] is False


def test_new_recipe_cannot_omit_its_host_check_condition():
    value=v2_inputs()
    value['recipe']['entries'][0]['requirements'].pop(0)
    value['recipe']['entries'][0]['source_support'].pop(0)
    for index,row in enumerate(value['recipe']['entries'][0]['source_support']):row['requirement_index']=index
    with pytest.raises(ValueError,match='host|operation'):migrate(value)


def test_new_recipe_cannot_map_a_source_card_to_an_unrelated_host_primitive():
    value=v2_inputs()
    value['recipe']['entries'][0]['requirements'][0]['operation_kinds']=['fresh_value']
    with pytest.raises(ValueError):migrate(value)


def test_incremental_migration_counts_total_typed_cards_separately_from_changed_cards():
    original=inputs()
    first=migrate(original)
    value=inputs()
    value.update(catalog=first['catalog'],hierarchy=first['hierarchy'],
        base_claim_proposals=first['machine_claim_proposals'])
    recipe=value['recipe']
    recipe.update(base_catalog_sha256=canonical_sha256(value['catalog']),
        base_hierarchy_sha256=canonical_sha256(value['hierarchy']),
        base_claim_proposals_sha256=canonical_sha256(value['base_claim_proposals']))
    target=next(c for c in value['catalog']['documents'] if c['document_id']=='knowledge-tamarin-state-resources')
    entry=recipe['entries'][0]
    entry.update(document_id=target['document_id'],base_content_sha256=canonical_sha256(target),
        requirements=[{'kind':'state','ref':{'scope':'current_operation','field':'state_id','operation_kinds':['consume_state']},
            'role':{'scope':'current_operation','field':'role','operation_kinds':['consume_state']},'persistent':False}],
        unresolved_condition_paths=['/knowledge/preconditions/0','/knowledge/preconditions/1',
            '/knowledge/negative_conditions/0','/knowledge/negative_conditions/1','/knowledge/abstractions/0'])
    entry['source_support']=[{'requirement_index':0,'source_field_path':'/knowledge/preconditions/0',
        'source_passage_ids':target['knowledge']['provenance']['source_passage_ids'],
        'evidence_type':'application_condition','notes':'Selected local state consumption is linear; task fact scope remains unresolved.'}]
    result=migrate(value)
    assert result['migration_report']['typed_card_count']==2
    assert result['migration_report']['migrated_card_count']==1
    assert result['migration_report']['unmigrated_card_count']==51
    assert result['migration_report']['unchanged_card_count']==52
    assert result['catalog']['documents'][0]==first['catalog']['documents'][0]
