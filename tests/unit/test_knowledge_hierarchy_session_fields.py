"""Field-contract upgrades must not silently reuse classification or index authority."""
from copy import deepcopy

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag import knowledge_hierarchy as hierarchy_module
from sylph_tr.rag.card_hierarchy_binding import make_index_hierarchy_binding, validate_index_hierarchy_binding
from sylph_tr.rag.knowledge_hierarchy_review import (
    build_knowledge_hierarchy_review_packet, hierarchy_review_decisions_template,
)
from unit._knowledge_hierarchy_fixture import development_inputs, formal_inputs, ROOT, LEDGER
from unit.test_knowledge_hierarchy_routing import config as routing_config


def session_fields_value(value):
    upgraded = deepcopy(value)
    upgraded['schema_version'] = 'sylph-tr.knowledge-hierarchy/1.1'
    upgraded['layer1_structure_version'] = 'sylph-tr.layer1-structure/1.4'
    upgraded['entries'][0]['module_field_refs']['participants'] += [
        'session.session', 'session.identity_values', 'session.creation_facts', 'session.participants']
    return upgraded


def validate(snapshot, value):
    return hierarchy_module.validate_knowledge_hierarchy(value, snapshot=snapshot,
        namespace=value['namespace'], source_ledger=LEDGER, repository_root=ROOT,
        expected_hierarchy_sha256=canonical_sha256(value))


def test_explicit_field_contract_accepts_source_session_fields_in_participants():
    snapshot, old = development_inputs()
    value = session_fields_value(old)
    checked = validate(snapshot, value)
    assert checked.entry('knowledge-jws-key-trust')['module_field_refs']['participants'] == [
        'participant.identity', 'session.session', 'session.identity_values',
        'session.creation_facts', 'session.participants']
    assert checked.formal_admission is False
    assert checked.layer_counts == {'K1': 9, 'K2': 32, 'K3': 12, 'K4': 0}


def test_old_hierarchy_does_not_silently_gain_new_source_fields():
    snapshot, value = development_inputs()
    value['entries'][0]['module_field_refs']['participants'].append('session.identity_values')
    with pytest.raises(ValueError, match='module_fields'):
        validate(snapshot, value)


@pytest.mark.parametrize('mutation', ['missing_version', 'unknown_version', 'old_version', 'wrong_module', 'unknown_field'])
def test_pinned_new_contract_rejects_missing_or_inapplicable_field_universes(mutation):
    snapshot, old = development_inputs()
    value = session_fields_value(old)
    validate(snapshot, value)
    if mutation == 'missing_version':
        value.pop('layer1_structure_version')
    elif mutation == 'unknown_version':
        value['layer1_structure_version'] = 'sylph-tr.layer1-structure/9.0'
    elif mutation == 'old_version':
        value['layer1_structure_version'] = 'sylph-tr.layer1-structure/1.1'
    elif mutation == 'wrong_module':
        value['entries'][0]['module_field_refs']['cryptography'].append('session.identity_values')
    else:
        value['entries'][0]['module_field_refs']['participants'].append('session.invented_state')
    with pytest.raises(ValueError, match=r'hierarchy\.(schema|field_contract|module_fields)'):
        validate(snapshot, value)


def test_version_relabel_cannot_reuse_old_independent_classification_hashes(tmp_path):
    snapshot, value = formal_inputs(tmp_path)
    validate(snapshot, value)
    value['schema_version'] = 'sylph-tr.knowledge-hierarchy/1.1'
    value['layer1_structure_version'] = 'sylph-tr.layer1-structure/1.4'
    with pytest.raises(ValueError, match='classification_review'):
        validate(snapshot, value)


def test_new_formal_review_hash_binds_the_exact_field_contract(tmp_path):
    snapshot, value = formal_inputs(tmp_path)
    value['schema_version'] = 'sylph-tr.knowledge-hierarchy/1.1'
    value['layer1_structure_version'] = 'sylph-tr.layer1-structure/1.4'
    for entry in value['entries']:
        entry['classification_review']['reviewed_entry_sha256'] = canonical_sha256({
            'schema_version': 'sylph-tr.knowledge-hierarchy/1.1',
            'layer1_structure_version': 'sylph-tr.layer1-structure/1.4',
            'entry': {k: v for k, v in entry.items() if k != 'classification_review'}})
    checked = validate(snapshot, value)
    assert checked.formal_admission is True  # Explicitly synthetic reviews from formal_inputs.
    value['entries'][0]['module_field_refs']['participants'].append('session.identity_values')
    with pytest.raises(ValueError, match='classification_review'):
        validate(snapshot, value)


def test_migration_preserves_source_card_pins_and_clears_old_classification_decisions():
    snapshot, value = development_inputs()
    value['classification_status'] = 'independently_reviewed'
    for entry in value['entries']:
        entry['classification_authority'] = 'independently_reviewed'
        for relation in entry['relations']:
            relation['review_status'] = 'independently_reviewed'
        entry['classification_review'] = {'status': 'independently_reviewed',
            'reviewer_id': 'synthetic-previous-classifier',
            'notes': 'Synthetic version migration test only, not independent human review.',
            'reviewed_entry_sha256': canonical_sha256({k: v for k, v in entry.items() if k != 'classification_review'})}
    validate(snapshot, value)
    original = deepcopy(value)
    migrated = hierarchy_module.migrate_development_hierarchy_fields(value, snapshot=snapshot,
        source_ledger=LEDGER, repository_root=ROOT,
        expected_hierarchy_sha256=canonical_sha256(value),
        target_structure_version='sylph-tr.layer1-structure/1.4')
    assert value == original
    assert migrated['origin'] == {'schema_version': 'sylph-tr.knowledge-hierarchy/1.0',
                                 'hierarchy_sha256': canonical_sha256(original)}
    assert migrated['catalog_sha256'] == original['catalog_sha256']
    assert migrated['source_nodes'] == original['source_nodes']
    assert migrated['classification_status'] == 'pending_independent_review'
    for entry in migrated['entries']:
        assert entry['classification_review'] == {'status': 'pending_independent_review',
            'reviewer_id': None, 'reviewed_entry_sha256': None, 'notes': None}
        assert entry['classification_authority'] == 'machine_proposed'
        assert all(r['review_status'] == 'pending_independent_review' for r in entry['relations'])
    assert validate(snapshot, migrated).formal_admission is False


def test_new_review_packet_binds_session_mapping_and_resets_every_decision():
    snapshot, old = development_inputs()
    value = session_fields_value(old)
    packet = build_knowledge_hierarchy_review_packet(snapshot=snapshot, hierarchy=value,
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(value))
    assert packet['schema_version'] == 'sylph-tr.knowledge-hierarchy-review-packet/1.1'
    subject = packet['entries'][0]['review_subject']
    assert packet['entries'][0]['review_subject_sha256'] == canonical_sha256({
        'schema_version': 'sylph-tr.knowledge-hierarchy/1.1',
        'layer1_structure_version': 'sylph-tr.layer1-structure/1.4', 'entry': subject})
    decisions = hierarchy_review_decisions_template(packet)
    assert all(row['disposition'] == 'unassessed' and row['reviewer_id'] == '' for row in decisions['entries'])
    packet['schema_version'] = 'sylph-tr.knowledge-hierarchy-review-packet/1.0'
    with pytest.raises(ValueError, match='hierarchy.review.packet'):
        hierarchy_review_decisions_template(packet)


def test_index_binding_carries_new_field_contract_and_refuses_downgrade():
    snapshot, old = development_inputs()
    value = session_fields_value(old)
    hierarchy = validate(snapshot, value)
    binding = make_index_hierarchy_binding(knowledge_hierarchy=hierarchy, hierarchy_routing=routing_config(),
        catalog=snapshot.catalog, namespace='development', release_sha256=None,
        source_ledger_sha256=snapshot.source_ledger_sha256)
    assert binding['schema_version'] == 'sylph-tr.card-index-hierarchy-binding/1.1'
    assert binding['layer1_structure_version'] == 'sylph-tr.layer1-structure/1.4'
    validate_index_hierarchy_binding(binding)
    binding['schema_version'] = 'sylph-tr.card-index-hierarchy-binding/1.0'
    binding.pop('layer1_structure_version')
    with pytest.raises(ValueError, match='hierarchy.index'):
        validate_index_hierarchy_binding(binding)
