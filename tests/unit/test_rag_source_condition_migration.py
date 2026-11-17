"""Actual pending 56-card inputs, with a machine-only versioned recipe."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.development_premise_migration import migrate_pending_card_premises
from unit.test_rag_source_condition_checks import source_card

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'output/rag-build-implementation-20260928'
LEDGER = ROOT / 'knowledge_base/rag_sources/source_ledger_candidate-56-local-cases-20261001.json'


def inputs():
    def read(path): return json.loads(path.read_text(encoding='utf-8'))
    catalog = read(ROOT / 'knowledge_base/rag_cards/development/candidate-56-local-repair-cases-v1-20261001.json')
    hierarchy = read(ROOT / 'knowledge_base/rag_hierarchy/development/candidate-56-hierarchy-local-repair-cases-v1-20261001.json')
    proposals = read(OUT / 'review-machine-proposals-candidate-56-local-repair-cases-v1-20261001.json')
    prior = read(ROOT / 'knowledge_base/rag_cards/development/candidate-53-host-checked-premises-recipe-v2-20261001.json')
    entry = deepcopy(prior['entries'][0])
    entry['base_content_sha256'] = canonical_sha256(catalog['documents'][0])
    entry['source_condition_checks'] = source_card()['knowledge']['source_condition_checks']
    recipe = {'schema_version': 'sylph-tr.development-card-premise-migration/3.0',
        'base_catalog_sha256': canonical_sha256(catalog), 'base_hierarchy_sha256': canonical_sha256(hierarchy),
        'source_ledger_sha256': canonical_sha256(read(LEDGER)),
        'base_claim_proposals_sha256': canonical_sha256(proposals),
        'machine_author_id': 'machine:synthetic-h8-migration-fixture', 'entries': [entry]}
    return {'catalog': catalog, 'hierarchy': hierarchy, 'base_claim_proposals': proposals,
        'source_ledger_path': LEDGER, 'repository_root': ROOT, 'recipe': recipe}


def migrate(value):
    return migrate_pending_card_premises(**value, expected_recipe_sha256=canonical_sha256(value['recipe']))


def test_v3_actual_card_migration_preserves_all_other_cards_and_real_k4_evidence():
    value = inputs()
    before = deepcopy(value)
    result = migrate(value)
    assert value == before
    assert result['catalog']['documents'][0] == source_card()
    assert result['catalog']['documents'][1:] == before['catalog']['documents'][1:]
    assert result['hierarchy']['entries'][0]['content_sha256'] == canonical_sha256(source_card())
    assert result['hierarchy']['classification_status'] == 'pending_independent_review'
    assert result['migration_report']['source_condition_count'] == 239
    assert result['migration_report']['source_condition_predicate_count'] == 1
    assert result['migration_report']['source_checked_card_count'] == 1
    assert all(row['review_decision'] == 'unassessed' for row in result['machine_claim_proposals']['proposals'])
    assert any(row['field_path'] == '/knowledge/source_condition_checks/0/check/kind'
        for row in result['machine_claim_proposals']['proposals'])
    assert result['migration_report']['formal_release_activated'] is False


@pytest.mark.parametrize('version', ['1.0', '2.0'])
def test_old_recipe_version_rejects_new_source_binding_fields(version):
    value = inputs()
    value['recipe']['schema_version'] = 'sylph-tr.development-card-premise-migration/' + version
    with pytest.raises(ValueError): migrate(value)


def test_wrong_source_text_cannot_acquire_the_identification_predicate_during_migration():
    value = inputs()
    value['recipe']['entries'][0]['source_condition_checks'][1]['check'] = {'kind': 'verification_key_identified'}
    with pytest.raises(ValueError, match='source.condition'): migrate(value)
