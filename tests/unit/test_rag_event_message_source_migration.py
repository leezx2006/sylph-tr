"""Versioned migration of three real pending cards, never review promotion."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.development_premise_migration import migrate_pending_card_premises
from unit.test_rag_event_message_source_conditions import BRANCHES, source_card

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'output/rag-build-implementation-20260928'
LEDGER = ROOT / 'knowledge_base/rag_sources/source_ledger_candidate-56-local-cases-20261001.json'


def inputs():
    read = lambda path: json.loads(path.read_text(encoding='utf-8'))
    catalog = read(ROOT / 'knowledge_base/rag_cards/development/candidate-56-source-conditions-v1-20261002.json')
    hierarchy = read(ROOT / 'knowledge_base/rag_hierarchy/development/candidate-56-hierarchy-source-conditions-v1-20261002.json')
    proposals = read(OUT / 'review-machine-proposals-candidate-56-source-conditions-v1-20261002.json')
    previous = read(ROOT / 'knowledge_base/rag_cards/development/candidate-53-host-checked-premises-recipe-v2-20261001.json')
    entries = []
    for branch, (identity, _, _) in BRANCHES.items():
        old = next(c for c in catalog['documents'] if c['document_id'] == identity)
        entry = deepcopy(next(e for e in previous['entries'] if e['document_id'] == identity))
        entry['base_content_sha256'] = canonical_sha256(old)
        entry['requirements'] = source_card(branch)['knowledge']['requirements']
        entry['source_condition_checks'] = source_card(branch)['knowledge']['source_condition_checks']
        entry['source_support'][0]['source_field_path'] = '/knowledge/preconditions/1'
        entry['source_support'][0]['notes'] = 'Machine proposal: current declared event/message host checks only; no source review, authentication or proof.'
        entry['branch_notes'] = 'Machine proposal bound to the current selected step; unmatched source conditions remain unknown.'
        entries.append(entry)
    recipe = {'schema_version': 'sylph-tr.development-card-premise-migration/4.0',
        'base_catalog_sha256': canonical_sha256(catalog), 'base_hierarchy_sha256': canonical_sha256(hierarchy),
        'source_ledger_sha256': canonical_sha256(read(LEDGER)), 'base_claim_proposals_sha256': canonical_sha256(proposals),
        'machine_author_id': 'machine:synthetic-h9-migration-fixture', 'entries': entries}
    return catalog, hierarchy, proposals, recipe


def migrate(values):
    catalog, hierarchy, proposals, recipe = values
    return migrate_pending_card_premises(catalog=catalog, hierarchy=hierarchy, base_claim_proposals=proposals,
        recipe=recipe, expected_recipe_sha256=canonical_sha256(recipe), source_ledger_path=LEDGER, repository_root=ROOT)


def test_explicit_migration_changes_only_three_cards_and_preserves_jws_and_real_k4_cases():
    values = inputs(); result = migrate(values)
    old = {c['document_id']: c for c in values[0]['documents']}
    new = {c['document_id']: c for c in result['catalog']['documents']}
    changed = {identity for identity in new if new[identity] != old[identity]}
    assert changed == {'knowledge-tamarin-secrecy-action', 'knowledge-tamarin-authentication-event-role-tuple',
        'knowledge-tamarin-untrusted-network-io'}
    assert new['knowledge-jws-key-trust'] == old['knowledge-jws-key-trust']
    assert all(new[identity] == old[identity] for identity in old if identity.startswith('knowledge-k4-'))
    assert all(new[identity]['knowledge']['schema_version'] == 'sylph-tr.public-knowledge/1.4' for identity in changed)
    report = result['migration_report']
    assert report['migrated_card_count'] == 3 and report['unchanged_card_count'] == 53
    assert report['source_checked_card_count'] == 4 and report['source_condition_predicate_count'] == 5
    assert report['source_condition_count'] == 239 and report['formal_release_activated'] is False
    assert all(row['review_decision'] == 'unassessed' for row in result['machine_claim_proposals']['proposals'])
    assert result['hierarchy']['classification_status'] == 'pending_independent_review'


def test_old_source_check_recipe_cannot_silently_emit_new_declaration_semantics():
    values = inputs(); values[3]['schema_version'] = 'sylph-tr.development-card-premise-migration/3.0'
    with pytest.raises(ValueError, match='source.condition'): migrate(values)


def test_migration_keeps_unsupported_source_constraints_instead_of_marking_them_checked():
    values = inputs(); checks = values[3]['entries'][0]['source_condition_checks']
    checks[0]['check'] = {'kind': 'secret_event_local_scope'}
    with pytest.raises(ValueError, match='source.condition'): migrate(values)


def test_new_recipe_still_requires_an_explicit_host_checked_predecessor():
    values = inputs()
    target = next(c for c in values[0]['documents'] if c['document_id'] == values[3]['entries'][0]['document_id'])
    target['knowledge']['schema_version'] = 'sylph-tr.public-knowledge/1.4'
    values[3]['base_catalog_sha256'] = canonical_sha256(values[0])
    values[1]['catalog_sha256'] = canonical_sha256(values[0])
    next(e for e in values[1]['entries'] if e['document_id'] == target['document_id'])['content_sha256'] = canonical_sha256(target)
    values[3]['base_hierarchy_sha256'] = canonical_sha256(values[1])
    with pytest.raises(ValueError): migrate(values)
