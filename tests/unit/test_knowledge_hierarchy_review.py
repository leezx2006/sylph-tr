"""Classification review cannot replace content review or transfer to changed cards.

All completed reviewer records here are explicitly synthetic contract fixtures.
The source passages and development cards use the existing actual source loader.
"""
from copy import deepcopy
import importlib
import importlib.util
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy import validate_knowledge_hierarchy
from unit._knowledge_hierarchy_fixture import (
    LEDGER, ROOT, development_inputs, formal_inputs, write,
)


def api():
    name = 'sylph_tr.rag.knowledge_hierarchy_review'
    assert importlib.util.find_spec(name), 'source-pinned hierarchy reviewer workflow is missing'
    return importlib.import_module(name)


def packet(snapshot, hierarchy, **kwargs):
    return api().build_knowledge_hierarchy_review_packet(
        snapshot=snapshot, hierarchy=hierarchy, source_ledger=LEDGER,
        repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(hierarchy), **kwargs)


def completed_inputs(tmp_path):
    development, hierarchy = development_inputs()
    reviewed, _synthetic_hierarchy = formal_inputs(tmp_path)
    material = packet(development, hierarchy)
    decisions = api().hierarchy_review_decisions_template(material)
    selected = {c['document_id'] for c in reviewed.documents}
    for row in decisions['entries']:
        if row['document_id'] in selected:
            row.update(disposition='accepted', reviewer_id='synthetic-h10-classification-reviewer',
                layer_fidelity='accepted', module_field_fidelity='accepted',
                relation_fidelity='accepted', source_traceability='accepted',
                permission_boundary='accepted',
                review_notes='Synthetic H10 contract review only; no actual independent person reviewed this.')
    return development, hierarchy, reviewed, material, decisions


def assemble(development, hierarchy, reviewed, material, decisions, **kwargs):
    return api().assemble_reviewed_knowledge_hierarchy(
        packet=material, decisions=decisions, development_snapshot=development,
        development_hierarchy=hierarchy, reviewed_snapshot=reviewed,
        source_ledger=LEDGER, repository_root=ROOT,
        expected_hierarchy_sha256=canonical_sha256(hierarchy),
        expected_packet_sha256=canonical_sha256(material),
        expected_decisions_sha256=canonical_sha256(decisions), **kwargs)


def test_pending_packet_contains_exact_classification_fields_card_and_primary_excerpt():
    development, hierarchy = development_inputs()
    before = deepcopy(hierarchy)
    material = packet(development, hierarchy)
    assert material['status'] == 'pending_independent_review'
    assert material['authority'] == 'classification_review_material_only_not_card_review_gold_activation_or_proof'
    assert material['counts'] == {'cards': 53, 'sources': 10, 'passages': 45,
                                 'relations': 20, 'layers': {'K1': 9, 'K2': 32, 'K3': 12, 'K4': 0}}
    first = material['entries'][0]
    assert first['proposed_entry'] == hierarchy['entries'][0]
    assert first['card'] == development.documents[0]
    assert first['review_subject']['module_field_refs'] == hierarchy['entries'][0]['module_field_refs']
    assert first['review_subject']['allowed_uses'] == development.documents[0]['knowledge']['allowed_uses']
    assert all(r['executable_dependency'] is False for r in first['review_subject']['relations'])
    assert material['passages'][0]['text'] and material['passages'][0]['source_url']
    assert first['proposed_entry']['classification_review']['reviewer_id'] is None
    assert hierarchy == before
    material['entries'][0]['card']['semantic_intent'] = 'detached packet edit'
    assert development.documents[0]['semantic_intent'] != 'detached packet edit'


def test_prospective_subject_explicitly_binds_only_the_existing_content_review_status_transition():
    development, hierarchy = development_inputs()
    material = packet(development, hierarchy)
    row = material['entries'][0]
    expected_card = deepcopy(development.documents[0])
    expected_card['knowledge']['provenance']['interpretation_status'] = 'independently_reviewed'
    expected_subject = {k: deepcopy(v) for k, v in hierarchy['entries'][0].items()
                        if k != 'classification_review'}
    expected_subject['content_sha256'] = canonical_sha256(expected_card)
    expected_subject['classification_authority'] = 'independently_reviewed'
    for relation in expected_subject['relations']:
        relation['review_status'] = 'independently_reviewed'
    assert row['review_subject'] == expected_subject
    assert row['review_subject_sha256'] == canonical_sha256(expected_subject)
    assert row['proposal_entry_sha256'] == canonical_sha256(hierarchy['entries'][0])
    assert row['card']['knowledge']['provenance']['interpretation_status'] == 'analyst_development_pending_independent_review'


def test_blank_template_has_no_review_identity_or_classification_acceptance():
    development, hierarchy = development_inputs()
    material = packet(development, hierarchy)
    decisions = api().hierarchy_review_decisions_template(material)
    assert len(decisions['entries']) == 53
    for row in decisions['entries']:
        assert row['disposition'] == 'unassessed' and row['reviewer_id'] == '' and row['review_notes'] == ''
        assert all(row[field] == 'unassessed' for field in (
            'layer_fidelity', 'module_field_fidelity', 'relation_fidelity',
            'source_traceability', 'permission_boundary'))


def test_synthetic_review_assembles_exact_release_subset_into_existing_formal_hierarchy(tmp_path):
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    before = deepcopy(hierarchy)
    result = assemble(development, hierarchy, reviewed, material, decisions)
    assert result['namespace'] == 'formal'
    assert result['classification_status'] == 'independently_reviewed'
    assert [e['document_id'] for e in result['entries']] == [c['document_id'] for c in reviewed.documents]
    assert result['release_sha256'] == reviewed.release.release_sha256
    assert result['origin'] == {'schema_version': 'sylph-tr.knowledge-hierarchy/1.0',
                                'hierarchy_sha256': canonical_sha256(hierarchy)}
    assert hierarchy == before
    accepted = validate_knowledge_hierarchy(result, snapshot=reviewed, namespace='formal',
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(result))
    assert accepted.formal_admission is True and len(accepted.entries) == 2
    assert accepted.entry(result['entries'][0]['document_id'])['classification_review']['reviewer_id'] == 'synthetic-h10-classification-reviewer'


def test_blank_decisions_and_pending_content_cannot_form_formal_hierarchy(tmp_path):
    development, hierarchy, reviewed, material, _decisions = completed_inputs(tmp_path)
    blank = api().hierarchy_review_decisions_template(material)
    with pytest.raises(ValueError, match='decision|review'):
        assemble(development, hierarchy, reviewed, material, blank)
    with pytest.raises(ValueError, match='reviewed|release|formal'):
        assemble(development, hierarchy, development, material, blank)


@pytest.mark.parametrize('mutation', ['layer', 'mapping', 'relation', 'permission', 'card', 'source', 'authority', 'extra_root'])
def test_repinning_modified_packet_does_not_reuse_review_subjects(tmp_path, mutation):
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    row = material['entries'][0]
    if mutation == 'layer': row['review_subject']['primary_layer'] = 'K4'
    elif mutation == 'mapping': row['review_subject']['module_field_refs'] = {}
    elif mutation == 'relation': row['review_subject']['relations'].append({'kind': 'case_application'})
    elif mutation == 'permission': row['review_subject']['allowed_uses'].append('proof')
    elif mutation == 'card': row['card']['semantic_intent'] += ' changed'
    elif mutation == 'source': material['passages'][0]['text'] += ' changed'
    elif mutation == 'authority': material['authority'] = 'reviewed'
    else: material['runtime_admission_granted'] = True
    decisions['review_packet_sha256'] = canonical_sha256(material)
    with pytest.raises(ValueError, match='packet|subject'):
        assemble(development, hierarchy, reviewed, material, decisions)


@pytest.mark.parametrize('mutation', ['self_review', 'wrong_packet', 'wrong_subject', 'missing_row', 'duplicate_row',
    'extra_root', 'extra_row', 'missing_notes', 'pending_layer', 'pending_mapping', 'pending_relation',
    'pending_source', 'pending_permission', 'rejected_selected', 'unassessed_selected'])
def test_partial_or_misbound_classification_decisions_are_rejected(tmp_path, mutation):
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    row = decisions['entries'][0]
    if mutation == 'self_review': row['reviewer_id'] = hierarchy['author_id']
    elif mutation == 'wrong_packet': decisions['review_packet_sha256'] = '0' * 64
    elif mutation == 'wrong_subject': row['review_subject_sha256'] = '0' * 64
    elif mutation == 'missing_row': decisions['entries'].pop()
    elif mutation == 'duplicate_row': decisions['entries'].append(deepcopy(row))
    elif mutation == 'extra_root': decisions['reviewed'] = True
    elif mutation == 'extra_row': row['ready'] = True
    elif mutation == 'missing_notes': row['review_notes'] = '  '
    elif mutation == 'rejected_selected': row['disposition'] = 'rejected'
    elif mutation == 'unassessed_selected': row['disposition'] = 'unassessed'
    else:
        field = {'pending_layer': 'layer_fidelity', 'pending_mapping': 'module_field_fidelity',
                 'pending_relation': 'relation_fidelity', 'pending_source': 'source_traceability',
                 'pending_permission': 'permission_boundary'}[mutation]
        row[field] = 'unassessed'
    with pytest.raises(ValueError, match='decision|review|subject|author|packet'):
        assemble(development, hierarchy, reviewed, material, decisions)


def test_a_valid_rereviewed_changed_card_requires_a_new_classification_packet(tmp_path):
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    from sylph_tr.rag.card_index_admission import load_card_snapshot
    from sylph_tr.rag.knowledge_claim_review import claim_review_template
    path = tmp_path / 'synthetic-release.json'
    release = json.loads(path.read_text(encoding='utf-8'))
    card = release['documents'][0]
    card['semantic_intent'] += ' Changed synthetic interpretation requiring fresh classification review.'
    digest = canonical_sha256(card)
    release['reviews'][0]['content_sha256'] = digest
    release['manifest']['documents'][0]['content_sha256'] = digest
    claim_review = claim_review_template(card)
    claim_review['reviewer_id'] = 'synthetic-content-reviewer'
    for claim in claim_review['claims']:
        claim.update(decision='accepted', evidence_type='source_direct', support_source_ids=[card['source_ids'][0]],
                     review_notes='Synthetic rereview only; not actual source fidelity.')
    release['claim_reviews'][0] = claim_review
    release['release_sha256'] = canonical_sha256({k:v for k,v in release.items() if k != 'release_sha256'})
    write(path, release)
    changed = load_card_snapshot(namespace='formal', release_path=path,
        expected_release_sha256=release['release_sha256'], source_ledger=LEDGER,
        expected_source_ledger_sha256=development.source_ledger_sha256, repository_root=ROOT)
    with pytest.raises(ValueError, match='card|subject|content'):
        assemble(development, hierarchy, changed, material, decisions)


def test_release_exclusion_cannot_silently_drop_a_reviewed_navigation_target(tmp_path):
    development, hierarchy, reviewed, _material, _decisions = completed_inputs(tmp_path)
    hierarchy['entries'][0]['relations'] = [{'kind': 'uses_concept',
        'target_document_id': hierarchy['entries'][-1]['document_id'],
        'review_status': 'pending_independent_review', 'executable_dependency': False}]
    material = packet(development, hierarchy)
    decisions = api().hierarchy_review_decisions_template(material)
    for row in decisions['entries'][:2]:
        row.update(disposition='accepted', reviewer_id='synthetic-h10-classification-reviewer',
            layer_fidelity='accepted', module_field_fidelity='accepted', relation_fidelity='accepted',
            source_traceability='accepted', permission_boundary='accepted',
            review_notes='Synthetic navigation decision only.')
    with pytest.raises(ValueError, match='relation|target'):
        assemble(development, hierarchy, reviewed, material, decisions)


def test_host_revocation_and_forbidden_sources_remain_effective(tmp_path):
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    with pytest.raises(ValueError, match='revoked|revocation'):
        packet(development, hierarchy, revoked_hierarchy_sha256=[canonical_sha256(hierarchy)])
    with pytest.raises(ValueError, match='forbidden'):
        packet(development, hierarchy, forbidden_source_ids=['rfc7515'])
    result = assemble(development, hierarchy, reviewed, material, decisions)
    with pytest.raises(ValueError, match='revoked|revocation'):
        assemble(development, hierarchy, reviewed, material, decisions,
                 revoked_hierarchy_sha256=[canonical_sha256(result)])


def test_host_packet_and_decision_pins_are_not_read_from_their_payloads(tmp_path):
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    arguments = dict(packet=material, decisions=decisions, development_snapshot=development,
        development_hierarchy=hierarchy, reviewed_snapshot=reviewed, source_ledger=LEDGER,
        repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(hierarchy),
        expected_packet_sha256='0' * 64, expected_decisions_sha256=canonical_sha256(decisions))
    with pytest.raises(ValueError, match='pin|packet'):
        api().assemble_reviewed_knowledge_hierarchy(**arguments)
    arguments.update(expected_packet_sha256=canonical_sha256(material), expected_decisions_sha256='0' * 64)
    with pytest.raises(ValueError, match='pin|decision'):
        api().assemble_reviewed_knowledge_hierarchy(**arguments)


@pytest.mark.parametrize('strategy', ['A', 'B', 'C'])
@pytest.mark.parametrize('phase', ['initial', 'retry', 'repair'])
def test_assembled_classification_feeds_existing_six_module_retrieval_receipts(tmp_path, strategy, phase):
    """Synthetic review and six-module input; no provider call or real activation."""
    from sylph_tr.generation.search.retrieval_search import (
        prepare_retrieval_search_context, validate_retrieval_search_context,
    )
    from unit.test_knowledge_hierarchy_runtime import host_policy
    from unit.test_knowledge_hierarchy_routing import config
    from unit.test_layer1_retrieval import bundle
    development, hierarchy, reviewed, material, decisions = completed_inputs(tmp_path)
    result = assemble(development, hierarchy, reviewed, material, decisions)
    classification = validate_knowledge_hierarchy(result, snapshot=reviewed, namespace='formal',
        source_ledger=LEDGER, repository_root=ROOT, expected_hierarchy_sha256=canonical_sha256(result))
    policy = host_policy(reviewed)
    context = prepare_retrieval_search_context(natural_language='public synthetic H10 fixture',
        candidate_id='synthetic-h10-classification-consumer', phase=phase, rag_enabled=True,
        layer1_output=bundle(), layer1_query_strategy=strategy, layer1_query_revision='1.8',
        query_analysis_revision='1.1', document_analysis_revision='1.2',
        trusted_catalog=reviewed.documents, benchmark_policy=policy,
        knowledge_hierarchy=classification, hierarchy_routing=config(), delivery_token_budget=16000)
    assert context['binding']['knowledge_hierarchy_sha256'] == canonical_sha256(result)
    assert context['binding']['phase'] == phase
    assert context['query_context']['layer1']['strategy'] == strategy
    assert set(context['ranking']['knowledge_hierarchy']['route']['query_modules']) == {
        query['id'] for query in context['query_context']['layer1']['queries']}
    assert context['retrieval']['proof_authority'] == 'none'
    assert all(row['execution_authorized'] is False for row in context['prompt_context']['knowledge_applicability'].values())
    validate_retrieval_search_context(context, benchmark_policy=policy)
