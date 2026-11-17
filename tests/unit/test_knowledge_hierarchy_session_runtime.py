"""Synthetic review/confirmation fixtures through real hierarchy and six-module consumers."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
from sylph_tr.rag.knowledge_hierarchy_review import hierarchy_review_decisions_template
from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input
from unit._knowledge_hierarchy_fixture import development_inputs, formal_inputs, ROOT, LEDGER, write
from unit._session_source_fixture import session_handoff
from unit.test_knowledge_hierarchy_review import packet, assemble
from unit.test_knowledge_hierarchy_session_fields import session_fields_value, validate
from unit.test_knowledge_hierarchy_runtime import host_policy
from unit.test_knowledge_hierarchy_routing import config as routing_config
from unit.test_reviewed_card_runtime_config import _config


def assembled_inputs(tmp_path):
    development, old = development_inputs()
    value = session_fields_value(old)
    reviewed, _old_formal = formal_inputs(tmp_path)
    material = packet(development, value)
    decisions = hierarchy_review_decisions_template(material)
    selected = {c['document_id'] for c in reviewed.documents}
    for row in decisions['entries']:
        if row['document_id'] in selected:
            row.update(disposition='accepted', reviewer_id='synthetic-h22-contract-reviewer',
                review_notes='Synthetic contract test only; not independent human review.',
                layer_fidelity='accepted', module_field_fidelity='accepted', relation_fidelity='accepted',
                source_traceability='accepted', permission_boundary='accepted')
    result = assemble(development, value, reviewed, material, decisions)
    return reviewed, result, validate(reviewed, result)


@pytest.mark.parametrize('strategy', ['A', 'B', 'C'])
@pytest.mark.parametrize('phase', ['initial', 'retry', 'repair'])
def test_source_session_and_versioned_classification_reach_actual_layer2_packet(tmp_path, strategy, phase):
    snapshot, value, hierarchy = assembled_inputs(tmp_path)
    bundle = session_handoff()
    policy = host_policy(snapshot)
    context = prepare_retrieval_search_context(natural_language='synthetic session-contract fixture',
        candidate_id='synthetic-h22-session', phase=phase, rag_enabled=True,
        layer1_output=bundle, layer1_query_strategy=strategy, layer1_query_revision='1.8',
        query_analysis_revision='1.1', document_analysis_revision='1.2',
        trusted_catalog=snapshot.documents, benchmark_policy=policy,
        knowledge_hierarchy=hierarchy, hierarchy_routing=routing_config(), delivery_token_budget=16000)
    validate_retrieval_search_context(context, benchmark_policy=policy)
    payload = build_layer2_input(bundle, operation_contract={}, retrieval_context=context['prompt_context'])
    validate_layer2_input(payload)
    assert payload['layer1_output']['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
    session = next(f for f in payload['layer1_output']['structure']['modules']['participants']['facts']
                   if f['kind'] == 'session')
    assert session['fields']['identity_values']['value'] == ['nonce']
    assert session['fields']['creation_facts']['value'] == ['create_session_nonce']
    assert context['binding']['knowledge_hierarchy_sha256'] == canonical_sha256(value)
    row = next(e for e in context['ranking']['knowledge_hierarchy']['route']['entries']
               if e['document_id'] == 'knowledge-jws-key-trust')
    assert 'session.identity_values' in row['module_field_refs']['participants']
    assert context['retrieval']['proof_authority'] == 'none'
    assert payload['source_context']['documents'] == bundle['source_documents']
    assert value['origin']['schema_version'] == 'sylph-tr.knowledge-hierarchy/1.1'


def test_old_review_decisions_cannot_be_rebound_to_new_packet_even_after_repinning(tmp_path):
    development, old = development_inputs()
    reviewed, _ = formal_inputs(tmp_path)
    old_packet = packet(development, old)
    decisions = hierarchy_review_decisions_template(old_packet)
    new = session_fields_value(old)
    new_packet = packet(development, new)
    decisions['review_packet_sha256'] = canonical_sha256(new_packet)
    with pytest.raises(ValueError, match='stale review subject'):
        assemble(development, new, reviewed, new_packet, decisions)


def test_existing_host_loader_reopens_new_classification_and_rejects_postload_mapping_change(tmp_path):
    snapshot, value, hierarchy = assembled_inputs(tmp_path)
    hierarchy_path = tmp_path / 'hierarchy.json'
    write(hierarchy_path, value)
    write(tmp_path / 'hierarchy-revocations.json', {'schema_version': 'sylph-tr.knowledge-hierarchy-revocations/1.0',
        'revoked_hierarchy_sha256': []})
    write(tmp_path / 'revocations.json', {'schema_version': 'sylph-tr.rag-revocations/1.0', 'revoked_release_sha256': []})
    config = _config(tmp_path)
    config.update(schema_version='sylph-tr.reviewed-card-runtime/1.2', layer1_query_strategy='B',
        release_path=str(tmp_path / 'synthetic-release.json'), expected_release_sha256=snapshot.release.release_sha256,
        source_ledger_path=str(LEDGER), expected_source_ledger_sha256=snapshot.source_ledger_sha256,
        revocations_path=str(tmp_path / 'revocations.json'), knowledge_hierarchy_path=str(hierarchy_path),
        expected_knowledge_hierarchy_sha256=hierarchy.hierarchy_sha256,
        knowledge_hierarchy_revocations_path=str(tmp_path / 'hierarchy-revocations.json'),
        knowledge_hierarchy_routing=routing_config(), forbidden_source_ids=[], delivery_token_budget=16000)
    path = tmp_path / 'host.json'
    write(path, config)
    runtime = load_reviewed_card_runtime(path, repository_root=ROOT)
    runtime.revalidate()
    restarted = load_reviewed_card_runtime(path, repository_root=ROOT)
    assert restarted.knowledge_hierarchy == runtime.knowledge_hierarchy
    assert restarted.index is None and restarted.query_engine is None
    changed = deepcopy(value)
    changed['entries'][0]['module_field_refs']['participants'].remove('session.identity_values')
    write(hierarchy_path, changed)
    with pytest.raises(ValueError, match='hierarchy|pin'):
        runtime.revalidate()
