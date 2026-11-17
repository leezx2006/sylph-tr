"""An experimental child is never a reviewed or production candidate."""
from copy import deepcopy
import importlib

import pytest

from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_schema import FIELDS
from tests.layer1_constraint_cases import wire_case
from tests.layer1_cases import known, unknown


PATH = '/structure/modules/goals/functional_facts/0/fields/when'


def api():
    return importlib.import_module('sylph_tr.requirements.layer1_semantic_experiment')


def case():
    request, parent = wire_case()
    source = request['natural_language'] + ' Alice MUST accept the message only if the signature is valid.'
    fields = {k: unknown() for k in FIELDS['function']}
    fields.update(subject=known('alice'), peer=known('bob'), data=known(['m']),
                  behavior=known('Alice MUST accept the message'))
    parent['structure']['modules']['goals']['functional_facts'] = [{'id': 'accept', 'kind': 'function',
        'fields': fields, 'source': {'kind': 'original_explicit', 'citation_ids': ['source_0001']}}]
    parent['structure']['statements'][0]['fact_ids'].append('accept')
    return source, parent


def context(source, parent, **kwargs):
    ids = [s['statement_id'] for s in build_language_relation_record(source)['statements']]
    return api().build_experiment_context(parent, source=source, source_statement_ids=ids,
        allowed_paths=kwargs.pop('allowed_paths', [PATH]), original_response={'fixture': 'hand_authored'}, **kwargs)


def patch(source, ctx, value=None):
    return {'schema_version': 'sylph-tr.layer1-semantic-experiment-patch/1.0',
        'context_sha256': ctx['context_sha256'], 'decision': 'patch',
        'reason': 'Hand-authored fixture for the experimental host path.',
        'edits': [{'op': 'replace', 'path': PATH,
            'value': value if value is not None else known('the signature is valid'),
            'source_segment_ids': ['source_0001'], 'reason': 'Retain explicit condition.',
            'evidence': [{'document_id': 'original', 'start': 0, 'end': len(source), 'quote': source}]}],
        'affected_entities': [{'kind': 'fact', 'id': 'accept'}]}


def apply(source, parent, ctx, proposal):
    return api().apply_experiment_patch(parent, proposal, ctx, source=source,
        original_response={'fixture': 'hand_authored'})


def test_unconfirmed_suspicion_can_produce_atomic_isolated_child():
    source, parent = case(); before = deepcopy(parent)
    ctx = context(source, parent)
    child, receipt = apply(source, parent, ctx, patch(source, ctx))
    assert parent == before
    assert child['structure']['modules']['goals']['functional_facts'][0]['fields']['when']['value'] == 'the signature is valid'
    assert receipt['authority'] == 'isolated_experiment_not_production_review'
    assert receipt['inspection']['schema_passed']
    assert receipt['semantic_fidelity_passed'] is False
    assert receipt['handoff_authorized'] is False
    assert receipt['model_generated'] is None  # The host cannot attest the caller's origin.
    assert receipt['dependency_impact']['after']['recheck_ids']


@pytest.mark.parametrize('fault', ['scope', 'delete', 'evidence', 'affected_entities', 'key_type', 'stale'])
def test_bad_patch_is_rejected_and_parent_unchanged(fault):
    source, parent = case(); before = deepcopy(parent)
    ctx = context(source, parent); proposal = patch(source, ctx)
    if fault == 'scope': proposal['edits'][0]['path'] = '/structure/modules/cryptography/facts/0/fields/key'
    if fault == 'delete': proposal['edits'][0]['op'] = 'remove'
    if fault == 'evidence': proposal['edits'][0]['evidence'][0]['quote'] = 'Invented evidence'
    if fault == 'affected_entities': proposal['affected_entities'] = []
    if fault == 'key_type': proposal['edits'][0]['value'] = known(['sk'])
    if fault == 'stale': parent['structure']['objects'][0]['name'] = 'changed_parent'; before = deepcopy(parent)
    with pytest.raises(ValueError): apply(source, parent, ctx, proposal)
    assert parent == before


@pytest.mark.parametrize('invalid', [None, [], 7, 'not a patch'])
def test_invalid_patch_container_produces_controlled_diagnostic(invalid):
    source, parent = case(); ctx = context(source, parent)
    with pytest.raises(ValueError, match='patch_schema'):
        apply(source, parent, ctx, invalid)


def test_modal_downgrade_or_condition_erasure_is_not_a_repair():
    source, parent = case()
    behavior = PATH.replace('/when', '/behavior')
    ctx = context(source, parent, allowed_paths=[behavior])
    proposal = patch(source, ctx, known('Alice MAY accept the message'))
    proposal['edits'][0]['path'] = behavior
    with pytest.raises(ValueError, match='preservation'):
        apply(source, parent, ctx, proposal)
    parent['structure']['modules']['goals']['functional_facts'][0]['fields']['when'] = known('the signature is valid')
    ctx = context(source, parent)
    with pytest.raises(ValueError, match='preservation'):
        apply(source, parent, ctx, patch(source, ctx, unknown()))


def test_second_round_requires_bound_parent_receipt_and_third_is_rejected():
    source, parent = case(); ctx = context(source, parent)
    child, receipt = apply(source, parent, ctx, patch(source, ctx))
    ctx2 = context(source, child, round_index=2, previous_receipt=receipt)
    assert ctx2['parent_receipt_sha256'] == receipt['receipt_sha256']
    with pytest.raises(ValueError, match='budget'):
        context(source, child, round_index=3, previous_receipt=receipt)
    with pytest.raises(ValueError, match='binding'):
        context(source, parent, round_index=2, previous_receipt=receipt)


def test_information_needed_keeps_parent_and_is_recorded_without_approval():
    source, parent = case(); ctx = context(source, parent)
    proposal = patch(source, ctx)
    proposal.update(decision='information_needed', edits=[], affected_entities=[])
    child, receipt = apply(source, parent, ctx, proposal)
    assert child == parent and receipt['decision'] == 'information_needed'
    assert receipt['handoff_authorized'] is False


def test_false_identity_relation_can_be_removed_only_with_explicit_local_permission():
    source, parent = case()
    relation = {'id': 'bad_identity', 'kind': 'same_as', 'from_id': 'alice', 'to_id': 'bob',
                'source': {'kind': 'model_interpretation', 'citation_ids': ['source_0001']}}
    parent['structure']['relations'].append(relation)
    permission = {'path': '/structure/relations/0', 'id': 'bad_identity',
                  'source_segment_ids': ['source_0001'], 'reason': 'Unsupported identity proposal; experiment only'}
    ctx = context(source, parent, allowed_paths=['/structure/relations/0'], removal_permissions=[permission])
    proposal = patch(source, ctx)
    proposal['edits'][0].update(op='remove_identity', path='/structure/relations/0', value={'id': 'bad_identity'})
    proposal['affected_entities'] = [{'kind': 'relation', 'id': 'bad_identity'}]
    child, receipt = apply(source, parent, ctx, proposal)
    assert not child['structure']['relations']
    assert parent['structure']['relations'] == [relation]
    assert receipt['handoff_authorized'] is False
    with pytest.raises(ValueError, match='scope'):
        context(source, parent, allowed_paths=['/structure/relations/0'])
    parent['structure']['relations'][0].update(kind='before', from_id='sign_m', to_id='accept')
    with pytest.raises(ValueError, match='scope'):
        context(source, parent, allowed_paths=['/structure/relations/0'], removal_permissions=[permission])


def test_new_object_requires_paired_reference_and_cannot_add_storage():
    source, parent = case()
    path = '/structure/objects/-'
    permission = {'path': path, 'id': 'new_data', 'kind': 'object', 'entity_type': 'data',
                  'source_segment_ids': ['source_0001'], 'reason': 'Explicit isolated object proposal'}
    ctx = context(source, parent, allowed_paths=[path], addition_permissions=[permission])
    proposal = patch(source, ctx)
    obj = {'id': 'new_data', 'kind': 'data', 'name': 'the message', 'aliases': [],
           'scope': known('s1'), 'source': {'kind': 'original_explicit', 'citation_ids': ['source_0001']}}
    proposal['edits'][0].update(op='append', path=path, value=obj)
    proposal['affected_entities'] = [{'kind': 'object', 'id': 'new_data'}]
    with pytest.raises(ValueError, match='connect'):
        apply(source, parent, ctx, proposal)
    data_path = PATH.replace('/when', '/data')
    ctx = context(source, parent, allowed_paths=[path, data_path], addition_permissions=[permission])
    proposal['context_sha256'] = ctx['context_sha256']
    replacement = deepcopy(proposal['edits'][0]); replacement.update(op='replace', path=data_path, value=known(['new_data']))
    proposal['edits'].append(replacement)
    proposal['affected_entities'].append({'kind': 'fact', 'id': 'accept'})
    child, receipt = apply(source, parent, ctx, proposal)
    assert child['structure']['objects'][-1] == obj
    assert receipt['handoff_authorized'] is False
    permission['entity_type'] = 'state'
    with pytest.raises(ValueError, match='scope'):
        context(source, parent, allowed_paths=[path], addition_permissions=[permission])
