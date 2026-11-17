"""Synthetic session transport cases; no source interpretation is independently reviewed."""
from copy import deepcopy

import pytest

from unit._session_source_fixture import session_wire_inputs, specified
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_extraction import (
    anchored_extraction_schema, compile_anchored_extraction,
)
from sylph_tr.requirements.layer1_schema import ARRAY_FIELDS, FIELDS, REFERENCE_KINDS, iter_facts
from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
from sylph_tr.requirements.layer1_shape_repair import (
    apply_shape_repair_patch, build_shape_repair_context,
)
from sylph_tr.requirements.layer1_source_repair import (
    apply_repair_patch, build_repair_context, inspect_candidate,
)
from sylph_tr.requirements.layer1_source_versions import append_source_document, create_source_version
from sylph_tr.requirements.object_registry import (
    build_registry, constrained_extraction_schema, inspect_registry_proposal,
    object_proposal_schema, synchronize_registry, validate_registry,
)


def _multi_session_case():
    request, candidate = session_wire_inputs()
    version = append_source_document(create_source_version(request['natural_language']),
        document_id='choice_1', source_kind='modeling_choice',
        text='For this synthetic test, retain the requester nonce as session identity.',
        parent_candidate_sha256=canonical_sha256(candidate))
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.6'
    candidate['source_version_sha256'] = version['source_version_sha256']
    structure = candidate['structure']
    for row in [*structure['objects'], *(fact for _, _, fact in iter_facts(structure)),
                *structure['relations'], *structure['statements'], *structure['logic_groups']]:
        row['source']['document_id'] = 'original'
        row['source']['citation_ids'] = ['original__' + identity
                                         for identity in row['source']['citation_ids']]
    for row in candidate['sections'].values():
        row['citation_ids'] = ['original__' + identity for identity in row['citation_ids']]
    return version, candidate


def _registered_candidate(candidate, source, *, revision=None):
    registry = build_registry({'objects': deepcopy(candidate['structure']['objects'])},
                              source, revision=revision)
    registered = deepcopy(candidate)
    mapping = registry['handle_to_id']
    registered['structure']['objects'] = deepcopy(registry['objects'])
    for _, _, fact in iter_facts(registered['structure']):
        for field, cell in fact['fields'].items():
            descriptor = FIELDS[fact['kind']][field]
            if descriptor in REFERENCE_KINDS and cell['status'] == 'specified':
                cell['value'] = ([mapping.get(value, value) for value in cell['value']]
                    if descriptor in ARRAY_FIELDS else mapping.get(cell['value'], cell['value']))
    for row in registered['structure']['relations']:
        for key in ('from_id', 'to_id'):
            row[key] = mapping.get(row[key], row[key])
    return registered, registry


def _session_fact(candidate):
    return next(fact for _, _, fact in iter_facts(candidate['structure'])
                if fact['id'] == 'session_definition')


@pytest.mark.parametrize('multidocument', [False, True])
def test_explicit_session_registry_schema_accepts_registered_session_references(multidocument):
    if multidocument:
        source, candidate = _multi_session_case()
        revision = '2.6'
    else:
        request, candidate = session_wire_inputs()
        source, revision = request['natural_language'], '2.5'
    assert validate_json_schema({'objects': candidate['structure']['objects']},
        object_proposal_schema(source, revision=revision))['passed']
    registered, registry = _registered_candidate(candidate, source)
    schema = constrained_extraction_schema(source, registry, revision=revision)
    assert validate_json_schema(registered, schema)['passed']
    assert _session_fact(registered)['fields']['creation_facts']['value'] == ['create_session_nonce']

    wrong_type = deepcopy(registered)
    _session_fact(wrong_type)['fields']['session'] = specified(registry['handle_to_id']['requester'])
    assert not validate_json_schema(wrong_type, schema)['passed']
    changed_table = deepcopy(registered)
    changed_table['structure']['objects'][0]['name'] = 'An unregistered replacement'
    assert not validate_json_schema(changed_table, schema)['passed']


@pytest.mark.parametrize('multidocument', [False, True])
def test_default_registry_contract_does_not_silently_accept_session_facts(multidocument):
    if multidocument:
        source, candidate = _multi_session_case()
    else:
        request, candidate = session_wire_inputs()
        source = request['natural_language']
    registered, registry = _registered_candidate(candidate, source)
    assert not validate_json_schema(registered, constrained_extraction_schema(source, registry))['passed']


@pytest.mark.parametrize('multidocument,wrong_revision', [(False, '2.6'), (True, '2.5')])
def test_registry_rejects_extraction_revision_from_wrong_source_topology(multidocument, wrong_revision):
    if multidocument:
        source, candidate = _multi_session_case()
    else:
        request, candidate = session_wire_inputs()
        source = request['natural_language']
    _, registry = _registered_candidate(candidate, source)
    with pytest.raises(ValueError):
        object_proposal_schema(source, revision=wrong_revision)
    with pytest.raises(ValueError):
        constrained_extraction_schema(source, registry, revision=wrong_revision)


def _repair_case():
    request, candidate = session_wire_inputs()
    # Deliberately mistype only the explicit session reference. The source and
    # corrected session object remain the machine-authored fixture's proposal.
    _session_fact(candidate)['fields']['session'] = specified('requester')
    raw = {'synthetic_provider_output': deepcopy(candidate)}
    inspection = inspect_candidate(candidate, source_text=request['natural_language'], revision='2.5')
    context = build_repair_context(request, raw, candidate, inspection, round_index=1)
    facts = candidate['structure']['modules']['participants']['facts']
    index = next(index for index, fact in enumerate(facts) if fact['id'] == 'session_definition')
    path = f'/structure/modules/participants/facts/{index}/fields/session'
    assert path in context['allowed']['cell_paths']
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Synthetic typed reference correction only', 'edits': [{
            'op': 'replace_cell', 'path': path, 'value': specified('session'),
            'source_segment_ids': _session_fact(candidate)['source']['citation_ids'],
            'reason': 'Restore the declared session object rather than a role'}]}
    return request, raw, candidate, context, patch


def test_session_reference_repair_uses_session_schema_at_context_and_postcheck():
    request, raw, candidate, context, patch = _repair_case()
    before = deepcopy(candidate)
    revised, receipt = apply_repair_patch(candidate, patch, context,
        source_text=request['natural_language'], original_response=raw)
    canonical, _ = compile_anchored_extraction(revised, source_text=request['natural_language'])
    assert _session_fact(canonical)['fields']['session']['value'] == 'session'
    assert _session_fact(canonical)['fields']['creation_facts']['value'] == ['create_session_nonce']
    assert revised['schema_version'] == 'sylph-tr.layer1-extraction/2.5'
    assert revised['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['semantic_fidelity_passed'] is False
    assert candidate == before
    assert context['schema_sha256'] == canonical_sha256(
        anchored_extraction_schema(request['natural_language'], revision='2.5'))


def test_session_repair_context_rejects_diagnostics_from_the_old_contract():
    request, raw, candidate, _, _ = _repair_case()
    old_inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    with pytest.raises(ValueError, match='binding'):
        build_repair_context(request, raw, candidate, old_inspection, round_index=1)


def test_session_repair_rejects_resealed_context_with_old_schema_hash():
    request, raw, candidate, context, patch = _repair_case()
    context['schema_sha256'] = canonical_sha256(
        anchored_extraction_schema(request['natural_language'], revision='2.3'))
    context['context_sha256'] = canonical_sha256({key: value for key, value in context.items()
                                               if key != 'context_sha256'})
    patch['context_sha256'] = context['context_sha256']
    with pytest.raises(ValueError, match='binding'):
        apply_repair_patch(candidate, patch, context,
            source_text=request['natural_language'], original_response=raw)


@pytest.mark.parametrize('path,value', [
    ('/schema_version', 'sylph-tr.layer1-extraction/2.3'),
    ('/structure/schema_version', 'sylph-tr.layer1-structure/1.2'),
])
def test_session_repair_cannot_rewrite_contract_versions(path, value):
    request, raw, candidate, context, patch = _repair_case()
    before = deepcopy(candidate)
    patch['edits'][0]['path'] = path
    patch['edits'][0]['value'] = specified(value)
    with pytest.raises(ValueError):
        apply_repair_patch(candidate, patch, context,
            source_text=request['natural_language'], original_response=raw)
    assert candidate == before


def test_session_repair_does_not_expand_the_two_round_budget():
    request, raw, candidate, _, _ = _repair_case()
    inspection = inspect_candidate(candidate, source_text=request['natural_language'], revision='2.5')
    with pytest.raises(ValueError, match='budget'):
        build_repair_context(request, raw, candidate, inspection, round_index=3)


def _shape_case():
    request, good = session_wire_inputs()
    parent = deepcopy(good)
    _session_fact(parent)['fields'] = None
    raw = {'synthetic_provider_output': deepcopy(parent)}
    inspection = inspect_candidate(parent, source_text=request['natural_language'], revision='2.5')
    context = build_shape_repair_context(request, raw, parent, inspection, round_index=1)
    facts = good['structure']['modules']['participants']['facts']
    index = next(index for index, fact in enumerate(facts) if fact['id'] == 'session_definition')
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore only synthetically damaged session fields', 'edits': [{
            'op': 'replace_malformed_container',
            'path': f'/structure/modules/participants/facts/{index}/fields',
            'value': deepcopy(_session_fact(good)['fields']), 'change_evidence': [{
                'kind': 'fact', 'id': 'session_definition',
                'source_segment_ids': _session_fact(good)['source']['citation_ids'],
                'reason': 'Synthetic fixture restoration; no independent source review'}]}]}
    return request, good, parent, raw, context, patch


def test_session_shape_repair_preserves_unaffected_source_and_compiles_current_contract():
    request, good, parent, raw, context, patch = _shape_case()
    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)
    canonical, _ = compile_anchored_extraction(revised, source_text=request['natural_language'])
    assert revised == good
    assert _session_fact(parent)['fields'] is None
    assert _session_fact(canonical)['fields']['identity_values']['value'] == ['nonce']
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['semantic_fidelity_passed'] is False


def test_session_shape_repair_rejects_resealed_old_schema_context():
    request, _, parent, raw, context, patch = _shape_case()
    context['schema_sha256'] = canonical_sha256(
        anchored_extraction_schema(request['natural_language'], revision='2.3'))
    context['context_sha256'] = canonical_sha256({key: value for key, value in context.items()
                                               if key != 'context_sha256'})
    patch['context_sha256'] = context['context_sha256']
    with pytest.raises(ValueError, match='binding'):
        apply_shape_repair_patch(parent, patch, context,
            source_text=request['natural_language'], original_response=raw)


def test_manual_session_field_revision_keeps_exact_entity_evidence():
    request, good = session_wire_inputs()
    parent = deepcopy(good)
    _session_fact(parent)['fields']['session'] = specified('requester')
    evidence = [{'kind': 'fact', 'id': 'session_definition',
        'source_segment_ids': _session_fact(good)['source']['citation_ids'],
        'reason': 'Synthetic test decision correcting a typed reference'}]
    receipt = validate_manual_revision(parent, good, evidence, request['natural_language'])
    assert receipt['changed_entities'] == [{'kind': 'fact', 'id': 'session_definition'}]
    assert receipt['full_reconstruction'] is False
    canonical, _ = compile_anchored_extraction(good, source_text=request['natural_language'])
    assert _session_fact(canonical)['fields']['session']['value'] == 'session'


def _complete_synthetic_evidence(candidate):
    evidence = []
    for name, row in candidate['sections'].items():
        evidence.append({'kind': 'section', 'id': name,
            'source_segment_ids': row['citation_ids'], 'reason': 'Synthetic complete revision evidence'})
    structure = candidate['structure']
    for bucket, kind in (('objects', 'object'), ('relations', 'relation'),
                         ('statements', 'statement'), ('logic_groups', 'logic_group')):
        for row in structure[bucket]:
            evidence.append({'kind': kind, 'id': row['id'],
                'source_segment_ids': row['source']['citation_ids'],
                'reason': 'Synthetic complete revision evidence'})
    for _, _, fact in iter_facts(structure):
        evidence.append({'kind': 'fact', 'id': fact['id'],
            'source_segment_ids': fact['source']['citation_ids'],
            'reason': 'Synthetic complete revision evidence'})
    return evidence


def test_manual_full_revision_cannot_downgrade_an_existing_session_contract():
    request, parent = session_wire_inputs()
    candidate = deepcopy(parent)
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.3'
    candidate['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.2'
    facts = candidate['structure']['modules']['participants']['facts']
    facts[:] = [fact for fact in facts if fact['id'] != 'session_definition']
    for row in candidate['structure']['statements']:
        row['fact_ids'] = [identity for identity in row['fact_ids'] if identity != 'session_definition']
    # This is a valid old-contract proposal: reject loss of the host-selected
    # session contract, not an unrelated malformed replacement.
    compile_anchored_extraction(candidate, source_text=request['natural_language'])
    with pytest.raises(ValueError):
        validate_manual_revision(parent, candidate, _complete_synthetic_evidence(candidate),
                                 request['natural_language'])


def test_manual_session_revision_cannot_hide_structure_version_change_in_entity_diff():
    request, parent = session_wire_inputs()
    candidate = deepcopy(parent)
    _session_fact(candidate)['fields']['creation_facts'] = {
        'status': 'not_stated', 'value': None, 'question': 'Which operation creates this identity?'}
    candidate['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.2'
    evidence = [{'kind': 'fact', 'id': 'session_definition',
        'source_segment_ids': _session_fact(candidate)['source']['citation_ids'],
        'reason': 'Synthetic change; evidence cannot authorize a contract switch'}]
    with pytest.raises(ValueError):
        validate_manual_revision(parent, candidate, evidence, request['natural_language'])


def test_single_session_registry_version_support_does_not_grant_source_authority():
    request, candidate = session_wire_inputs()
    source = request['natural_language']
    # Synthetic negative source case: the shared 2.5 type schema permits this
    # label, but an original-only source cannot authorize a modeling choice.
    # Registry acceptance below checks version/type support, not source admission.
    nonce = next(row for row in candidate['structure']['objects'] if row['id'] == 'nonce')
    nonce['source']['kind'] = 'modeling_choice'
    assert validate_json_schema(candidate, anchored_extraction_schema(source, revision='2.5'))['passed']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    registry = build_registry(proposal, source, revision='2.5')
    inspected = inspect_registry_proposal(proposal, source, revision='2.5')
    assert inspected['schema_passed'] is True
    nonce_id = registry['handle_to_id']['nonce']
    assert next(row for row in registry['objects'] if row['id'] == nonce_id)['source']['kind'] == 'modeling_choice'

    # Synchronization must preserve the proposed label so the downstream source
    # gate can reject it; reordering grants no additional source authority.
    reordered = list(reversed(deepcopy(registry['objects'])))
    synchronized = synchronize_registry(registry, reordered, source, revision='2.5')
    assert synchronized['parent_registry_sha256'] == registry['registry_sha256']
    assert next(row for row in synchronized['objects'] if row['id'] == nonce_id)['source']['kind'] == 'modeling_choice'
    validate_registry(synchronized, source, revision='2.5')
    with pytest.raises(ValueError):
        validate_registry(synchronized, source, revision='2.3')
    rebound, _ = _registered_candidate(candidate, source, revision='2.5')
    with pytest.raises(ValueError) as caught:
        compile_anchored_extraction(rebound, source_text=source)
    assert caught.value.diagnostic['code'] == 'layer1.source.authority'
