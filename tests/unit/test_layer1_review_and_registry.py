from copy import deepcopy
import pytest

from unit.test_layer1_source_repair import original, patch_for, reviewed_context
from unit.test_layer1_source_agreement import _finding, _response
from sylph_tr.requirements.source_agreement import build_source_agreement_request, validate_source_agreement_response
from sylph_tr.requirements.layer1_source_repair import inspect_candidate, build_repair_context, apply_repair_patch


def agreement_case():
    request, raw, candidate = original('totp')
    query = build_source_agreement_request(candidate, request['natural_language'])
    report = validate_source_agreement_response(query, _response(query, findings=[_finding()]))
    return request, raw, candidate, report


def test_model_suspicion_does_not_authorize_a_cell_edit():
    request, raw, candidate, report = agreement_case()
    inspected = inspect_candidate(candidate, source_text=request['natural_language'], source_agreement=report)
    assert _finding()['path'] not in inspected['allowed']['cell_paths']
    assert inspected['semantic_suspicions'][0]['state'] == 'pending_review'


def test_review_is_bound_to_candidate_and_requires_explicit_transitions():
    from sylph_tr.requirements.source_review import create_review, transition_review
    request, raw, candidate, report = agreement_case()
    review = create_review(candidate, request['natural_language'], report)
    identity = review['findings'][0]['id']
    decision = {'review_sha256': review['review_sha256'], 'decisions': [
        {'id': identity, 'state': 'confirmed_error', 'reason': 'The source limits the rejection scope',
         'source_segment_ids': ['source_0008']}], 'source_assessment': 'not_reviewed'}
    revised = transition_review(review, decision, candidate, request['natural_language'])
    assert revised['findings'][0]['state'] == 'confirmed_error'
    assert not revised['handoff_ready']
    inspected = inspect_candidate(candidate, source_text=request['natural_language'],
                                  source_agreement=report, source_review=revised)
    assert _finding()['path'] in inspected['allowed']['cell_paths']
    changed = deepcopy(candidate)
    changed['structure']['objects'][0]['name'] += ' changed'
    with pytest.raises(ValueError, match='binding'):
        transition_review(review, decision, changed, request['natural_language'])
    with pytest.raises(ValueError, match='binding'):
        transition_review(revised, decision, candidate, request['natural_language'])


def test_registry_allocates_ids_without_merging_names_and_constrains_reference_types():
    from sylph_tr.requirements.object_registry import build_registry, constrained_extraction_schema
    from sylph_tr.generation.json_schema import validate_json_schema
    request, raw, candidate = original('totp')
    objects = deepcopy(candidate['structure']['objects'])
    duplicate_name = deepcopy(objects[0]); duplicate_name['id'] = 'another_prover'
    objects.append(duplicate_name)
    registry = build_registry({'objects': objects}, request['natural_language'])
    assert len(registry['objects']) == len(objects)
    assert registry['handle_to_id'][objects[0]['id']] != registry['handle_to_id']['another_prover']
    assert registry == build_registry({'objects': list(reversed(objects))}, request['natural_language'])
    schema = constrained_extraction_schema(request['natural_language'], registry)
    cell = schema['$defs']['cell_key']['anyOf'][0]['properties']['value']
    role_id = registry['handle_to_id'][objects[0]['id']]
    assert not validate_json_schema(role_id, cell)['passed']
    assert validate_json_schema(registry['handle_to_id']['key_shared_secret'], cell)['passed']


def test_dependency_graph_follows_indirect_references_and_ignores_text_coincidence():
    from sylph_tr.requirements.layer1_dependencies import build_dependency_graph, impact_for_nodes
    request, raw, candidate = original('totp')
    graph = build_dependency_graph(candidate)
    impact = impact_for_nodes(graph, ['role_prover'])
    assert 'role_prover' in impact['changed_ids']
    assert any(node.startswith('fact_') for node in impact['recheck_ids'])
    assert any(row['id'] in impact['recheck_ids'] for row in candidate['structure']['statements'])
    changed = deepcopy(candidate)
    changed['structure']['modules']['participants']['facts'][0]['fields']['duties']['value'] = 'unused_object'
    assert not any(edge['target'] == 'unused_object' for edge in build_dependency_graph(changed)['edges'])


def test_unreviewed_fact_deletion_cannot_commit():
    request, raw, candidate = original('totp')
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    context = build_repair_context(request, raw, candidate, inspection, round_index=1)
    patch = patch_for('totp', context, candidate)
    patch['edits'] = patch['edits'][:1]
    before = deepcopy(candidate)
    with pytest.raises(ValueError, match='scope'):
        apply_repair_patch(candidate, patch, context, source_text=request['natural_language'], original_response=raw)
    assert candidate == before


def test_new_object_handle_is_allocated_by_host_and_paired_references_are_atomic():
    request, raw, candidate = original('dpop')
    context = reviewed_context('dpop', request, raw, candidate)
    patch = patch_for('dpop', context, candidate)
    added = patch['edits'][1]
    path = patch['edits'][2]['path']
    patch['edits'][1] = {'op':'add_registered_object', 'path':path, 'object':added['object'],
        'affected_reference_paths':[path], 'source_segment_ids':added['source_segment_ids'], 'reason':added['reason']}
    revised, receipt = apply_repair_patch(candidate,patch,context,
                                          source_text=request['natural_language'],original_response=raw)
    host_id = receipt['registered_objects']['message_dpop_proof']
    assert host_id.startswith('obj_')
    assert revised['structure']['modules']['interaction']['facts'][0]['fields']['message']['value']==host_id
    bad = deepcopy(patch); bad['edits'][1]['affected_reference_paths']=[]
    with pytest.raises(ValueError,match='references'):
        apply_repair_patch(candidate,bad,context,source_text=request['natural_language'],original_response=raw)


def test_patch_diagnostic_index_stays_at_original_wire_position_after_registered_object():
    request, raw, candidate = original('dpop')
    context = reviewed_context('dpop', request, raw, candidate)
    patch = patch_for('dpop', context, candidate)
    added = patch['edits'][1]
    path = patch['edits'][2]['path']
    patch['edits'][1] = {'op': 'add_registered_object', 'path': path,
        'object': added['object'], 'affected_reference_paths': [path],
        'source_segment_ids': added['source_segment_ids'], 'reason': added['reason']}
    key_path = next(p for p in context['allowed']['cell_paths'] if p != path)
    from sylph_tr.requirements.layer1_source_repair import _cell_target
    fact, _, _ = _cell_target(candidate, key_path)
    patch['edits'].append({'op': 'replace_cell', 'path': key_path,
        'value': {'status': 'specified', 'value': [], 'question': ''},
        'source_segment_ids': fact['source']['citation_ids'], 'reason': 'Fixture invalid cell'})
    with pytest.raises(ValueError) as caught:
        apply_repair_patch(candidate, patch, context,
                           source_text=request['natural_language'], original_response=raw)
    assert caught.value.diagnostic['edit_index'] == 3


def test_review_without_its_agreement_cannot_supply_authority():
    from sylph_tr.requirements.source_review import create_review
    request,raw,candidate,report = agreement_case()
    with pytest.raises(ValueError,match='binding'):
        inspect_candidate(candidate,source_text=request['natural_language'],
                          source_review=create_review(candidate,request['natural_language'],report))


def test_empty_registry_cannot_allow_a_specified_reference():
    from sylph_tr.requirements.object_registry import build_registry, constrained_extraction_schema
    from sylph_tr.generation.json_schema import validate_json_schema
    request,_,_ = original('totp')
    registry=build_registry({'objects':[]},request['natural_language'])
    schema=constrained_extraction_schema(request['natural_language'],registry)
    assert not validate_json_schema('invented_key',schema['$defs']['cell_key']['anyOf'][0]['properties']['value'])['passed']


def test_dependency_cycles_terminate_and_keep_all_recheck_nodes():
    from sylph_tr.requirements.layer1_dependencies import build_dependency_graph, impact_for_nodes
    _,_,candidate=original('totp')
    graph=build_dependency_graph(candidate)
    graph['edges'] += [{'owner':'cycle_a','target':'cycle_b','kind':'recheck'},
                       {'owner':'cycle_b','target':'cycle_a','kind':'recheck'},
                       {'owner':'cycle_c','target':'cycle_b','kind':'recheck'}]
    impact=impact_for_nodes(graph,['cycle_a'])
    assert impact['recheck_ids']==['cycle_b','cycle_c']
