"""Offline A/B/C contract tests; fixtures confer no human review authority."""
from copy import deepcopy
import importlib
import importlib.util
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer2_input import build_layer2_input
from unit.test_layer2_training import sample
from unit.test_unified_retrieval_ranking import snapshot


def api():
    name = 'sylph_tr.evaluation.layer1_rag_comparison'
    assert importlib.util.find_spec(name), 'six-module A/B/C comparison boundary is missing'
    return importlib.import_module(name)


def inputs():
    row = sample()
    return dict(case_id='case-one', model_input=row['input'],
        model_config={'provider': 'fixture', 'model': 'fixture-model', 'revision': 'test-only', 'temperature': 0},
        budget={'max_calls_per_arm': 1, 'max_message_chars': 150000, 'max_output_tokens': 4096},
        audit={'layer1_input_kind': 'synthetic_fixture', 'annotation_status': 'test_fixture_only',
               'reference_answer': 'PRIVATE_REFERENCE_MUST_NOT_BE_SENT'},
        **snapshot())


def test_all_arms_keep_full_input_and_only_deliver_the_ranked_public_evidence():
    args = inputs(); original = deepcopy(args['model_input'])
    comparison = api().prepare_abc_comparison(**args)
    assert set(comparison['arms']) == {'A', 'B', 'C'}
    for arm, record in comparison['arms'].items():
        packet = json.loads(record['messages'][1]['content'])
        assert packet['layer1_output'] == original['layer1_output']
        assert packet['source_context'] == original['source_context']
        assert packet['operation_contract'] == original['operation_contract']
        assert packet['environment_public'] == original['environment_public']
        assert packet['task_context'] == original['task_context']
        assert packet['retrieval_context'] == record['retrieval']['prompt_context']
        assert record['retrieval']['binding']['layer1_query_strategy'] == arm
        assert 'PRIVATE_REFERENCE' not in json.dumps(record['messages'])
        assert 'hidden canary' not in json.dumps(record['messages'])
        assert 'ranking' not in packet['retrieval_context']
        assert record['messages'][0]['role'] == 'system'
    assert args['model_input'] == original
    api().validate_abc_comparison(comparison, benchmark_policy=args['benchmark_policy'])


def test_relation_clarification_prompt_has_a_separate_revision_from_historical_requests():
    args = inputs()
    current = api().prepare_abc_comparison(**args)
    previous = api().prepare_abc_comparison(**args, prompt_revision='1.1')
    historical = api().prepare_abc_comparison(**args, prompt_revision='1.0')
    assert current['schema_version'] == 'sylph-tr.layer1-rag-comparison/1.2'
    assert current['prompt_revision'] == '1.2'
    assert previous['schema_version'] == 'sylph-tr.layer1-rag-comparison/1.1'
    assert previous['prompt_revision'] == '1.1'
    assert 'reviewed requirement context' in previous['arms']['A']['messages'][0]['content']
    assert 'reviewed requirement context' not in current['arms']['A']['messages'][0]['content']
    assert 'supplied structured requirement context' in current['arms']['A']['messages'][0]['content']
    assert all('field/statement/object/relation targets' in arm['messages'][0]['content']
               for arm in current['arms'].values())
    assert historical['schema_version'] == 'sylph-tr.layer1-rag-comparison/1.0'
    assert 'prompt_revision' not in historical
    assert all('field/statement/object targets' in arm['messages'][0]['content']
               for arm in historical['arms'].values())
    assert current['comparison_sha256'] != historical['comparison_sha256']
    assert current['comparison_sha256'] != previous['comparison_sha256']
    api().validate_abc_comparison(current, benchmark_policy=args['benchmark_policy'])
    api().validate_abc_comparison(previous, benchmark_policy=args['benchmark_policy'])
    api().validate_abc_comparison(historical, benchmark_policy=args['benchmark_policy'])

    changed = current['arms']['B']
    changed['messages'] = deepcopy(historical['arms']['B']['messages'])
    changed['message_chars'] = len(json.dumps(changed['messages'], ensure_ascii=False,
                                             sort_keys=True, separators=(',', ':')))
    changed['request_sha256'] = canonical_sha256({
        'messages': changed['messages'], 'response_schema': changed['input']['operation_contract'],
        'model_config': current['model_config'], 'budget': current['budget']})
    current['comparison_sha256'] = canonical_sha256({k: v for k, v in current.items()
                                                    if k != 'comparison_sha256'})
    with pytest.raises(ValueError, match='comparison.request'):
        api().validate_abc_comparison(current, benchmark_policy=args['benchmark_policy'])


def test_comparison_pins_relation_first_projection_across_all_arms():
    args = inputs()
    current = api().prepare_abc_comparison(**args)
    legacy = api().prepare_abc_comparison(**args, layer1_query_revision='1.5')
    assert current['query_projection_version'] == 'sylph-tr.layer1-query-plan/1.6'
    assert all(record['retrieval']['query_context']['layer1']['schema_version']
               == current['query_projection_version'] for record in current['arms'].values())
    assert 'query_projection_version' not in legacy
    assert all(record['retrieval']['query_context']['layer1']['schema_version']
               == 'sylph-tr.layer1-query-plan/1.5' for record in legacy['arms'].values())
    assert current['comparison_sha256'] != legacy['comparison_sha256']
    api().validate_abc_comparison(current, benchmark_policy=args['benchmark_policy'])

    current['arms']['B'] = deepcopy(legacy['arms']['B'])
    current['comparison_sha256'] = canonical_sha256({k: v for k, v in current.items() if k != 'comparison_sha256'})
    with pytest.raises(ValueError, match='pairing'):
        api().validate_abc_comparison(current, benchmark_policy=args['benchmark_policy'])


def test_comparison_pins_clean_analysis_across_all_arms_without_changing_default():
    args = inputs()
    legacy = api().prepare_abc_comparison(**args, layer1_query_revision='1.7')
    clean = api().prepare_abc_comparison(**args, layer1_query_revision='1.7',
                                         query_analysis_revision='1.1')
    assert 'query_analysis_revision' not in legacy
    assert clean['query_analysis_revision'] == '1.1'
    assert all(record['retrieval']['binding']['query_analysis_revision'] == '1.1'
               for record in clean['arms'].values())
    assert clean['nonretrieval_input_sha256'] == legacy['nonretrieval_input_sha256']
    api().validate_abc_comparison(clean, benchmark_policy=args['benchmark_policy'])

    altered = deepcopy(clean)
    altered['arms']['B'] = deepcopy(legacy['arms']['B'])
    altered['comparison_sha256'] = canonical_sha256({
        key: value for key, value in altered.items() if key != 'comparison_sha256'})
    with pytest.raises(ValueError, match='query analysis|pairing'):
        api().validate_abc_comparison(altered, benchmark_policy=args['benchmark_policy'])


def test_all_arms_share_global_evidence_limits_and_rehashed_override_is_rejected():
    args = inputs()
    comparison = api().prepare_abc_comparison(**args)
    limits = {'units': 'max_units', 'operators': 'max_operators',
              'atomic_operators': 'max_atomic_operators'}
    for record in comparison['arms'].values():
        collections = record['retrieval']['ranking']['collections']
        assert {name: collections[name]['selection_limit'] for name in limits} == {
            name: comparison['query_budget'][budget_key] for name, budget_key in limits.items()}

    changed = comparison['arms']['B']['retrieval']
    changed['ranking']['collections']['units']['selection_limit'] += 1
    changed['ranking']['ranking_sha256'] = canonical_sha256({
        key: value for key, value in changed['ranking'].items() if key != 'ranking_sha256'})
    changed['context_sha256'] = canonical_sha256({
        key: value for key, value in changed.items() if key != 'context_sha256'})
    comparison['comparison_sha256'] = canonical_sha256({
        key: value for key, value in comparison.items() if key != 'comparison_sha256'})
    with pytest.raises(ValueError, match='pairing'):
        api().validate_abc_comparison(comparison, benchmark_policy=args['benchmark_policy'])


def test_reviewed_relation_is_resolved_in_every_comparison_arm():
    from unit.test_requirement_gaps import _source_bound_relation_case

    args = inputs()
    source, review_audit = _source_bound_relation_case()
    args['model_input'] = build_layer2_input(
        source, operation_contract=args['model_input']['operation_contract'],
        retrieval_context={}, environment_public=args['model_input']['environment_public'])
    args['audit'] = {'layer1_input_kind': 'reviewed_correct', 'annotation_status': 'reviewed',
                     **review_audit}
    comparison = api().prepare_abc_comparison(**args)
    for record in comparison['arms'].values():
        gaps = record['input']['retrieval_context']['dependency_context']['requirement_gaps']
        assert not any(item['id'] == 'relation/signing_key_dependency' for item in gaps['items'])
        query_plan = record['retrieval']['query_context']['layer1']
        assert query_plan['schema_version'] == 'sylph-tr.layer1-query-plan/1.6'
        assert query_plan['omitted_relation_ids'] == []
        assert any(relation['id'] == 'signing_key_dependency'
                   for query in query_plan['queries']
                   for relation in json.loads(query['text'])['relations'])
        assert record['retrieval']['binding']['relation_review_sha256'] == review_audit['relation_review']['review_sha256']
        assert 'second-reviewer' not in json.dumps(record['messages'])
        assert 'fixture-scope-reviewer' not in json.dumps(record['messages'])
        assert 'fixture-source-reviewer' not in json.dumps(record['messages'])
        assert review_audit['relation_review']['review_sha256'] not in json.dumps(record['messages'])
        assert review_audit['task_scope_review']['review_sha256'] not in json.dumps(record['messages'])
        assert review_audit['source_interpretation_review']['review_sha256'] not in json.dumps(record['messages'])
    api().validate_abc_comparison(comparison, benchmark_policy=args['benchmark_policy'])


def test_compact_whole_query_revision_keeps_three_arms_paired():
    args = inputs()
    comparison = api().prepare_abc_comparison(**args, layer1_query_revision='1.7')
    assert comparison['query_projection_version'] == 'sylph-tr.layer1-query-plan/1.7'
    assert {record['retrieval']['query_context']['layer1']['schema_version']
            for record in comparison['arms'].values()} == {'sylph-tr.layer1-query-plan/1.7'}
    assert len(comparison['arms']['A']['retrieval']['query_context']['layer1']['queries']) == 1
    api().validate_abc_comparison(comparison, benchmark_policy=args['benchmark_policy'])

    older = api().prepare_abc_comparison(**args, layer1_query_revision='1.6')
    comparison['arms']['B'] = deepcopy(older['arms']['B'])
    comparison['comparison_sha256'] = canonical_sha256({
        key: value for key, value in comparison.items() if key != 'comparison_sha256'})
    with pytest.raises(ValueError, match='pairing'):
        api().validate_abc_comparison(comparison, benchmark_policy=args['benchmark_policy'])


@pytest.mark.parametrize('mode,expected', [('synthesize_new', 'new_protocol_only_not_runtime_authorization'),
                                           ('model_existing', 'retrieval_only_fixed_model_generation_disallowed')])
def test_existing_protocol_does_not_acquire_a_generation_path(mode, expected):
    args = inputs()
    from sylph_tr.requirements.layer2_input import validate_layer2_input
    bundle = validate_layer2_input(args['model_input'])
    bundle['binding']['task_mode'] = mode
    bundle['content_sha256'] = canonical_sha256({k:v for k,v in bundle.items() if k!='content_sha256'})
    args['model_input'] = build_layer2_input(bundle, operation_contract=args['model_input']['operation_contract'],
        retrieval_context={}, environment_public=args['model_input']['environment_public'])
    comparison = api().prepare_abc_comparison(**args)
    assert comparison['generation_scope'] == expected
    assert comparison['runtime_admission_granted'] is False
    assert comparison['semantic_fidelity_verified'] is False


def test_empty_public_catalog_is_explicit_and_not_silently_a_full_rag_experiment():
    args = inputs(); args.update(trusted_catalog=[], benchmark_policy=None)
    comparison = api().prepare_abc_comparison(**args)
    assert comparison['knowledge_scope'] == 'atomic_only'
    assert comparison['public_document_count'] == 0
    assert 'public_knowledge_not_loaded' in comparison['limitations']


def test_host_catalog_does_not_claim_independent_review_from_its_contents_alone():
    args = inputs()
    assert args['trusted_catalog']
    comparison = api().prepare_abc_comparison(**args)
    assert comparison['knowledge_scope'] == 'host_configured_public_snapshot_and_atomic'
    assert 'reviewed_public_snapshot_and_atomic' not in comparison['knowledge_scope']


def test_message_budget_fails_whole_comparison_without_dropping_source_modules():
    args = inputs(); args['budget']['max_message_chars'] = 1000
    with pytest.raises(ValueError, match='message budget'):
        api().prepare_abc_comparison(**args)


@pytest.mark.parametrize('change', ['facts', 'contract', 'task_context', 'messages', 'model', 'budget', 'strategy', 'arm_missing', 'scope'])
def test_rehashing_artifact_does_not_hide_unpaired_inputs_or_requests(change):
    args = inputs(); comparison = api().prepare_abc_comparison(**args)
    b = comparison['arms']['B']
    if change == 'facts':
        b['input']['layer1_output']['sections']['participants']['text'] = 'A changed requirement'
    elif change == 'contract':
        b['input']['operation_contract'] = {'type': 'string'}
    elif change == 'task_context':
        b['input']['task_context']['instruction'] = 'A different stage instruction'
    elif change == 'messages':
        b['messages'][1]['content'] += ' external reference answer'
    elif change in {'model', 'budget'}:
        b[change] = {'different': 'per-arm override'}
    elif change == 'strategy':
        comparison['arms']['B'] = deepcopy(comparison['arms']['A'])
    elif change == 'scope':
        comparison['knowledge_scope'] = 'reviewed_public_snapshot_and_atomic'
    else:
        comparison['arms'].pop('C')
    comparison['comparison_sha256'] = canonical_sha256({k:v for k,v in comparison.items() if k!='comparison_sha256'})
    with pytest.raises(ValueError):
        api().validate_abc_comparison(comparison, benchmark_policy=args['benchmark_policy'])


def test_audit_labels_cannot_promote_pending_or_fixture_material_to_correct_input_cohort():
    args = inputs(); args['audit']['layer1_input_kind'] = 'reviewed_correct'
    with pytest.raises(ValueError, match='reviewed'):
        api().prepare_abc_comparison(**args)


def test_comparison_requires_an_explicit_catalog_even_for_an_empty_baseline():
    args = inputs(); args['trusted_catalog'] = None
    with pytest.raises(ValueError, match='explicit'):
        api().prepare_abc_comparison(**args)


def test_first_input_does_not_require_an_environment_that_has_not_been_generated():
    args = inputs(); args['model_input'].pop('environment_public')
    comparison = api().prepare_abc_comparison(**args)
    assert all('environment_public' not in arm['input'] for arm in comparison['arms'].values())


def test_legacy_public_packet_is_upgraded_consistently_for_all_comparison_arms():
    args = inputs()
    args['model_input']['schema_version'] = 'sylph-tr.layer2-input/1.0'
    args['model_input']['layer1_output'].pop('host_consistency')
    comparison = api().prepare_abc_comparison(**args)
    assert all(record['input']['schema_version'] == 'sylph-tr.layer2-input/1.1'
               and 'host_consistency' in record['input']['layer1_output']
               for record in comparison['arms'].values())
    api().validate_abc_comparison(comparison, benchmark_policy=args['benchmark_policy'])


def test_repair_comparison_preserves_candidate_and_authorized_step_in_every_arm():
    args = inputs(); args['model_input'] = sample('SemanticPlanRepair')['input']
    candidate = deepcopy(args['model_input']['candidate_context'])
    comparison = api().prepare_abc_comparison(**args)
    for arm in comparison['arms'].values():
        assert arm['input']['candidate_context'] == candidate
        assert arm['retrieval']['binding']['phase'] == 'repair'
        assert arm['retrieval']['binding']['candidate_sha256'] == canonical_sha256(candidate['candidate'])


def test_private_environment_goals_are_not_delivered_as_public_context():
    args = inputs()
    args['model_input']['environment_public']['security_goals'] = [{'name': 'PRIVATE_GOAL_SENTINEL'}]
    with pytest.raises(ValueError, match='private.*goal'):
        api().prepare_abc_comparison(**args)
