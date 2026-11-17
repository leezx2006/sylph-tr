"""Gaps cannot become facts, and reviewed sources need task-specific sufficiency."""
from copy import deepcopy
import importlib
import importlib.util

import pytest

from unit.test_layer1_retrieval import bundle
from unit.test_layer1_rag_comparison import inputs


def api():
    name = 'sylph_tr.requirements.layer1_gaps'
    assert importlib.util.find_spec(name), 'source gap classification and task sufficiency are missing'
    return importlib.import_module(name)


def _scope_review(source, scope):
    """Fixture review record; this does not attest a real reviewer identity."""
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import _relation_cites_statement

    required = set(scope['required_targets'])
    relations = source['structure']['relations']
    statements = source['structure']['statements']
    statement_decisions = []
    for statement in statements:
        identity = statement['id']
        relation_support = any('relation/' + row['id'] in required
                               and _relation_cites_statement(row, statement)
                               for row in relations)
        fact_support = any(target.split('/', 1)[0] in statement['fact_ids']
                           for target in required if '/' in target
                           and not target.startswith(('statement/', 'relation/')))
        disposition = ('required' if 'statement/' + identity in required else
                       'supporting' if relation_support or fact_support else 'out_of_scope')
        statement_decisions.append({'statement_id': identity, 'disposition': disposition,
                                    'rationale': 'Synthetic fixture scope decision.'})
    review = {
        'schema_version': 'sylph-tr.task-scope-review/1.0',
        'layer1_output_sha256': source['content_sha256'],
        'source_sha256': source['binding']['source_sha256'],
        'task_id': scope['task_id'],
        'required_targets': list(scope['required_targets']),
        'reviewer_id': 'fixture-scope-reviewer',
        'statement_decisions': statement_decisions,
        'relation_decisions': [
            {'relation_id': row['id'],
             'disposition': 'required' if 'relation/' + row['id'] in required else 'out_of_scope',
             'rationale': 'Synthetic fixture scope decision.'}
            for row in relations],
    }
    return {**review, 'review_sha256': canonical_sha256(review)}


def _source_review(source):
    """Complete test-only source interpretation decisions, not human review."""
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_schema import iter_facts

    structure = source['structure']
    fields = []
    for _, _, fact in iter_facts(structure):
        for name, cell in fact['fields'].items():
            field_id = f"{fact['id']}/{name}"
            snapshot = {'fact': fact, 'field': name,
                        'field_source': source.get('field_sources', {}).get(field_id, fact['source'])}
            fields.append({'field_id': field_id, 'snapshot_sha256': canonical_sha256(snapshot),
                           'verdict': 'accepted', 'rationale': 'Synthetic fixture field decision.'})
    review = {
        'schema_version': 'sylph-tr.source-interpretation-review/1.0',
        'layer1_output_sha256': source['content_sha256'],
        'source_sha256': source['binding']['source_sha256'],
        'reviewer_id': 'fixture-source-reviewer',
        'statement_decisions': [
            {'statement_id': row['id'], 'snapshot_sha256': canonical_sha256(row),
             'verdict': 'accepted', 'rationale': 'Synthetic fixture statement decision.'}
            for row in structure['statements']],
        'field_decisions': fields,
        'object_decisions': [
            {'object_id': row['id'], 'snapshot_sha256': canonical_sha256(row),
             'verdict': 'accepted', 'rationale': 'Synthetic fixture object decision.'}
            for row in structure['objects']],
    }
    return {**review, 'review_sha256': canonical_sha256(review)}


def test_missing_field_does_not_assert_that_the_full_source_is_unspecified():
    source = bundle()
    before = deepcopy(source)
    gaps = api().build_gap_view(source, candidate_id='candidate', phase='initial')
    gap = next(g for g in gaps['items'] if g['id'] == 'key_a/trust_basis')
    assert gap['cause'] == 'unassessed_missing_information'
    assert gap['resolution'] == 'inspect_source_context_before_clarifying'
    assert gap['source']['document_id'] == 'original'
    assert gap['authority'] == 'unresolved_not_known_fact'
    assert source == before


def test_task_scope_checks_required_unknowns_without_blocking_unrelated_unknowns():
    source = bundle()
    blocked = api().assess_task_sufficiency(source, task_id='verify', required_targets=['key_a/trust_basis'])
    allowed = api().assess_task_sufficiency(source, task_id='sign', required_targets=['sign_m/inputs'])
    assert blocked['status'] == 'incomplete'
    assert blocked['blocking_targets'] == ['key_a/trust_basis']
    assert allowed['status'] == 'sufficient_for_declared_scope'
    assert allowed['runtime_admission_granted'] is False
    assert allowed['other_unresolved_targets']


def test_source_relation_required_by_a_real_task_is_a_pending_semantic_review_target():
    from layer1_cases import evidence
    from unit.test_layer1_outline import payload, proposal, response
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline

    proposed = proposal()
    proposed['structure']['statements'][0]['source'] = evidence('Alice signs m with sk_A producing sig.')
    proposed['structure']['relations'] = [{
        'id': 'signing_key_dependency', 'kind': 'depends_on',
        'from_id': 'sign_m', 'to_id': 'key_a',
        'source': evidence('Alice signs m with sk_A producing sig.'),
    }]
    draft = build_outline(payload(), proposed)
    source = resolve_outline(draft, response(draft))['generation_input']['layer1_output']
    target = 'relation/signing_key_dependency'
    report = api().assess_task_sufficiency(source, task_id='sign', required_targets=[target])
    assert report['status'] == 'incomplete'
    assert report['blocking_targets'] == [target]
    gap = next(row for row in api().build_gap_view(source, candidate_id='sign', phase='initial')['items']
               if row['id'] == target)
    assert gap['cause'] == 'relation_semantic_review_pending'
    assert gap['resolution'] == 'independent_semantic_review_of_relation'
    scope = {'task_id': 'sign', 'required_targets': [target],
             'layer1_output_sha256': source['content_sha256']}
    with pytest.raises(ValueError, match='incomplete'):
        api().require_reviewed_task_scope(source, {'task_scope': scope,
            'task_scope_review': _scope_review(source, scope),
            'source_interpretation_review': _source_review(source)})


def _source_bound_relation_case(*, interpreted=False,
                                relation_quote='Alice signs m with sk_A producing sig.'):
    from layer1_cases import evidence
    from unit.test_layer1_outline import payload, proposal, response
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline

    proposed = proposal()
    proposed['structure']['statements'] = [{
        'id': 'signing_statement', 'source': evidence('Alice signs m with sk_A producing sig.'),
        'fact_ids': ['sign_m', 'key_a'], 'status': 'mapped', 'note': '',
    }]
    relation = {
        'id': 'signing_key_dependency', 'kind': 'depends_on',
        'from_id': 'sign_m', 'to_id': 'key_a',
        'source': evidence(relation_quote),
    }
    if interpreted:
        relation['source']['kind'] = 'model_interpretation'
    proposed['structure']['relations'] = [relation]
    draft = build_outline(payload(), proposed)
    source = resolve_outline(draft, response(draft))['generation_input']['layer1_output']
    review = {
        'schema_version': 'sylph-tr.relation-semantic-review/1.0',
        'layer1_output_sha256': source['content_sha256'],
        'source_sha256': source['binding']['source_sha256'],
        'reviewer_id': 'second-reviewer',
        'decisions': [{
            'relation_id': 'signing_key_dependency', 'relation_sha256': canonical_sha256(relation),
            'statement_ids': ['signing_statement'], 'verdict': 'accepted',
            'rationale': 'The cited signing statement names both the signing operation and its key.',
        }],
    }
    review['review_sha256'] = canonical_sha256(review)
    audit = {
        'task_scope': {'task_id': 'sign', 'required_targets': ['relation/signing_key_dependency'],
                       'layer1_output_sha256': source['content_sha256']},
        'relation_review': review,
    }
    audit['task_scope_review'] = _scope_review(source, audit['task_scope'])
    audit['source_interpretation_review'] = _source_review(source)
    return source, audit


def test_correct_input_requires_separate_complete_source_interpretation_review():
    source, audit = _source_bound_relation_case()
    audit.pop('source_interpretation_review')
    with pytest.raises(ValueError, match='source.interpretation_review'):
        api().require_reviewed_task_scope(source, audit)


def _conflicting_reviewed_case():
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_bundle import check_structure

    source = bundle()
    operation = next(row for row in source['structure']['modules']['cryptography']['facts']
                     if row['id'] == 'sign_m')
    operation['fields']['inputs']['value'].append('undeclared_value')
    source['consistency'] = check_structure(source['structure'])
    assert source['consistency']['status'] == 'conflict'
    assert any(row['code'] == 'reference.missing' for row in source['consistency']['diagnostics'])
    source['content_sha256'] = canonical_sha256({key: value for key, value in source.items()
                                                 if key != 'content_sha256'})
    scope = {'task_id': 'sign', 'required_targets': ['sign_m/inputs'],
             'layer1_output_sha256': source['content_sha256']}
    audit = {'task_scope': scope, 'task_scope_review': _scope_review(source, scope),
             'source_interpretation_review': _source_review(source)}
    return source, audit


def test_reviewed_correct_cannot_admit_a_definite_structure_conflict_even_with_accepted_reviews():
    source, audit = _conflicting_reviewed_case()
    with pytest.raises(ValueError, match='reference.missing'):
        api().require_reviewed_source_interpretation(source, audit)
    with pytest.raises(ValueError, match='reference.missing'):
        api().require_reviewed_task_scope(source, audit)


def test_conflicting_reviewed_correct_input_is_rejected_by_comparison_and_training_entries():
    from sylph_tr.evaluation.layer1_rag_comparison import prepare_abc_comparison
    from sylph_tr.requirements.layer2_input import build_layer2_input
    from sylph_tr.training.layer2 import validate_layer2_sample
    from unit.test_layer2_training import sample

    source, audit = _conflicting_reviewed_case()
    args = inputs()
    prior = args['model_input']
    args['model_input'] = build_layer2_input(source, operation_contract=prior['operation_contract'],
        retrieval_context=prior['retrieval_context'], candidate_context=prior['candidate_context'],
        environment_public=prior.get('environment_public'), task_context=prior.get('task_context'))
    args['audit'].update(audit, layer1_input_kind='reviewed_correct', annotation_status='reviewed')
    with pytest.raises(ValueError, match='reference.missing'):
        prepare_abc_comparison(**args)

    row = sample()
    prior = row['input']
    row['input'] = build_layer2_input(source, operation_contract=prior['operation_contract'],
        retrieval_context=prior['retrieval_context'], candidate_context=prior['candidate_context'],
        environment_public=prior.get('environment_public'), task_context=prior.get('task_context'))
    row['audit'].update(audit, layer1_input_kind='reviewed_correct', annotation_status='reviewed')
    with pytest.raises(ValueError, match='reference.missing'):
        validate_layer2_sample(row)


@pytest.mark.parametrize('change', ['omit_field', 'stale_field', 'reject_field', 'omit_object',
                                   'omit_statement', 'duplicate_field', 'invalid_verdict'])
def test_rehashed_source_review_cannot_certify_incomplete_or_rejected_candidate(change):
    from sylph_tr.hashing import canonical_sha256

    source, audit = _source_bound_relation_case()
    review = audit['source_interpretation_review']
    if change == 'omit_field':
        review['field_decisions'].pop()
    elif change == 'stale_field':
        review['field_decisions'][0]['snapshot_sha256'] = '0' * 64
    elif change == 'reject_field':
        review['field_decisions'][0]['verdict'] = 'rejected'
    elif change == 'omit_object':
        review['object_decisions'].pop()
    elif change == 'duplicate_field':
        review['field_decisions'][1] = deepcopy(review['field_decisions'][0])
    elif change == 'invalid_verdict':
        review['field_decisions'][0]['verdict'] = ['accepted']
    else:
        review['statement_decisions'].clear()
    review['review_sha256'] = canonical_sha256({
        key: value for key, value in review.items() if key != 'review_sha256'})
    with pytest.raises(ValueError, match='source.interpretation_review'):
        api().require_reviewed_task_scope(source, audit)


def test_negative_source_interpretation_decision_is_a_valid_review_record_but_not_a_correct_input():
    from sylph_tr.hashing import canonical_sha256

    source, audit = _source_bound_relation_case()
    review = audit['source_interpretation_review']
    review['field_decisions'][0]['verdict'] = 'revision_required'
    review['review_sha256'] = canonical_sha256({
        key: value for key, value in review.items() if key != 'review_sha256'})
    report = api().validate_source_interpretation_review(source, review)
    assert report['unapproved_targets']
    assert report['semantic_fidelity_verified'] is False
    with pytest.raises(ValueError, match='source.interpretation_review'):
        api().require_reviewed_task_scope(source, audit)


def test_interpreted_relation_keeps_explicit_statement_provenance_without_becoming_approved():
    source, audit = _source_bound_relation_case(interpreted=True)
    statement = next(row for row in source['coverage']['statements']
                     if row['statement_id'] == 'signing_statement')
    assert statement['relation_ids'] == ['signing_key_dependency']
    assert source['structure']['relations'][0]['source']['kind'] == 'model_interpretation'
    pending = api().assess_task_sufficiency(source, task_id='sign',
        required_targets=['relation/signing_key_dependency'])
    assert pending['status'] == 'incomplete'
    reviewed = api().require_reviewed_task_scope(source, audit)
    assert reviewed['status'] == 'sufficient_for_declared_scope'
    assert reviewed['runtime_admission_granted'] is False
    assert reviewed['source_interpretation_review_sha256'] == audit['source_interpretation_review']['review_sha256']


def test_interpreted_relation_cannot_borrow_an_unrelated_source_statement():
    source, audit = _source_bound_relation_case(
        interpreted=True, relation_quote='Alice sends m and sig to Bob.')
    statement = next(row for row in source['coverage']['statements']
                     if row['statement_id'] == 'signing_statement')
    assert statement['relation_ids'] == []
    with pytest.raises(ValueError, match='relation.review'):
        api().require_reviewed_task_scope(source, audit)


def test_source_bound_relation_adjudication_allows_a_required_relation_without_granting_runtime_access():
    source, audit = _source_bound_relation_case()
    report = api().require_reviewed_task_scope(source, audit)
    assert report['status'] == 'sufficient_for_declared_scope'
    assert report['blocking_targets'] == []
    assert report['runtime_admission_granted'] is False


def test_required_targets_alone_cannot_certify_a_correct_input_task_scope():
    source, audit = _source_bound_relation_case()
    audit.pop('task_scope_review')
    with pytest.raises(ValueError, match='task.scope_review'):
        api().require_reviewed_task_scope(source, audit)


@pytest.mark.parametrize('change', ['omit_statement', 'exclude_required_relation', 'stale_source'])
def test_rehashed_scope_review_cannot_hide_an_unaccounted_source_item(change):
    from sylph_tr.hashing import canonical_sha256

    source, audit = _source_bound_relation_case()
    review = audit['task_scope_review']
    if change == 'omit_statement':
        review['statement_decisions'].clear()
    elif change == 'exclude_required_relation':
        review['relation_decisions'][0]['disposition'] = 'out_of_scope'
    else:
        review['source_sha256'] = '0' * 64
    review['review_sha256'] = canonical_sha256({
        key: value for key, value in review.items() if key != 'review_sha256'})
    with pytest.raises(ValueError, match='task.scope_review'):
        api().require_reviewed_task_scope(source, audit)


def test_rehashed_scope_review_cannot_exclude_a_statement_supporting_required_relation():
    from sylph_tr.hashing import canonical_sha256

    source, audit = _source_bound_relation_case()
    review = audit['task_scope_review']
    assert review['statement_decisions'][0]['disposition'] == 'supporting'
    review['statement_decisions'][0]['disposition'] = 'out_of_scope'
    review['review_sha256'] = canonical_sha256({
        key: value for key, value in review.items() if key != 'review_sha256'})
    with pytest.raises(ValueError, match='task.scope_review'):
        api().require_reviewed_task_scope(source, audit)


def test_rehashed_scope_review_cannot_exclude_a_statement_supporting_required_fact_field():
    from sylph_tr.hashing import canonical_sha256

    source = bundle()
    scope = {'task_id': 'sign', 'required_targets': ['sign_m/inputs'],
             'layer1_output_sha256': source['content_sha256']}
    review = _scope_review(source, scope)
    supporting = next(row for row in review['statement_decisions']
                      if row['disposition'] == 'supporting')
    supporting['disposition'] = 'out_of_scope'
    review['review_sha256'] = canonical_sha256({
        key: value for key, value in review.items() if key != 'review_sha256'})
    with pytest.raises(ValueError, match='task.scope_review'):
        api().require_reviewed_task_scope(source, {
            'task_scope': scope, 'task_scope_review': review,
            'source_interpretation_review': _source_review(source)})


@pytest.mark.parametrize('field,value', [('statement_id', ['signing_statement']),
                                         ('disposition', ['supporting'])])
def test_malformed_scope_decision_is_a_review_error(field, value):
    from sylph_tr.hashing import canonical_sha256

    source, audit = _source_bound_relation_case()
    review = audit['task_scope_review']
    review['statement_decisions'][0][field] = value
    review['review_sha256'] = canonical_sha256({
        key: item for key, item in review.items() if key != 'review_sha256'})
    with pytest.raises(ValueError, match='task.scope_review'):
        api().require_reviewed_task_scope(source, audit)


def test_malformed_required_target_cannot_crash_scope_review():
    from sylph_tr.hashing import canonical_sha256

    source, audit = _source_bound_relation_case()
    audit['task_scope']['required_targets'] = [['relation/signing_key_dependency']]
    audit['task_scope_review']['required_targets'] = [['relation/signing_key_dependency']]
    review = audit['task_scope_review']
    review['review_sha256'] = canonical_sha256({
        key: item for key, item in review.items() if key != 'review_sha256'})
    with pytest.raises(ValueError, match='task.scope'):
        api().require_reviewed_task_scope(source, audit)


def test_malformed_relation_review_is_rejected_as_a_review_error():
    from sylph_tr.hashing import canonical_sha256

    source, audit = _source_bound_relation_case()
    review = audit['relation_review']
    review['decisions'][0]['statement_ids'] = [['signing_statement']]
    review['review_sha256'] = canonical_sha256({key: value for key, value in review.items()
                                                if key != 'review_sha256'})
    with pytest.raises(ValueError, match='relation.review'):
        api().require_reviewed_task_scope(source, audit)


def test_accepted_relation_is_not_reported_as_pending_in_the_second_layer_gap_view():
    source, audit = _source_bound_relation_case()
    gaps = api().build_gap_view(source, candidate_id='sign', phase='initial',
                                relation_review=audit['relation_review'])
    assert not any(item['id'] == 'relation/signing_key_dependency' for item in gaps['items'])
    assert 'relation_review_sha256' not in gaps['binding']


def test_relation_review_reaches_the_actual_retrieval_prompt_without_a_false_pending_gap():
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context

    source, audit = _source_bound_relation_case()
    context = prepare_retrieval_search_context(
        natural_language='Alice signs m with sk_A producing sig.', candidate_id='sign',
        phase='initial', rag_enabled=True, atomic_only=True,
        layer1_output=source, layer1_query_strategy='C',
        relation_review=audit['relation_review'],
    )
    gaps = context['prompt_context']['dependency_context']['requirement_gaps']
    assert not any(item['id'] == 'relation/signing_key_dependency' for item in gaps['items'])
    assert 'relation_review_sha256' not in gaps['binding']
    assert context['binding']['relation_review_sha256'] == audit['relation_review']['review_sha256']


@pytest.mark.parametrize('targets', [[], ['not_a_fact/field'], ['sign_m/inputs', 'sign_m/inputs']])
def test_task_scope_cannot_succeed_vacuously_or_point_outside_the_source(targets):
    with pytest.raises(ValueError, match='scope|target'):
        api().assess_task_sufficiency(bundle(), task_id='task', required_targets=targets)


def test_reviewed_correct_comparison_cannot_omit_task_scope_review():
    from sylph_tr.evaluation.layer1_rag_comparison import prepare_abc_comparison
    args = inputs()
    args['audit'].update(layer1_input_kind='reviewed_correct', annotation_status='reviewed')
    with pytest.raises(ValueError, match='task.scope'):
        prepare_abc_comparison(**args)


def test_reviewed_correct_comparison_cannot_admit_a_required_unknown():
    from sylph_tr.evaluation.layer1_rag_comparison import prepare_abc_comparison
    args = inputs()
    args['audit'].update(layer1_input_kind='reviewed_correct', annotation_status='reviewed',
        task_scope={'task_id': 'verify', 'required_targets': ['key_a/trust_basis'],
                    'layer1_output_sha256': args['model_input']['layer1_output']['content_sha256']})
    from sylph_tr.requirements.layer2_input import validate_layer2_input
    source = validate_layer2_input(args['model_input'])
    args['audit']['task_scope_review'] = _scope_review(source, args['audit']['task_scope'])
    args['audit']['source_interpretation_review'] = _source_review(source)
    with pytest.raises(ValueError, match='insufficient|incomplete'):
        prepare_abc_comparison(**args)


def test_gap_queries_change_with_candidate_phase_and_preserve_complete_input():
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    source = bundle()
    before = deepcopy(source)
    contexts = []
    for phase in ('initial', 'retry'):
        contexts.append(prepare_retrieval_search_context(natural_language='signature', candidate_id='same',
            phase=phase, rag_enabled=True, atomic_only=True, layer1_output=source, layer1_query_strategy='D'))
    assert contexts[0]['retrieval']['query_sha256'] != contexts[1]['retrieval']['query_sha256']
    gaps = contexts[0]['prompt_context']['dependency_context']['requirement_gaps']
    assert any(g['id'] == 'key_a/trust_basis' for g in gaps['items'])
    assert source == before
    assert len(contexts[0]['query_context']['layer1']['queries']) <= 6


def test_reviewed_correct_generation_training_requires_task_sufficiency():
    from unit.test_layer2_training import sample
    from sylph_tr.training.layer2 import validate_layer2_sample
    row = sample()
    row['audit'].update(layer1_input_kind='reviewed_correct', annotation_status='reviewed',
        task_scope={'task_id': 'verify', 'required_targets': ['key_a/trust_basis'],
                    'layer1_output_sha256': row['input']['layer1_output']['content_sha256']})
    from sylph_tr.requirements.layer2_input import validate_layer2_input
    source = validate_layer2_input(row['input'])
    row['audit']['task_scope_review'] = _scope_review(source, row['audit']['task_scope'])
    row['audit']['source_interpretation_review'] = _source_review(source)
    with pytest.raises(ValueError, match='incomplete'):
        validate_layer2_sample(row)


def test_gap_query_budget_accounts_for_context_and_reports_omitted_gaps():
    from sylph_tr.requirements.layer1_queries import build_layer1_queries
    source = bundle()
    view = api().build_gap_view(source, candidate_id='c', phase='initial')
    query = build_layer1_queries(source, strategy='D', gap_view=view, max_query_chars=1200)
    assert sum(len(q['text']) for q in query['queries']) <= 1200
    assert query['omitted_gap_ids']


def test_evidenced_gap_cause_survives_proposal_handoff_and_query_view():
    from unit.test_layer1_outline import payload, proposal, response
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
    p = proposal()
    field = next(f for f in p['structure']['modules']['initial_trust']['facts'] if f['id'] == 'key_a')['fields']['trust_basis']
    field['cause'] = 'source_context_missing'
    draft = build_outline(payload(), p)
    source = resolve_outline(draft, response(draft))['generation_input']['layer1_output']
    view = api().build_gap_view(source, candidate_id='c', phase='initial')
    row = next(g for g in view['items'] if g['id'] == 'key_a/trust_basis')
    assert row['cause'] == 'source_context_missing'
    assert row['resolution'] == 'retrieve_parent_context_and_version_input'
    assert row['authority'] == 'unresolved_not_known_fact'


def test_large_gap_view_is_bounded_and_reports_omissions_without_editing_source():
    import json
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
    from unit.test_layer1_outline import payload, proposal, response
    long_proposal = proposal()
    for rows in long_proposal['structure']['modules']['initial_trust'].values():
        for fact in rows:
            for cell in fact['fields'].values():
                if cell['status'] != 'specified':
                    cell['question'] = 'unresolved information ' * 100
    draft = build_outline(payload(), long_proposal)
    source = resolve_outline(draft, response(draft))['generation_input']['layer1_output']
    view = api().build_gap_view(source, candidate_id='c', phase='initial', max_chars=3500)
    assert len(json.dumps(view, ensure_ascii=False, sort_keys=True)) <= 3500
    assert view['omitted_ids']
