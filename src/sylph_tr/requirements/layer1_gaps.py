"""Source-bound gaps and mechanical sufficiency for an explicit task scope.

Missing selected text is not evidence that an entire source is silent. Neither
this view nor a caller's task-scope annotation grants source review or execution.
"""
from copy import deepcopy
import json

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import _relation_cites_statement, validate_handoff
from sylph_tr.requirements.layer1_schema import iter_facts

RESOLUTIONS = {
    'source_context_missing': 'retrieve_parent_context_and_version_input',
    'source_unspecified': 'retain_unknown_or_request_explicit_modeling_choice',
    'representation_unsupported': 'extend_representation_or_narrow_task',
    'extraction_error': 'correct_extraction_against_source',
    'source_ambiguous': 'inspect_context_then_clarify',
    'source_conflict': 'resolve_source_conflict',
    'unassessed_missing_information': 'inspect_source_context_before_clarifying',
    'relation_semantic_review_pending': 'independent_semantic_review_of_relation',
    'logical_alternative_review_pending': 'review_source_alternatives_and_choose_explicit_modeling_scope',
}


def _targets(bundle):
    targets = {}
    for module, path, fact in iter_facts(bundle['structure']):
        for name, cell in fact['fields'].items():
            identity = f"{fact['id']}/{name}"
            source = bundle.get('field_sources', {}).get(identity, fact['source'])
            role = next((fact['fields'][k]['value'] for k in ('actor', 'holder', 'subject', 'sender', 'role')
                         if k in fact['fields'] and fact['fields'][k]['status'] == 'specified'), None)
            targets[identity] = {**deepcopy(cell), 'id': identity, 'module': module, 'fact_id': fact['id'],
                'path': f'{path}/fields/{name}', 'source': deepcopy(source), 'role': role}
    for index, obj in enumerate(bundle['structure']['objects']):
        identity = obj['id'] + '/scope'
        targets[identity] = {**deepcopy(obj['scope']), 'id': identity, 'module': 'objects', 'fact_id': obj['id'],
            'path': f'/objects/{index}/scope', 'source': deepcopy(obj['source']), 'role': None}
    for index, statement in enumerate(bundle['structure']['statements']):
        identity = 'statement/' + statement['id']
        targets[identity] = {'id': identity, 'status': statement['status'], 'module': 'statements',
            'fact_id': None, 'path': f'/statements/{index}', 'source': deepcopy(statement['source']),
            'role': None, 'question': statement['note'], 'value': None}
    for index, relation in enumerate(bundle['structure']['relations']):
        identity = 'relation/' + relation['id']
        targets[identity] = {'id': identity, 'status': 'pending_review',
            'cause': 'relation_semantic_review_pending', 'module': 'relations',
            'fact_id': None, 'path': f'/relations/{index}', 'source': deepcopy(relation['source']),
            'role': None, 'question': 'Does the cited source support this exact relation?',
            'value': {'kind': relation['kind'], 'from_id': relation['from_id'],
                      'to_id': relation['to_id']}}
    for index, group in enumerate(bundle['structure'].get('logic_groups', ())):
        identity = 'logic/' + group['id']
        targets[identity] = {'id': identity, 'status': 'pending_review',
            'cause': 'logical_alternative_review_pending', 'module': 'logic_groups',
            'fact_id': None, 'path': f'/logic_groups/{index}', 'source': deepcopy(group['source']),
            'role': None, 'question': 'Which source alternatives must the current model retain?',
            'value': {'operator': group['operator'], 'alternatives': deepcopy(group['alternatives']),
                      'statement_ids': list(group['statement_ids'])}}
    return targets


def build_gap_view(bundle, *, candidate_id, phase, dependencies=None, max_chars=12000,
                   relation_review=None):
    bundle = validate_handoff(bundle)
    reviewed_relations = _reviewed_relations(bundle, relation_review)
    if phase not in {'initial', 'retry', 'repair'} or not isinstance(candidate_id, str) or not candidate_id:
        raise ValueError('gap context requires candidate identity and real phase')
    if type(max_chars) is not int or max_chars < 1500:
        raise ValueError('gap view budget must be at least 1500 characters')
    items = []
    for target in _targets(bundle).values():
        if target['status'] in {'specified', 'not_applicable', 'mapped'} or target['id'] in reviewed_relations:
            continue
        cause = target.get('cause') or {'unsupported': 'representation_unsupported', 'ambiguous': 'source_ambiguous',
                 'conflict': 'source_conflict'}.get(target['status'], 'unassessed_missing_information')
        target['source']['spans'] = [{k:s[k] for k in ('start', 'end')} for s in target['source']['spans']]
        items.append({**target, 'cause': cause, 'resolution': RESOLUTIONS[cause],
            'gap_kind': ('representation' if cause == 'representation_unsupported' else
                         'semantic_review' if cause in {'relation_semantic_review_pending',
                                                       'logical_alternative_review_pending'} else
                         'requirement_information'),
            'authority': 'unresolved_not_known_fact'})
    deps = dependencies or {}
    candidate_gaps = []
    for row in deps.get('operation_frontiers', []):
        if row.get('checked') is not False:
            continue
        candidate_gaps.append({'step_id': row['step_id'], 'role': row['role'],
            'operation_index': row.get('model_operation_index', row['operation_index']),
            'available_values': list(row['before_scope']), 'verification_evidence': list(row['before_verified']),
            'state_resources': deepcopy(row['before_states']), 'gap_kind': 'implementation',
            'diagnostic_code': deps.get('local_check', {}).get('code'),
            'resolution': 'retrieve_local_construction_within_host_modification_scope',
            'authority': 'host_local_frontier_not_protocol_proof'})
    body = {'schema_version': 'sylph-tr.requirement-gaps/1.0',
        'binding': {'layer1_output_sha256': bundle['content_sha256'], 'candidate_id': candidate_id,
                    'candidate_sha256': deps.get('candidate_sha256'), 'phase': phase},
        'items': items, 'candidate_gaps': candidate_gaps,
        'modification_policy': 'existing_host_scope_only_no_new_messages_or_trust_assumptions',
        'proof_authority': 'none'}
    body['full_view_sha256'] = canonical_sha256(body)
    body['omitted_ids'] = []
    while len(json.dumps({**body, 'gap_view_sha256': '0' * 64}, ensure_ascii=False, sort_keys=True)) > max_chars:
        if body['items']:
            body['omitted_ids'].append(body['items'].pop()['id'])
        elif body['candidate_gaps']:
            row = body['candidate_gaps'].pop()
            body['omitted_ids'].append(f"candidate/{row['step_id']}/{row['operation_index']}")
        else:
            raise ValueError('gap view identity and omission ledger exceed budget')
    return {**body, 'gap_view_sha256': canonical_sha256(body)}


def _reviewed_relations(bundle, relation_review):
    if relation_review is None:
        return set()
    expected = {'schema_version', 'layer1_output_sha256', 'source_sha256',
                'reviewer_id', 'decisions', 'review_sha256'}
    if (not isinstance(relation_review, dict) or set(relation_review) != expected
            or relation_review['schema_version'] != 'sylph-tr.relation-semantic-review/1.0'
            or relation_review['layer1_output_sha256'] != bundle['content_sha256']
            or relation_review['source_sha256'] != bundle['binding']['source_sha256']
            or not isinstance(relation_review['reviewer_id'], str)
            or not relation_review['reviewer_id'].strip()
            or len(relation_review['reviewer_id']) > 128
            or not isinstance(relation_review['decisions'], list)
            or not relation_review['decisions']
            or relation_review['review_sha256'] != canonical_sha256({
                key: value for key, value in relation_review.items() if key != 'review_sha256'})):
        raise ValueError('relation.review: missing or stale source-bound adjudication')
    relations = {row['id']: row for row in bundle['structure']['relations']}
    statements = {row['id']: row for row in bundle['structure']['statements']}
    seen = set()
    accepted = set()
    for row in relation_review['decisions']:
        if not isinstance(row, dict) or set(row) != {
                'relation_id', 'relation_sha256', 'statement_ids', 'verdict', 'rationale'}:
            raise ValueError('relation.review: invalid decision shape')
        relation_id = row['relation_id']
        if not isinstance(relation_id, str) or not isinstance(row['verdict'], str):
            raise ValueError('relation.review: invalid relation or verdict')
        relation = relations.get(relation_id)
        ids = row['statement_ids']
        if (relation is None or relation_id in seen
                or row['relation_sha256'] != canonical_sha256(relation)
                or row['verdict'] not in {'accepted', 'revision_required', 'rejected'}
                or not isinstance(row['rationale'], str) or not row['rationale'].strip()
                or len(row['rationale']) > 2000
                or not isinstance(ids, list) or not ids
                or any(not isinstance(identity, str) for identity in ids)
                or len(set(ids)) != len(ids)
                or any(identity not in statements or not _relation_cites_statement(
                    relation, statements[identity]) for identity in ids)
                or not {relation['from_id'], relation['to_id']} <= {
                    fact_id for identity in ids for fact_id in statements[identity]['fact_ids']}):
            raise ValueError('relation.review: decision lacks current relation and cited statement evidence')
        seen.add(relation_id)
        if row['verdict'] == 'accepted':
            accepted.add('relation/' + relation_id)
    return accepted


def assess_task_sufficiency(bundle, *, task_id, required_targets, relation_review=None):
    bundle = validate_handoff(bundle)
    targets = _targets(bundle)
    if (not isinstance(task_id, str) or not task_id.strip() or not isinstance(required_targets, list)
            or not required_targets or any(not isinstance(t, str) or t not in targets for t in required_targets)
            or len(set(required_targets)) != len(required_targets)):
        raise ValueError('task.scope: nonempty, distinct, existing source targets required')
    reviewed_relations = _reviewed_relations(bundle, relation_review)
    unresolved = {identity for identity, row in targets.items()
                  if row['status'] not in {'specified', 'not_applicable', 'mapped'}
                  and identity not in reviewed_relations}
    blocking = sorted(unresolved & set(required_targets))
    body = {'schema_version': 'sylph-tr.task-sufficiency/1.0', 'task_id': task_id,
        'layer1_output_sha256': bundle['content_sha256'], 'required_targets': list(required_targets),
        'status': 'incomplete' if blocking else 'sufficient_for_declared_scope',
        'blocking_targets': blocking, 'other_unresolved_targets': sorted(unresolved - set(required_targets)),
        'runtime_admission_granted': False, 'semantic_fidelity_verified': False,
        'scope': 'mechanical_presence_only_task_scope_completeness_requires_independent_review'}
    if relation_review is not None:
        body['relation_review_sha256'] = relation_review['review_sha256']
        body['reviewed_relation_ids'] = sorted(reviewed_relations)
    return {**body, 'assessment_sha256': canonical_sha256(body)}


def _validate_task_scope_review(bundle, scope, review):
    """Bind a reviewer account of every source statement and relation.

    The record makes omissions inspectable. Its hash cannot authenticate the
    reviewer or prove that an out-of-scope rationale is semantically correct.
    """
    keys = {'schema_version', 'layer1_output_sha256', 'source_sha256', 'task_id',
            'required_targets', 'reviewer_id', 'statement_decisions',
            'relation_decisions', 'review_sha256'}
    logic_groups = bundle['structure'].get('logic_groups', ())
    if logic_groups and (not isinstance(review, dict) or
                         review.get('schema_version') != 'sylph-tr.task-scope-review/1.1'):
        raise ValueError('task.scope_review.logic: source alternatives require task scope review 1.1')
    if logic_groups:
        keys.add('logical_decisions')
    review_version = ('sylph-tr.task-scope-review/1.1' if logic_groups
                      else 'sylph-tr.task-scope-review/1.0')
    if (not isinstance(review, dict) or set(review) != keys
            or review['schema_version'] != review_version
            or review['layer1_output_sha256'] != bundle['content_sha256']
            or review['source_sha256'] != bundle['binding']['source_sha256']
            or review['task_id'] != scope['task_id']
            or review['required_targets'] != scope['required_targets']
            or not isinstance(review['reviewer_id'], str)
            or not review['reviewer_id'].strip() or len(review['reviewer_id']) > 128
            or review['review_sha256'] != canonical_sha256({
                key: value for key, value in review.items() if key != 'review_sha256'})):
        raise ValueError('task.scope_review: missing or stale source-bound review record')
    statements = {row['id']: row for row in bundle['structure']['statements']}
    relations = {row['id']: row for row in bundle['structure']['relations']}
    required = set(scope['required_targets'])

    def decisions(field, expected, allowed, prefix):
        rows = review[field]
        if (not isinstance(rows, list) or len(rows) != len(expected)
                or any(not isinstance(row, dict) or set(row) != {
                    prefix + '_id', 'disposition', 'rationale'} for row in rows)):
            raise ValueError('task.scope_review: every source item needs a decision')
        ids = [row[prefix + '_id'] for row in rows]
        if (any(not isinstance(identity, str) for identity in ids)
                or len(set(ids)) != len(ids) or set(ids) != set(expected)):
            raise ValueError('task.scope_review: omitted, duplicated or unknown source item')
        for row in rows:
            identity, disposition, rationale = (row[prefix + '_id'], row['disposition'],
                                                row['rationale'])
            if (not isinstance(disposition, str) or disposition not in allowed
                    or not isinstance(rationale, str)
                    or not rationale.strip() or len(rationale) > 2000):
                raise ValueError('task.scope_review: decision requires a bounded rationale')
            target = prefix + '/' + identity
            if (disposition == 'required') != (target in required):
                raise ValueError('task.scope_review: required source decision differs from task targets')
        return rows

    statement_rows = decisions('statement_decisions', statements,
                               {'required', 'supporting', 'out_of_scope'}, 'statement')
    decisions('relation_decisions', relations, {'required', 'out_of_scope'}, 'relation')
    if logic_groups:
        logical_rows = decisions('logical_decisions', {row['id']: row for row in logic_groups},
                                 {'required', 'out_of_scope'}, 'logic')
        for row in logical_rows:
            group = next(item for item in logic_groups if item['id'] == row['logic_id'])
            cited = set(group['statement_ids'])
            required_statement = any('statement/' + identity in required for identity in cited)
            required_fact = any(target.split('/', 1)[0] in statement['fact_ids']
                                for statement in statements.values() if statement['id'] in cited
                                for target in required if '/' in target and not target.startswith(
                                    ('statement/', 'relation/', 'logic/')))
            if (required_statement or required_fact) and row['disposition'] != 'required':
                raise ValueError('task.scope_review.logic: required source support cannot exclude its alternatives')
    for row in statement_rows:
        statement = statements[row['statement_id']]
        supports_relation = any('relation/' + relation['id'] in required
                                and _relation_cites_statement(relation, statement)
                                for relation in relations.values())
        supports_fact_field = any(target.split('/', 1)[0] in statement['fact_ids']
                                  for target in required if '/' in target
                                  and not target.startswith(('statement/', 'relation/')))
        supports_logic = any('logic/' + group['id'] in required
                             and statement['id'] in group['statement_ids']
                             for group in logic_groups)
        supports_required = supports_relation or supports_fact_field or supports_logic
        if row['disposition'] == 'out_of_scope' and supports_required:
            raise ValueError('task.scope_review: required source support cannot be out of scope')
        if row['disposition'] == 'supporting' and not supports_required:
            raise ValueError('task.scope_review: supporting statement has no required source target')
    return review['review_sha256']


def validate_source_interpretation_review(bundle, review):
    """Check exact source-bound coverage without authenticating the reviewer."""
    bundle = validate_handoff(bundle)
    logic_groups = bundle['structure'].get('logic_groups', ())
    if logic_groups and (not isinstance(review, dict) or
                         review.get('schema_version') != 'sylph-tr.source-interpretation-review/1.1'):
        raise ValueError('source.interpretation_review.logic: source alternatives require review 1.1')
    keys = {'schema_version', 'layer1_output_sha256', 'source_sha256', 'reviewer_id',
            'statement_decisions', 'field_decisions', 'object_decisions', 'review_sha256'}
    if logic_groups:
        keys.add('logic_decisions')
    review_version = ('sylph-tr.source-interpretation-review/1.1' if logic_groups
                      else 'sylph-tr.source-interpretation-review/1.0')
    if (not isinstance(review, dict) or set(review) != keys
            or review['schema_version'] != review_version
            or review['layer1_output_sha256'] != bundle['content_sha256']
            or review['source_sha256'] != bundle['binding']['source_sha256']
            or not isinstance(review['reviewer_id'], str)
            or not review['reviewer_id'].strip() or len(review['reviewer_id']) > 128
            or review['review_sha256'] != canonical_sha256({
                key: value for key, value in review.items() if key != 'review_sha256'})):
        raise ValueError('source.interpretation_review: missing or stale source-bound review record')

    statements = {row['id']: canonical_sha256(row) for row in bundle['structure']['statements']}
    objects = {row['id']: canonical_sha256(row) for row in bundle['structure']['objects']}
    fields = {}
    for _, _, fact in iter_facts(bundle['structure']):
        for name in fact['fields']:
            field_id = f"{fact['id']}/{name}"
            fields[field_id] = canonical_sha256({
                'fact': fact, 'field': name,
                'field_source': bundle.get('field_sources', {}).get(field_id, fact['source'])})

    unapproved = []

    def check_decisions(name, id_key, expected):
        rows = review[name]
        if (not isinstance(rows, list) or len(rows) != len(expected)
                or any(not isinstance(row, dict)
                       or set(row) != {id_key, 'snapshot_sha256', 'verdict', 'rationale'}
                       for row in rows)):
            raise ValueError('source.interpretation_review: every source item needs a separate decision')
        seen = set()
        for row in rows:
            identity = row[id_key]
            if (not isinstance(identity, str) or identity not in expected or identity in seen
                    or row['snapshot_sha256'] != expected[identity]
                    or not isinstance(row['verdict'], str)
                    or row['verdict'] not in {'accepted', 'revision_required', 'rejected'}
                    or not isinstance(row['rationale'], str) or not row['rationale'].strip()
                    or len(row['rationale']) > 2000):
                raise ValueError('source.interpretation_review: stale, duplicate or malformed decision')
            seen.add(identity)
            if row['verdict'] != 'accepted':
                unapproved.append(f'{id_key}/{identity}')
        if seen != set(expected):
            raise ValueError('source.interpretation_review: omitted source item')

    check_decisions('statement_decisions', 'statement_id', statements)
    check_decisions('field_decisions', 'field_id', fields)
    check_decisions('object_decisions', 'object_id', objects)
    if logic_groups:
        check_decisions('logic_decisions', 'logic_id', {
            row['id']: canonical_sha256(row) for row in logic_groups})
    unapproved.extend('statement_id/' + row['id'] for row in bundle['structure']['statements']
                      if row['status'] == 'omitted')
    return {'review_sha256': review['review_sha256'],
            'unapproved_targets': sorted(set(unapproved)),
            'reviewer_identity_independence_verified': False,
            'semantic_fidelity_verified': False}


def require_reviewed_source_interpretation(bundle, audit):
    report = validate_source_interpretation_review(bundle, audit.get('source_interpretation_review'))
    if report['unapproved_targets']:
        raise ValueError('source.interpretation_review: non-accepted or omitted source items: '
                         + ', '.join(report['unapproved_targets']))
    conflicts = [row for row in bundle['consistency']['diagnostics']
                 if row['status'] == 'conflict']
    if conflicts:
        locations = ', '.join(f"{row['code']}@{row['path']}" for row in conflicts[:8])
        suffix = f' (+{len(conflicts) - 8} more)' if len(conflicts) > 8 else ''
        raise ValueError('source.interpretation_review: definite layer1 structural conflict: '
                         + locations + suffix)
    return report


def require_reviewed_task_scope(bundle, audit):
    """Correct-input generation cohorts need more than a source review label."""
    scope = audit.get('task_scope')
    if (not isinstance(scope, dict) or set(scope) != {'task_id', 'required_targets', 'layer1_output_sha256'}
            or scope['layer1_output_sha256'] != bundle['content_sha256']):
        raise ValueError('task.scope: explicit scope bound to the current reviewed input required')
    targets = scope['required_targets']
    if (not isinstance(scope['task_id'], str) or not scope['task_id'].strip()
            or not isinstance(targets, list) or not targets
            or any(not isinstance(target, str) for target in targets)
            or len(set(targets)) != len(targets)):
        raise ValueError('task.scope: nonempty distinct string targets required')
    source_review = require_reviewed_source_interpretation(bundle, audit)
    review_sha256 = _validate_task_scope_review(bundle, scope, audit.get('task_scope_review'))
    result = assess_task_sufficiency(bundle, task_id=scope['task_id'], required_targets=scope['required_targets'],
                                     relation_review=audit.get('relation_review'))
    if result['status'] != 'sufficient_for_declared_scope':
        raise ValueError('task.scope: incomplete input for required targets: ' + ', '.join(result['blocking_targets']))
    body = {key: value for key, value in result.items() if key != 'assessment_sha256'}
    body['task_scope_review_sha256'] = review_sha256
    body['source_interpretation_review_sha256'] = source_review['review_sha256']
    body['reviewer_identity_independence_verified'] = False
    return {**body, 'assessment_sha256': canonical_sha256(body)}
