"""Score source-language proposals against separately submitted annotations.

An annotation file is data supplied by reviewers, not proof of their identity
or independence. Incomplete annotations never produce precision or recall.
"""

from collections import Counter
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_language_alignment import validate_language_alignment
from sylph_tr.requirements.layer1_language_relations import validate_language_relation_record


VERSION = 'sylph-tr.layer1-language-score/1.2'
GOLD_VERSION = 'sylph-tr.layer1-language-gold/1.0'
DETAILED_GOLD_VERSION = 'sylph-tr.layer1-language-gold/1.1'
UNKNOWN_REASONS = {'original_unspecified', 'missing_context',
                   'representation_unsupported', 'extraction_error'}


def _metric(predicted, expected):
    predicted, expected = Counter(predicted), Counter(expected)
    true = sum((predicted & expected).values())
    fp, fn = sum((predicted - expected).values()), sum((expected - predicted).values())
    return {'tp': true, 'fp': fp, 'fn': fn,
            'gold_count': true + fn, 'predicted_count': true + fp,
            'precision': true / (true + fp) if true + fp else None,
            'recall': true / (true + fn) if true + fn else None}


def _relations(rows, statement_to_segment, *, gold=False, bindings=()):
    types, directions, conditions, negations, scopes = [], [], [], [], []
    for row in rows:
        segment = row['segment_id'] if gold else statement_to_segment[row['statement_id']]
        identity = (segment, row['type'])
        directed = (*identity, row['direction'])
        types.append(identity)
        directions.append(directed)
        operator = (row.get('condition_operator') if gold
                    else (row.get('condition') or {}).get('operator'))
        if operator and operator != 'unknown':
            conditions.append((*directed, operator))
        if gold:
            negation_kinds = {row.get('negation_scope')}
        else:
            negation_kinds = {b['fields']['target_kind'] for b in bindings
                if b['kind'] == 'negation' and b['statement_id'] == row['statement_id']}
            if operator == 'NOT':
                negation_kinds.add('condition')
        for negation in sorted(n for n in negation_kinds if n not in (None, 'unknown', 'none')):
            negations.append((*directed, negation))
        scope = row.get('quantifier_scope') if gold else row.get('scope')
        if scope not in (None, 'unknown'):
            scopes.append((*directed, scope))
    return {'relation_type': types, 'relation_direction': directions,
            'condition': conditions, 'negation_scope': negations,
            'quantifier_scope': scopes}


def _span_signature(span, source):
    if (not isinstance(span, dict) or set(span) != {'start', 'end', 'text'}
            or type(span['start']) is not int or type(span['end']) is not int
            or not 0 <= span['start'] < span['end'] <= len(source)
            or span['text'] != source[span['start']:span['end']]):
        raise ValueError('language_gold.span: exact source offsets and text required')
    return span['start'], span['end'], span['text']


def _tree_signature(tree, source, events=None, depth=0):
    if not isinstance(tree, dict) or depth > 16:
        raise ValueError('language_gold.condition_tree: malformed or excessive depth')
    operator = tree.get('operator')
    if operator == 'EVENT':
        span = tree.get('span') if events is None else events[tree['event_id']]['source_span']
        return 'EVENT', _span_signature(span, source)
    if operator == 'NOT':
        return 'NOT', _tree_signature(tree.get('argument'), source, events, depth + 1)
    if operator in ('AND', 'OR'):
        arguments = tree.get('arguments')
        if not isinstance(arguments, list) or not 2 <= len(arguments) <= 32:
            raise ValueError('language_gold.condition_tree: AND/OR require bounded operands')
        # These operators commute; grouping, negation and leaf spans still matter.
        children = [_tree_signature(t, source, events, depth + 1) for t in arguments]
        return operator, tuple(sorted(children, key=repr))
    if operator == 'COMPARE':
        comparator = tree.get('comparator')
        if comparator not in ('=', '!=', '<', '<=', '>', '>='):
            raise ValueError('language_gold.condition_tree: comparison operator required')
        return ('COMPARE', comparator, _span_signature(tree.get('left_span'), source),
                _span_signature(tree.get('right_span'), source))
    raise ValueError('language_gold.condition_tree: unsupported operator')


def _detailed_metrics(expected_relations, annotations, excluded, record, source):
    events = {e['event_id']: e for e in record['events']}
    segments = {s['statement_id']: s['source_segment_id'] for s in record['statements']}
    predicted_arguments, expected_arguments, predicted_trees, expected_trees = [], [], [], []
    predicted_negations, expected_negations, predicted_quantifiers, expected_quantifiers = [], [], [], []

    def negated_event_spans(tree):
        if not isinstance(tree, dict):
            return []
        if tree.get('operator') == 'NOT':
            operand = tree['argument']
            if 'source_span' in operand:
                return [_span_signature(operand['source_span'], source)]
            if operand.get('operator') == 'EVENT':
                return [_span_signature(events[operand['event_id']]['source_span'], source)]
            return []  # Older records may not locate composite operands.
        return [span for child in tree.get('arguments', []) for span in negated_event_spans(child)]
    for relation in record['relations']:
        segment = segments[relation['statement_id']]
        if segment in excluded:
            continue
        key = segment, relation['type'], relation['direction']
        predicted_arguments.append((*key,
            _span_signature(events[relation['left_event_id']]['source_span'], source),
            _span_signature(events[relation['right_event_id']]['source_span'], source)))
        for binding in record.get('context_bindings', []):
            if (binding['statement_id'] == relation['statement_id']
                    and binding['kind'] == 'negation'
                    and binding['fields']['target_kind'] in ('event', 'obligation')):
                predicted_negations.append((*key, binding['fields']['target_kind'],
                    _span_signature(binding['scope_span'], source)))
            if (binding['statement_id'] == relation['statement_id']
                    and binding['kind'] == 'quantifier'
                    and binding['fields']['resolution'] == 'proposed'):
                fields = binding['fields']
                predicted_quantifiers.append((*key, _span_signature(binding['marker_span'], source),
                    _span_signature(fields['domain_span'], source),
                    _span_signature(fields['predicate_span'], source)))
        if relation['condition'] is not None and relation['condition'].get('operator') != 'unknown':
            predicted_trees.append((*key, _tree_signature(relation['condition'], source, events)))
            predicted_negations.extend((*key, 'condition', span)
                                       for span in negated_event_spans(relation['condition']))
    for relation in expected_relations:
        key = relation['segment_id'], relation['type'], relation['direction']
        expected_arguments.append((*key, _span_signature(relation.get('left_span'), source),
                                   _span_signature(relation.get('right_span'), source)))
        if 'condition_tree' not in relation:
            raise ValueError('language_gold.condition_tree: explicit tree or null required in 1.1')
        if relation['condition_tree'] is not None:
            expected_trees.append((*key, _tree_signature(relation['condition_tree'], source)))
        negation = relation.get('negation_binding')
        if negation is not None:
            if (not isinstance(negation, dict) or set(negation) != {'target_kind', 'scope_span'}
                    or negation['target_kind'] not in ('event', 'obligation', 'condition')):
                raise ValueError('language_gold.negation_binding: target kind and source scope required')
            expected_negations.append((*key, negation['target_kind'],
                                       _span_signature(negation['scope_span'], source)))
        quantifier = relation.get('quantifier_binding')
        if quantifier is not None:
            if (not isinstance(quantifier, dict) or set(quantifier) != {
                    'quantifier_span', 'domain_span', 'predicate_span'}):
                raise ValueError('language_gold.quantifier_binding: quantifier, domain and predicate required')
            expected_quantifiers.append((*key, *(_span_signature(quantifier[field], source)
                for field in ('quantifier_span', 'domain_span', 'predicate_span'))))
    predicted_modals, expected_modals = [], []
    for requirement in record['requirements']:
        segment = segments[requirement['statement_id']]
        if segment not in excluded:
            span = events[requirement['event_id']]['source_span']
            predicted_modals.append((segment, requirement['requirement_kind'],
                requirement['marker']['text'], _span_signature(span, source), requirement['scope']))
    for segment, annotation in annotations.items():
        if segment in excluded:
            continue
        for requirement in annotation['requirements']:
            scope = requirement.get('scope')
            if not isinstance(scope, str) or not scope:
                raise ValueError('language_gold.modality_scope: explicit scope required in 1.1')
            expected_modals.append((segment, requirement['kind'], requirement['marker_text'],
                _span_signature(requirement.get('event_span'), source), scope))
    return {'relation_arguments': _metric(predicted_arguments, expected_arguments),
        'condition_tree': _metric(predicted_trees, expected_trees),
        'modality_event_scope': _metric(predicted_modals, expected_modals),
        'negation_binding': _metric(predicted_negations, expected_negations),
        'quantifier_binding': _metric(predicted_quantifiers, expected_quantifiers)}


def score_language_case(packet, gold, record, *, alignment=None, candidate=None):
    """Score one fully annotated case, retaining explicit provenance limits."""
    if (not isinstance(packet, dict) or not isinstance(gold, dict)
            or packet.get('packet_sha256') != canonical_sha256({
                k: v for k, v in packet.items() if k != 'packet_sha256'})
            or gold.get('gold_sha256') != canonical_sha256({
                k: v for k, v in gold.items() if k != 'gold_sha256'})
            or gold.get('schema_version') not in (GOLD_VERSION, DETAILED_GOLD_VERSION)
            or gold.get('packet_sha256') != packet['packet_sha256']):
        raise ValueError('language_gold.binding: packet or annotation hash changed')
    cases = [row for row in packet.get('cases', [])
             if row.get('case_id') == gold.get('case_id')]
    if len(cases) != 1:
        raise ValueError('language_gold.binding: case is not unique in packet')
    case = cases[0]
    source = case['source_text']
    if (gold.get('source_sha256') != case['source_sha256']
            or text_sha256(source) != case['source_sha256']
            or not isinstance(gold.get('reviewer_ids'), list)
            or any(not isinstance(identity, str) or not identity.strip()
                   for identity in gold['reviewer_ids'])
            or len(set(gold['reviewer_ids'])) < 2
            or gold.get('adjudication_status') != 'final'):
        raise ValueError('language_gold.binding: source or review declaration invalid')
    validate_language_relation_record(record, source)
    if alignment is not None:
        if candidate is None:
            raise ValueError('language_gold.binding: candidate required for alignment')
        validate_language_alignment(alignment, record, candidate, source=source)
    segments = {row['segment_id']: row for row in case['segments']}
    if len(segments) != len(case['segments']):
        raise ValueError('language_gold.binding: duplicate source segment')
    for row in segments.values():
        if (source[row['start']:row['end']] != row['text']
                or row.get('annotation') is not None):
            raise ValueError('language_gold.binding: source-only packet changed')
    annotations = gold.get('annotations')
    if not isinstance(annotations, list):
        raise ValueError('language_gold.binding: annotations must be a list')
    by_segment = {}
    for row in annotations:
        if (not isinstance(row, dict) or row.get('segment_id') not in segments
                or row['segment_id'] in by_segment):
            raise ValueError('language_gold.binding: duplicate or unknown annotation')
        by_segment[row['segment_id']] = row
    missing = sorted(segments.keys() - by_segment.keys())
    body = {'schema_version': VERSION, 'case_id': case['case_id'],
        'source_sha256': case['source_sha256'], 'packet_sha256': packet['packet_sha256'],
        'gold_sha256': gold['gold_sha256'], 'relation_record_sha256': record['record_sha256'],
        'alignment_report_sha256': alignment['report_sha256'] if alignment else None,
        'status': 'incomplete_gold' if missing else 'scored_unverified_reviewer_identity',
        'missing_segment_ids': missing, 'metrics': None,
        'important_unmapped_statement_ids': None,
        'independent_review_identity_verified': False,
        'semantic_argument_metrics_available': False,
        'semantic_fidelity_passed': False, 'security_verified': False}
    if missing:
        return {**body, 'score_sha256': canonical_sha256(body)}

    unknowns = Counter()
    excluded, extraction_errors = set(), set()
    expected_relations, expected_modalities = [], []
    for segment_id, row in by_segment.items():
        if (row.get('source_role') not in ('normative', 'descriptive', 'purpose',
                'example', 'research_assumption', 'research_result', 'other')
                or row.get('importance_for_modeling') not in (
                    'essential', 'contextual', 'irrelevant', 'uncertain')
                or not isinstance(row.get('relations'), list)
                or not isinstance(row.get('requirements'), list)
                or not isinstance(row.get('unknown_reasons'), list)
                or any(reason not in tuple(UNKNOWN_REASONS) for reason in row['unknown_reasons'])):
            raise ValueError('language_gold.annotation: incomplete or invalid segment labels')
        unknowns.update(row['unknown_reasons'])
        if 'extraction_error' in row['unknown_reasons']:
            extraction_errors.add(segment_id)
        elif row['unknown_reasons']:
            excluded.add(segment_id)
        for relation in row['relations']:
            if (not isinstance(relation, dict)
                    or not isinstance(relation.get('type'), str)
                    or not isinstance(relation.get('direction'), str)
                    or relation.get('condition_operator') not in {
                        None, 'AND', 'OR', 'NOT', 'EVENT', 'COMPARE', 'unknown'}
                    or relation.get('negation_scope') not in {
                        'none', 'event', 'obligation', 'condition', 'unknown'}
                    or not isinstance(relation.get('quantifier_scope'), str)):
                raise ValueError('language_gold.annotation: malformed relation label')
            if segment_id not in excluded:
                expected_relations.append({'segment_id': segment_id, **relation})
        for requirement in row['requirements']:
            if (not isinstance(requirement, dict)
                    or requirement.get('kind') not in {
                        'obligation', 'prohibition', 'permission', 'recommendation',
                        'description', 'unknown'}
                    or not isinstance(requirement.get('marker_text'), str)):
                raise ValueError('language_gold.annotation: malformed requirement label')
            if segment_id not in excluded:
                expected_modalities.append((segment_id, requirement['kind'],
                                            requirement['marker_text']))
    statement_to_segment = {row['statement_id']: row['source_segment_id']
                            for row in record['statements']}
    predicted = _relations([row for row in record['relations']
                            if statement_to_segment[row['statement_id']] not in excluded],
                           statement_to_segment, bindings=record.get('context_bindings', []))
    expected = _relations(expected_relations, statement_to_segment, gold=True)
    predicted_modalities = [(statement_to_segment[row['statement_id']],
                             row['requirement_kind'], row['marker']['text'])
                            for row in record['requirements']
                            if statement_to_segment[row['statement_id']] not in excluded]
    body['metrics'] = {name: _metric(predicted[name], expected[name])
                       for name in predicted}
    body['metrics']['modality'] = _metric(predicted_modalities, expected_modalities)
    if gold['schema_version'] == DETAILED_GOLD_VERSION:
        body['metrics'].update(_detailed_metrics(expected_relations, by_segment, excluded, record, source))
        body['semantic_argument_metrics_available'] = True
    body['unknown_reason_counts'] = dict(sorted(unknowns.items()))
    body['excluded_unknown_segment_ids'] = sorted(excluded)
    body['extraction_error_segment_ids'] = sorted(extraction_errors)
    body['evaluation_coverage'] = {'annotated_segments': len(by_segment),
        'evaluable_segments': len(by_segment) - len(excluded), 'excluded_segments': len(excluded),
        'coverage_rate': (len(by_segment) - len(excluded)) / len(by_segment) if by_segment else None}
    if alignment is not None:
        important = {segment_id for segment_id, row in by_segment.items()
                     if row['importance_for_modeling'] == 'essential'
                     and segment_id not in excluded}
        body['important_unmapped_statement_ids'] = sorted(
            row['source_statement_id'] for row in alignment['mappings']
            if row['status'] != 'mapped'
            and statement_to_segment[row['source_statement_id']] in important)
    return {**body, 'score_sha256': canonical_sha256(body)}
