"""Source-bound edits to an unconfirmed review, not a new protocol language.

The host derives edit permissions and schemas from the existing plan. Quotes
prove source location only; every changed candidate still needs confirmation
and independent fidelity review. No protocol relation can be deleted wholesale.
"""
from copy import deepcopy
import json

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import (
    IDS, GROUPS, REVIEW_VERSION, DIAGNOSTIC_POLICY_VERSION,
    nodes, editable_fields, review_contract, apply_edits,
)


def _object(properties):
    return dict(type='object', properties=properties, required=list(properties), additionalProperties=False)


def _field_schema(schema, field):
    if field in schema.get('properties', {}):
        return deepcopy(schema['properties'][field])
    alternatives = [_field_schema(branch, field) for key in ('anyOf', 'oneOf')
                    for branch in schema.get(key, [])]
    alternatives = [entry for entry in alternatives if entry is not None]
    return {'anyOf': alternatives} if alternatives else None


def _protected(draft, target):
    for fixed in draft.get('inherited_user_targets', []):
        if target == fixed or target.startswith(fixed + '/') or fixed.startswith(target + '/'):
            return True
    # Reopening a confirmed review is not permission for a model to redesign it.
    if draft.get('parent_resolution_sha256'):
        value = nodes(draft['semantic_plan']).get(target)
        return value is not None and value != []
    return False


def correction_fields(draft):
    """Advertise only typed, bounded, host-authorized correction operations."""
    if (draft.get('review_version') != REVIEW_VERSION
            or draft.get('diagnostic_policy_version') != DIAGNOSTIC_POLICY_VERSION
            or draft.get('resolution_sha256') or draft.get('correction_failed')
            or draft.get('status') not in ('extraction_invalid', 'needs_outline_confirmation')):
        return []
    plan = draft.get('semantic_plan', {})
    try:
        indexed = nodes(plan)
        ordinary = editable_fields(plan)
    except (ValueError, TypeError, KeyError):
        return []  # Ambiguous identities require a fresh extraction, never a guess.
    if not plan or not isinstance(draft.get('proposal'), dict):
        return []
    schemas = review_contract(draft['input']['protocol_id'])['properties']['semantic_plan']['properties']
    result = []
    for item in ordinary:
        target = item['target']
        if target in IDS or _protected(draft, target):
            continue
        parts = target.split('/')
        schema = (_field_schema(schemas[parts[0]]['items'], parts[2])
                  if len(parts) == 3 else deepcopy(schemas.get(target)))
        if schema is not None:
            result.append({**item, 'operation': 'replace', 'value_schema': schema,
                'description': 'Correct an unconfirmed field using exact source or user-supplement quotes.'})
    for group in IDS:
        if group not in plan or group not in schemas or _protected(draft, group):
            continue
        section = next((name for name, groups in GROUPS.items() if group in groups), 'state_and_threat')
        result.append(dict(target=group, value=deepcopy(plan[group]), before_sha256=canonical_sha256(plan[group]),
            format='json', section=section, operation='append_rows',
            description='Append missing rows only; value does not replace existing rows.',
            value_schema={'type': 'array', 'minItems': 1, 'maxItems': 16, 'items': deepcopy(schemas[group]['items'])}))
    addresses = sorted(target for target in indexed if target.split('/')[0] in schemas
                       and target.split('/')[0] not in ('schema_version', 'protocol_id'))
    quote_schema = {'type': 'array', 'minItems': 1, 'maxItems': 12, 'items': {'type': 'string', 'minLength': 1}}
    for group in ('issues', 'provenance'):
        for number, row in enumerate(draft['proposal'].get(group, [])):
            for field in ('target', 'quotes'):
                if not isinstance(row, dict) or field not in row:
                    continue
                target = f'{group}/{number}/{field}'
                result.append(dict(target=target, value=deepcopy(row[field]), before_sha256=canonical_sha256(row[field]),
                    format='json' if field == 'quotes' else 'scalar', section='diagnostics',
                    operation=('retarget_issue' if group == 'issues' else 'retarget_provenance') if field == 'target'
                        else ('replace_issue_quotes' if group == 'issues' else 'replace_provenance_quotes'),
                    description='Repair metadata without deleting or dismissing the underlying question or relation.',
                    value_schema={'type': 'string', 'enum': addresses} if field == 'target' else deepcopy(quote_schema)))
    rows = [target for target in addresses if target.count('/') == 1 or target in ('threat_assumptions', 'modeling_abstractions')]
    result.append(dict(target='provenance/add', value=deepcopy(draft['proposal'].get('provenance', [])),
        before_sha256=canonical_sha256(draft['proposal'].get('provenance', [])), format='json', section='diagnostics',
        operation='append_provenance', description='Add missing exact source citations, never replace existing evidence.',
        value_schema={'type': 'array', 'minItems': 1, 'maxItems': 16,
            'items': _object({'target': {'type': 'string', 'enum': rows}, 'quotes': quote_schema})}))
    return result


def correction_schema(parent, targets):
    fields = {row['target']: row for row in correction_fields(parent)}
    if (not isinstance(targets, list) or not 1 <= len(targets) <= 16
            or any(not isinstance(t, str) or t not in fields for t in targets) or len(set(targets)) != len(targets)):
        raise ValueError('review.correction.scope: select explicit supported correction fields')
    quotes = {'type': 'array', 'minItems': 0, 'maxItems': 12, 'items': {'type': 'string', 'minLength': 1}}
    branches = [_object({'target': {'type': 'string', 'const': target},
        'value': deepcopy(fields[target]['value_schema']),
        'source_quotes': deepcopy(quotes), 'supplement_quotes': deepcopy(quotes)}) for target in targets]
    return {**_object({'patches': {'type': 'array', 'minItems': 1, 'maxItems': len(targets),
        'items': {'anyOf': branches}}}), 'x-sylph-tr-structured-output': 'required'}


def correction_context(parent, targets, *, max_chars=24000):
    """Bounded conservative structural neighbours, never execution/attack proof.

    References are looked up by exact symbols, not similar names. This is
    guidance only: the full source remains available and all checks rerun.
    """
    from sylph_tr.requirements.requirement_relation_analysis import related_requirement_context
    graph, reach, rows = related_requirement_context(parent, targets)
    related = sorted(rows)
    kept, omitted, used = {}, [], 0
    for key in related:
        size = len(json.dumps(rows[key], ensure_ascii=False))
        if used + size > 16000 or len(kept) >= 32:
            omitted.append(key)
        else:
            kept[key], used = deepcopy(rows[key]), used + size
    body = dict(parent_draft_sha256=parent['draft_sha256'], related_objects=kept,
        omitted_objects=omitted, complete=False, scope='typed backward inputs and forward impact; not execution causality',
        relation_analysis={**reach, 'binding': graph['binding'],
            'analysis_sha256': graph['analysis_sha256'], 'stage': graph['stage'],
            'edges': [e for e in graph['edges'] if e['source'] in kept and e['target'] in kept],
            'omitted_objects': omitted, 'complete': False},
        immutable_targets=deepcopy(parent.get('inherited_user_targets', [])),
        confirmed_ancestry=bool(parent.get('parent_resolution_sha256')),
        remaining_dependencies='unknown until complete validation')
    body['full_context_sha256'] = canonical_sha256(body)
    body['context_sha256'] = '0' * 64  # reserve the digest envelope before truncating
    body['omissions'] = {'count': len(omitted), 'ranges': {}}
    view = body['relation_analysis']
    # Complete rows only. Keep immutable authority metadata even at small limits.
    collections = [('edges', view['edges']), ('focus', view['focus']),
        ('backward_inputs', view['backward_inputs']), ('forward_impact', view['forward_impact']),
        ('omitted_objects', omitted)]
    counts = {name: len(rows) for name, rows in collections}
    counts['related_objects'] = len(kept)
    if max_chars < 2000:
        raise ValueError('review.correction.context_budget: minimum is 2000 characters')
    while len(json.dumps(body, ensure_ascii=False, sort_keys=True)) > max_chars:
        choices = [(len(json.dumps(rows[-1], ensure_ascii=False)), name, rows) for name, rows in collections if rows]
        if kept:
            choices.append((len(json.dumps(kept[next(reversed(kept))], ensure_ascii=False)), 'related_objects', kept))
        if not choices:
            raise ValueError('review.correction.context_budget: immutable identity exceeds limit; clarify or stop')
        _, name, rows = max(choices, key=lambda item: (item[0], item[1]))
        if isinstance(rows, dict): rows.popitem()
        else: rows.pop()
        body['omissions']['count'] += 1
        body['omissions']['ranges'][name] = {'start_inclusive': len(rows), 'end_exclusive': counts[name]}
    body['context_sha256'] = canonical_sha256({k: v for k, v in body.items() if k != 'context_sha256'})
    return body


def _validate_quotes(quotes, source):
    if (not isinstance(quotes, list) or len(quotes) > 12
            or any(not isinstance(q, str) or not q.strip() or q not in source for q in quotes)):
        raise ValueError('review.correction.evidence: quotes must occur exactly in their declared source')


def apply_correction(parent, output, targets, supplement=None):
    """Apply an atomic, typed patch transaction; never mutate the parent."""
    schema = correction_schema(parent, targets)
    violations = validate_json_schema(output, schema)['violations']
    if violations:
        raise ValueError('review.correction.schema: ' + '; '.join(f"{v['target']}: {v['message']}" for v in violations[:8]))
    if len(json.dumps(output, ensure_ascii=False)) > 32000:
        raise ValueError('review.correction.size: patch transaction too large')
    fields = {r['target']: r for r in correction_fields(parent)}
    proposal = deepcopy(parent['proposal'])
    plan = proposal['semantic_plan']
    audit, seen = [], set()
    pending = deepcopy(parent.get('supplement_proposals', []))
    source = parent['input']['natural_language']

    def add_evidence(target, source_quotes, supplement_quotes):
        nonlocal pending
        pending = [p for p in pending if p['target'] != target]
        if source_quotes:
            # Retain earlier citations only if still valid; they never substitute
            # for the new patch's required evidence and remain audit-only.
            existing = next((p for p in proposal['provenance'] if p['target'] == target), None)
            if existing is not None:
                # Metadata patch indices address the immutable parent. Keep
                # existing row positions stable throughout this transaction.
                existing['quotes'] = list(dict.fromkeys(source_quotes))
            else:
                proposal['provenance'].append({'target': target, 'quotes': list(dict.fromkeys(source_quotes))})
        if supplement_quotes:
            pending.append({'target': target, 'supplement_text': supplement,
                'quotes': list(dict.fromkeys(supplement_quotes))})

    for patch in output['patches']:
        target, value = patch['target'], deepcopy(patch['value'])
        if target in seen:
            raise ValueError('review.correction.scope: repeated target')
        seen.add(target)
        sq, uq = patch['source_quotes'], patch['supplement_quotes']
        _validate_quotes(sq, source)
        _validate_quotes(uq, supplement or '')
        if not sq and not uq:
            raise ValueError('review.correction.evidence: every change requires fresh source or supplement quotes')
        spec = fields[target]
        operation = spec['operation']
        evidence_targets = []
        if operation == 'append_rows':
            plan[target].extend(value)
            nodes(plan)  # unique identities after every addition
            evidence_targets = [f'{target}/{r[IDS[target]]}' for r in value]
        elif operation == 'replace':
            # Old supplement evidence is bound to the old field value. A later
            # correction cannot carry its authority forward to different data.
            pending = [p for p in pending if not (p['target'] == target
                or p['target'].startswith(target + '/') or target.startswith(p['target'] + '/'))]
            before = spec['value']
            if value == [] and before:
                raise ValueError('review.correction.behavior_removal: cannot erase a nonempty relation or obligation')
            if isinstance(before, list) and value is None:
                raise ValueError('review.correction.behavior_removal: cannot erase a relation collection')
            plan, _ = apply_edits(plan, [{'target': target, 'value': value, 'before_sha256': spec['before_sha256']}])
            proposal['semantic_plan'] = plan
            evidence_targets = [target]
        elif operation == 'append_provenance':
            if uq:
                raise ValueError('review.correction.evidence: original-source provenance cannot cite a supplement')
            for row in value:
                _validate_quotes(row['quotes'], source)
                if any(p['target'] == row['target'] for p in proposal['provenance']):
                    raise ValueError('review.correction.evidence: duplicate provenance target')
            proposal['provenance'].extend(value)
        else:
            if uq:
                raise ValueError('review.correction.evidence: metadata corrections require original-source quotes')
            group, number, field = target.split('/')
            if field == 'quotes':
                _validate_quotes(value, source)
            proposal[group][int(number)][field] = value
        for evidence_target in evidence_targets:
            add_evidence(evidence_target, sq, uq)
        audit.append(dict(target=target, before_sha256=spec['before_sha256'], before_value=deepcopy(spec['value']), value=value,
            operation=operation, source_quotes=deepcopy(sq), supplement_quotes=deepcopy(uq), evidence_targets=evidence_targets,
            origin='supplement_proposal' if uq else 'model_correction', review_status='proposed',
            requires_confirmation=True, source_entailment_proved=False))
    nodes(plan)
    # Full shape, references, unknowns and obligations are rechecked by build_review.
    return proposal, audit, pending
