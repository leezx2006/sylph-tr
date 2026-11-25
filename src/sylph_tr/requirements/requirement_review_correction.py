"""Source-bound edits to an unconfirmed review, not a new protocol language.

The host derives edit permissions and schemas from the existing plan. Quotes
prove source location only; every changed candidate still needs confirmation
and independent fidelity review. No protocol relation can be deleted wholesale.
"""
from copy import deepcopy
import json

from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import (
    IDS, GROUPS, REVIEW_VERSION, DIAGNOSTIC_POLICY_VERSION,
    nodes, editable_fields, review_contract, apply_edits,
)
from sylph_tr.requirements.review_recovery import recovery_index, preserve_unaddressable_fragments


def _object(properties):
    return dict(type='object', properties=properties, required=list(properties), additionalProperties=False)


def _field_schema(schema, field):
    if field in schema.get('properties', {}):
        return deepcopy(schema['properties'][field])
    alternatives = [_field_schema(branch, field) for key in ('anyOf', 'oneOf')
                    for branch in schema.get(key, [])]
    alternatives = [entry for entry in alternatives if entry is not None]
    return {'anyOf': alternatives} if alternatives else None


def _row_properties(schema, row):
    """Only properties common to branches compatible with a declared kind.

    This selects a representation schema, never a missing protocol kind. A
    missing discriminator does not authorize branch-specific semantic fields.
    """
    if schema.get('type') == 'object':
        properties = schema.get('properties', {})
        if 'kind' in row and 'kind' in properties and validate_json_schema(
                row['kind'], properties['kind'])['violations']:
            return None
        return properties
    branches = [_row_properties(branch, row) for key in ('anyOf', 'oneOf')
                for branch in schema.get(key, [])]
    branches = [p for p in branches if p is not None]
    if not branches:
        return None
    common = set.intersection(*(set(p) for p in branches))
    return {field: {'anyOf': [p[field] for p in branches]} for field in common}


def _protected(draft, target):
    for fixed in draft.get('inherited_user_targets', []):
        if target == fixed or target.startswith(fixed + '/') or fixed.startswith(target + '/'):
            return True
    # Reopening a confirmed review is not permission for a model to redesign it.
    if draft.get('parent_resolution_sha256'):
        value = recovery_index(draft['semantic_plan'])[0].get(target)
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
    if not plan or not isinstance(draft.get('proposal'), dict):
        return []
    indexed, _, recovery = recovery_index(plan)
    ordinary = editable_fields(plan, recovery=True)
    blocked_groups = {r['group'] for r in recovery['blocked_fragments']}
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
    # An omitted key and an explicit null are different input shapes. Advertise
    # a bounded fill without inserting null or any semantic default into the AST.
    for address, row in indexed.items():
        group = address.split('/')[0]
        if address.count('/') != 1 or group not in IDS:
            continue
        properties = _row_properties(schemas[group]['items'], row) or {}
        for field in sorted(properties.keys() - row.keys() - {IDS[group]}):
            target = address + '/' + field
            if _protected(draft, target):
                continue
            result.append(dict(target=target, value=None, before_present=False,
                before_sha256=canonical_sha256({'present': False}),
                format='json', section=next((s for s, gs in GROUPS.items() if group in gs), 'state_and_threat'),
                operation='replace', value_schema=deepcopy(properties[field]),
                description='Fill an absent typed field from explicit evidence; absence has no default meaning.'))
    for group in IDS:
        if group not in schemas or group in blocked_groups or _protected(draft, group):
            continue
        section = next((name for name, groups in GROUPS.items() if group in groups), 'state_and_threat')
        result.append(dict(target=group, value=deepcopy(plan.get(group, [])), before_sha256=canonical_sha256(plan.get(group, [])),
            format='json', section=section, operation='append_rows',
            description='Append missing rows only; absent optional collection is an empty representation slot. Automatic scope also permits subsequent edits to these newly appended rows, never to pre-existing rows.',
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
    rows = [target for target in addresses if target.count('/') == 1 or target in ('threat_assumptions', 'threat_model', 'modeling_abstractions')]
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
    body['source_review_work'] = [dict(target=r['target'], classification=r['classification'],
        authority=r['authority'], action_question=r['action_question'],
        source_spans=deepcopy((r.get('review') or {}).get('source_spans', r.get('source_spans', []))),
        supplement_spans=deepcopy((r.get('review') or {}).get('supplement_spans', r.get('supplement_spans', []))),
        reason=(r.get('review') or {}).get('reason'))
        for r in parent.get('source_gaps', {}).get('items', []) if any(
            r['target'] == t or r['target'].startswith(t + '/') or t.startswith(r['target'] + '/') for t in targets)]
    body['full_context_sha256'] = canonical_sha256(body)
    body['context_sha256'] = '0' * 64  # reserve the digest envelope before truncating
    body['omissions'] = {'count': len(omitted), 'ranges': {}}
    view = body['relation_analysis']
    # Complete rows only. Keep immutable authority metadata even at small limits.
    collections = [('edges', view['edges']), ('focus', view['focus']),
        ('backward_inputs', view['backward_inputs']), ('forward_impact', view['forward_impact']),
        ('omitted_objects', omitted), ('source_review_work', body['source_review_work'])]
    counts = {name: len(rows) for name, rows in collections}
    counts['related_objects'] = len(kept)
    if max_chars < 2000:
        raise ValueError('review.correction.context_budget: minimum is 2000 characters')
    while len(json.dumps(body, ensure_ascii=False, sort_keys=True)) > max_chars:
        choices = [(len(json.dumps(rows[-1], ensure_ascii=False)), name, rows) for name, rows in collections
                   if rows and name != 'source_review_work']
        if kept:
            choices.append((len(json.dumps(kept[next(reversed(kept))], ensure_ascii=False)), 'related_objects', kept))
        # Prefer the user's located evidence to optional graph guidance. If a
        # whole record itself cannot fit, omit it explicitly rather than cut a quote.
        if not choices and body['source_review_work']:
            choices.append((len(json.dumps(body['source_review_work'][-1], ensure_ascii=False)),
                            'source_review_work', body['source_review_work']))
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


def apply_choice_reconfirmation(parent, patch, decision, supplement):
    """Host-only renewal of an invalidated same-value choice, not edit authority.

    The caller has authenticated the user decision. Generic/model correction
    fields deliberately stay protected; this path cannot change the AST.
    """
    from sylph_tr.requirements.review_choice_policy import verification_dependency_sha256
    target = decision['target']
    value = nodes(parent['semantic_plan']).get(target)
    if (target not in parent.get('inherited_user_targets', [])
            or not target.endswith('/verified_ref') or not isinstance(value, str)
            or value != decision['value'] or patch.get('target') != target or patch.get('value') != value
            or decision.get('parent_draft_sha256') != parent['draft_sha256']
            or not any(i.get('code') == 'review.choice_dependency_changed' and i['target'] == target for i in parent['issues'])
            or decision.get('dependency_sha256') != verification_dependency_sha256(
                parent['semantic_plan'], target, value, parent['provenance'])):
        raise ValueError('review.choice.reconfirmation: current invalidated same-value user choice required')
    if set(patch) != {'target', 'value', 'source_quotes', 'supplement_quotes'}:
        raise ValueError('review.choice.reconfirmation: exact patch fields required')
    _validate_quotes(patch['source_quotes'], parent['input']['natural_language'])
    _validate_quotes(patch['supplement_quotes'], supplement or '')
    if decision['reason'] not in patch['supplement_quotes']:
        raise ValueError('review.choice.reconfirmation: current explicit answer required')
    pending = [deepcopy(p) for p in parent.get('supplement_proposals', []) if p['target'] != target]
    pending.append(dict(target=target, supplement_text=supplement, quotes=deepcopy(patch['supplement_quotes'])))
    audit = [{**deepcopy(patch), 'before_sha256': canonical_sha256(value), 'before_value': value,
        'operation': 'reconfirm_choice', 'origin': 'user_choice', 'review_status': 'proposed',
        'evidence_targets': [target], 'requires_confirmation': True, 'source_entailment_proved': False}]
    return deepcopy(parent['proposal']), audit, pending


def apply_source_gap_answer(parent, patch, supplement):
    """User-only, same-value answer after reopening a partially confirmed draft.

    Keep generic/model edit protection intact. This renews evidence for an
    explicit pending source judgment; it cannot alter any semantic field.
    """
    from sylph_tr.requirements.review_source_gaps import latest_gap_reviews, gap_answer
    target = patch.get('target')
    review = latest_gap_reviews(parent).get(target)
    value = nodes(parent['semantic_plan']).get(target)
    if (set(patch) != {'target', 'value', 'source_quotes', 'supplement_quotes'}
            or not review or review['classification'] == 'evidence_not_located'
            or gap_answer(parent, review) or value is None or patch['value'] != value
            or target.endswith('/verified_ref')):
        raise ValueError('review.gap.answer: current same-value user answer required; semantic revision is separate')
    _validate_quotes(patch['source_quotes'], parent['input']['natural_language'])
    _validate_quotes(patch['supplement_quotes'], supplement or '')
    if not patch['source_quotes'] and not patch['supplement_quotes']:
        raise ValueError('review.gap.answer: explicit source or supplement evidence required')
    if review['classification'] == 'source_unspecified' and not patch['supplement_quotes']:
        raise ValueError('review.gap.answer: source-unspecified requirement needs an explicit user supplement')
    proposal = deepcopy(parent['proposal'])
    if patch['source_quotes']:
        evidence = next((r for r in proposal['provenance'] if r['target'] == target), None)
        if evidence is None:
            proposal['provenance'].append(dict(target=target, quotes=deepcopy(patch['source_quotes'])))
        else:
            evidence['quotes'] = deepcopy(patch['source_quotes'])
    pending = [deepcopy(r) for r in parent.get('supplement_proposals', []) if r['target'] != target]
    if patch['supplement_quotes']:
        pending.append(dict(target=target, supplement_text=supplement, quotes=deepcopy(patch['supplement_quotes'])))
    audit = [{**deepcopy(patch), 'before_sha256': canonical_sha256(value), 'before_value': deepcopy(value),
        'operation': 'answer_source_gap', 'origin': 'user_edit_proposal', 'review_status': 'proposed',
        'evidence_targets': [target], 'requires_confirmation': True, 'source_entailment_proved': False}]
    return proposal, audit, pending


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
        spec = fields[target]
        operation = spec['operation']
        metadata = operation not in ('replace', 'append_rows')
        if not sq and not uq and not metadata:
            raise ValueError('review.correction.evidence: every fact change requires fresh source or supplement quotes')
        if metadata and operation.startswith('retarget') and not sq:
            from sylph_tr.requirements.structured_requirement_review import _address
            group, number, field = target.split('/')
            original = parent['proposal'][group][int(number)][field]
            path = original.removeprefix('semantic_plan/').removeprefix('/').split('/')
            if len(path) > 1 and path[0] in IDS and path[1].isdigit():
                rows = parent['semantic_plan'].get(path[0], [])
                if int(path[1]) < len(rows):
                    path[1] = str(rows[int(path[1])].get(IDS[path[0]]))
            canonical = _address('/'.join(path), recovery_index(parent['semantic_plan'])[0], target)
            if canonical != value:
                raise ValueError('review.correction.metadata_basis: address retarget needs a unique checked mapping or source evidence')
        evidence_targets = []
        if operation == 'append_rows':
            plan.setdefault(target, []).extend(value)
            preserve_unaddressable_fragments(parent['semantic_plan'], plan)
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
            if spec.get('before_present') is False:
                group, identity, field = target.split('/')
                row = next(r for r in plan[group] if isinstance(r, dict) and r.get(IDS[group]) == identity)
                if field in row or spec['before_sha256'] != canonical_sha256({'present': False}):
                    raise ValueError('review.correction.binding: missing-field shape changed')
                row[field] = deepcopy(value)
            else:
                plan, _ = apply_edits(plan, [{'target': target, 'value': value, 'before_sha256': spec['before_sha256']}],
                                      recovery=True)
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
            origin='supplement_proposal' if uq else 'host_checked_metadata' if metadata and not sq else 'model_correction', review_status='proposed',
            requires_confirmation=True, source_entailment_proved=False))
        if spec.get('before_present') is False:
            audit[-1]['before_present'] = False
        if operation == 'append_rows' and target not in parent['semantic_plan']:
            audit[-1]['representation_normalization'] = dict(operation='absent_optional_collection_to_empty_slot',
                target=target, before_present=False, after_empty_slot_sha256=canonical_sha256([]), semantic_facts_added=False)
    preserve_unaddressable_fragments(parent['semantic_plan'], plan)
    # Full shape, references, unknowns and obligations are rechecked by build_review.
    return proposal, audit, pending


def apply_repair_correction(parent, output, targets, supplement=None):
    """Content stays atomic; independent metadata failures remain visible."""
    if not isinstance(output, dict) or set(output) != {'patches'} or not isinstance(output['patches'], list):
        proposal, audit, pending = apply_correction(parent, output, targets, supplement)
        return proposal, audit, pending, []
    content, metadata = [], []
    for patch in output['patches']:
        (metadata if isinstance(patch, dict) and str(patch.get('target', '')).startswith(('issues/', 'provenance/')) else content).append(patch)
    if not metadata:
        proposal, audit, pending = apply_correction(parent, output, targets, supplement)
        return proposal, audit, pending, []
    proposal, audit, pending = (apply_correction(parent, {'patches': content}, targets, supplement) if content else
                              (deepcopy(parent['proposal']), [], deepcopy(parent.get('supplement_proposals', []))))
    failures = []
    for patch in metadata:
        try:
            separate, changes, _ = apply_correction(parent, {'patches': [patch]}, targets, supplement)
            target = patch['target']
            if target == 'provenance/add':
                for row in patch['value']:
                    if any(p['target'] == row['target'] for p in proposal.get('provenance', [])):
                        raise ValueError('review.correction.evidence: duplicate provenance target')
                    proposal['provenance'].append(deepcopy(row))
            else:
                group, index, field = target.split('/')
                proposal[group][int(index)][field] = separate[group][int(index)][field]
            audit.extend(changes)
        except (ValueError, TypeError, KeyError) as exc:
            failures.append(dict(target=patch.get('target'), rejected_patch=deepcopy(patch),
                code=str(exc).split(':')[0], reason=str(exc)[:1000], transaction='independent_metadata'))
    if not audit:
        raise ValueError('review.correction.metadata_rejected: no independently valid transaction')
    return proposal, audit, pending, failures
