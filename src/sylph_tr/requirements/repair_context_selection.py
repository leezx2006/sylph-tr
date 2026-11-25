"""Advisory repair projections; never edit permission or verification evidence.

Select declared forward effects and *all* their transitive inputs. Unknown
references widen to the whole available plan. The original source and every
blocking diagnostic remain required, and the full candidate is checked later.
"""
from copy import deepcopy

from sylph_tr.compiler.semantic_analysis import dependency_neighborhood
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.review_dependencies import dependency_model, DEPENDENCY_RULE_VERSION, GLOBALS, IDS

SELECTION_VERSION = 'sylph-tr.repair-context-selection/1.0'


def overlaps(left, right):
    """Address components, not textual prefixes (M1 must not match M10)."""
    return bool(isinstance(left, str) and left and isinstance(right, str) and right
                and (left == right or left.startswith(right + '/') or right.startswith(left + '/')))


def select_repair_context(payload, parent=None):
    """Mutate a private prompt copy and return a full, unsent selection audit."""
    audit = dict(version=SELECTION_VERSION, removed_records=[], diagnostic_graph_projections=[],
                 mode='no_parent_keep_context', proof_authority='none')
    selected = None
    objects = {}
    if parent is not None:
        if (payload.get('parent_draft_sha256') != parent.get('draft_sha256')
                or payload.get('natural_language_requirement') != parent['input']['natural_language']
                or payload.get('task_mode') != parent['input']['task_mode']):
            raise ValueError('repair.context_binding_mismatch: prompt and current parent differ')
        plan = parent['semantic_plan']
        model = dependency_model(plan)
        objects, edges = model['objects'], model['edges']
        targets = payload.get('allowed_targets', [])
        match = lambda target: {key for key in objects if overlaps(target, key)}
        focus = set().union(*(match(t) for t in targets)) if targets else set()
        reasons = []
        if not targets or any(not match(t) for t in targets):
            reasons.append('unresolved_edit_target')
        if model['unresolved'] or model['omitted']:
            reasons.append('incomplete_typed_dependencies')
        unmodeled = set(plan) - set(IDS) - set(GLOBALS) - {'schema_version', 'protocol_id'}
        if unmodeled:
            reasons.append('unmodeled_plan_fields')
        # A question with no address may concern any part of this partial plan.
        for row in payload.get('diagnostics', []):
            if not isinstance(row, dict) or not match(row.get('target')):
                reasons.append('unresolved_diagnostic_target')
            elif row.get('blocking') is not False:
                focus.update(match(row.get('target')))
        for target in parent.get('inherited_user_targets', []):
            if not match(target):
                reasons.append('unresolved_immutable_target')
            focus.update(match(target))
        # Keep every declared goal. Reading a goal does not permit changing it.
        focus.update(key for key in objects if key.startswith('security_intents/'))
        reach = dependency_neighborhood(objects, edges, focus)
        selected = focus | set(reach['forward_impact']) | (set(GLOBALS) & objects.keys())
        inputs = dependency_neighborhood(objects, edges, selected)
        selected.update(inputs['backward_inputs'])
        if reasons:
            selected = set(objects)
        audit.update(mode='full_available_plan' if reasons else 'typed_dependency_slice',
                     fallback_reasons=sorted(set(reasons)), available_objects=len(objects),
                     selected_objects=len(selected), selected_addresses=sorted(selected),
                     omitted_addresses=sorted(set(objects) - selected))
        old = payload.get('dependency_context', {})
        review_work = deepcopy(old.get('source_review_work', []))
        if 'source_gaps' in parent:
            review_work = [dict(target=r['target'], classification=r['classification'],
                authority=r['authority'], action_question=r['action_question'],
                source_spans=deepcopy((r.get('review') or {}).get('source_spans', r.get('source_spans', []))),
                supplement_spans=deepcopy((r.get('review') or {}).get('supplement_spans', r.get('supplement_spans', []))),
                reason=(r.get('review') or {}).get('reason'))
                for r in parent['source_gaps'].get('items', [])
                if any(overlaps(r.get('target'), t) for t in targets)]
        selected_edges = [e for e in edges if e['source'] in selected and e['target'] in selected]
        context = dict(parent_draft_sha256=parent['draft_sha256'],
            source_sha256=parent['source_sha256'], semantic_plan_sha256=canonical_sha256(plan),
            dependency_rule_version=DEPENDENCY_RULE_VERSION,
            related_objects={key: deepcopy(objects[key]) for key in sorted(selected)},
            omitted_objects=sorted(set(objects) - selected), complete=False,
            scope='declared forward effects and their transitive inputs; not runtime causality',
            immutable_targets=deepcopy(parent.get('inherited_user_targets', [])),
            confirmed_ancestry=bool(parent.get('parent_resolution_sha256')),
            remaining_dependencies='unknown until complete validation',
            source_review_work=review_work,
            relation_analysis=dict(focus=sorted(focus),
                # References themselves remain in the complete declarations.
                # Send each adjacency once, not a hash/path/authority envelope
                # for every edge; retain its full canonical binding for audit.
                edges=[dict(source=e['source'], target=e['target'], kind=e['kind']) for e in selected_edges],
                full_edge_records_sha256=canonical_sha256(selected_edges),
                edge_authority='declared_references_not_runtime_proof_or_edit_permission',
                unresolved=deepcopy(model['unresolved']), proof_authority='none'),
            selection={k: deepcopy(audit[k]) for k in ('version', 'mode', 'fallback_reasons')})
        # Never silently discard malformed/unknown plan groups when widening.
        fragments = set(model['omitted']) | unmodeled
        if fragments:
            context['unresolved_plan_fragments'] = {k: deepcopy(plan[k]) for k in sorted(fragments) if k in plan}
        context['context_sha256'] = canonical_sha256(context)
        payload['dependency_context'] = context

    # Deduplication is exact: code/target alone would conflate distinct questions,
    # quotes, severities or constraints. Only nonblocking, resolved, disconnected
    # diagnostics and provenance may be excluded by the typed projection.
    for field in ('diagnostics', 'provenance'):
        kept, seen = [], set()
        for index, original in enumerate(payload.get(field, [])):
            digest = canonical_sha256(original)
            reason = 'exact_duplicate' if digest in seen else None
            seen.add(digest)
            if (reason is None and selected is not None and audit['mode'] == 'typed_dependency_slice'
                    and isinstance(original, dict)
                    and (field == 'provenance' or original.get('blocking') is False)):
                matches = {key for key in objects if overlaps(original.get('target'), key)}
                if matches and not matches & selected:
                    reason = 'outside_declared_dependency_slice'
            if reason:
                audit['removed_records'].append(dict(field=field, index=index,
                    record_sha256=digest, reason=reason))
                continue
            row = deepcopy(original)
            relation = row.get('relation_context') if isinstance(row, dict) else None
            if field == 'diagnostics' and parent is not None and isinstance(relation, dict):
                binding = relation.get('binding', {})
                if (binding.get('semantic_plan_sha256') == canonical_sha256(parent['semantic_plan'])
                        and binding.get('source_sha256') == parent.get('source_sha256')):
                    # These are duplicated derived graph views. Source spans,
                    # unknown extension fields and authority disclaimers stay.
                    projected = {k: v for k, v in relation.items()
                                 if k not in ('focus', 'backward_inputs', 'forward_impact', 'binding')}
                    projected['relations_source'] = 'dependency_context'
                    row['relation_context'] = projected
                    audit['diagnostic_graph_projections'].append(dict(index=index,
                        record_sha256=digest, relation_context_sha256=canonical_sha256(relation)))
            kept.append(row)
        payload[field] = kept
    return audit
