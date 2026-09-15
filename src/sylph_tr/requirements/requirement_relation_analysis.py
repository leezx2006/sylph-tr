"""Read-only relations over the existing review AST, not a protocol language.

Strand-inspired distinctions, NOT bundles: these are static declarations. No
role instance, attacker recipe, actual delivery, freshness or proof is inferred.
Checks/permissions remain owned by the review and canonical elaborator.
"""
from collections import defaultdict
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.compiler.semantic_analysis import dependency_neighborhood, RELATION_RULE_VERSION

CONSTRAINT_FIELDS = frozenset(('kind', 'source', 'source_role', 'owner', 'access_roles', 'lifecycle', 'initial',
    'producer_role', 'verifier_role', 'sender', 'receiver', 'verification_trust_source',
    'key_pair_id', 'key_initialization', 'agreement_fields', 'received_agreement_fields'))


def review_relation_analysis(plan, provenance, issues, *, source_sha256, task_mode, protocol_id,
                             parent_draft_sha256=None, stage='requirement_partial'):
    # Local import: the authoritative review registry also calls this projection.
    from sylph_tr.requirements.structured_requirement_review import (
        IDS, GROUPS, nodes, VALUE_OUTPUT_FIELDS, VALUE_REFERENCE_FIELDS, ROLE_REFERENCE_FIELDS)
    if stage not in ('requirement_partial', 'requirement_confirmed'):
        raise ValueError('relations.stage: execution claims require a separate validated trace')
    binding = dict(source_sha256=source_sha256, protocol_id=protocol_id, task_mode=task_mode,
        semantic_plan_sha256=canonical_sha256(plan), candidate_id=None,
        parent_draft_sha256=parent_draft_sha256, analysis_rule_version=RELATION_RULE_VERSION)
    binding['review_input_sha256'] = canonical_sha256(dict(semantic_plan=plan, provenance=provenance,
        issues=[{k: v for k, v in i.items() if k not in ('diagnostic_id', 'relation_context')} for i in issues]))
    objects, omitted = {}, []
    for group in IDS:
        try:
            indexed = nodes({group: plan.get(group, [])})
            objects.update({k: v for k, v in indexed.items() if k.count('/') == 1})
        except (ValueError, TypeError, AttributeError):
            omitted.append(group)  # Preserve the rest; never invent IDs for ambiguous rows.
    values, roles = defaultdict(set), defaultdict(set)
    for address, row in objects.items():
        group = address.split('/')[0]
        if group == 'roles':
            roles[row['role_id']].add(address)
        for field in (['value_id'] if group == 'base_values' else VALUE_OUTPUT_FIELDS.get(group, [])):
            if isinstance(row.get(field), str):
                values[row[field]].add(address)
    edges, pending, records = [], [], []
    for address, row in sorted(objects.items()):
        group = address.split('/')[0]
        inapplicable = {'source_role'} if group == 'base_values' and row.get('source') == 'public' else set()
        unknown = [address + '/' + k for k, v in row.items() if v is None or
                   (isinstance(v, list) and any(x is None for x in v))]
        unknown = [p for p in unknown if p.rsplit('/', 1)[-1] not in inapplicable]
        # A omitted required field can be unknown too; the host diagnostic is authoritative.
        unknown += [i['target'] for i in issues if i.get('kind') == 'needs_clarification'
                    and i['target'].startswith(address + '/')]
        records.append(dict(id=address, category=group,
            section=next(s for s, groups in GROUPS.items() if group in groups),
            status='declaration_not_execution', execution_instance_id=None,
            source_spans=deepcopy(provenance.get(address, {}).get('source_spans', [])),
            origin=provenance.get(address, {}).get('origin', 'unknown'),
            declared_constraints={k: deepcopy(v) for k, v in row.items() if k in CONSTRAINT_FIELDS},
            unknown_fields=sorted(set(unknown))))
        for field, raw in row.items():
            if field in inapplicable and raw is None:
                continue
            registry = roles if field in ROLE_REFERENCE_FIELDS else values if field in VALUE_REFERENCE_FIELDS else None
            if registry is None:
                continue
            kind = ('role_reference' if registry is roles else 'goal_obligation' if group == 'security_intents'
                else 'declared_payload' if group == 'messages' else 'state_fields' if group == 'states'
                else 'verification_subject' if group == 'authentications' else 'data_recipe')
            for ref in raw if isinstance(raw, list) else [raw]:
                matches = registry.get(ref, set()) if isinstance(ref, str) else set()
                if len(matches) != 1:
                    pending.append(dict(target=address, path=address+'/'+field,
                        ref=ref if isinstance(ref, (str, type(None))) else None,
                        status='unknown' if ref is None else 'unresolved_reference',
                        basis='existing_review_reference_registry'))
                    continue
                origin = next(iter(matches))
                if origin != address:
                    edge = dict(source=origin, target=address, kind=kind,
                        path=address+'/'+field, ref=ref, status='declared_not_runtime_proved',
                        authority='review_ast_reference_not_sender_authentication')
                    edges.append({**edge, 'relation_id': canonical_sha256(edge)})
    graph = dict(schema_version='sylph-tr.requirement-relations/1.0', stage=stage, binding=binding,
        nodes=records, edges=edges, unresolved=pending,
        execution_trace=dict(status='not_provided', bundle_checked=False),
        omissions=dict(count=len(omitted), categories=omitted), proof_authority='none',
        limits=['selected_typed_references_only', 'no_runtime_knowledge_or_delivery',
                'no_state_atomicity_or_freshness_proof', 'no_source_entailment_or_refinement'])
    # Enrich, do not replace, dismiss or change the disposition of host/model diagnostics.
    for issue in issues:
        target = issue.get('target', '')
        focus = [k for k in objects if target == k or target.startswith(k + '/') or k.startswith(target + '/')]
        context = dependency_neighborhood(objects, edges, focus)
        context.update(binding=deepcopy(binding), complete=False,
            source_spans=[deepcopy(span) for k in focus for span in provenance.get(k, {}).get('source_spans', [])],
            edit_authority='none_use_existing_correction_fields', remaining_dependencies='unknown')
        issue['diagnostic_id'] = canonical_sha256(dict(binding=binding, target=target,
            code=issue.get('code'), authority=issue.get('authority'), question=issue.get('question')))
        issue['relation_context'] = context
    graph['analysis_sha256'] = canonical_sha256(graph)
    return graph


def related_requirement_context(parent, targets):
    """Recompute from current host review; never trust a stored/supplied graph."""
    from sylph_tr.requirements.structured_requirement_review import nodes
    graph = review_relation_analysis(parent['semantic_plan'], parent.get('provenance', {}), [],
        source_sha256=parent['source_sha256'], task_mode=parent['input']['task_mode'],
        protocol_id=parent['input']['protocol_id'], parent_draft_sha256=parent['draft_sha256'])
    indexed = nodes(parent['semantic_plan'])
    objects = {k: v for k, v in indexed.items() if k.count('/') == 1}
    focus = [k for k in objects if any(k == t or t.startswith(k + '/') or k.startswith(t + '/') for t in targets)]
    reach = dependency_neighborhood(objects, graph['edges'], focus)
    related = sorted(set(focus + reach['backward_inputs'] + reach['forward_impact']))
    return graph, reach, {k: objects[k] for k in related}
