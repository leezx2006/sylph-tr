"""Read-only relations over the existing review AST, not a protocol language.

Strand-inspired distinctions, NOT bundles: these are static declarations. No
role instance, attacker recipe, actual delivery, freshness or proof is inferred.
Checks/permissions remain owned by the review and canonical elaborator.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.compiler.semantic_analysis import dependency_neighborhood, RELATION_RULE_VERSION
from sylph_tr.requirements.review_dependencies import dependency_model, DEPENDENCY_RULE_VERSION, EVIDENCE_POLICY_VERSION

CONSTRAINT_FIELDS = frozenset(('kind', 'source', 'source_role', 'owner', 'access_roles', 'lifecycle', 'initial',
    'producer_role', 'verifier_role', 'sender', 'receiver', 'verification_trust_source',
    'key_pair_id', 'key_initialization', 'agreement_fields', 'received_agreement_fields',
    'shared_key_id', 'verification_key_id', 'claimant_role', 'session_ref', 'acceptance_id',
    'state_id', 'state_access', 'first_kind', 'first_ref', 'then_kind', 'then_ref', 'condition',
    'message_id', 'direction', 'occurrence', 'guard_id', 'input_message_id', 'initialization', 'instance_scope',
    'observer_role', 'scope', 'trigger_kind', 'trigger_ref', 'data_refs', 'compromise_exceptions', 'receive_fields', 'initialization_scope',
    'operations','group_id','holders','policy'))


def review_projection_is_current(record):
    """Version/input validity only; never confirmation or proof authority."""
    graph = record.get('relation_analysis')
    if not isinstance(graph, dict): return False
    binding = graph.get('binding', {})
    expected_input = canonical_sha256(dict(semantic_plan=record.get('semantic_plan'),
        provenance=record.get('provenance', {}),
        issues=[{k: v for k, v in i.items() if k not in ('diagnostic_id', 'relation_context')}
                for i in record.get('issues', [])]))
    return (graph.get('schema_version') == 'sylph-tr.requirement-relations/1.1'
        and binding.get('source_sha256') == record.get('source_sha256')
        and binding.get('semantic_plan_sha256') == canonical_sha256(record.get('semantic_plan'))
        and binding.get('review_input_sha256') == expected_input
        and binding.get('analysis_rule_version') == RELATION_RULE_VERSION
        and binding.get('dependency_rule_version') == DEPENDENCY_RULE_VERSION
        and binding.get('evidence_policy_version') == EVIDENCE_POLICY_VERSION
        and graph.get('analysis_sha256') == canonical_sha256({k: v for k, v in graph.items() if k != 'analysis_sha256'}))


def review_relation_analysis(plan, provenance, issues, *, source_sha256, task_mode, protocol_id,
                             parent_draft_sha256=None, stage='requirement_partial'):
    # Local import: the authoritative review registry also calls this projection.
    from sylph_tr.requirements.structured_requirement_review import (
        GROUPS)
    if stage not in ('requirement_partial', 'requirement_confirmed'):
        raise ValueError('relations.stage: execution claims require a separate validated trace')
    binding = dict(source_sha256=source_sha256, protocol_id=protocol_id, task_mode=task_mode,
        semantic_plan_sha256=canonical_sha256(plan), candidate_id=None,
        parent_draft_sha256=parent_draft_sha256, analysis_rule_version=RELATION_RULE_VERSION, dependency_rule_version=DEPENDENCY_RULE_VERSION,
        evidence_policy_version=EVIDENCE_POLICY_VERSION)
    binding['review_input_sha256'] = canonical_sha256(dict(semantic_plan=plan, provenance=provenance,
        issues=[{k: v for k, v in i.items() if k not in ('diagnostic_id', 'relation_context')} for i in issues]))
    model = dependency_model(plan)
    objects, edges = model['objects'], model['edges']
    records = []
    for address, value in objects.items():
        group = address.split('/')[0]
        row = value if isinstance(value, dict) else {}
        unknown = [i['target'] for i in issues if i.get('kind') == 'needs_clarification'
                   and (i['target'] == address or i['target'].startswith(address + '/'))]
        unknown += [u['path'] for u in model['unresolved'] if u['target'] == address and u['status'] == 'unknown']
        records.append(dict(id=address, category=group,
            section=next((s for s, groups in GROUPS.items() if group in groups), 'cryptography'),
            status='declaration_not_execution', execution_instance_id=None,
            source_spans=deepcopy(provenance.get(address, {}).get('source_spans', [])),
            origin=provenance.get(address, {}).get('origin', 'deterministic_projection' if group == 'key_pairs' else 'unknown'),
            declared_constraints={k: deepcopy(v) for k, v in row.items() if k in CONSTRAINT_FIELDS},
            unknown_fields=sorted(set(unknown))))
    graph = dict(schema_version='sylph-tr.requirement-relations/1.1', stage=stage, binding=binding,
        nodes=records, edges=edges, unresolved=model['unresolved'],
        execution_trace=dict(status='not_provided', bundle_checked=False),
        omissions=dict(count=len(model['omitted']), categories=model['omitted']), proof_authority='none',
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
    graph = review_relation_analysis(parent['semantic_plan'], parent.get('provenance', {}), [],
        source_sha256=parent['source_sha256'], task_mode=parent['input']['task_mode'],
        protocol_id=parent['input']['protocol_id'], parent_draft_sha256=parent['draft_sha256'])
    objects = dependency_model(parent['semantic_plan'])['objects']
    focus = [k for k in objects if any(k == t or t.startswith(k + '/') or k.startswith(t + '/') for t in targets)]
    reach = dependency_neighborhood(objects, graph['edges'], focus)
    related = sorted(set(focus + reach['backward_inputs'] + reach['forward_impact']))
    return graph, reach, {k: objects[k] for k in related}
