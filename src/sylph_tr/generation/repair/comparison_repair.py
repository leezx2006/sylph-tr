"""Finite authority for restoring one source-declared acceptance comparison.

The selector reads frozen source occurrences/atomic groups and actual actions.
It neither repairs a protocol attack nor invents a comparison from a goal.
"""
from collections import Counter
from copy import deepcopy

from sylph_tr.requirements.atomic_behavior import operation_identity
from sylph_tr.domain.semantic_types import SemanticActionError


def discover_declared_comparison(parent, environment, diagnostic):
    if diagnostic.get('code') != 'requirement_plan.comparison_not_on_acceptance_path':
        return None
    from sylph_tr.generation.repair.failure_evidence import replay_failure
    try:
        diagnostic = replay_failure(parent, environment, diagnostic)
    except SemanticActionError:
        return None
    source = environment.normalized.get('source_semantics', {})
    rows = source.get('behavior_constraints', [])
    comparisons = [r for r in rows if r['kind'] == 'compare']
    choices = []
    for row in comparisons:
        if diagnostic.get('path') != 'behavior_constraints/' + row['constraint_id']:
            continue
        acceptance = next((r for r in rows if r['constraint_id'] == row['acceptance_id'] and r['kind'] == 'accept'), None)
        goal = next((g for g in environment.security_goals if acceptance and g['id'] == acceptance['goal_id']), None)
        if not goal:
            continue
        # Reordering/rebinding an existing check requires a different contract.
        if any(op['kind'] == 'compare_bound_field' and step['role'] == row['role'] and
               {op['left_ref'], op['right_ref']} == {row['left_ref'], row['right_ref']}
               for step in parent['steps'] for op in step['operations']):
            continue
        for step in parent['steps']:
            if step['role'] != row['role']:
                continue
            commits = [i for i, op in enumerate(step['operations'])
                       if op['kind'] == 'emit_commit' and op['event_id'] == goal['commit_event']]
            if len(commits) != 1:
                continue
            index = commits[0]
            if row['input_message_id'] is None or not any(op['kind'] == 'receive_message' and
                    op['message_id'] == row['input_message_id'] for op in step['operations'][:index]):
                continue  # Cross-state occurrence restoration is not this template.
            try:
                actual = Counter(operation_identity(op, step['role'], comparisons)
                                 for op in step['operations'] if op['kind'] != 'terminate')
            except SemanticActionError:
                continue
            required = actual + Counter({('compare_bound_field', row['constraint_id']): 1})
            groups = [g for g in source.get('atomic_groups', []) if g['role'] == row['role'] and
                      Counter((o['kind'], o['ref']) for o in g['operations']) == required]
            if len(groups) == 1:
                choices.append({'constraint_id': row['constraint_id'], 'step_id': step['step_id'], 'operation_index': index})
    return choices[0] if len(choices) == 1 else None


def propose_comparison(parent, environment, parameters):
    """Proposal only; the contract checker independently checks actual delta."""
    row = next(r for r in environment.normalized['source_semantics']['behavior_constraints']
               if r['constraint_id'] == parameters['constraint_id'] and r['kind'] == 'compare')
    child = deepcopy(parent)
    step = next(s for s in child['steps'] if s['step_id'] == parameters['step_id'])
    step['operations'].insert(parameters['operation_index'], {
        'kind': 'compare_bound_field', 'left_ref': row['left_ref'], 'right_ref': row['right_ref']})
    return child
