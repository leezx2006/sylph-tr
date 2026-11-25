"""Diagnostic presentation policy. No projection grants execution authority."""
from collections import Counter
from sylph_tr.hashing import canonical_sha256

CATEGORIES = ('structure_error', 'requirement_conflict', 'unsupported_semantics',
              'necessary_clarification', 'review_hint', 'execution_failure', 'request_error')


def category(kind):
    return {'extraction_invalid': 'structure_error', 'requirement_conflict': 'requirement_conflict',
        'unsupported_semantics': 'unsupported_semantics', 'needs_clarification': 'necessary_clarification',
        'review_hint': 'review_hint', 'request_error': 'request_error',
        'provider_error': 'execution_failure', 'internal_error': 'execution_failure',
        'cancelled': 'execution_failure'}.get(kind, 'structure_error')


def diagnostic_summary(issues, *, draft_available=True, can_review=False, can_generate=False):
    counts = Counter(category(i.get('kind')) for i in issues)
    blocking = Counter(category(i.get('kind')) for i in issues if i.get('blocking', True))
    return dict(categories={k: dict(count=counts[k], blocking=blocking[k]) for k in CATEGORIES},
        total=len(issues), displayed=min(12, len(issues)), truncated=len(issues) > 12,
        remaining_targets=[i.get('target') for i in issues[12:]],
        draft_available=draft_available, can_review=can_review, can_generate=can_generate,
        strictly_accepted=False)


def diagnostic_groups(issues):
    """Group identical missing referents; retain every use, never claim causality."""
    groups = {}
    for i in issues:
        cause = i.get('common_cause') or dict(code=i.get('code'), target=i.get('target'))
        key = canonical_sha256(cause)
        row = groups.setdefault(key, dict(group_id=key, cause=cause, uses=[],
            authority='static_diagnostic_group_not_proved_root_cause'))
        row['uses'].append(dict(target=i.get('target'), source_path=i.get('source_path', i.get('path')),
                                code=i.get('code'), diagnostic_id=i.get('diagnostic_id')))
    return list(groups.values())


def schema_details(error):
    leaves = []
    def visit(row):
        branches = row.get('schema_branch_errors', [])
        if branches:
            for branch in branches:
                for child in branch['violations']: visit(child)
        else: leaves.append(row)
    visit(error)
    # Nullable branches must not hide the actual declared type/enum.
    meaningful = [r for r in leaves if r.get('expected') != ['null']]
    chosen = next((r for r in meaningful if r['code'] == 'schema.type'),
        next((r for r in meaningful if r['code'] == 'schema.enum'), next(iter(meaningful or leaves), error)))
    return dict(schema_reason_code=chosen['code'], schema_causes=leaves,
        schema_original=error, expected_type=chosen.get('expected') or chosen.get('allowed_values') or 'declared schema',
        actual=chosen.get('actual'), allowed_values=chosen.get('allowed_values', []))
