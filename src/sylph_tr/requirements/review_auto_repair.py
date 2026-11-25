"""Finite repair policy for unconfirmed extraction proposals; no acceptance power.

This policy selects typed host operations, not facts entailed by English. Source
absence, semantic choices and frozen requirements remain outside model authority.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_review_correction import correction_fields
from sylph_tr.requirements.review_dependencies import IDS, dependency_digest, dependency_model
from sylph_tr.requirements.review_source_gaps import active_gap_reviews, gap_binding, gap_constraint_issues
from sylph_tr.requirements.review_source_evidence import EVIDENCE_POLICY_VERSION
from sylph_tr.requirements.structured_requirement_review import DIAGNOSTIC_POLICY_VERSION, nodes
from sylph_tr.requirements.repair_cases import CASE_GUIDED, DIAGNOSTIC_ONLY, CATALOGUE_SHA256

REPAIR_POLICY_VERSION = 'sylph-tr.requirement-auto-repair/5.0'


class RepairTransitionError(ValueError):
    def __init__(self, code, diagnostics, checks=None):
        super().__init__(code + ': ' + str(diagnostics[0] if diagnostics else 'candidate rejected'))
        self.diagnostics = diagnostics
        self.checks = checks


def overlap(a, b):
    return a == b or a.startswith(b + '/') or b.startswith(a + '/')


def issue_key(issue):
    # Presentation wording and changing diagnostic ordinals are not identity.
    return canonical_sha256({k: issue.get(k) for k in ('code', 'target', 'kind', 'common_cause')})


def candidate_key(draft):
    return canonical_sha256({k: draft.get(k) for k in ('semantic_plan', 'proposal', 'source_gap_reviews')})


def policy_binding(draft, targets, strategy=DIAGNOSTIC_ONLY):
    from sylph_tr.requirements.repair_operators import OPERATOR_POLICY_VERSION
    from sylph_tr.requirements.review_recovery import RECOVERY_POLICY_VERSION
    from sylph_tr.requirements.repair_equivalence import COMPARISON_POLICY_VERSION
    from sylph_tr.requirements.repair_prompt import PROMPT_POLICY_VERSION
    from sylph_tr.requirements.repair_context_selection import SELECTION_VERSION
    model = dependency_model(draft.get('semantic_plan', {}))
    return dict(repair_policy_version=REPAIR_POLICY_VERSION, strategy=strategy,
        operator_policy_version=OPERATOR_POLICY_VERSION,
        prompt_policy_version=PROMPT_POLICY_VERSION, context_selection_version=SELECTION_VERSION,
        recovery_policy_version=RECOVERY_POLICY_VERSION, comparison_policy_version=COMPARISON_POLICY_VERSION,
        case_catalogue_sha256=CATALOGUE_SHA256,
        diagnostic_policy_version=DIAGNOSTIC_POLICY_VERSION, evidence_policy_version=EVIDENCE_POLICY_VERSION,
        source_sha256=draft['source_sha256'], parent_draft_sha256=draft['draft_sha256'],
        candidate_sha256=candidate_key(draft),
        dependencies={t: dependency_digest(draft['semantic_plan'], '/'.join(t.split('/')[:2]),
            draft.get('provenance'), _model=model) for t in targets},
        gap_bindings={t: gap_binding(draft, t, _model=model) for t in targets})


def _reviewed(draft, target):
    return any(overlap(target, t) and r['classification'] == 'extraction_omission'
        for t, r in active_gap_reviews(draft).items())


def repair_assessment(draft, allowed_targets=None, *, strategy=DIAGNOSTIC_ONLY):
    """Deterministic actionability, separate from source-gap judgments/severity."""
    fields = {f['target']: f for f in correction_fields(draft)}
    allowed = set(fields) if allowed_targets is None else set(allowed_targets) & fields.keys()
    decisions = active_gap_reviews(draft)
    items, eligible = [], set()
    for issue in [*draft.get('issues', []), *gap_constraint_issues(draft)]:
        target = issue.get('target', '')
        action = 'evidence_needs_review'
        selected = []
        reviewed = _reviewed(draft, target)
        unspecified = any(overlap(target, t) and r['classification'] == 'source_unspecified'
            for t, r in decisions.items())
        if issue.get('failure_category') == 'execution_failure':
            action = 'execution_failure'
        elif issue.get('kind') == 'unsupported_semantics':
            action = 'unsupported'
        elif not issue.get('blocking', True):
            action = 'review_hint'
        elif unspecified:
            action = 'user_supplement_required'
        elif issue.get('code') in ('review.source_gap_recheck_required', 'review.choice_dependency_changed'):
            action = 'user_review_required'
        else:
            for field in sorted(allowed):
                spec = fields[field]
                direct = field == target or target.startswith(field + '/')
                code = issue.get('code')
                metadata = field.startswith(('provenance/', 'issues/'))
                if (metadata and direct and code in ('review.source_quote_invalid', 'review.source_quote_missing',
                        'review.reference_unknown', 'review.address_unknown', 'review.address_invalid')
                        or field == 'provenance/add' and code == 'review.source_missing'
                        or direct and code in ('review.reference_unknown', 'review.reference_kind', 'review.schema_invalid')
                        or reviewed and overlap(target, field)):
                    # New operations and semantic choices need located human-reviewed
                    # evidence. A model question and a lexical match cannot supply it.
                    if spec['operation'] == 'append_rows' and not reviewed:
                        continue
                    if not metadata and code not in ('review.reference_unknown', 'review.reference_kind', 'review.schema_invalid') and not reviewed:
                        continue
                    selected.append(field)
            if selected:
                action = 'source_bound_repair_proposal'
                eligible.update(selected)
            elif issue.get('kind') == 'needs_clarification':
                action = 'user_review_required'
        root = '/'.join(target.split('/')[:2])
        evidence = draft.get('provenance', {}).get(target, draft.get('provenance', {}).get(root, {}))
        items.append(dict(problem_id=issue_key(issue), target=target, code=issue.get('code'),
            blocking=issue.get('blocking', True),
            action=action, allowed_operations=selected, question=issue.get('question'),
            source_spans=deepcopy(evidence.get('source_spans', [])),
            source_judgment='extraction_omission' if reviewed else 'evidence_not_located',
            known_facts=deepcopy(evidence.get('evidence_review', {})),
            authority='host_repair_policy_not_source_entailment',
            affected_stage=issue.get('dependent_stage', 'requirement_review')))
    # A human-reviewed omission can concern an absent relation, which has no
    # independent structural diagnostic yet. Preserve its actual source record.
    for target in sorted(allowed):
        prohibited = any(overlap(target, i.get('target', '')) and (i.get('kind') == 'unsupported_semantics'
            or i.get('code') in ('review.source_gap_recheck_required', 'review.choice_dependency_changed'))
            for i in draft.get('issues', []))
        if _reviewed(draft, target) and not prohibited:
            eligible.add(target)
    # A selected unconfirmed field can receive a SOURCE-BOUND PROPOSAL without
    # first acquiring a human source-omission judgment. This is not an answer to
    # a source gap and grants no confirmation. Final source judgments stay put.
    if strategy == CASE_GUIDED and allowed_targets is not None:
        for target in sorted(allowed):
            if target.split('/')[0] in ('security_intents', 'threat_model', 'threat_assumptions',
                    'modeling_abstractions', 'roles', 'issues', 'provenance'):
                continue
            blocked = any(overlap(target, t) and r['classification'] == 'source_unspecified'
                          for t,r in decisions.items())
            blocked = blocked or any(overlap(target, i.get('target', '')) and
                (i.get('kind') == 'unsupported_semantics' or i.get('code') in (
                    'review.source_gap_recheck_required', 'review.choice_dependency_changed'))
                for i in draft.get('issues', []))
            if blocked or target in eligible:
                continue
            eligible.add(target)
            items.append(dict(problem_id=canonical_sha256(dict(proposal_target=target)), target=target,
                code='repair.scoped_proposal', blocking=False, action='source_bound_repair_proposal',
                allowed_operations=[target], question='Check this selected field against the original source; propose a correction only where supported.',
                source_judgment='not_automatically_decided', authority='unconfirmed_proposal_only'))
    return dict(policy_version=REPAIR_POLICY_VERSION, strategy=strategy, items=items, eligible_targets=sorted(eligible),
        grants_confirmation=False, grants_fidelity=False, source_entailment_proved=False)


def confirmed_repair_supplement(draft, targets):
    """Only already host-confirmed, currently bound supplement sources enter calls."""
    texts = []
    for row in draft.get('confirmed_supplement_sources', []):
        target = row.get('target', '')
        if (row.get('authority') != 'host_confirmed_supplement_source'
                or not any(overlap(t, target) for t in targets)
                or row.get('binding') != gap_binding(draft, target)):
            continue
        from sylph_tr.hashing import text_sha256
        for source in draft.get('supplement_proposals', []):
            text = source.get('supplement_text', '')
            if source.get('target') == target and text_sha256(text) == row.get('supplement_sha256') and text not in texts:
                texts.append(text)
    text = '\n'.join(texts)
    if len(text) > 4000:
        raise ValueError('repair.supplement_context_limit: complete confirmed evidence exceeds supported context')
    return text or None


def revealed_question_lineage(parent, child):
    """A repaired quotation can expose an old question and its derived blockers.

    Bind the raw question, original source and typed semantic dependencies.
    Display kind is not raw reported_kind. This never dismisses a question.
    """
    if parent.get('input') != child.get('input') or parent.get('source_sha256') != child.get('source_sha256'):
        return []
    from sylph_tr.requirements.review_question_scope import pending_values, scope_binding
    old_model = dependency_model(parent['semantic_plan'])
    new_model = dependency_model(child['semantic_plan'])
    indexed = nodes(child['semantic_plan'])
    source = child['input']['natural_language']
    records = []
    for current in child.get('proposal', {}).get('issues', []):
        matches = [old for old in parent.get('proposal', {}).get('issues', [])
                   if {k: v for k, v in old.items() if k != 'quotes'} ==
                      {k: v for k, v in current.items() if k != 'quotes'}
                   and [' '.join(q.split()) for q in old.get('quotes', [])] ==
                       [' '.join(q.split()) for q in current.get('quotes', [])]]
        if len(matches) != 1 or not current.get('quotes') or any(q not in source for q in current['quotes']):
            continue
        root = '/'.join(current['target'].split('/')[:2])
        dependency = dependency_digest(parent['semantic_plan'], root, _model=old_model)
        if dependency != dependency_digest(child['semantic_plan'], root, _model=new_model):
            continue
        if 'affected_fields' in current and scope_binding(matches[0],parent['semantic_plan'],nodes(parent['semantic_plan'])) != scope_binding(current,child['semantic_plan'],indexed):
            continue
        identity = canonical_sha256(current)
        choices = dict(pending_values(current, indexed))
        for diagnostic in child.get('issues', []):
            direct = (diagnostic.get('code') == 'review.model_question'
                      and diagnostic.get('issue_id') == identity
                      and diagnostic.get('reported_kind') == current['kind']
                      and diagnostic.get('target') == current['target']
                      and diagnostic.get('question') == current['question'])
            derived = (diagnostic.get('code') == 'review.unresolved_choice'
                       and diagnostic.get('source_issue_id') == identity
                       and diagnostic.get('target') in choices
                       and diagnostic.get('proposed_value') == choices[diagnostic['target']]
                       and diagnostic.get('effective_value') is None)
            if direct or derived:
                records.append(dict(diagnostic_key=issue_key(diagnostic),
                    parent_question_sha256=canonical_sha256(matches[0]), current_question_sha256=identity,
                    source_sha256=child['source_sha256'], semantic_dependency_sha256=dependency,
                    relation='question_projection' if direct else 'derived_unresolved_choice',
                    blocking=diagnostic.get('blocking', True), grants_confirmation=False))
    return records


def validate_transition(parent, child, targets, *, strategy=DIAGNOSTIC_ONLY):
    """Additional automatic-mode preservation; independent review still runs.

    Diagnostic-only mode preserves known list members. Case-guided mode also
    permits source-quoted replacements in explicitly scoped unconfirmed fields;
    these are proposals, not source judgments or protocol redesign authority.
"""
    before, after = nodes(parent['semantic_plan']), nodes(child['semantic_plan'])
    changes = child.get('correction_audit', [])[len(parent.get('correction_audit', [])):]
    from sylph_tr.requirements.repair_obligations import transition_content
    content = transition_content(parent, child, changes)
    if content['violations']:
        raise RepairTransitionError(content['violations'][0]['code'], content['violations'], content)

    def proposed(address):
        return strategy == CASE_GUIDED and any(overlap(address, r.get('target', ''))
            and (r.get('source_quotes') or r.get('supplement_quotes'))
            and r.get('review_status') == 'proposed' for r in changes)
    if parent['input'] != child['input'] or child.get('resolution_sha256') or child.get('accepted') or child.get('semantic_fidelity_passed'):
        raise ValueError('repair.authority: candidate cannot change source or acquire acceptance')
    known_symbols = {str(v) for group, id_field in IDS.items()
        for row in parent['semantic_plan'].get(group, []) if isinstance(row, dict)
        for v in [row.get(id_field)] if v is not None}
    from sylph_tr.requirements.review_dependencies import VALUE_OUTPUT_FIELDS
    known_symbols.update(str(row[f]) for g, fs in VALUE_OUTPUT_FIELDS.items()
        for row in parent['semantic_plan'].get(g, []) for f in fs if row.get(f) is not None)
    for target in ('threat_model', 'threat_assumptions', 'modeling_abstractions'):
        if parent['semantic_plan'].get(target) != child['semantic_plan'].get(target):
            raise ValueError('repair.obligation_changed: threat and goal declarations require explicit revision')
    def goal_contract(plan):
        return [{k: v for k, v in r.items() if k != 'verified_ref'} for r in plan.get('security_intents', [])]
    if goal_contract(parent['semantic_plan']) != goal_contract(child['semantic_plan']):
        raise ValueError('repair.obligation_changed: independent goal contract changed')
    for group, id_field in IDS.items():
        new = {r[id_field]: r for r in child['semantic_plan'].get(group, [])}
        for row in parent['semantic_plan'].get(group, []):
            if row[id_field] not in new:
                raise ValueError('repair.behavior_removed: existing identity removed')
            for field, old in row.items():
                value = new[row[id_field]].get(field)
                address = f'{group}/{row[id_field]}/{field}'
                if old == value:
                    continue
                if not any(overlap(address, t) for t in targets):
                    raise ValueError('repair.scope: changed unrelated declaration')
                if group in ('behavior_constraints', 'atomic_groups') or field in (
                        'access_roles', 'owner', 'initialization', 'initial_values', 'source', 'source_role',
                        'key_initialization', 'trusted_key_source', 'shared_key_id', 'verification_key_id', 'key_pair_id'):
                    if not _reviewed(parent, address) and not proposed(address):
                        raise ValueError('repair.semantic_choice: located human source review required')
                if isinstance(old, list):
                    for item in old:
                        if item not in (value if isinstance(value, list) else []):
                            if (not isinstance(item, str) or item in known_symbols) and not (value and proposed(address)):
                                raise ValueError('repair.behavior_removed: known list member or operation removed')
    if any(t not in after for t in before if t.count('/') == 1):
        raise ValueError('repair.behavior_removed: existing object removed')
    old_errors = {issue_key(i) for i in parent.get('issues', []) if i.get('blocking', True)}
    new_errors = {issue_key(i) for i in child.get('issues', []) if i.get('blocking', True)}
    # Diagnostic wording/count alone cannot hide a newly introduced independent error.
    expected_rechecks = {issue_key(i) for i in child.get('issues', []) if i.get('code') in
        ('review.source_gap_recheck_required', 'review.source_gap_answer_required')}
    expected_rechecks.update(issue_key(i) for i in child.get('issues', [])
        if i.get('code') == 'review.relation_confirmation_required'
        and any(r.get('target') == i.get('target') and r.get('target', '').endswith('/verified_ref') for r in changes))
    new_rows = {f'{g}/{r.get(identity)}' for g, identity in IDS.items()
        for r in child['semantic_plan'].get(g, [])
        if r.get(identity) not in {v.get(identity) for v in parent['semantic_plan'].get(g, [])}}
    proposal_questions = {issue_key(i) for i in child.get('issues', [])
        if strategy == CASE_GUIDED and i.get('kind') == 'needs_clarification'
        and any(overlap(i.get('target', ''), t) for t in new_rows)}
    # Fixing an earlier schema/reference error can reveal an existing question.
    # Preserve it as blocking; do not mistake it for a fact introduced by repair.
    question_lineage = revealed_question_lineage(parent, child)
    retained_questions = {r['diagnostic_key'] for r in question_lineage}
    if new_errors - old_errors - expected_rechecks - proposal_questions - retained_questions:
        introduced = [i for i in child.get('issues', []) if issue_key(i) in new_errors - old_errors - expected_rechecks - proposal_questions - retained_questions]
        raise RepairTransitionError('repair.new_conflict', introduced, content)
    reviewed_addition = any(t in IDS and _reviewed(parent, t)
        and len(child['semantic_plan'].get(t, [])) > len(parent['semantic_plan'].get(t, [])) for t in targets)
    proposed_revision = (bool(changes) and all(proposed(r.get('target', '')) for r in changes)
        and any(r.get('target', '').split('/')[0] not in ('issues', 'provenance')
                and r.get('before_value') != r.get('value') for r in changes))
    def effective_quotes(draft, target):
        return {q for row in draft.get('proposal', {}).get('provenance', [])
            if target == row.get('target') or target.startswith(str(row.get('target')) + '/')
            for q in row.get('quotes', []) if q in draft['input']['natural_language']}
    metadata_progress = any(effective_quotes(parent, r.get('target', '')) != effective_quotes(child, r.get('target', ''))
        for r in changes)
    def metadata_changed(row):
        if not row.get('target', '').startswith(('issues/', 'provenance/')):
            return False
        a, b = row.get('before_value'), row.get('value')
        return set(a or []) != set(b or []) if row.get('target', '').endswith('/quotes') else a != b
    metadata_progress = metadata_progress or any(metadata_changed(r) for r in changes)
    semantic_changes = [r for r in content['semantic_diff'] if r['kind'] == 'semantic']
    from sylph_tr.requirements.repair_equivalence import compare_representations
    comparison = compare_representations(parent['semantic_plan'], child['semantic_plan'])
    if semantic_changes and comparison['representation_only']:
        if not metadata_progress:
            raise RepairTransitionError('repair.representation_only',
                [dict(code='repair.representation_only', target='semantic_plan',
                      reason='Only supported internal output/constructor names changed.')],
                {**content, 'representation_comparison': comparison})
        semantic_changes = []  # A separate real evidence improvement remains observable.
    if candidate_key(parent) == candidate_key(child) or not (old_errors - new_errors or reviewed_addition or proposed_revision or metadata_progress):
        raise ValueError('repair.no_progress: no independently observed diagnostic progress')
    incomplete = content['incomplete_obligations']
    completed = [r['target'] for r in semantic_changes
        if not any(overlap(r['target'], i.get('target', '')) for i in child.get('issues', []) if i.get('blocking', True))
        and not any(overlap(r['target'], i['target']) for i in incomplete)]
    return dict(resolved=sorted(old_errors - new_errors), remaining=sorted(new_errors),
        progress_kind='metadata_progress' if not semantic_changes else 'incomplete_proposal' if incomplete else
            'diagnostic_progress' if old_errors - new_errors else 'source_bound_proposal_for_review',
        quality='incomplete_proposal' if incomplete else 'locally_checked_proposal_not_fidelity',
        completed_targets=completed, content_checks=content,
        retained_existing_questions=sorted(retained_questions),
        question_lineage=question_lineage,
        representation_comparison=comparison,
        source_entailment_proved=False, grants_confirmation=False)
