"""Source-gap work items, orthogonal to admission and diagnostic severity.

No lexical miss proves absence. Only the authenticated review transaction may
record a human interpretation; none of these records answer a semantic hole,
change the plan, dismiss a diagnostic, or issue fidelity credentials.
"""
from copy import deepcopy
from collections import Counter

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.review_dependencies import IDS, dependency_digest, dependency_model

GAP_POLICY_VERSION = 'sylph-tr.source-gap-review/1.0'
CLASSIFICATIONS = ('evidence_not_located', 'extraction_omission', 'source_unspecified')
GAP_CONSTRAINT_CODES = ('review.source_gap_answer_required', 'review.source_gap_recheck_required')


def _overlap(a, b):
    return a == b or a.startswith(b + '/') or b.startswith(a + '/')


def _root(target):
    parts = target.split('/')
    return '/'.join(parts[:2]) if parts[0] in IDS and len(parts) > 1 else parts[0]


def gap_binding(record, target, *, _model=None):
    """Current source, typed dependency neighbourhood and evidence policy.

    Collection-level omission reports conservatively depend on the full plan:
    a missing object has no existing node whose neighbourhood could be used.
    """
    plan = record.get('semantic_plan', {})
    root = _root(target)
    model = dependency_model(plan) if _model is None else _model
    dependency = (dependency_digest(plan, root, record.get('provenance'), _model=model)
                  if root in model['objects'] else canonical_sha256(dict(
                      plan=plan, provenance=record.get('provenance', {}))))
    return dict(source_sha256=text_sha256(record.get('input', {}).get('natural_language', '')),
        protocol_id=record.get('input', {}).get('protocol_id'), task_mode=record.get('input', {}).get('task_mode'),
        diagnostic_policy_version=record.get('diagnostic_policy_version'),
        gap_policy_version=GAP_POLICY_VERSION, target=target, dependency_sha256=dependency)


def active_gap_reviews(record):
    active = {}
    for row in record.get('source_gap_reviews', []):
        if (isinstance(row, dict) and row.get('authority') == 'authenticated_user_review'
                and row.get('classification') in CLASSIFICATIONS
                and isinstance(row.get('target'), str)
                and row.get('binding') == gap_binding(record, row['target'])):
            active[row['target']] = row
    return active


def latest_gap_reviews(record):
    return {r['target']:r for r in record.get('source_gap_reviews', []) if isinstance(r,dict)
        and r.get('authority')=='authenticated_user_review' and r.get('classification') in CLASSIFICATIONS}


def gap_answer(record, review):
    """Only candidate-bound markers minted for actual authenticated field edits."""
    for row in reversed(record.get('correction_audit', record.get('proposed_edits_confirmed', []))):
        if row.get('source_gap_answer_authority')!='authenticated_user_answer':continue
        for answer in row.get('source_gap_answers', []):
            if (answer.get('review_id')==review['review_id'] and answer.get('target')==review['target']
                    and answer.get('binding')==gap_binding(record,review['target'])):
                return answer
    return None


def bind_gap_answers(parent, child, edits):
    """Host calls this only for user patches/inline answers, never model patches."""
    from sylph_tr.requirements.structured_requirement_review import nodes
    try:
        indexed=nodes(child['semantic_plan'])
    except (ValueError, TypeError, KeyError):
        # Retaining a local recovery proposal does not renew source judgments.
        # The full typed candidate must exist before any answer is rebound.
        return
    for edit in edits:
        answers=[]
        for target,review in latest_gap_reviews(parent).items():
            if (review['classification'] in ('source_unspecified','extraction_omission')
                    and _overlap(edit['target'],target) and indexed.get(target) is not None):
                answers.append(dict(review_id=review['review_id'],target=target,
                    binding=gap_binding(child,target),parent_draft_sha256=parent['draft_sha256']))
        if answers:
            edit['source_gap_answer_authority']='authenticated_user_answer'
            edit['source_gap_answers']=answers


def gap_constraint_issues(record):
    """Unknown semantics remain effective holes even if a model proposed a value."""
    from sylph_tr.requirements.structured_requirement_review import nodes
    try:indexed=nodes(record.get('semantic_plan', {}))
    except (ValueError,TypeError,KeyError):return []  # independent schema errors still block
    active=active_gap_reviews(record);out=[]
    base=[i for i in record.get('issues', []) if i.get('code') not in GAP_CONSTRAINT_CODES]
    for target,review in latest_gap_reviews(record).items():
        if review['classification']=='evidence_not_located' or gap_answer(record,review):continue
        if any(i.get('blocking',True) and _overlap(target,i.get('target','')) for i in base):continue
        # Current legal absence/unused optional collection introduces no new choice.
        # A changed old judgment must be reviewed, including a model removing its use.
        if target in active and review['classification']=='source_unspecified' and (
                indexed.get(target) is None or target in IDS and indexed.get(target)==[]):continue
        stale=target not in active
        out.append(dict(target=target,path=target,kind='needs_clarification',
            code=GAP_CONSTRAINT_CODES[1] if stale else GAP_CONSTRAINT_CODES[0],
            question=('Source interpretation changed: explicitly review this prior gap; a model edit is not a user answer.' if stale
                else 'Supply an explicit field answer or correct the extraction from located evidence; whole-draft confirmation alone is not an answer.'),
            expected_type='explicit source-bound user field answer or reviewed extraction correction',
            blocking=True,dependent_stage='requirement_elaboration',authority='host_diagnostic',
            failure_category='necessary_clarification',recovery='review_source_interpretation',
            proposed_value=deepcopy(indexed.get(target)),effective_value=None))
    return out


def gap_confirmation_binding(record, target):
    """Bind historical confirmations to applicable source judgments as well."""
    from sylph_tr.compiler.semantic_analysis import dependency_neighborhood
    model = dependency_model(record.get('semantic_plan', {}))
    reach = dependency_neighborhood(model['objects'], model['edges'], [target])
    relevant = {target, *reach['backward_inputs']}
    return canonical_sha256({k: v for k, v in active_gap_reviews(record).items()
        if _root(k) in relevant or _root(k) in IDS})


def build_source_gaps(record):
    issues = record.get('issues', [])
    plan, provenance = record.get('semantic_plan', {}), record.get('provenance', {})
    active = active_gap_reviews(record)
    model = dependency_model(plan)
    grouped = {}
    for issue in issues:
        if issue.get('code') in GAP_CONSTRAINT_CODES:continue
        if not (issue.get('kind') in ('needs_clarification', 'unsupported_semantics', 'review_hint')
                or issue.get('code') in ('review.reference_unknown', 'review.source_missing')):
            continue
        target = issue.get('target', '')
        if not target: continue
        # A lexical clarification may already locate the actual missing field.
        fields = issue.get('evidence_review', {}).get('clarifications', [])
        targets = [c['target'] for c in fields] or [target]
        for location in targets:
            grouped.setdefault(location, []).append(issue)
    reviews=latest_gap_reviews(record)
    for target,review in reviews.items():
        if record.get('status')=='resolved_requires_fidelity_review' and gap_answer(record,review):continue
        grouped.setdefault(target, [])
    for issue in gap_constraint_issues(record):
        if issue not in grouped.setdefault(issue['target'], []):grouped[issue['target']].append(issue)
    items = []
    for target, diagnostics in sorted(grouped.items()):
        evidence_target = target if target in provenance else _root(target)
        evidence = provenance.get(evidence_target, {})
        decision = active.get(target)
        unsupported = any(i.get('kind') == 'unsupported_semantics' for i in diagnostics)
        classification = ('unsupported' if unsupported else decision['classification'] if decision
                          else 'evidence_not_located')
        binding = gap_binding(record, target, _model=model)
        spans = deepcopy(evidence.get('source_spans', []))
        for issue in diagnostics:
            for span in issue.get('reported_source_spans', []):
                if span not in spans: spans.append(deepcopy(span))
        if decision:
            for span in decision.get('source_spans', []):
                if span not in spans: spans.append(deepcopy(span))
        supplemental = deepcopy(evidence.get('supplement_spans', []))
        if decision:
            for span in decision.get('supplement_spans', []):
                if span not in supplemental: supplemental.append(deepcopy(span))
        items.append(dict(item_id=canonical_sha256(dict(target=target, binding=binding)), target=target,
            classification=classification,
            authority='deterministic_support_boundary' if unsupported else 'authenticated_user_review' if decision else 'pending_source_review',
            binding=binding, evidence_target=evidence_target, source_spans=spans, supplement_spans=supplemental,
            known_facts=dict(value=deepcopy(model['objects'].get(_root(target))),
                declaration_authority='user_confirmed_interpretation' if record.get('status') == 'resolved_requires_fidelity_review'
                    or _root(target) in record.get('confirmation_records', {}) else 'unconfirmed_proposal',
                scope='preserved_declarations_and_lexical_signals_not_source_entailment',
                matched_concepts=deepcopy(evidence.get('evidence_review', {}).get('matched_concepts', []))),
            missing_information=[dict(target=i.get('target'), question=i.get('question'), code=i.get('code'),
                blocking=i.get('blocking', True), source_path=i.get('source_path', i.get('path'))) for i in diagnostics],
            blocking=any(i.get('blocking', True) for i in diagnostics),
            action_question=('Preserve this declaration and review the documented support boundary.' if unsupported
                else 'Correct this extraction using the located evidence; do not ask for a new semantic choice.'
                if classification == 'extraction_omission'
                else 'Explicitly supply this requirement, or retain it as unknown; do not invent a value.'
                if classification == 'source_unspecified'
                else 'Locate the supporting evidence or explicitly review whether this field is unspecified.'),
            affected_stages=sorted({i.get('dependent_stage', 'requirement_review') for i in diagnostics}),
            recovery=('review_support_boundary' if unsupported else 'correct_extraction_from_existing_evidence'
                if classification == 'extraction_omission' else 'provide_explicit_user_supplement'
                if classification == 'source_unspecified' else 'locate_evidence_or_review_source'),
            review=deepcopy(decision), source_entailment_proved=False, grants_confirmation=False,
            grants_fidelity=False, answer_proposal=deepcopy(gap_answer(record,reviews[target])) if target in reviews else None))
    counts = Counter(i['classification'] for i in items)
    execution = sum(i.get('failure_category') == 'execution_failure' or i.get('kind') in
        ('provider_error', 'internal_error', 'cancelled', 'interrupted') for i in issues)
    body = dict(policy_version=GAP_POLICY_VERSION, items=items,
        stale_reviews=[dict(review=deepcopy(r), reason='user_answer_bound' if gap_answer(record,r) else 'source_candidate_evidence_or_policy_changed',
            status='answered_by_user' if gap_answer(record,r) else 'needs_recheck')
            for r in record.get('source_gap_reviews', []) if active.get(r.get('target')) != r],
        statistics=dict(unit='distinct_field_or_relation_work_item', counts={k: counts[k] for k in (*CLASSIFICATIONS, 'unsupported')},
            raw_diagnostic_count=len(issues), execution_failure_diagnostics=execution, work_item_count=len(items),
            structure_error_diagnostics=sum(i.get('kind') == 'extraction_invalid' for i in issues),
            requirement_review_completed=record.get('status') == 'resolved_requires_fidelity_review',
            end_to_end_completed=False,
            strictly_accepted=False, extraction_accuracy=None,
            denominator_note='Work items may overlap diagnostics; no model-accuracy denominator is inferred.'),
        coverage_complete=False, grants_confirmation=False, grants_fidelity=False)
    return {**body, 'projection_sha256': canonical_sha256(body)}


def attach_source_gaps(record):
    record['source_gaps'] = build_source_gaps(record)


def summarize_gap_outcomes(records):
    """Explicit record and work-item denominators, never an extraction score."""
    statuses, work = Counter(), Counter()
    not_executed = failures = review_complete = 0
    for record in records:
        status = record.get('status', 'not_executed')
        statuses[status] += 1
        projection = build_source_gaps(record)
        work.update(projection['statistics']['counts'])
        not_executed += status in ('not_started', 'not_executed', 'queued', 'extracting', 'running')
        failures += bool(projection['statistics']['execution_failure_diagnostics']) or status in (
            'provider_error', 'internal_error', 'cancelled', 'interrupted', 'timeout', 'unknown')
        review_complete += status == 'resolved_requires_fidelity_review'
    return dict(registered_records=len(records), raw_status_counts=dict(statuses),
        not_completed_execution_records=not_executed, execution_failure_records=failures,
        requirement_review_completed_records=review_complete, work_item_counts=dict(work),
        work_item_denominator=sum(work.values()), end_to_end_successes=0,
        extraction_accuracy=None, scope='record outcomes and overlapping field work; not model accuracy or final acceptance')


def inherit_gap_reviews(parent, child):
    # Retain stale interpretations visibly; binding checks never renew them.
    child['source_gap_reviews'] = deepcopy(parent.get('source_gap_reviews', []))
    child['source_gap_review_history'] = deepcopy(parent.get('source_gap_review_history', []))
    if 'correction_audit'not in child:
        child['correction_audit']=deepcopy(parent.get('correction_audit',parent.get('proposed_edits_confirmed',[])))
    sources = deepcopy(parent.get('confirmed_supplement_sources', []))
    from sylph_tr.requirements.review_semantic_audit import semantic_audit_is_current
    if (parent.get('resolution_sha256')
            and parent.get('diagnostic_policy_version') == child.get('diagnostic_policy_version')
            and semantic_audit_is_current(parent)):
        for row in parent.get('supplement_proposals', []):
            evidence = parent.get('provenance', {}).get(row['target'], {})
            if (evidence.get('review_status') != 'user_confirmed'
                    or evidence.get('origin') not in ('user_supplement', 'user_supplement_proposal')
                    or evidence.get('supplement_sha256') != text_sha256(row['supplement_text'])
                    or any(i.get('blocking', True) and _overlap(row['target'], i.get('target', ''))
                           for i in parent.get('issues', []))):
                continue  # Partial confirmation is usable only for this actually settled field.
            sources.append(dict(target=row['target'], supplement_sha256=text_sha256(row['supplement_text']),
                resolution_sha256=parent['resolution_sha256'], binding=gap_binding(parent, row['target']),
                authority='host_confirmed_supplement_source'))
    unique = {canonical_sha256(r): r for r in sources}
    child['confirmed_supplement_sources'] = list(unique.values())


def review_gap(parent, payload):
    """Called only by the authenticated host API, never by model decoding."""
    required = {'intent', 'clarification_id', 'draft_sha256', 'source_sha256', 'target',
                'classification', 'reason', 'source_quotes', 'item_binding', 'evidence_source', 'evidence_target'}
    if set(payload) != required:
        raise ValueError('review.gap: exact user-review fields required')
    if (parent.get('resolution_sha256') or parent.get('correction_failed')
            or parent.get('status') == 'needs_revalidation'
            or payload['draft_sha256'] != parent.get('draft_sha256')
            or payload['source_sha256'] != parent.get('source_sha256')):
        raise ValueError('review.gap.binding: reload the current unconfirmed draft or explicitly revise')
    target = payload['target']
    # Use the existing typed address index; no new edit/semantic authority.
    from sylph_tr.requirements.structured_requirement_review import nodes
    if (not isinstance(target, str) or target not in nodes(parent['semantic_plan'])
            or target.split('/')[0] not in {*IDS,'threat_assumptions','threat_model','modeling_abstractions'}):
        raise ValueError('review.gap.target: current typed field or collection required')
    if payload['item_binding'] != gap_binding(parent, target):
        raise ValueError('review.gap.binding: source or dependencies changed')
    classification, reason, quotes = (payload[k] for k in ('classification', 'reason', 'source_quotes'))
    if classification not in CLASSIFICATIONS or not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 2000:
        raise ValueError('review.gap.decision: explicit bounded human interpretation required')
    source = parent['input']['natural_language']
    evidence_source, evidence_target = payload['evidence_source'], payload['evidence_target']
    if not isinstance(evidence_target, str) or not _overlap(evidence_target, target):
        raise ValueError('review.gap.evidence: evidence must belong to this typed target')
    if evidence_source == 'confirmed_supplement':
        evidence = parent.get('provenance', {}).get(evidence_target, {})
        supplements = [r['supplement_text'] for r in parent.get('supplement_proposals', [])
            if r.get('target') == evidence_target and isinstance(r.get('supplement_text'), str)
            and text_sha256(r['supplement_text']) == evidence.get('supplement_sha256')]
        known = any(r.get('target') == evidence_target and r.get('authority') == 'host_confirmed_supplement_source'
            and r.get('supplement_sha256') == evidence.get('supplement_sha256')
            and r.get('binding') == gap_binding(parent, evidence_target)
            for r in parent.get('confirmed_supplement_sources', []))
        if not known or len(supplements) != 1:
            raise ValueError('review.gap.evidence: authenticated confirmed supplement required')
        source = supplements[0]
    elif evidence_source != 'original':
        raise ValueError('review.gap.evidence: original or confirmed_supplement required')
    if (not isinstance(quotes, list) or len(quotes) > 12 or any(not isinstance(q, str)
            or not q.strip() or q not in source for q in quotes)):
        raise ValueError('review.gap.evidence: exact attributable-source quotes required')
    if classification == 'extraction_omission' and not quotes:
        raise ValueError('review.gap.evidence: locate existing source evidence before declaring extraction omission')
    if any(i.get('kind') == 'unsupported_semantics' and _overlap(target, i.get('target', '')) for i in parent['issues']):
        raise ValueError('review.gap.unsupported: support boundaries cannot be reclassified')
    row = dict(target=target, classification=classification, reason=reason.strip(),
        evidence_source=evidence_source, evidence_target=evidence_target,
        source_spans=[dict(start=source.index(q), end=source.index(q)+len(q), quote=q) for q in dict.fromkeys(quotes)]
            if evidence_source == 'original' else [],
        supplement_spans=[dict(start=source.index(q), end=source.index(q)+len(q), quote=q) for q in dict.fromkeys(quotes)]
            if evidence_source == 'confirmed_supplement' else [],
        authority='authenticated_user_review', scope='user_interpretation_not_entailment',
        parent_draft_sha256=parent['draft_sha256'], binding=gap_binding(parent, target),
        source_entailment_proved=False, grants_confirmation=False, grants_fidelity=False)
    row['review_id'] = canonical_sha256(row)
    return row
