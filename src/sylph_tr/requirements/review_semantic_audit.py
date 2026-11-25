"""Host-derived review ledger, never a natural-language entailment oracle.

Structured checks and source interpretation have separate judgements. Source
span mappings identify review work; even a whole-document quote proves no
absence of omitted behaviour. This ledger cannot issue fidelity credentials.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.review_dependencies import dependency_model, IDS, VALUE_OUTPUT_FIELDS
from sylph_tr.requirements.review_source_evidence import EVIDENCE_POLICY_VERSION
from sylph_tr.requirements.review_source_gaps import build_source_gaps, attach_source_gaps, gap_constraint_issues

SEMANTIC_AUDIT_VERSION = 'sylph-tr.requirement-semantic-audit/1.0'
STRUCTURED_CONTRADICTIONS = frozenset(('requirement_plan.goal_guard_role',
    'requirement_plan.goal_context_conflict', 'requirement_plan.behavior_conflict',
    'requirement_plan.key_initialization_conflict', 'requirement_plan.key_pair_conflict'))


def _overlaps(a, b):
    return a == b or a.startswith(b + '/') or b.startswith(a + '/')


def build_semantic_audit(record):
    plan, provenance, issues = (record.get(k, {}) for k in ('semantic_plan', 'provenance', 'issues'))
    issues = issues if isinstance(issues, list) else []
    source = record.get('input', {}).get('natural_language', record.get('original_source', ''))
    clean_issues = [{k: v for k, v in i.items() if k not in ('diagnostic_id', 'relation_context')} for i in issues]
    binding = dict(source_sha256=text_sha256(source), semantic_plan_sha256=canonical_sha256(plan),
        relation_review_input_sha256=(record.get('relation_analysis') or {}).get('binding', {}).get('review_input_sha256'),
        evidence_policy_version=EVIDENCE_POLICY_VERSION, diagnostic_policy_version=record.get('diagnostic_policy_version'),
        source_gap_projection_sha256=build_source_gaps(record)['projection_sha256'],
        confirmed_supplement_sources_sha256=canonical_sha256(record.get('confirmed_supplement_sources', [])),
        source_gap_answer_audit_sha256=canonical_sha256(record.get('correction_audit',record.get('proposed_edits_confirmed',[]))),
        review_input_sha256=canonical_sha256(dict(provenance=provenance, issues=clean_issues,
            status=record.get('status'),
            elaboration_sha256=record.get('elaboration', {}).get('elaboration_sha256') if record.get('elaboration') else None)))
    model = dependency_model(plan)
    items, fragments = [], {}
    for address, value in model['objects'].items():
        if address.startswith('key_pairs/'): continue  # projection, not a source assertion
        group = address.split('/')[0]
        evidence = provenance.get(address, {})
        fields = [None]
        if isinstance(value, dict):
            outputs = set(VALUE_OUTPUT_FIELDS.get(group, ())) | {IDS.get(group)}
            fields += [f for f in value if f not in outputs]
        for field in fields:
            target = address if field is None else address + '/' + field
            field_evidence = provenance.get(target, evidence)
            relevant = [i for i in issues if _overlaps(target, i.get('target', ''))]
            host = [i for i in relevant if i.get('authority') == 'host_diagnostic' and i.get('blocking')]
            source_conflict = any(i.get('code')=='review.source_semantic_conflict' for i in host)
            host = [i for i in host if not i.get('code','').startswith('review.source_')]
            structural_status = ('contradicted' if any(i['kind'] == 'requirement_conflict' or
                i.get('code') in STRUCTURED_CONTRADICTIONS for i in host) else
                'unsupported' if any(i['kind'] == 'unsupported_semantics' for i in host) else
                'insufficient' if host or not record.get('elaboration') else 'supported')
            confirmed = (record.get('status') == 'resolved_requires_fidelity_review'
                and field_evidence.get('review_status') == 'user_confirmed'
                and (value if field is None else value[field]) is not None)
            coverage = evidence.get('evidence_review', {})
            source_status = 'contradicted' if source_conflict else 'supported' if confirmed else 'insufficient'
            items.append(dict(target=target, value=deepcopy(value if field is None else value[field]),
                structure=dict(status=structural_status, authority='deterministic_check',
                    scope='finite_structured_contract', diagnostics=[i.get('code') for i in host]),
                source=dict(status=source_status, authority='deterministic_finite_source_form' if source_conflict else 'user_confirmation' if confirmed else 'pending_independent_review',
                    scope='finite_explicit_form_not_general_entailment' if source_conflict else 'user_interpretation_not_entailment' if confirmed else 'location_and_lexical_signals_only',
                    origin=field_evidence.get('origin', 'unknown'),
                    evidence_target=target if target in provenance else address,
                    known_concepts=deepcopy(coverage.get('matched_concepts', [])),
                    missing_concepts=deepcopy(coverage.get('missing_concepts', []))),
                proposals=[dict(authority='model_proposal', reported_kind=i.get('reported_kind'), question=i['question'])
                    for i in relevant if i.get('authority') == 'model_proposal'],
                clarification=[dict(target=i['target'], question=i['question'], recovery=i.get('recovery')) for i in relevant],
                source_entailment_proved=False, grants_confirmation=False, grants_fidelity=False))
    for target, evidence in provenance.items():
        for span in evidence.get('source_spans', []):
            start, end, quote = (span.get(k) for k in ('start', 'end', 'quote'))
            if not isinstance(start, int) or not isinstance(end, int) or not 0 <= start < end <= len(source) or source[start:end] != quote:
                continue
            fragments.setdefault((start, end, quote), []).append(target)
    for issue in issues:
        for span in issue.get('reported_source_spans', []):
            a, b, q = (span.get(k) for k in ('start', 'end', 'quote'))
            if isinstance(a, int) and isinstance(b, int) and 0 <= a < b <= len(source) and source[a:b] == q:
                fragments.setdefault((a, b, q), []).append(issue['target'])
    mapped = [dict(span=dict(start=a, end=b, quote=q), targets=sorted(targets), status='insufficient',
        authority='deterministic_location_mapping', reason='semantic_completeness_requires_independent_review')
        for (a, b, q), targets in sorted(fragments.items())]
    covered = [False] * len(source)
    for a, b, _ in fragments:
        covered[a:b] = [True] * (b-a)
    unquoted, start = [], None
    for i in range(len(source)+1):
        if i < len(source) and not covered[i]:
            if start is None: start = i
        elif start is not None:
            if source[start:i].strip(): unquoted.append(dict(start=start, end=i, quote=source[start:i]))
            start = None
    from sylph_tr.requirements.repair_obligations import finite_source_correspondence
    body = dict(schema_version=SEMANTIC_AUDIT_VERSION, binding=binding, plan_to_source=items,
        finite_notation=finite_source_correspondence(record),
        source_to_plan=mapped, unquoted_spans=unquoted, omitted_categories=model['omitted'],
        source_questions=[deepcopy(i) for i in clean_issues if i.get('authority') == 'model_proposal'],
        coverage_complete=False, source_entailment_proved=False, grants_confirmation=False, grants_fidelity=False,
        independent_fidelity_review_required=True)
    return {**body, 'audit_sha256': canonical_sha256(body)}


def attach_semantic_audit(record):
    attach_source_gaps(record)
    from sylph_tr.requirements.source_interpretation import build_source_interpretation
    record['source_interpretation'] = build_source_interpretation(record)
    record['semantic_audit'] = build_semantic_audit(record)


def semantic_audit_is_current(record):
    # Recompute; rehashing a supplied assessment is not an authorization path.
    from sylph_tr.requirements.source_interpretation import build_source_interpretation
    return (not (record.get('generation_input') or record.get('status')=='resolved_requires_fidelity_review') or not gap_constraint_issues(record)) and (record.get('source_gaps') == build_source_gaps(record)
            and ('source_interpretation' not in record or record['source_interpretation'] == build_source_interpretation(record))
            and record.get('semantic_audit') == build_semantic_audit(record))
