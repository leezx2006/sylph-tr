"""Error-driven, same-format repair advice, inspired by ProtoCase sections 3.3-3.5.

Cases are examples, never source facts or approval. Retained cases have passed
structural checks, not a general English-entailment or protocol-equivalence test.
"""
from copy import deepcopy
import json
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.repair_examples import examples, check_example

CASE_POLICY_VERSION = 'sylph-tr.requirement-repair-cases/4.0'
CASE_GUIDED = 'case_guided'
DIAGNOSTIC_ONLY = 'diagnostic_only'
STRATEGIES = (CASE_GUIDED, DIAGNOSTIC_ONLY)

_PATTERNS = (
    ('reference', ['messages', 'transcripts'], ['signature'],
     'Replace an incorrect reference with the source-specified value, keeping the message and its direction.',
     {'target': 'messages/Request/fields', 'before': ['UnknownValue'], 'after': ['Challenge']}),
    ('payload', ['messages', 'transcripts'], [],
     'An existing, declared symbol can still be the wrong payload. Replace the selected components with the source contents, including nesting and order.',
     {'target': 'transcripts/RequestBody/components', 'before': ['Peer', 'SessionKey'], 'after': ['Peer', 'Challenge', 'ReplyNonce']}),
    ('crypto', ['authentications', 'encryptions', 'hash_bindings', 'dh_exchanges'], ['signature', 'encryption', 'hash'],
     'Keep the original primitive. A MAC is not encryption, KEM is not DH. Correct a supported relation; report an unsupported primitive without substituting a different protocol.',
     {'target': 'authentications/Proof/message_ref', 'before': 'PlainBody', 'after': 'Ciphertext'}),
    ('signature_coverage', ['authentications', 'transcripts', 'hash_bindings'], ['signature', 'hash'],
     'Sign exactly the source-specified object: distinguish a hash input from its output and plaintext from ciphertext.',
     {'target': 'authentications/Proof/message_ref', 'before': 'HashInput', 'after': 'HashOutput'}),
    ('comparison', ['behavior_constraints', 'base_values'], [],
     'Distinguish a received observation from the locally saved expected value. Use source-specified comparisons; do not compare a reference with itself as a placeholder.',
     {'target': 'behavior_constraints/Check/right_ref', 'before': 'ReceivedNonce', 'after': 'SavedNonce'}),
    ('state_order', ['states', 'atomic_groups', 'behavior_constraints'], [],
     'Preserve source order, state updates and ticket forwarding. Verification precedes acceptance only when the source requires it. Do not silently add replay protection or wire tags.',
     {'target': 'states/Pending/access_roles', 'before': ['Sender'], 'after': ['Receiver']}),
    ('metadata', ['provenance', 'issues'], [],
     'Use exact current source excerpts and stable addresses. Whitespace-only quotation differences can be located deterministically; do not invent an excerpt to fill a missing citation.',
     {'target': 'provenance/0/target', 'before': 'semantic_plan/messages/0', 'after': 'messages/Request'}),
    ('missing_relation', ['transcripts', 'hash_bindings', 'encryptions'], ['hash', 'encryption'],
     'Append a relation already described in the source and connect its output to the message in the same scoped transaction. Internal IDs are representation choices, not questions for the protocol author.',
     {'target': 'hash_bindings', 'before': [],
      'after': [{'binding_id': 'ReceiptHash', 'input_ref': 'SessionKey', 'output_ref': 'Receipt'}]}),
)
BUILTIN_CASES = [dict(case_id='generic-' + error, protocol_family='generic-' + error,
    format='requirement_semantic_plan', errors=[error], groups=groups, primitives=primitives,
    roles=2, guidance=guidance, example=example, quality='authored_advisory_example',
    schema_version='sylph-tr.requirement-semantic-plan/3.0', case_policy_version=CASE_POLICY_VERSION,
    applicability=dict(required_errors=[error], output='typed_patch_pattern_not_protocol_facts'))
    for error, groups, primitives, guidance, example in _PATTERNS]
BUILTIN_CASES += examples(CASE_POLICY_VERSION)
CATALOGUE_SHA256 = canonical_sha256(BUILTIN_CASES)


def family(protocol_id):
    # Explicit known aliases are isolation metadata, never repair answers.
    normalized = re.sub('[^a-z0-9]', '', re.sub(r'^autosm[_ -]*', '', protocol_id.lower()))
    aliases = {'needhamschroederpublickey': 'nspk', 'needhamschroederpk': 'nspk',
               'otwayrees': 'otwayrees', 'kemtls': 'kemtls', 'x509oneway': 'x5091'}
    return aliases.get(normalized, normalized)


def features(draft, targets):
    plan, errors = draft.get('semantic_plan', {}), set()
    groups = {t.split('/')[0] for t in targets}
    for issue in draft.get('issues', []):
        if not any(issue.get('target', '') == t or issue.get('target', '').startswith(t + '/')
                   or t.startswith(issue.get('target', '') + '/') for t in targets):
            continue
        code = issue.get('code', '')
        if 'reference' in code:
            errors.add('reference')
        if any(x in code for x in ('quote', 'address', 'source_missing')):
            errors.add('metadata')
        if 'hash_inputs' in code or 'coverage' in code:
            errors.add('signature_coverage')
        if 'content_removed' in code:
            errors.add('payload')
    # Operation features are distinguished from an observed fault. A collection
    # in the authorized scope is not evidence that its primitive is wrong.
    operations = set()
    for target in targets:
        group, *parts = target.split('/')
        field = parts[-1] if parts else None
        if group in ('provenance', 'issues'):
            errors.add('metadata')
        elif not parts and not plan.get(group):
            errors.add('missing_relation')
        elif field in ('fields', 'components') and not errors:
            operations.add('payload')
        elif field == 'message_ref' and group == 'authentications':
            operations.add('signature_coverage')
        elif field in ('left_ref', 'right_ref', 'input_message_id'):
            operations.add('comparison')
    if not errors:
        errors.update(operations)
    primitives = {a.get('kind') for a in plan.get('authentications', []) if a.get('kind')}
    primitives.update(p for group,p in [('hash_bindings','hash'),('dh_exchanges','dh'),('encryptions','encryption')]
                      if plan.get(group))
    # Text signals affect retrieval only; they never decide what a source entails.
    source = draft.get('input', {}).get('natural_language', '').lower()
    primitives.update(p for term,p in [('encrypt','encryption'),('kem','kem'),('kdf','kdf'),('hash','hash')]
                      if term in source)
    return dict(errors=sorted(errors), groups=sorted(groups), primitives=sorted(primitives), roles=len(plan.get('roles', [])))


def _jaccard(a, b, weighted=False):
    a, b = set(a), set(b)
    weight = lambda x: {'crypto': 3, 'payload': 2, 'signature_coverage': 2}.get(x, 1) if weighted else 1
    return sum(weight(x) for x in a & b) / max(1, sum(weight(x) for x in a | b))


def _pattern_valid(case):
    if case.get('quality') == 'authored_executable_example':
        return check_example(json.dumps(case, sort_keys=True))['passed']
    if case.get('quality') == 'checked_metadata_pattern':
        return isinstance(case.get('example'), list) and all(r.get('category') == 'metadata' for r in case['example'])
    example = case.get('example')
    if not isinstance(example, dict) or not isinstance(example.get('target'), str):
        return False
    from sylph_tr.requirements.structured_requirement_review import review_contract
    from sylph_tr.requirements.requirement_review_correction import _field_schema
    from sylph_tr.domain.json_schema import validate_json_schema
    schemas = review_contract('Pattern')['properties']['semantic_plan']['properties']
    parts = example['target'].split('/')
    if parts[0] in ('issues', 'provenance'):
        return len(parts) == 3 and parts[-1] in ('target', 'quotes')
    if parts[0] not in schemas:
        return False
    schema = {'type': 'array', 'items': schemas[parts[0]]['items']} if len(parts) == 1 else _field_schema(schemas[parts[0]]['items'], parts[-1])
    return schema is not None and not validate_json_schema(example.get('after'), schema)['violations']


def retrieve_case(draft, targets, cases):
    query, ranked, excluded = features(draft, targets), [], []
    for case in cases:
        if case.get('protocol_family') == family(draft['input']['protocol_id']) or case.get('source_sha256') == draft['source_sha256']:
            excluded.append(dict(case_id=case.get('case_id'), reason='same_family_or_source'))
            continue
        if (case.get('format') != 'requirement_semantic_plan'
                or case.get('quality') not in ('authored_advisory_example', 'checked_metadata_pattern', 'authored_executable_example')
                or case.get('case_policy_version') != CASE_POLICY_VERSION
                or case.get('schema_version') != draft['semantic_plan'].get('schema_version')):
            excluded.append(dict(case_id=case.get('case_id'), reason='format_version_or_quality_not_applicable'))
            continue
        if case.get('quality') == 'authored_executable_example':
            from sylph_tr.requirements.repair_case_isolation import isolation
            family_check = isolation(draft, case, BUILTIN_CASES)
            if family_check['status'] != 'registered_independent_scenarios':
                excluded.append(dict(case_id=case.get('case_id'), reason=family_check['status'],
                                     family_evidence=family_check))
                continue
        if not set(query['groups']) & set(case.get('groups', [])) or not _pattern_valid(case):
            excluded.append(dict(case_id=case.get('case_id'), reason='typed_pattern_or_operation_precondition_failed'))
            continue
        if not set(query['errors']) & set(case.get('errors', [])):
            excluded.append(dict(case_id=case.get('case_id'), reason='no_matching_failure_or_operation'))
            continue
        error = _jaccard(query['errors'], case['errors'], True)
        structure = (.5 * _jaccard(query['primitives'], case['primitives'])
            + .3 * _jaccard(query['groups'], case['groups'])
            + .2 * min(query['roles'], case['roles']) / max(1, query['roles'], case['roles']))
        ranked.append((round(.4 * error + .6 * structure, 8), case['case_id'], case))
    # Prefer a fully checked transaction among applicable cases. The numerical
    # weights are inherited retrieval heuristics, not a validated optimum.
    ranked.sort(key=lambda row: (row[2].get('quality') != 'authored_executable_example', -row[0], row[1]))
    selected = deepcopy(ranked[0][2]) if ranked else None
    if selected and selected.get('quality') == 'authored_executable_example':
        from sylph_tr.requirements.repair_case_isolation import isolation
        selected['family_evidence'] = isolation(draft, selected, BUILTIN_CASES)
        selected['quality_check'] = check_example(json.dumps(selected, sort_keys=True))
        selected['quality'] = 'checked_representation_transaction'
    return dict(query=query, selected=selected,
                ranking=[dict(case_id=identity, score=score) for score,identity,_ in ranked[:5]],
                excluded=excluded, selection_reason='applicable_error_and_typed_structure' if ranked else 'no_applicable_case',
                authority='advisory_not_target_source_or_fidelity', policy_version=CASE_POLICY_VERSION)


def _slot(index):
    return canonical_sha256(dict(kind='requirement_repair_case', slot=index, version=CASE_POLICY_VERSION))[:24]


def case_snapshot(store, *, include_quarantined=False):
    cases = deepcopy(BUILTIN_CASES)
    for index in range(64):
        row = store.load_clarification(_slot(index), 'extraction')
        if (row is not None and row.get('review_kind') == 'requirement_repair_case'
                and row.get('case_policy_version') == CASE_POLICY_VERSION
                and (include_quarantined or row.get('case', {}).get('quality') == 'checked_metadata_pattern')):
            cases.append(row['case'])
    return cases


def retain_case(store, parent, child, targets, checks):
    """Reuse structurally successful experience as advice, without calling it verified semantics."""
    if not checks.get('resolved') and not checks.get('content_checks', {}).get('semantic_diff'):
        return dict(retained=False, reason='no_diagnostic_progress_for_cross_protocol_reuse')
    changes = child.get('correction_audit', [])[len(parent.get('correction_audit', [])):]
    example = [{k:r.get(k) for k in ('target','operation','before_value','value','source_quotes')} for r in changes]
    if len(json.dumps(example, ensure_ascii=False)) > 8000:
        return dict(retained=False, reason='case_example_exceeds_context_budget')
    metadata_changes = [r for r in changes if r.get('target', '').startswith(('issues/', 'provenance/'))]
    metadata_only = bool(metadata_changes) and all(r in metadata_changes or r.get('before_value') == r.get('value') for r in changes)
    quality = 'checked_metadata_pattern' if metadata_only else 'quarantined_semantic_proposal'
    if metadata_only:
        # Reuse an operator, never another protocol's addresses or excerpts.
        example = [dict(category='metadata', operation=r.get('operation'),
            field=r['target'].split('/')[0] + '/<position>/' + r['target'].split('/')[-1],
            value_type=type(r.get('value')).__name__, precondition='unique_current_address_or_exact_current_quote') for r in metadata_changes]
    case = dict(**features(parent, [r['target'] for r in metadata_changes] if metadata_only else targets), protocol_family=family(parent['input']['protocol_id']),
        source_sha256=parent['source_sha256'], format='requirement_semantic_plan',
        schema_version=parent['semantic_plan'].get('schema_version'), case_policy_version=CASE_POLICY_VERSION,
        guidance='Adapt this source-located patch pattern to the current source; do not copy its protocol facts.',
        example=example, quality=quality)
    case['case_id'] = canonical_sha256(case)[:24]
    for index in range(64):
        existing = store.load_clarification(_slot(index), 'extraction')
        if existing is not None:
            if existing.get('case', {}).get('case_id') == case['case_id']:
                return dict(retained=True, case_id=case['case_id'], duplicate=True, eligible_for_retrieval=metadata_only, quality=quality)
            continue
        try:
            store.save_clarification(_slot(index), 'extraction', dict(review_kind='requirement_repair_case',
                case_policy_version=CASE_POLICY_VERSION, case=case, checks=deepcopy(checks),
                parent_draft_sha256=parent['draft_sha256'], child_draft_sha256=child['draft_sha256'],
                source_entailment_proved=False, grants_fidelity=False))
            return dict(retained=True, case_id=case['case_id'], eligible_for_retrieval=metadata_only, quality=quality)
        except FileExistsError:
            continue
    return dict(retained=False, reason='case_store_capacity')


def clean_patch(output, parent):
    """Only representation cleanup: no guessed values or invented source support."""
    cleaned, operations = deepcopy(output), []
    if not isinstance(cleaned, dict) or not isinstance(cleaned.get('patches'), list):
        return cleaned, operations
    source = parent['input']['natural_language']
    compact, positions = [], []
    for match in re.finditer(r'\S+', source):
        if compact:
            compact.append(' '); positions.append((match.start(), match.start()))
        compact.extend(match.group()); positions.extend((i, i + 1) for i in range(match.start(), match.end()))
    compact = ''.join(compact)

    def locate(quote):
        if not isinstance(quote, str) or quote in source:
            return quote
        from sylph_tr.requirements.repair_operators import unique_quote
        if unique_quote(source, quote) is None:
            return quote
        query = ' '.join(quote.split())
        start = compact.find(query) if query else -1
        if start < 0:
            return quote
        actual = source[positions[start][0]:positions[start + len(query) - 1][1]]
        operations.append(dict(operator='locate_whitespace_equivalent_quote', before=quote, after=actual))
        return actual

    def visit(value, key=None):
        if isinstance(value, dict):
            return {k:visit(v,k) for k,v in value.items()}
        if isinstance(value, list):
            if key in ('source_quotes', 'quotes'):
                return [locate(q) for q in value]
            return [visit(v) for v in value]
        return value

    cleaned = visit(cleaned)
    for patch in cleaned['patches']:
        if isinstance(patch, dict) and str(patch.get('target', '')).endswith('/quotes') and isinstance(patch.get('value'), list):
            patch['value'] = [locate(q) for q in patch['value']]
    unique, seen = [], set()
    for patch in cleaned['patches']:
        digest = canonical_sha256(patch)
        if digest in seen:
            operations.append(dict(operator='deduplicate_identical_patch'))
        else:
            seen.add(digest); unique.append(patch)
    cleaned['patches'] = unique
    return cleaned, operations


def feedback_context(rounds):
    # The most recent rejected transaction is enough to correct the next attempt.
    for attempt in reversed(rounds):
        if attempt.get('outcome') in ('patch_rejected', 'preservation_or_progress_rejected', 'execution_failure', 'incomplete_transaction'):
            child = attempt.get('attempted_candidate', {})
            from sylph_tr.requirements.review_auto_repair import issue_key
            old_keys = set(attempt.get('parent_issue_keys', []))
            diagnostics = deepcopy(attempt.get('violations', []))
            diagnostics += sorted(child.get('issues', []), key=lambda i: (
                issue_key(i) in old_keys, not i.get('blocking', True), i.get('code', '')))
            patch = deepcopy(child.get('failed_patch'))
            if patch is None:
                changes = child.get('correction_audit', [])[attempt.get('audit_offset', 0):]
                patch = {'patches': [{k:r.get(k) for k in ('target','operation','before_value','value','source_quotes','supplement_quotes')} for r in changes]}
            feedback = dict(outcome=attempt['outcome'], reason_code=attempt.get('reason_code'),
                reason=attempt.get('reason'),
                parent_draft_sha256=attempt.get('parent_draft_sha256', attempt.get('binding', {}).get('parent_draft_sha256')),
                diagnostics=diagnostics[:8], diagnostic_total=len(diagnostics),
                diagnostics_omitted=max(0, len(diagnostics)-8), rejected_patch=patch)
            feedback['work_items'] = [{k: deepcopy(i.get(k)) for k in (
                'work_id', 'selected_target', 'allowed_operators', 'missing_authorization',
                'remaining_obligations', 'completion_conditions', 'binding')}
                for i in attempt.get('work_items', [])]
            feedback['failed_obligations'] = deepcopy(attempt.get('violations', []))
            feedback['incomplete_obligations'] = deepcopy((attempt.get('checks') or {}).get(
                'content_checks', {}).get('incomplete_obligations', []))
            feedback['next_action'] = ('review_required_scope' if any(i.get('missing_authorization')
                for i in attempt.get('work_items', [])) else 'use_applicable_operator_with_complete_transaction')
            if len(json.dumps(feedback, ensure_ascii=False)) > 12000:
                feedback['rejected_patch'] = None
                feedback['rejected_patch_omitted'] = 'full attempt remains in repair journal'
            while feedback['diagnostics'] and len(json.dumps(feedback, ensure_ascii=False)) > 12000:
                feedback['diagnostics'].pop()
                feedback['diagnostics_omitted'] = 'complete diagnostics remain in repair journal'
            for key in ('failed_obligations', 'incomplete_obligations', 'work_items'):
                while feedback[key] and len(json.dumps(feedback, ensure_ascii=False)) > 12000:
                    feedback[key].pop()
                    feedback[key + '_omitted'] = 'full records remain in repair journal'
            return feedback
    return None
