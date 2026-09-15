"""Partial views of RequirementSemanticPlan, never a second protocol language.

Typed holes are review-only. Only complete, checked plans reach the existing
elaborator. Provenance proves location, not natural-language entailment.
"""
from copy import deepcopy
import json
import re

from sylph_tr.generation.json_schema import validate_json_schema

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_clarification import VERSION
from sylph_tr.requirements.requirement_semantic_plan import (
    requirement_semantic_plan_contract, elaborate_requirement_semantic_plan, BASE_TYPE_NAMES,
)
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError
from sylph_tr.requirements.review_choice_policy import (
    normalize_unknown_policies, pending_choice_values, needs_explicit_answer, review_items,
    verification_candidates, AUTH_STRENGTHS,
)

REVIEW_VERSION = 'sylph-tr.structured-requirement-review/1.0'
DIAGNOSTIC_POLICY_VERSION = 'sylph-tr.review-diagnostics/5.0'
KIND = 'protocol_requirement_outline'
IDS = {'roles': 'role_id', 'base_values': 'value_id', 'transcripts': 'transcript_id',
       'authentications': 'authentication_id', 'dh_exchanges': 'exchange_id',
       'hash_bindings': 'output_ref', 'pairs': 'output_ref', 'pair_projections': 'output_ref',
       'encryptions': 'encryption_id', 'messages': 'message_id', 'states': 'state_id',
       'security_intents': 'goal_id'}
GROUPS = {'participants': ['roles'], 'cryptography': ['transcripts', 'authentications', 'dh_exchanges', 'hash_bindings', 'pairs', 'pair_projections', 'encryptions'],
          'initial_trust': ['base_values'], 'interaction': ['messages'],
          'state_and_threat': ['states', 'threat_assumptions', 'modeling_abstractions'], 'goals': ['security_intents']}

VALUE_OUTPUT_FIELDS = {'transcripts': ['transcript_id'], 'authentications': ['evidence_ref', 'verified_ref'],
    'hash_bindings': ['output_ref'], 'pairs': ['output_ref'], 'pair_projections': ['output_ref'],
    'dh_exchanges': ['exponent_a_ref', 'exponent_b_ref', 'share_a_ref', 'share_b_ref', 'session_key_ref'],
    'encryptions': ['ciphertext_ref', 'decrypted_ref']}
VALUE_REFERENCE_FIELDS = {'components', 'fields', 'agreement_fields', 'received_agreement_fields',
    'input_ref', 'message_ref', 'verified_ref', 'secret_ref', 'pair_ref', 'left_ref', 'right_ref'}
ROLE_REFERENCE_FIELDS = {'sender', 'receiver', 'owner', 'access_roles', 'producer_role',
    'verifier_role', 'recipient_role', 'role_a', 'role_b', 'source_role'}


def _partial(schema):
    """Keep shape/enums; admit explicit null holes and incomplete collections."""
    result = deepcopy(schema)
    if 'properties' in result:
        result['properties'] = {key: _partial(value) if key not in ('schema_version', 'protocol_id') else value
                                for key, value in result['properties'].items()}
    if 'items' in result:
        result['items'] = _partial(result['items'])
    for key in ('anyOf', 'oneOf'):
        if key in result:
            result[key] = [_partial(v) for v in result[key]]
            # Adding null independently to oneOf branches makes null ambiguous.
            if key == 'oneOf': result['anyOf'] = result.pop(key)
    result.pop('minItems', None)
    if result.get('type') not in ('object', 'array') and not any(k in result for k in ('anyOf', 'oneOf')):
        return {'anyOf': [result, {'type': 'null'}]}
    return result


def review_contract(protocol_id):
    string = {'type': 'string'}
    address = {'type': 'string', 'description': (
        'Current semantic_plan address: group, group/StableID, or group/StableID/field; '
        'for example authentications/BobSignature. Never use array indices or external paths. '
        'A bare StableID is accepted only if it uniquely identifies one current relation.')}
    quotes = {'type': 'array', 'items': string, 'maxItems': 12}
    def obj(fields):
        return {'type': 'object', 'additionalProperties': False, 'properties': fields, 'required': list(fields)}
    contract = obj({'review_version': {'type': 'string', 'const': REVIEW_VERSION},
        'semantic_plan': _partial(requirement_semantic_plan_contract(protocol_id)),
        'provenance': {'type': 'array', 'maxItems': 256, 'items': obj({'target': address, 'quotes': quotes})},
        'issues': {'type': 'array', 'maxItems': 64, 'items': obj({'target': address, 'kind': {'type': 'string', 'enum': [
            'needs_clarification', 'requirement_conflict', 'unsupported_semantics']}, 'question': string, 'quotes': quotes})}})
    contract['x-sylph-tr-structured-output'] = 'required'
    return contract


def review_model_contract(protocol_id):
    """Wire projection only: attach citations to rows instead of free paths.

    Storage, review, elaboration and acceptance continue to use review_contract.
    Inline evidence cannot establish entailment or bypass source checks.
    """
    contract = review_contract(protocol_id)
    properties = contract['properties']
    quote_list = {'type': 'array', 'minItems': 1, 'maxItems': 12,
                  'items': {'type': 'string', 'minLength': 1},
                  'description': 'Exact excerpts from the original source supporting THIS relation. Never paraphrase.'}

    def annotate(item, identity):
        if 'anyOf' in item:
            for branch in item['anyOf']:
                annotate(branch, identity)
            return
        item['properties']['source_quotes'] = deepcopy(quote_list)
        item['required'].append('source_quotes')
        item['properties'][identity] = {'type': 'string', 'pattern': '^[A-Za-z][A-Za-z0-9_]*$'}

    for group, identity in IDS.items():
        if group in properties['semantic_plan']['properties']:
            annotate(properties['semantic_plan']['properties'][group]['items'], identity)
    del properties['provenance']
    contract['required'].remove('provenance')
    properties['assumption_quotes'] = {'type': 'object', 'additionalProperties': False,
        'required': ['threat_assumptions', 'modeling_abstractions'],
        'properties': {key: {**deepcopy(quote_list), 'minItems': 0} for key in (
            'threat_assumptions', 'modeling_abstractions')}}
    contract['required'].append('assumption_quotes')
    return contract


def decode_review_model_response(response, protocol_id):
    """Deterministically recover existing review AST. No citation guessing."""
    errors = validate_json_schema(response, review_model_contract(protocol_id))['violations']
    if errors and not (isinstance(response, dict) and set(response) == {'review_version', 'semantic_plan', 'issues', 'assumption_quotes'}
            and response['review_version'] == REVIEW_VERSION and isinstance(response['semantic_plan'], dict)
            and response['semantic_plan'].get('protocol_id') == protocol_id
            and isinstance(response['issues'], list) and isinstance(response['assumption_quotes'], dict)
            and all(isinstance(response['semantic_plan'].get(g, []), list) for g in IDS)):
        raise ValueError('extraction_invalid: ' + '; '.join(
            f"{row['target']}: {row['message']}" for row in errors[:12]))
    proposal = deepcopy(response)
    # Preserve duplicate/ambiguous row IDs for localized host diagnostics. They
    # cannot pass review; raising here would discard unrelated usable rows.
    provenance = []
    for group, identity in IDS.items():
        for row in proposal['semantic_plan'].get(group, []):
            if not isinstance(row, dict):
                continue  # Preserved for display and rejected by full schema.
            quotes = row.pop('source_quotes', [])
            if isinstance(row.get(identity), str):
                provenance.append({'target': f'{group}/{row[identity]}', 'quotes': quotes})
    for group, quotes in proposal.pop('assumption_quotes').items():
        if proposal['semantic_plan'].get(group) or quotes:
            provenance.append({'target': group, 'quotes': quotes})
    proposal['provenance'] = provenance
    return proposal


class ReviewDiagnosticError(ValueError):
    def __init__(self, code, path, message, recovery='correct_reference'):
        super().__init__('extraction_invalid: ' + message)
        self.code, self.path, self.recovery = code, path, recovery


def nodes(plan):
    """Stable relation IDs; no model-generated paths into hidden host data."""
    result = {}
    for group, value in plan.items():
        result[group] = value
        if group in IDS and isinstance(value, list):
            seen = set()
            for position, row in enumerate(value):
                identity = row.get(IDS[group]) if isinstance(row, dict) else None
                path = f'{group}/{position}/{IDS[group]}'
                if not isinstance(identity, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', identity):
                    raise ReviewDiagnosticError('review.invalid_id', path, f'{group} needs a stable ASCII identifier')
                if identity in seen:
                    raise ReviewDiagnosticError('review.duplicate_id', path, f'duplicate identifier {identity} in {group}')
                seen.add(identity)
                target = f'{group}/{identity}'
                result[target] = row
                result.update({f'{target}/{field}': field_value for field, field_value in row.items()})
    return result


def _issue(target, kind, question, expected='declared requirement', blocking=True, *, code=None, recovery=None):
    category = ('source_information' if kind == 'needs_clarification' else
                'unsupported_representation' if kind == 'unsupported_semantics' else 'structure_or_reference')
    return dict(target=target, kind=kind, question=question, expected_type=expected,
                blocking=blocking, dependent_stage='requirement_elaboration', authority='host_diagnostic',
                code=code or 'review.' + kind, path=target, failure_category=category,
                recovery=recovery or ('clarify_requirement' if kind == 'needs_clarification' else 'correct_structure'))


def _diagnostic(exc, path='semantic_plan'):
    return _issue(getattr(exc, 'path', path), 'extraction_invalid', str(exc),
                  code=getattr(exc, 'code', 'review.structure_invalid'),
                  recovery=getattr(exc, 'recovery', 'correct_structure'))


def _address(target, indexed, path):
    if not isinstance(target, str):
        raise ReviewDiagnosticError('review.address_invalid', path, 'target must be a current-draft string address')
    if target in indexed:
        return target
    matches = [key for key in indexed if key.count('/') == 1 and key.split('/')[1] == target]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ReviewDiagnosticError('review.address_ambiguous', path,
            f'ambiguous target {target!r}; use one of {", ".join(matches)}')
    raise ReviewDiagnosticError('review.address_unknown', path, f'target {target!r} does not exist in this draft')


def _canonical_proposal(proposal):
    """Normalize metadata and fresh names only, never repair protocol references."""
    result, addresses, symbols = deepcopy(proposal), [], []
    if not isinstance(result, dict) or not isinstance(result.get('semantic_plan'), dict):
        return result, addresses, symbols
    plan = result['semantic_plan']
    try:
        indexed = nodes(plan)
    except (ValueError, TypeError, AttributeError):
        return result, addresses, symbols
    normalize_unknown_policies(plan)
    indexed = nodes(plan)
    for group in ('issues', 'provenance'):
        if not isinstance(result.get(group), list):
            continue
        for position, row in enumerate(result[group]):
            if not isinstance(row, dict) or not isinstance(row.get('target'), str):
                continue
            before = row['target']
            try:
                after = _address(before, indexed, f'{group}/{position}/target')
            except ValueError:
                continue  # Kept verbatim for the fail-closed diagnostic below.
            if before != after:
                row['target'] = after
                addresses.append(dict(path=f'{group}/{position}/target', before=before, after=after))
    used = set()
    def reserve(value):
        if isinstance(value, str):
            used.add(value)
        elif isinstance(value, list):
            for item in value: reserve(item)
        elif isinstance(value, dict):
            for item in value.values(): reserve(item)
    reserve(plan)  # Includes dangling references: fresh symbols must not capture them.
    if not isinstance(plan.get('roles', []), list) or not isinstance(plan.get('authentications', []), list):
        return result, addresses, symbols
    roles = {r.get('role_id') for r in plan.get('roles', []) if isinstance(r, dict)}
    for row in plan.get('authentications', []):
        if (not isinstance(row.get('producer_role'), str) or not isinstance(row.get('verifier_role'), str)
                or row.get('kind') not in ('signature', 'mac') or row.get('producer_role') not in roles
                or row.get('verifier_role') not in roles or row.get('producer_role') is None
                or row.get('verifier_role') is None):
            continue
        for field, suffix in (('evidence_ref', 'Evidence'), ('verified_ref', 'Verified')):
            if field not in row or row[field] is not None:
                continue
            stem = f"{row['authentication_id']}_{suffix}"
            fresh, number = stem, 2
            while fresh in used:
                fresh, number = f'{stem}{number}', number + 1
            row[field] = fresh
            used.add(fresh)
            symbols.append(dict(target=f"authentications/{row['authentication_id']}/{field}",
                before=None, after=fresh, origin='host_derived_symbol', semantic_decision=False))
        if row['kind'] == 'signature' and row.get('key_pair_id') is None:
            # Multiple relations of the same owner may reuse or split keys.
            # Naming is safe only when there is no such semantic decision.
            peers = [r for r in plan['authentications'] if isinstance(r, dict)
                     and r.get('kind') == 'signature' and r.get('producer_role') == row['producer_role']]
            if len(peers) == 1:
                stem = f"{row['authentication_id']}KeyPair"
                fresh, number = stem, 2
                while fresh in used:
                    fresh, number = f'{stem}{number}', number + 1
                row['key_pair_id'] = fresh
                used.add(fresh)
                symbols.append(dict(target=f"authentications/{row['authentication_id']}/key_pair_id",
                    before=None, after=fresh, origin='host_derived_symbol', semantic_decision=False))
    return result, addresses, symbols


def _quotes(quotes, source):
    if not isinstance(quotes, list) or len(quotes) > 12 or any(not isinstance(q, str) or not q.strip() or q not in source for q in quotes):
        raise ValueError('extraction_invalid: quotes must occur exactly in the original source')
    return [{'start': source.index(q), 'end': source.index(q) + len(q), 'quote': q} for q in dict.fromkeys(quotes)]


def _check_known_references(plan, *, collect=False):
    errors = []
    roles = {row['role_id'] for row in plan['roles']}
    values = {row['value_id'] for row in plan['base_values']}
    outputs = VALUE_OUTPUT_FIELDS
    for group, fields in outputs.items():
        for row in plan.get(group, []):
            values.update(row.get(field) for field in fields if row.get(field) is not None)
    value_fields = VALUE_REFERENCE_FIELDS
    role_fields = ROLE_REFERENCE_FIELDS
    for group in IDS:
        for row in plan.get(group, []):
            for field, value in row.items():
                known = roles if field in role_fields else values if field in value_fields else None
                if known is not None:
                    for ref in value if isinstance(value, list) else [value]:
                        if ref is not None and ref not in known:
                            if field == 'message_ref' and any(m.get('message_id') == ref for m in plan.get('messages', [])):
                                error = ReviewDiagnosticError('review.reference_kind', f'{group}/{row[IDS[group]]}/{field}',
                                    f'{ref} 是消息步骤，不是被签名或认证的数据对象；请选择原文指定的数据值或 transcript。')
                            else:
                                error = ReviewDiagnosticError('review.reference_unknown', f'{group}/{row[IDS[group]]}/{field}',
                                    f'references undeclared {ref}')
                            if not collect: raise error
                            errors.append(_diagnostic(error))
    return errors


def editable_fields(plan):
    indexed = nodes(plan)
    roles = [r['role_id'] for r in plan.get('roles', [])]
    result = []
    for target, value in indexed.items():
        parts = target.split('/')
        allowed = len(parts) == 3 and parts[2] != IDS.get(parts[0])
        allowed |= len(parts) == 1 and isinstance(value, list) and not value
        allowed |= target in ('threat_assumptions', 'modeling_abstractions')
        if not allowed: continue
        choices = None
        if parts[-1] in ('source_role', 'owner', 'sender', 'receiver', 'producer_role', 'verifier_role', 'recipient_role'):
            choices = roles
        elif parts[-1] == 'message_ref':
            choices = sorted({r['value_id'] for r in plan.get('base_values', [])}
                | {r['transcript_id'] for r in plan.get('transcripts', [])}
                | {r.get(field) for group, fields in {'hash_bindings': ['output_ref'], 'pairs': ['output_ref'],
                    'pair_projections': ['output_ref'], 'encryptions': ['ciphertext_ref', 'decrypted_ref'],
                    'dh_exchanges': ['exponent_a_ref', 'exponent_b_ref', 'share_a_ref', 'share_b_ref', 'session_key_ref'],
                    'authentications': ['evidence_ref', 'verified_ref']}.items() for r in plan.get(group, [])
                    for field in fields if isinstance(r.get(field), str)})
        elif parts[0] == 'security_intents' and parts[-1] == 'verified_ref':
            choices = sorted({r['verified_ref'] for r in plan.get('authentications', []) if isinstance(r.get('verified_ref'), str)})
        elif parts[-1] == 'source': choices = ['public', 'fresh', 'initial']
        elif parts[-1] in ('verification_trust_source', 'encryption_trust_source'): choices = ['registered', 'certificate', 'initial']
        elif parts[-1] == 'lifecycle': choices = ['linear', 'persistent']
        elif parts[-1] == 'key_initialization': choices = ['repeatable', 'at_most_once']
        elif type(value) is bool: choices = [True, False]
        section = next((s for s, groups in GROUPS.items() if parts[0] in groups), 'state_and_threat')
        result.append(dict(target=target, value=deepcopy(value), before_sha256=canonical_sha256(value), section=section,
                           allowed_values=choices, format='json' if isinstance(value, (list, dict)) else 'scalar'))
    return result


def check_candidate_relations(base, candidate):
    """Conservative AST frame check, NOT trace equivalence or source entailment.

    Local intermediate values/states may be added; existing relation payloads,
    message sequence, keys, goals and assumptions may not change.
    """
    for field, expected in base.items():
        actual = candidate.get(field)
        if field in ('values', 'states') and isinstance(actual, list):
            indexed = {row['id']: row for row in actual}
            valid = len(indexed) == len(actual) and all(indexed.get(row['id']) == row for row in expected)
        elif field == 'semantic_relations' and isinstance(actual, dict):
            valid = all(isinstance(actual.get(group), dict) and all(actual[group].get(key) == value
                for key, value in rows.items()) for group, rows in expected.items())
        else:
            valid = actual == expected
        if not valid:
            raise ValueError(f'unsupported_semantics: confirmed_relation changed at {field}; this candidate cannot implement the confirmed structure')
    return dict(passed=True, scope='exact confirmed AST relations; additive local values/state only; not trace refinement',
        requirement_environment_sha256=canonical_sha256(base), candidate_environment_sha256=canonical_sha256(candidate))


def relation_mapping(plan, elaboration):
    """Independently inspect selected source/target relations, not NL semantics."""
    env = elaboration['requirement_environment']
    values = {row['id']: row for row in env['values']}
    roles = {row['id']: row for row in env['roles']}
    checks = []
    def check(category, target, passed, mapped):
        if not passed:
            raise ValueError(f'internal_error: deterministic mapping lost {category}/{target}')
        checks.append(dict(category=category, source_id=target, mapped_to=mapped, passed=True))
    check('roles', 'roles', list(roles) == [r['role_id'] for r in plan['roles']], 'roles')
    for row in plan['base_values']:
        value = values[row['value_id']]
        holders = [role for role, data in roles.items() if row['value_id'] in data['initial_values']]
        check('base_values', row['value_id'], value['type']['kind'] == BASE_TYPE_NAMES[row['kind']]
            and value.get('creator') == (None if row['source'] == 'public' else row['source_role'])
            and value['public'] == (row['source'] == 'public')
            and holders == ([row['source_role']] if row['source'] == 'initial' else []), 'values+roles.initial_values')
    check('messages', 'messages', env['messages'] == [{'id': row['message_id'], **{k: row[k] for k in ('sender', 'receiver', 'fields')}}
        for row in plan['messages']], 'messages (ordered declared list, not a global trace order theorem)')
    for row in plan['transcripts']:
        check('transcripts', row['transcript_id'], env['semantic_relations']['transcripts'][row['transcript_id']] == row['components'], 'semantic_relations.transcripts')
    for row in plan['authentications']:
        mapped = env['semantic_relations']['authentications'][row['verified_ref']]
        check('authentications', row['authentication_id'], all(mapped[k] == row[k] for k in ('kind', 'producer_role', 'verifier_role', 'message_ref', 'evidence_ref')), 'semantic_relations.authentications')
        if row['kind'] == 'signature':
            key_id = row.get('key_pair_id', row['authentication_id']) + 'VerificationKey'
            key = next((r for r in env['keys'] if r['id'] == key_id), {})
            check('trust', row['authentication_id'], key.get('owner') == row['producer_role'] and key.get('trust_source') == row['verification_trust_source'], key_id)
    for row in plan['states']:
        expected = {'id': row['state_id'], **{k: row[k] for k in ('owner', 'access_roles', 'initial', 'fields')}, 'persistent': row['lifecycle'] == 'persistent'}
        check('states', row['state_id'], expected in env['states'], 'states')
    for row in plan['security_intents']:
        goal = next((g for g in env['security_goals'] if g['id'] == row['goal_id']), {})
        check('security_intents', row['goal_id'], goal.get('kind') == row['kind'], 'security_goals')
        if row['kind'] in ('injective_agreement', 'noninjective_agreement'):
            commit = next(e for e in env['events'] if e['id'] == goal['commit_event'])
            running = next(e for e in env['events'] if e['id'] == goal['running_event'])
            check('verification_guards', row['goal_id'], commit['guard_verified'] == [row['verified_ref']]
                and running['arguments'] == row['agreement_fields']
                and commit['arguments'] == row.get('received_agreement_fields', row['agreement_fields']), 'events (local evidence precondition, not a strict earlier-time claim)')
    body = dict(semantic_plan_sha256=canonical_sha256(plan), requirement_environment_sha256=canonical_sha256(env),
        checks=checks, source_entailment_proved=False, coverage='selected structural relations only; no complete refinement',
        audit_only=['threat_assumptions', 'modeling_abstractions'],
        assumptions_note='free-text assumptions are retained, not compiled into a complete compromise model')
    return {**body, 'mapping_sha256': canonical_sha256(body)}


def analyze(proposal, source, protocol_id, *, user_targets=(), dismissed_issues=(), supplement_proposals=()):
    errors = validate_json_schema(proposal, review_contract(protocol_id))['violations']
    if errors:
        return [_issue(e['target'], 'extraction_invalid', e['message'][:1200], code='review.schema_invalid') for e in errors[:12]], {}, None
    plan = proposal['semantic_plan']
    issues, provenance = [], {}
    try:
        indexed = nodes(plan)
        for position, row in enumerate(proposal['provenance']):
            path = f'provenance/{position}'
            try:
                target = _address(row['target'], indexed, path + '/target')
                if target in provenance:
                    raise ReviewDiagnosticError('review.provenance_duplicate', path + '/target', 'provenance target duplicated')
                try:
                    spans = _quotes(row['quotes'], source)
                except ValueError as exc:
                    raise ReviewDiagnosticError('review.source_quote_invalid', path + '/quotes', str(exc), 'provide_source_evidence') from exc
                if not spans:
                    raise ReviewDiagnosticError('review.source_quote_missing', path + '/quotes', 'extracted relation needs provenance', 'provide_source_evidence')
                provenance[target] = dict(origin='model_proposal', review_status='proposed', source_spans=spans)
            except ValueError as exc:
                issues.append(_diagnostic(exc, path))
        if not isinstance(supplement_proposals, (list, tuple)) or len(supplement_proposals) > 256:
            issues.append(_issue('supplement_proposals', 'extraction_invalid', 'bounded supplement evidence required', code='review.supplement_invalid'))
        else:
            seen_supplements = set()
            for position, row in enumerate(supplement_proposals):
                path = f'supplement_proposals/{position}'
                try:
                    if (not isinstance(row, dict) or set(row) != {'target', 'supplement_text', 'quotes'}
                            or not isinstance(row['supplement_text'], str) or len(row['supplement_text']) > 16000):
                        raise ReviewDiagnosticError('review.supplement_invalid', path, 'exact host-bound supplement fields required')
                    target = _address(row['target'], indexed, path + '/target')
                    if target in seen_supplements:
                        raise ReviewDiagnosticError('review.supplement_duplicate', path + '/target', 'duplicate supplement target')
                    spans = _quotes(row['quotes'], row['supplement_text'])
                    if not spans:
                        raise ReviewDiagnosticError('review.supplement_invalid', path + '/quotes', 'supplement evidence cannot be empty')
                    seen_supplements.add(target)
                    provenance[target] = dict(origin='user_supplement_proposal', review_status='proposed', source_spans=[],
                        supplement_spans=spans, supplement_sha256=text_sha256(row['supplement_text']))
                except ValueError as exc:
                    issues.append(_diagnostic(exc, path))
        required = [key for key in indexed if key.count('/') == 1]
        required += [key for key in ('threat_assumptions', 'modeling_abstractions') if plan.get(key)]
        for target in required:
            if any(target == edit or target.startswith(edit + '/') for edit in user_targets):
                provenance[target] = dict(origin='user_supplement', review_status='user_confirmed', source_spans=[])
        missing = [key for key in required if key not in provenance]
        if missing:
            issues.extend(_issue(key, 'extraction_invalid', '此项缺少逐项原文依据；分类级引用不能代替具体关系的依据。',
                code='review.source_missing', recovery='provide_source_evidence') for key in missing)
        for position, row in enumerate(proposal['issues']):
            try:
                _address(row['target'], indexed, f'issues/{position}/target')
                try:
                    _quotes(row['quotes'], source)
                except ValueError as exc:
                    raise ReviewDiagnosticError('review.source_quote_invalid', f'issues/{position}/quotes', str(exc), 'provide_source_evidence') from exc
            except ValueError as exc:
                issues.append(_diagnostic(exc))
                continue
            issue_id = canonical_sha256(row)
            if issue_id not in dismissed_issues and not (
                    row['kind'] == 'needs_clarification' and row['target'] in user_targets
                    and not needs_explicit_answer(row['target'], indexed)):
                # A model can raise a question, not adjudicate support or
                # source entailment. Deterministic host checks below still run.
                issues.append({**_issue(row['target'], 'needs_clarification', row['question'],
                    code='review.model_question', recovery='review_model_question'),
                    'authority': 'model_proposal', 'reported_kind': row['kind'],
                    'issue_id': issue_id, 'review_status': 'pending_human_review'})
                for path, value in pending_choice_values(row['target'], indexed):
                    issues.append({**_issue(path, 'needs_clarification',
                        '此语义选择已填值，但对应追问尚未解决；该值仅是提议，不能作为已确定需求。请修正或明确审核相关追问。',
                        code='review.unresolved_choice', recovery='review_model_question'),
                        'proposed_value': value, 'effective_value': None, 'source_issue_id': issue_id,
                        'basis': 'typed_question_overlap_not_natural_language_contradiction_proof'})
        roles = {r['role_id'] for r in plan['roles']}
        try:
            issues.extend(_check_known_references(plan, collect=True))
        except ValueError as exc:
            issues.append(_diagnostic(exc))
        for row in plan['authentications']:
            if row['kind'] == 'mac' and row['verification_trust_source'] not in (None, 'initial'):
                issues.append(_issue(f"authentications/{row['authentication_id']}/verification_trust_source", 'unsupported_semantics',
                    '当前 MAC 转换只支持明确预配的共享密钥，不能将证书或注册来源静默改成 initial。'))
        for row in plan['base_values']:
            if row['value_id'] in roles:
                raise ValueError('extraction_invalid: use a distinct identity value ID, not a role ID as data')
            if row['source'] != 'public' and row['source_role'] is not None and row['source_role'] not in roles:
                raise ValueError('extraction_invalid: value source_role is not declared')
        for target, value in indexed.items():
            if value is None:
                # null has ONE legitimate complete-plan meaning: public ownership.
                if target.endswith('/source_role') and indexed[target.rsplit('/', 1)[0]].get('source') == 'public':
                    continue
                field = target.split('/')[-1]
                expected = ('registered | certificate | initial' if field == 'verification_trust_source'
                    else 'declared role reference' if field in ('source_role', 'owner', 'sender', 'receiver', 'producer_role', 'verifier_role')
                    else 'public | fresh | initial' if field == 'source' else 'field value in RequirementSemanticPlan schema')
                issues.append(_issue(target, 'needs_clarification', f'请明确 {target}；不能自动补造。', expected))
            elif isinstance(value, list) and any(item is None for item in value):
                issues.append(_issue(target, 'needs_clarification', f'请补全 {target} 中未知的引用或条目。',
                    'declared value references' if target.split('/')[-1] in ('components', 'fields', 'agreement_fields', 'received_agreement_fields') else 'typed list elements'))
        for group, minimum in (('roles', 2), ('messages', 1), ('security_intents', 1), ('threat_assumptions', 1), ('modeling_abstractions', 1)):
            if len(plan[group]) < minimum:
                issues.append(_issue(group, 'needs_clarification', f'请明确 {group}，或明确适用的建模抽象。', 'nonempty requirement collection'))
        elaboration = None
        if not any(issue['authority'] == 'host_diagnostic' for issue in issues):
            try:
                elaboration = elaborate_requirement_semantic_plan(plan, source_text=source)
            except (ValueError, SemanticActionError) as exc:
                issues.append(_diagnostic(exc))
        return issues, provenance, elaboration
    except (ValueError, SemanticActionError) as exc:
        return [*issues, _diagnostic(exc)], provenance, None


def sections(plan, provenance, issues=()):
    output = {}
    indexed = {}
    if not isinstance(plan, dict):
        return output
    # Invalid categories remain rejected, while independent categories can be
    # inspected. No partial display is passed to the compiler.
    for group, value in plan.items():
        try:
            indexed.update(nodes({group: value}))
        except (ValueError, TypeError, AttributeError):
            if group in IDS and isinstance(value, list):
                for position, row in enumerate(value):
                    # Display locators are intentionally not valid semantic IDs.
                    indexed[f'{group}/@row-{position}'] = row
            continue
    for section, groups in GROUPS.items():
        rows = []
        for target, value in indexed.items():
            group = target.split('/')[0]
            if group not in groups or (target.count('/') != 1 and not (target in ('threat_assumptions', 'modeling_abstractions'))):
                continue
            display_only = '/@row-' in target
            direct = [i for i in issues if i['target'] == target or i['target'].startswith(target + '/')
                      or (display_only and i['target'].split('/')[0] == group)]
            related = [i for i in issues if i in direct or target in i.get('relation_context', {}).get('forward_impact', [])]
            # An affected consumer needs review; reachability alone does not
            # establish that its own declaration is structurally invalid.
            state = ('invalid' if any(i['kind'] == 'extraction_invalid' for i in direct) else
                     'unknown' if related or target not in provenance else 'proposed')
            rows.append({'id': target, 'value': deepcopy(value), **deepcopy(provenance.get(target, {})),
                         'status': 'invalid' if display_only else state, 'diagnostics': deepcopy(related),
                         'display_only': display_only})
        section_invalid = any(i['kind'] == 'extraction_invalid' and i['target'].split('/')[0] in groups for i in issues)
        section_state = ('invalid' if section_invalid or any(r['status'] == 'invalid' for r in rows) else
                         'unknown' if not rows or any(r['status'] == 'unknown' for r in rows) else 'proposed')
        output[section] = {'status': section_state, 'text': '\n'.join(
            f"{r['id']}: {json.dumps(r['value'], ensure_ascii=False, sort_keys=True)}" for r in rows),
            'rows': rows, 'question': '', 'source_spans': []}
    return output


def build_review(payload, proposal, *, user_targets=(), issue_decisions=(), supplement_proposals=()):
    source = payload['natural_language']
    decisions = _issue_decisions(proposal, issue_decisions)
    original = proposal
    proposal, address_audit, symbol_audit = _canonical_proposal(proposal)
    # A canonical address is the same question, not a new model verdict.
    hashes = {canonical_sha256(before): canonical_sha256(after) for before, after in
              zip(original['issues'], proposal['issues'])} if isinstance(original, dict) and isinstance(original.get('issues'), list) else {}
    decisions = [{**row, 'issue_id': hashes.get(row['issue_id'], row['issue_id'])} for row in decisions]
    issues, provenance, elaboration = analyze(proposal, source, payload['protocol_id'], user_targets=user_targets,
        dismissed_issues={r['issue_id'] for r in decisions}, supplement_proposals=supplement_proposals)
    issues.extend(_relation_decision_issues(proposal, provenance, decisions, supplement_proposals))
    # Only a naming-only question at a field just filled by the host can be
    # discharged. Semantic conflicts and unsupported claims stay pending.
    derived = {r['target']: r for r in symbol_audit}
    resolutions = []
    for issue in issues:
        if (issue.get('authority') == 'model_proposal' and issue.get('reported_kind') == 'needs_clarification'
                and issue['target'] in derived):
            resolutions.append(dict(issue_id=issue['issue_id'], target=issue['target'],
                basis='host_derived_symbol', symbol=derived[issue['target']]['after'],
                semantic_decision=False))
    resolved_ids = {r['issue_id'] for r in resolutions}
    issues = [i for i in issues if i.get('issue_id') not in resolved_ids]
    plan = deepcopy(proposal.get('semantic_plan', {})) if isinstance(proposal, dict) else {}
    from sylph_tr.requirements.requirement_relation_analysis import review_relation_analysis
    relation_analysis = review_relation_analysis(plan, provenance, issues, source_sha256=text_sha256(source),
        task_mode=payload['task_mode'], protocol_id=payload['protocol_id'])
    invalid = any(i['kind'] == 'extraction_invalid' for i in issues)
    body = dict(schema_version=VERSION, review_kind=KIND, review_version=REVIEW_VERSION,
        status='extraction_invalid' if invalid else 'needs_outline_confirmation',
        input={key: payload[key] for key in ('natural_language', 'protocol_id', 'task_mode')},
        source_sha256=text_sha256(source), semantic_plan=plan, proposal=deepcopy(proposal),
        semantic_plan_sha256=canonical_sha256(plan), provenance=provenance, issues=issues,
        sections=sections(plan, provenance, issues),
        relation_analysis=relation_analysis,
        accepted=False, semantic_fidelity_passed=False, ready_to_resolve=not invalid,
        diagnostic_policy_version=DIAGNOSTIC_POLICY_VERSION, issue_decisions=decisions,
        coverage='source_locations_and_structural_checks_not_entailment_or_certification',
        inherited_user_targets=sorted(set(user_targets)), address_normalizations=address_audit,
        derived_symbols=symbol_audit, host_issue_resolutions=resolutions,
        relation_review_targets=[f"security_intents/{r['goal_id']}/verified_ref" for r in plan.get('security_intents', [])
            if isinstance(r, dict) and r.get('goal_id') and 'verified_ref' in r and r['verified_ref'] is None],
        summary={'objects': sum(len(v) for k, v in plan.items() if k in IDS and isinstance(v, list)),
                 'direct_errors': sum(i['authority'] == 'host_diagnostic' and i['kind'] == 'extraction_invalid' for i in issues),
                 'unknowns': sum(i['authority'] == 'host_diagnostic' and i['kind'] == 'needs_clarification' for i in issues),
                 'model_questions': sum(i['authority'] == 'model_proposal' for i in issues)},
        supplement_proposals=deepcopy(list(supplement_proposals)
            if isinstance(supplement_proposals, (tuple, list)) else supplement_proposals))
    try:
        body['editable_fields'] = editable_fields(plan)
    except (ValueError, TypeError, KeyError):
        body['editable_fields'] = []
    body['review_items'] = review_items(issues, plan, body['source_sha256'])
    for item in body['review_items']:
        if item.get('control') == 'verification_relation':
            item['candidates'] = verification_candidates(plan, item['target'], provenance)
    # Keep raw values for audit/patch hashes, but never advertise a pending
    # proposal as an effective choice in an editing widget.
    for field in body['editable_fields']:
        if any(i.get('code') == 'review.unresolved_choice' and i['target'] == field['target'] for i in issues):
            field.update(proposed_value=deepcopy(field['value']), effective_value=None)
    body['draft_sha256'] = canonical_sha256(body)
    return body


def apply_edits(plan, patches):
    if not isinstance(patches, list) or len(patches) > 64:
        raise ValueError('review.patch: bounded local edits required')
    result = deepcopy(plan)
    original = nodes(plan)
    seen, edits = set(), []
    for patch in patches:
        if not isinstance(patch, dict) or set(patch) != {'target', 'before_sha256', 'value'}:
            raise ValueError('review.patch: exact edit fields required')
        target = patch['target']
        if target not in original or target in seen:
            raise ValueError('review.patch: missing or repeated stable target')
        parts = target.split('/')
        allowed = len(parts) == 3 and parts[2] != IDS.get(parts[0])
        # Whole-list editing only fills an empty collection, never deletes known relations.
        allowed |= len(parts) == 1 and isinstance(original[target], list) and not original[target]
        allowed |= target in ('threat_assumptions', 'modeling_abstractions')
        if not allowed or patch['before_sha256'] != canonical_sha256(original[target]):
            raise ValueError('review.patch: immutable identity, relation removal or stale edit')
        if target in ('threat_assumptions', 'modeling_abstractions') and original[target] and not patch['value']:
            raise ValueError('review.patch: cannot delete assumptions or abstractions')
        if len(json.dumps(patch['value'], ensure_ascii=False)) > 16000:
            raise ValueError('review.patch: edit too large')
        if len(parts) == 1:
            result[parts[0]] = deepcopy(patch['value'])
        else:
            row = next(row for row in result[parts[0]] if row[IDS[parts[0]]] == parts[1])
            row[parts[2]] = deepcopy(patch['value'])
        seen.add(target)
        edits.append({**deepcopy(patch), 'before_value': deepcopy(original[target]), 'origin': 'user_supplement', 'review_status': 'user_confirmed'})
    return result, edits


def inherit_name_resolutions(parent, child):
    """Recheck host-issued naming dispositions against the new operation.

    Only the authenticated parent supplies this metadata, never model output.
    A changed authentication relation invalidates its old disposition.
    """
    try:
        old, new = nodes(parent['semantic_plan']), nodes(child['semantic_plan'])
    except (ValueError, TypeError, KeyError):
        return
    known = {canonical_sha256(r) for r in child.get('proposal', {}).get('issues', [])}
    entries = {r['issue_id']: r for r in child.get('host_issue_resolutions', [])}
    for row in parent.get('host_issue_resolutions', []):
        target = row['target']
        operation = target.rsplit('/', 1)[0]
        if (row['issue_id'] in known and old.get(operation) == new.get(operation)
                and new.get(target) == row['symbol']):
            entries[row['issue_id']] = deepcopy(row)
    # Older host records may already have the deterministic symbol audit but
    # predate explicit question dispositions. Never trust model-supplied names
    # as if they carried this host audit.
    audited = {r['target']: r for r in parent.get('derived_symbols', []) if r.get('origin') == 'host_derived_symbol'
               and r.get('semantic_decision') is False and r.get('before') is None}
    for issue in child['issues']:
        target = issue['target']
        operation = target.rsplit('/', 1)[0]
        if (issue.get('authority') == 'model_proposal' and issue.get('reported_kind') == 'needs_clarification'
                and target in audited and old.get(operation) == new.get(operation)
                and new.get(target) == audited[target]['after']):
            entries[issue['issue_id']] = dict(issue_id=issue['issue_id'],target=target,basis='host_derived_symbol',
                symbol=audited[target]['after'],semantic_decision=False)
    child['host_issue_resolutions'] = list(entries.values())
    child['issues'] = [i for i in child['issues'] if i.get('issue_id') not in entries]
    child['relation_review_targets'] = sorted(set(parent.get('relation_review_targets', []))
        | set(child.get('relation_review_targets', [])))
    additions = _relation_decision_issues(child['proposal'], child['provenance'], child.get('issue_decisions', []),
        child.get('supplement_proposals', []), child['relation_review_targets'])
    def without_relation_view(issue):
        return {k: v for k, v in issue.items() if k not in ('diagnostic_id', 'relation_context')}
    for issue in additions:
        if issue not in [without_relation_view(i) for i in child['issues']]: child['issues'].append(issue)
    from sylph_tr.requirements.requirement_relation_analysis import review_relation_analysis
    child['relation_analysis'] = review_relation_analysis(child['semantic_plan'], child['provenance'], child['issues'],
        source_sha256=child['source_sha256'], task_mode=child['input']['task_mode'],
        protocol_id=child['input']['protocol_id'], parent_draft_sha256=parent['draft_sha256'])
    child['sections'] = sections(child['semantic_plan'], child['provenance'], child['issues'])
    child['summary']['model_questions'] = sum(i['authority'] == 'model_proposal' for i in child['issues'])
    child['review_items'] = review_items(child['issues'], child['semantic_plan'], child['source_sha256'])
    for item in child['review_items']:
        if item.get('control') == 'verification_relation':
            item['candidates'] = verification_candidates(child['semantic_plan'], item['target'], child['provenance'])
    _inherit_confirmation_view(parent, child, old, new)


def _relation_decision_issues(proposal, provenance, decisions, supplements, required_targets=()):
    """Recheck existing user relation choices; citations are not confirmation."""
    plan = proposal.get('semantic_plan', {})
    entries = {r['target']: r for r in decisions if r.get('decision') == 'confirm_choice'
               and r.get('target', '').endswith('/verified_ref')}
    targets = {r.get('target', '') for r in [*proposal.get('provenance', []), *supplements]
               if isinstance(r, dict) and str(r.get('target', '')).startswith('security_intents/')
               and str(r.get('target', '')).endswith('/verified_ref')}
    targets.update(required_targets)
    if not targets and not entries: return []
    try:
        indexed = nodes(plan)
    except (ValueError, TypeError, KeyError):
        return []  # existing structural diagnostics block admission; no usable object index
    output = []
    for target in sorted(targets | set(entries)):
        row = entries.get(target)
        if row is None:
            if target in indexed and indexed[target] is None: continue  # existing typed-hole diagnostic
            output.append(_issue(target, 'needs_clarification', '已填写关联只是提议；请明确目标主体、内容和会话，并确认验证依据。',
                code='review.relation_confirmation_required'))
            continue
        candidates = verification_candidates(plan, target, provenance, row.get('relation_context'))
        if not any(c['status'] == 'compatible' and c['verified_ref'] == row['value'] for c in candidates):
            output.append(_issue(target, 'needs_clarification', '此前确认的关联依赖已改变或缺少依据；请修正依赖并重新审核。',
                code='review.choice_dependency_changed'))
    return output


def _inherit_confirmation_view(parent, child, old, new):
    """Display previous human review separately from current admission.

    This conservative structural dependency closure is not trace refinement.
    It never grants edit permission or independent fidelity authority.
    """
    identities = set(IDS.values()) | {'evidence_ref', 'verified_ref', 'ciphertext_ref', 'decrypted_ref',
        'exponent_a_ref', 'exponent_b_ref', 'share_a_ref', 'share_b_ref', 'session_key_ref'}
    def outputs(row):
        return {v for k, v in row.items() if k in identities and isinstance(v, str)} if isinstance(row, dict) else set()
    def refs(value):
        if isinstance(value, str): return {value}
        if isinstance(value, list): return set().union(*(refs(v) for v in value), set())
        if isinstance(value, dict): return set().union(*(refs(v) for v in value.values()), set())
        return set()
    rows = {k: v for k, v in new.items() if k.count('/') == 1}
    changed = {k for k in set(old) | set(new) if k.count('/') == 1 and old.get(k) != new.get(k)}
    symbols = set().union(*(outputs(old.get(k)) | outputs(new.get(k)) for k in changed), set())
    while True:
        added = {k for k, v in rows.items() if k not in changed and refs(v) & symbols}
        if not added: break
        changed.update(added)
        symbols.update(set().union(*(outputs(rows[k]) for k in added), set()))
    if any(parent.get('semantic_plan', {}).get(g) != child['semantic_plan'].get(g)
           for g in ('threat_assumptions', 'modeling_abstractions')):
        changed.update(rows)  # global modelling changes require global re-review
    previous = parent.get('confirmation_records', {})
    if parent.get('resolution_sha256'):
        previous = {k: dict(value_sha256=canonical_sha256(v), resolution_sha256=parent['resolution_sha256'])
                    for k, v in old.items() if k.count('/') == 1}
    records = {k: deepcopy(v) for k, v in previous.items() if k in rows and k not in changed
               and canonical_sha256(rows[k]) == v.get('value_sha256')}
    child['confirmation_records'] = records
    child['confirmation_impact'] = {'needs_reconfirmation': sorted(changed & set(previous)),
        'unchanged': sorted(records), 'scope': 'conservative structural dependencies; current whole-draft confirmation still required'}
    for section in child['sections'].values():
        for row in section['rows']:
            if row['id'] in records: row['review_status'] = 'user_confirmed_unchanged'
            elif row['id'] in changed & set(previous): row['review_status'] = 'needs_reconfirmation'


def _issue_decisions(proposal, rows):
    if not isinstance(rows, (list, tuple)) or len(rows) > 64:
        raise ValueError('review.issue_decisions: bounded list required')
    if not rows:
        return []
    if not isinstance(proposal, dict) or not isinstance(proposal.get('issues'), list):
        raise ValueError('review.issue_decisions: model questions must be a list')
    known = {canonical_sha256(row) for row in proposal['issues']}
    seen = set()
    for row in rows:
        if isinstance(row, dict) and row.get('decision') == 'confirm_choice':
            fields = {'issue_id', 'decision', 'reason', 'target', 'value', 'parent_draft_sha256', 'origin'}
            relation = str(row.get('target', '')).startswith('security_intents/') and str(row.get('target', '')).endswith('/verified_ref')
            if relation: fields.add('relation_context')
            indexed = nodes(proposal['semantic_plan'])
            source_issue = next((i for i in proposal['issues'] if canonical_sha256(i) == row.get('issue_id')), None)
            if (set(row) != fields or row.get('origin') != 'user_choice'
                    or not isinstance(row.get('parent_draft_sha256'), str) or len(row['parent_draft_sha256']) != 64
                    or row.get('issue_id') in seen or row.get('target') not in indexed
                    or indexed[row['target']] != row.get('value') or not isinstance(row.get('reason'), str)
                    or not row['reason'].strip() or len(row['reason']) > 2000
                    or (relation and row['issue_id'] != 'relation:' + row['target'])
                    or (not relation and (not source_issue or source_issue['target'] != row['target']
                        or not row['target'].endswith('/kind') or row['value'] not in AUTH_STRENGTHS))):
                raise ValueError('review.issue_decisions: invalid or stale explicit user choice')
            seen.add(row['issue_id'])
            continue
        if (not isinstance(row, dict) or set(row) != {'issue_id', 'decision', 'reason'}
            or not isinstance(row['issue_id'], str)
            or row['issue_id'] not in known or row['issue_id'] in seen
            or row['decision'] != 'dismiss_as_model_error'
            or not isinstance(row['reason'], str) or not row['reason'].strip() or len(row['reason']) > 2000):
            raise ValueError('review.issue_decisions: exact known model issue and explicit reason required')
        seen.add(row['issue_id'])
    return deepcopy(list(rows))


def confirmed_generation_input(input_data, plan, elaboration):
    """Bind an interpretation for generation, never certify source entailment.

    For existing protocols the complete elaborated environment is immutable.
    Actions are still generated by the canonical action compiler, not frozen
    from a reference model or synthesized by protocol-design search. The whole
    source span locates the user's interpretation, not evidence of entailment.
    """
    generation = {**input_data, 'document_contract': None,
        'requirement_environment': deepcopy(elaboration['requirement_environment']),
        'signature_goal': None, 'signature_goal_mode': False,
        'executable_operator_mode': True}
    if input_data['task_mode'] == 'model_existing':
        from sylph_tr.requirements.protocol_document_contract import DOCUMENT_CONTRACT_VERSION, validate_document_contract
        from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
        environment = generation['requirement_environment']
        transcripts = environment['semantic_relations']['transcripts']
        used = {row['id'] for group in ('values', 'roles', 'keys', 'states', 'messages', 'events', 'security_goals')
                for row in environment[group]}
        allocated = set()
        # A received transcript and a locally reconstructed transcript must not
        # share a symbol. Derive only fresh local names with the *same* declared
        # components; do not add messages, state, checks, trust or knowledge.
        for auth in sorted(plan['authentications'], key=lambda row: row['authentication_id']):
            ref, role = auth['message_ref'], auth['verifier_role']
            if ref not in transcripts or (ref, role) in allocated or not any(
                    row['receiver'] == role and ref in row['fields'] for row in plan['messages']):
                continue
            allocated.add((ref, role))
            stem = (ref + 'LocalAt' + role)[:100]
            name, suffix = stem, 2
            while name in used:
                name, suffix = stem + str(suffix), suffix + 1
            used.add(name)
            environment['values'].append({'id': name, 'type': {'kind': 'Transcript'},
                'creator': None, 'public': False})
            transcripts[name] = deepcopy(transcripts[ref])
        environment = deepcopy(dict(validate_requirement_environment(environment).normalized))
        generation['requirement_environment'] = environment
        source = input_data['natural_language']
        contract = {
            'schema_version': DOCUMENT_CONTRACT_VERSION, 'protocol_id': input_data['protocol_id'],
            'task_mode': 'model_existing',
            'source': {'id': 'confirmed-review:' + input_data['protocol_id'],
                       'revision': canonical_sha256(plan), 'sha256': text_sha256(source)},
            'obligations': [{'id': 'ConfirmedRequirementEnvironment', 'category': 'message_flow',
                'source_spans': [{'start': 0, 'end': len(source), 'quote': source}],
                'target': {'artifact': 'requirement_environment', 'pointer': ''},
                'expected': deepcopy(environment)}],
            'holes': [], 'ambiguities': [], 'unsupported_requirements': [],
            'assumptions': [{'id': 'InterpretationRequiresIndependentReview', 'origin': 'modeling',
                'source_spans': [], 'description': (
                    'User-confirmed structural interpretation only. The source span locates the input; '
                    'it does not prove entailment. Textual threat assumptions and abstractions remain '
                    'audit-only unless represented by the compiler. Fresh local reconstruction names '
                    'share the declared transcript components and grant no initial knowledge. '
                    'Independent fidelity review is required.')}],
        }
        generation.update(document_contract=validate_document_contract(contract, source_text=source),
            executable_operator_mode=False, operator_cegis_enabled=False,
            synthesis_constraints={}, fixed_semantic_action_plan=None)
    return generation


def resolve_review(draft, response):
    required = {'draft_sha256', 'confirmed', 'patches'}
    if not required <= set(response) or set(response) - required - {'issue_decisions'} or response['confirmed'] is not True:
        raise ValueError('review.confirmation: exact fields and explicit confirmation required')
    if any(not isinstance(row, dict) or row.get('decision') != 'dismiss_as_model_error'
           for row in response.get('issue_decisions', [])):
        raise ValueError('review.choice: new explicit choices require the bound local patch transaction')
    if any(isinstance(p, dict) and str(p.get('target', '')).startswith('security_intents/')
           and str(p.get('target', '')).endswith('/verified_ref') for p in response['patches']):
        raise ValueError('review.choice: confirm verification relation before whole-draft confirmation')
    if draft.get('diagnostic_policy_version') != DIAGNOSTIC_POLICY_VERSION:
        raise ValueError('needs_revalidation: historical diagnostic authority must be reviewed again')
    body = {key: value for key, value in draft.items() if key not in ('clarification_id', 'draft_sha256', 'extraction')}
    if response['draft_sha256'] != draft['draft_sha256'] or canonical_sha256(body) != draft['draft_sha256']:
        raise ValueError('review.binding: stale or changed draft')
    if not draft['ready_to_resolve']:
        raise ValueError('extraction_invalid: correct the proposal before confirmation')
    plan, edits = apply_edits(draft['semantic_plan'], response['patches'])
    proposal = deepcopy(draft['proposal'])
    proposal['semantic_plan'] = plan
    # Correction history may describe a whole appended collection or a value
    # superseded by a later patch. Only active, bound supplemental evidence is
    # an answer to a current question; history itself confers no authority.
    user_targets = sorted(set(draft.get('inherited_user_targets', [])) | {edit['target'] for edit in edits}
        | {row['target'] for row in draft.get('supplement_proposals', [])})
    # A targeted user answer resolves a missing-field question, never a conflict
    # or unsupported behavior. Host hole/type checks still run independently.
    decisions = _issue_decisions(proposal, [*draft.get('issue_decisions', []), *response.get('issue_decisions', [])])
    analysis_proposal = deepcopy(proposal)
    analysis_proposal['issues'] = [issue for issue in proposal['issues'] if not (
        issue['kind'] == 'needs_clarification' and issue['target'] in user_targets
        and not needs_explicit_answer(issue['target'], nodes(plan)))]
    issues, provenance, elaboration = analyze(analysis_proposal, draft['input']['natural_language'], draft['input']['protocol_id'],
        user_targets=user_targets, dismissed_issues={r['issue_id'] for r in decisions} | {
            r['issue_id'] for r in draft.get('host_issue_resolutions', [])
            if nodes(plan).get(r['target']) == r['symbol']},
        supplement_proposals=draft.get('supplement_proposals', ()))
    issues.extend(_relation_decision_issues(proposal, provenance, decisions, draft.get('supplement_proposals', ()),
        draft.get('relation_review_targets', ())))
    if issues: elaboration = None
    for target, row in provenance.items():
        row['review_status'] = 'user_confirmed'
        if target not in draft['provenance']:
            row.update(origin='user_supplement', source_spans=[])
    for edit in edits:
        provenance[edit['target']] = dict(origin='user_supplement', review_status='user_confirmed', source_spans=[])
    status = next((kind for kind in ('extraction_invalid', 'requirement_conflict', 'unsupported_semantics', 'needs_clarification')
                   if any(i['kind'] == kind for i in issues)), 'resolved_requires_fidelity_review')
    generation = None
    if status == 'resolved_requires_fidelity_review':
        generation = confirmed_generation_input(draft['input'], plan, elaboration)
    from sylph_tr.requirements.requirement_relation_analysis import review_relation_analysis
    relation_analysis = review_relation_analysis(plan, provenance, issues, source_sha256=draft['source_sha256'],
        task_mode=draft['input']['task_mode'], protocol_id=draft['input']['protocol_id'],
        parent_draft_sha256=draft['draft_sha256'],
        stage='requirement_confirmed' if generation else 'requirement_partial')
    result = dict(schema_version=VERSION, review_kind=KIND, review_version=REVIEW_VERSION,
        status=status, accepted=False, semantic_fidelity_passed=False, review_required=True,
        diagnostic_policy_version=DIAGNOSTIC_POLICY_VERSION, issue_decisions=decisions,
        host_issue_resolutions=deepcopy(draft.get('host_issue_resolutions', [])),
        original_source=draft['input']['natural_language'], input=deepcopy(draft['input']),
        draft_sha256=draft['draft_sha256'], answers_sha256=canonical_sha256(response),
        semantic_plan=plan, semantic_plan_sha256=canonical_sha256(plan), provenance=provenance,
        sections=sections(plan, provenance, issues), edits=edits, issues=issues, proposal=proposal,
        relation_analysis=relation_analysis,
        inherited_user_targets=user_targets,
        relation_review_targets=deepcopy(draft.get('relation_review_targets', [])),
        supplement_proposals=deepcopy(draft.get('supplement_proposals', [])),
        proposed_edits_confirmed=deepcopy(draft.get('correction_audit', [])),
        editable_fields=editable_fields(plan),
        elaboration=elaboration, generation_input=generation,
        relation_mapping=relation_mapping(plan, elaboration) if elaboration else None,
        authority='user_confirmed_structure_not_independent_fidelity_or_registered_task')
    result['resolution_sha256'] = canonical_sha256(result)
    return result
