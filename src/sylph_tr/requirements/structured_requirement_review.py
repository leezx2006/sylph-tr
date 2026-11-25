"""Partial views of RequirementSemanticPlan, never a second protocol language.

Typed holes are review-only. Only complete, checked plans reach the existing
elaborator. Provenance proves location, not natural-language entailment.
"""
from copy import deepcopy
import json
import re

from sylph_tr.domain.json_schema import validate_json_schema

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_clarification import VERSION
from sylph_tr.requirements.requirement_semantic_plan import (
    requirement_semantic_plan_contract, elaborate_requirement_semantic_plan, BASE_TYPE_NAMES,
)
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.review_choice_policy import (
    normalize_unknown_policies, pending_choice_values, needs_explicit_answer, review_items,
    verification_candidates, AUTH_STRENGTHS, verification_dependency_sha256,
)

REVIEW_VERSION = 'sylph-tr.structured-requirement-review/1.0'
DIAGNOSTIC_POLICY_VERSION = 'sylph-tr.review-diagnostics/19.0'
from sylph_tr.requirements.review_diagnostics import category, diagnostic_summary, diagnostic_groups, schema_details
HOST_QUESTION_LIMIT = 1024  # Wire proposals remain limited to 64 per response.
HOST_DECISION_LIMIT = 2048  # Retained question + typed choice decisions; not a wire allowance.
from sylph_tr.requirements.review_semantic_audit import attach_semantic_audit, semantic_audit_is_current
KIND = 'protocol_requirement_outline'
from sylph_tr.requirements.review_dependencies import IDS, VALUE_OUTPUT_FIELDS, output_fields_for, known_association_outputs
GROUPS = {'participants': ['roles'], 'cryptography': ['transcripts', 'authentications', 'dh_exchanges', 'hash_bindings', 'pairs', 'pair_projections', 'encryptions', 'public_key_values'],
          'initial_trust': ['base_values', 'shared_keys','shared_associations'], 'interaction': ['messages', 'behavior_constraints','atomic_groups'],
          'state_and_threat': ['states', 'threat_assumptions', 'threat_model', 'modeling_abstractions'], 'goals': ['security_intents']}

VALUE_REFERENCE_FIELDS = {'components', 'fields', 'agreement_fields', 'received_agreement_fields',
    'input_ref', 'message_ref', 'verified_ref', 'secret_ref', 'pair_ref', 'left_ref', 'right_ref', 'session_ref', 'verified_refs', 'data_refs', 'receive_fields'}
ROLE_REFERENCE_FIELDS = {'sender', 'receiver', 'owner', 'access_roles', 'producer_role',
    'verifier_role', 'claimant_role', 'recipient_role', 'role_a', 'role_b', 'source_role', 'role', 'owners', 'observer_role','holders'}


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
    # Host-resolved anchors are optional for historical quoted proposals.
    contract['properties']['provenance']['items']['properties'].update({
        'source_citation_ids': {'type': 'array', 'maxItems': 12, 'items': {'type': 'string'}},
        'source_catalog_sha256': {'type': 'string'},
    })
    from sylph_tr.requirements.review_question_scope import scope_schema
    contract['properties']['issues']['items']['properties'].update(scope_schema(address))
    return contract


def review_model_contract(protocol_id, *, source_text=None):
    """Wire projection only: attach citations to rows instead of free paths.

    Storage, review, elaboration and acceptance continue to use review_contract.
    Inline evidence cannot establish entailment or bypass source checks.
    """
    contract = review_contract(protocol_id)
    properties = contract['properties']
    from sylph_tr.requirements.review_question_scope import FIELDS
    properties['issues']['items']['required'].extend(FIELDS)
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
    if source_text is not None:
        from sylph_tr.requirements.layer1_extraction import source_catalog
        catalog = source_catalog(source_text, granularity='sentence')
        citations = {'type': 'array', 'minItems': 1, 'maxItems': 12, 'uniqueItems': True,
            'items': {'type': 'string', 'enum': [r['id'] for r in catalog['segments']]}}
        def anchor(item):
            if 'anyOf' in item:
                for branch in item['anyOf']: anchor(branch)
            elif 'source_quotes' in item.get('properties', {}):
                item['properties'].pop('source_quotes')
                item['properties']['source_citation_ids'] = deepcopy(citations)
                item['required'] = ['source_citation_ids' if k == 'source_quotes' else k for k in item['required']]
        for group in IDS:
            if group in properties['semantic_plan']['properties']:
                anchor(properties['semantic_plan']['properties'][group]['items'])
        properties['assumption_citation_ids'] = properties.pop('assumption_quotes')
        properties['assumption_citation_ids']['properties'] = {
            key: {**deepcopy(citations), 'minItems': 0} for key in ('threat_assumptions', 'modeling_abstractions')}
        contract['required'] = ['assumption_citation_ids' if k == 'assumption_quotes' else k for k in contract['required']]
    return contract


def decode_review_model_response(response, protocol_id, *, source_text=None):
    """Deterministically recover existing review AST. No citation guessing."""
    if isinstance(response, dict) and 'assumption_citation_ids' in response:
        if source_text is None:
            raise ValueError('source_anchor.original_source_required')
        if (set(response) != {'review_version', 'semantic_plan', 'issues', 'assumption_citation_ids'}
                or not isinstance(response.get('semantic_plan'), dict)
                or not isinstance(response['assumption_citation_ids'], dict)
                or set(response['assumption_citation_ids']) != {'threat_assumptions', 'modeling_abstractions'}
                or any(not isinstance(response['semantic_plan'].get(group, []), list) for group in IDS)):
            raise ValueError('source_anchor.invalid_response_shape')
        from sylph_tr.requirements.source_interpretation import resolve_citations
        from sylph_tr.requirements.layer1_extraction import source_catalog
        catalog = source_catalog(source_text, granularity='sentence')
        decoded = deepcopy(response)
        anchors = {}
        for group, identity in IDS.items():
            for row in decoded.get('semantic_plan', {}).get(group, []):
                if not isinstance(row, dict): continue
                if 'source_quotes' in row:
                    raise ValueError('source_anchor.mixed_row_formats')
                ids = row.pop('source_citation_ids', [])
                spans = resolve_citations(ids, source_text)
                row['source_quotes'] = [s['quote'] for s in spans]
                if isinstance(row.get(identity), str): anchors[f'{group}/{row[identity]}'] = ids
        decoded['assumption_quotes'] = {}
        for group, ids in decoded.pop('assumption_citation_ids').items():
            decoded['assumption_quotes'][group] = [s['quote'] for s in resolve_citations(ids, source_text)]
            anchors[group] = ids
        proposal = decode_review_model_response(decoded, protocol_id)
        for row in proposal['provenance']:
            row.update(source_citation_ids=deepcopy(anchors[row['target']]),
                       source_catalog_sha256=catalog['catalog_sha256'])
        return proposal
    errors = validate_json_schema(response, review_model_contract(protocol_id))['violations']
    if errors and not (isinstance(response, dict) and set(response) == {'review_version', 'semantic_plan', 'issues', 'assumption_quotes'}
            and response['review_version'] == REVIEW_VERSION and isinstance(response['semantic_plan'], dict)
            and response['semantic_plan'].get('protocol_id') == protocol_id
            and isinstance(response['issues'], list) and len(response['issues']) <= 64 and isinstance(response['assumption_quotes'], dict)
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
    return dict(target=target, kind=kind, question=question, expected_type=expected,
                blocking=blocking, dependent_stage='requirement_elaboration', authority='host_diagnostic',
                code=code or 'review.' + kind, path=target, failure_category=category(kind),
                recovery=recovery or ('clarify_requirement' if kind == 'needs_clarification' else 'correct_structure'))


def _diagnostic(exc, path='semantic_plan'):
    code = getattr(exc, 'code', 'review.structure_invalid')
    kind = {'requirement_plan.threat_unknown': 'needs_clarification',
            'requirement_plan.threat_unsupported': 'unsupported_semantics',
            'requirement_plan.threat_conflict': 'requirement_conflict',
            'requirement_plan.semantics_unsupported': 'unsupported_semantics',
            'requirement_plan.source_semantics_unknown': 'needs_clarification',
            'requirement_plan.goal_context_unknown': 'needs_clarification',
            'requirement_plan.message_coverage_unknown': 'needs_clarification',
            'requirement_plan.receive_pattern_unknown': 'needs_clarification',
            'requirement_plan.state_initialization_unknown': 'needs_clarification',
            'requirement_plan.value_initialization_unknown': 'needs_clarification',
            'requirement_plan.atomic_scope_unknown': 'needs_clarification',
            'requirement.semantics_unsupported': 'unsupported_semantics',
            'requirement.initializer_source_unsupported': 'unsupported_semantics',
            'requirement_plan.goal_context_conflict': 'requirement_conflict',
            'requirement_plan.key_pair_conflict': 'requirement_conflict',
            'requirement_plan.key_initialization_conflict': 'requirement_conflict',
            'requirement_plan.behavior_conflict': 'requirement_conflict'}.get(code, 'extraction_invalid')
    result = _issue(getattr(exc, 'path', path), kind, str(exc), code=code,
                  recovery=getattr(exc, 'recovery', None) or (
                      'clarify_requirement' if kind == 'needs_clarification' else
                      'review_support_boundary' if kind == 'unsupported_semantics' else 'correct_structure'))
    if getattr(exc, 'common_cause', None): result['common_cause'] = exc.common_cause
    return result


def _locate_diagnostics(issues, plan):
    """Translate elaborator coordinates to unique review addresses, not facts.

    Keep the original path for audit. Ambiguous/malformed IDs never acquire an
    invented stable address. No quote or missing semantic operand is supplied.
    """
    for issue in issues:
        original = issue.get('target', '')
        issue['raw_coordinate'] = original
        coordinate = original
        coordinate = re.sub(r'\[(\d+)\]', r'/\1', coordinate)
        if coordinate.startswith('$.semantic_plan.'):
            coordinate = coordinate[len('$.semantic_plan.'):].replace('.', '/')
        elif coordinate.startswith('semantic_plan/'):
            coordinate = coordinate[len('semantic_plan/'):]
        coordinate = coordinate.replace('.', '/')
        parts = coordinate.split('/')
        if parts[0] == 'values':
            parts[0] = 'base_values'
        if len(parts) > 1 and parts[0] in IDS:
            rows = plan.get(parts[0], [])
            if isinstance(rows, list):
                if parts[1].isdigit() and int(parts[1]) < len(rows):
                    row = rows[int(parts[1])]
                    identity = row.get(IDS[parts[0]]) if isinstance(row, dict) else None
                    if isinstance(identity, str) and sum(isinstance(r, dict) and r.get(IDS[parts[0]]) == identity for r in rows) == 1:
                        parts[1] = identity
                        issue['location_status'] = 'unique_stable_id'
                    else:
                        issue['location_status'] = 'ambiguous_or_missing_identity'
                target = '/'.join(parts)
                if target != original:
                    issue.update(source_path=issue.get('path', original), target=target, path=target)


def _diagnostic_quotes(issues, proposal, source):
    """Retain exact locations even when the schema blocks provenance admission.

    These display-only excerpts never enter the usable provenance registry or
    discharge diagnostics. Duplicate addresses, invalid spans and malformed rows
    cannot supply a location. A matching word still proves no relation.
    """
    rows = proposal.get('provenance', []) if isinstance(proposal, dict) else []
    if not isinstance(rows, list):
        return
    locations, duplicates, seen = {}, set(), set()
    for row in rows[:256]:
        if not isinstance(row, dict) or not isinstance(row.get('target'), str):
            continue
        target = row['target']
        if target in seen:
            duplicates.add(target)
        seen.add(target)
        try:
            quotes = row.get('quotes')
            if not isinstance(quotes, list) or len(quotes) > 12 or not all(isinstance(q, str) for q in quotes):
                continue
            locations[target] = _quotes(quotes, source)
        except ValueError:
            continue
    for issue in issues:
        context = issue.get('relation_context', {})
        if context.get('source_spans'):
            continue
        target = issue.get('target', '')
        candidates = [key for key in locations if key not in duplicates
                      and (target == key or target.startswith(key + '/'))]
        if candidates:
            key = max(candidates, key=len)
            context.update(source_spans=deepcopy(locations[key]),
                source_location_basis='untrusted_exact_location_only_not_admitted_provenance')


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


def _check_known_references(plan, *, schema, collect=False):
    from sylph_tr.requirements.review_schema_projection import diagnostic_field_schemas
    errors = []
    roles = {row['role_id'] for row in plan['roles']}
    values = {row['value_id'] for row in plan['base_values']}
    outputs = VALUE_OUTPUT_FIELDS
    for group, fields in outputs.items():
        for row in plan.get(group, []):
            values.update(row.get(field) for field in output_fields_for(group,row) if row.get(field) is not None)
    association_outputs,associations_complete=known_association_outputs(plan)
    values.update(ref for ref,_path,_kind in association_outputs)
    roles_complete = all(isinstance(row.get('role_id'), str) for row in plan['roles'])
    values_complete = associations_complete and all(isinstance(row.get('value_id'), str) for row in plan['base_values']) and all(
        row.get(field) is not None for group in outputs for row in plan.get(group, []) for field in output_fields_for(group,row))
    value_fields = VALUE_REFERENCE_FIELDS
    role_fields = ROLE_REFERENCE_FIELDS
    for group in IDS:
        for row in plan.get(group, []):
            authorized = diagnostic_field_schemas(schema['properties'][group]['items'], row)
            for field, value in row.items():
                if field not in authorized:
                    continue
                known = roles if field in role_fields else values if field in value_fields else None
                if known is not None:
                    for ref in value if isinstance(value, list) else [value]:
                        if ref is not None and ref not in known:
                            if not (roles_complete if field in role_fields else values_complete):
                                # An unknown declaration might name this
                                # reference, even if a message shares its name.
                                continue
                            if field == 'message_ref' and any(m.get('message_id') == ref for m in plan.get('messages', [])):
                                error = ReviewDiagnosticError('review.reference_kind', f'{group}/{row[IDS[group]]}/{field}',
                                    f'{ref} 是消息步骤，不是被签名或认证的数据对象；请选择原文指定的数据值或 transcript。')
                            else:
                                error = ReviewDiagnosticError('review.reference_unknown', f'{group}/{row[IDS[group]]}/{field}',
                                    f'references undeclared {ref}')
                            if not collect: raise error
                            diagnostic = _diagnostic(error)
                            diagnostic['common_cause'] = dict(namespace='roles' if field in role_fields else 'values', reference=ref)
                            errors.append(diagnostic)
    return errors


def editable_fields(plan, *, recovery=False):
    if recovery:
        from sylph_tr.requirements.review_recovery import recovery_index
        indexed, plan, _ = recovery_index(plan)
    else:
        indexed = nodes(plan)
    roles = [r['role_id'] for r in plan.get('roles', [])]
    result = []
    for target, value in indexed.items():
        parts = target.split('/')
        allowed = len(parts) == 3 and parts[2] != IDS.get(parts[0])
        allowed |= len(parts) == 1 and isinstance(value, list) and not value
        allowed |= target in ('threat_assumptions', 'threat_model', 'modeling_abstractions')
        if not allowed: continue
        choices = None
        if parts[-1] in ('source_role', 'owner', 'sender', 'receiver', 'producer_role', 'verifier_role', 'recipient_role', 'claimant_role', 'role', 'observer_role'):
            choices = roles
        elif parts[-1] == 'message_ref':
            choices = sorted({r['value_id'] for r in plan.get('base_values', []) if isinstance(r.get('value_id'),str)}
                | {r[field] for group in VALUE_OUTPUT_FIELDS for r in plan.get(group, [])
                    for field in output_fields_for(group,r) if isinstance(r.get(field),str)}
                | {ref for ref,_path,_kind in known_association_outputs(plan)[0]})
        elif parts[0] == 'security_intents' and parts[-1] == 'verified_ref':
            choices = sorted({r['verified_ref'] for r in plan.get('authentications', []) if isinstance(r.get('verified_ref'), str)})
        elif parts[-1] in ('shared_key_id', 'verification_key_id'):
            choices = sorted({r['key_id'] for r in plan.get('shared_keys', []) if isinstance(r.get('key_id'),str)}
                | {r['key_id'] for r in plan.get('shared_associations',[]) if isinstance(r.get('key_id'),str)})
        elif parts[0] == 'public_key_values' and parts[-1] == 'key_pair_id':
            choices = sorted({r['key_pair_id'] for r in plan.get('authentications', [])
                              if r.get('kind') == 'signature' and isinstance(r.get('key_pair_id'), str)})
        elif parts[-1] == 'session_ref':
            choices = [r['value_id'] for r in plan.get('base_values', []) if r.get('kind') in ('session_id', 'nonce', 'challenge')]
        elif parts[-1] == 'acceptance_id':
            choices = [r['constraint_id'] for r in plan.get('behavior_constraints', []) if r.get('kind') == 'accept']
        elif parts[-1] == 'state_id': choices = [r['state_id'] for r in plan.get('states', [])]
        elif parts[-1] == 'source': choices = ['public', 'fresh', 'initial', 'received']
        elif parts[-1] in ('verification_trust_source', 'encryption_trust_source'):
            from sylph_tr.domain.semantic_types import TRUST_SOURCES
            choices = sorted(TRUST_SOURCES)
        elif parts[-1] == 'lifecycle': choices = ['linear', 'persistent']
        elif parts[-1] in ('key_initialization', 'initialization'): choices = ['repeatable', 'at_most_once']
        elif parts[-1] == 'instance_scope': choices = ['global', 'transition', 'session']
        elif parts[-1] == 'scope': choices = ['global', 'session']
        elif parts[-1] == 'initialization_scope': choices = ['global', 'session', 'association']
        elif parts[-1] == 'occurrence': choices = ['required', 'optional', 'conditional']
        elif parts[-1] == 'direction': choices = ['send_message', 'receive_message']
        elif parts[-1] == 'guard_id': choices = [r['constraint_id'] for r in plan.get('behavior_constraints', []) if r.get('kind') == 'compare']
        elif parts[-1] in ('message_id', 'input_message_id'): choices = [r['message_id'] for r in plan.get('messages', [])]
        elif type(value) is bool: choices = [True, False]
        section = next((s for s, groups in GROUPS.items() if parts[0] in groups), 'state_and_threat')
        result.append(dict(target=target, value=deepcopy(value), before_sha256=canonical_sha256(value), section=section,
                           allowed_values=choices, format='json' if isinstance(value, (list, dict)) else 'scalar'))
    if 'threat_model' not in plan:
        result.append(dict(target='threat_model', value=None, before_sha256=canonical_sha256(None),
            section='state_and_threat', allowed_values=None, format='json'))
    return result


def _threat_holes(plan):
    """Nested threat choices are edited as one closed, source-bound contract."""
    threat = plan.get('threat_model')
    if not isinstance(threat, dict):
        return []
    holes = ['threat_model/network'] if threat.get('network') is None else []
    for index, row in enumerate(threat.get('compromises', [])):
        for field, value in row.items():
            if value is None and not (field == 'goal_id' and row.get('timing') == 'any_time'):
                holes.append(f'threat_model/compromises/{index}/{field}')
    return holes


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
            and sorted(holders) == (sorted(row.get('initialization',{}).get('holders',[row['source_role']])) if row['source'] == 'initial' else [])
            and value.get('initialization') == row.get('initialization'), 'values+roles.initial_values+provisioning')
    check('messages', 'messages', env['messages'] == [{'id': row['message_id'], **{k: row[k] for k in ('sender', 'receiver', 'fields')},
        **({'receive_fields': next((r['receive_fields'] for r in plan['behavior_constraints'] if r['kind'] == 'message_occurrence'
             and r['message_id'] == row['message_id'] and r['direction'] == 'receive_message'), [])} if 'source_semantics' in env else {})}
        for row in plan['messages']], 'messages (ordered declared list, not a global trace order theorem)')
    for row in plan['transcripts']:
        check('transcripts', row['transcript_id'], env['semantic_relations']['transcripts'][row['transcript_id']] == row['components'], 'semantic_relations.transcripts')
    for row in plan.get('public_key_values', []):
        owner = next(r['producer_role'] for r in plan['authentications']
                     if r['kind'] == 'signature' and r.get('key_pair_id') == row['key_pair_id'])
        value = values[row['output_ref']]
        check('public_key_values', row['output_ref'], value['type'] == dict(
            kind='VerificationKey', owner=owner, key_ref=row['key_pair_id']+'SigningPrivateKey')
            and value.get('source') == 'derived' and value.get('creator') is None
            and value['public'] is False
            and all(row['output_ref'] not in role['initial_values'] for role in roles.values()),
            'values (explicit derivation and transport still required)')
    for row in plan['authentications']:
        mapped = env['semantic_relations']['authentications'][row['verified_ref']]
        check('authentications', row['authentication_id'], all(mapped[k] == row[k] for k in ('kind', 'producer_role', 'verifier_role', 'message_ref', 'evidence_ref')), 'semantic_relations.authentications')
        if row['kind'] == 'signature':
            key_id = row.get('key_pair_id', row['authentication_id']) + 'VerificationKey'
            key = next((r for r in env['keys'] if r['id'] == key_id), {})
            check('trust', row['authentication_id'], key.get('owner') == row['producer_role'] and key.get('trust_source') == row['verification_trust_source'], key_id)
    for row in plan['states']:
        expected = {'id': row['state_id'], **{k: row[k] for k in ('owner', 'access_roles', 'initial', 'fields')}, 'persistent': row['lifecycle'] == 'persistent',
                    **{key: row[key] for key in ('initialization', 'initialization_scope', 'session_ref') if key in row}}
        check('states', row['state_id'], expected in env['states'], 'states')
    for row in plan['security_intents']:
        goal = next((g for g in env['security_goals'] if g['id'] == row['goal_id']), {})
        check('security_intents', row['goal_id'], goal.get('kind') == row['kind'], 'security_goals')
        if row['kind'] in ('injective_agreement', 'noninjective_agreement'):
            commit = next(e for e in env['events'] if e['id'] == goal['commit_event'])
            running = next(e for e in env['events'] if e['id'] == goal['running_event'])
            expected_guards = (next(r['verified_refs'] for r in plan['behavior_constraints'] if r['constraint_id'] == row['acceptance_id'])
                               if 'source_semantics' in env else [row['verified_ref']])
            check('verification_guards', row['goal_id'], commit['guard_verified'] == expected_guards
                and running['arguments'] == row['agreement_fields']
                and commit['arguments'] == row.get('received_agreement_fields', row['agreement_fields']), 'events (local evidence precondition, not a strict earlier-time claim)')
    threat = env.get('threat_model', {})
    declared = plan.get('threat_model', {'network': 'active_dolev_yao', 'compromises': []})
    expected_capabilities = []
    for capability in declared['compromises']:
        if 'key_id' in capability:
            key_id = capability['key_id']
        else:
            auth = next(r for r in plan['authentications'] if r['authentication_id'] == capability['authentication_id'])
            key_id = (auth.get('key_pair_id', auth['authentication_id']) + 'SigningPrivateKey'
                      if auth['kind'] == 'signature' else auth.get('shared_key_id', auth['authentication_id'] + 'SharedKey'))
        expected_capabilities.append(dict(key_id=key_id, timing=capability['timing'], **(
            {'after_event': capability['goal_id'] + 'Commit'} if capability['timing'] == 'after_commit' else {})))
    observed_capabilities = [{k: v for k, v in row.items() if k != 'id'} for row in threat.get('compromises', [])]
    check('threat_model', 'threat_model', threat.get('network') == declared['network']
        and observed_capabilities == expected_capabilities, 'threat_model (explicit executable attacker capabilities)')
    if 'source_semantics' in env:
        from sylph_tr.requirements.source_semantics import validate_source_semantics
        validate_source_semantics(env['source_semantics'], env)
        check('source_semantics', 'behavior_constraints', env['source_semantics']['behavior_constraints'] == plan['behavior_constraints'], 'source_semantics')
        if 'atomic_groups' in plan:
            check('source_semantics','atomic_groups',env['source_semantics'].get('atomic_groups')==plan['atomic_groups'],'atomic_groups')
    body = dict(semantic_plan_sha256=canonical_sha256(plan), requirement_environment_sha256=canonical_sha256(env),
        checks=checks, source_entailment_proved=False, coverage='selected structural relations only; no complete refinement',
        audit_only=['threat_assumptions', 'modeling_abstractions'],
        assumptions_note='free-text assumptions are retained; supported attacker capabilities are compiled only through the closed threat_model contract')
    return {**body, 'mapping_sha256': canonical_sha256(body)}


def analyze(proposal, source, protocol_id, *, user_targets=(), dismissed_issues=(), supplement_proposals=()):
    contract = review_contract(protocol_id)
    # Host ledger capacity is distinct from the single model response contract.
    contract['properties']['issues']['maxItems'] = HOST_QUESTION_LIMIT
    errors = validate_json_schema(proposal, contract)['violations']
    from sylph_tr.requirements.review_support_boundaries import source_feature_boundaries
    source_boundaries=source_feature_boundaries(source,proposal.get('semantic_plan',{}) if isinstance(proposal,dict) else {})
    if errors:
        diagnostics = []
        raw_plan = proposal.get('semantic_plan') if isinstance(proposal, dict) else None
        threat = raw_plan.get('threat_model') if isinstance(raw_plan, dict) else None
        for error in errors:
            path, unsupported = error['target'], False
            if isinstance(threat, dict):
                if path == '$.semantic_plan.threat_model.network':
                    value = threat.get('network')
                    unsupported = isinstance(value, str) and value != 'active_dolev_yao'
                match = re.fullmatch(r'\$\.semantic_plan\.threat_model\.compromises\[(\d+)\](?:\.timing)?', path)
                rows = threat.get('compromises')
                if match and isinstance(rows, list) and int(match[1]) < len(rows) and isinstance(rows[int(match[1])], dict):
                    value = rows[int(match[1])].get('timing')
                    unsupported = isinstance(value, str) and value not in ('any_time', 'after_commit')
            if unsupported:
                diagnostics.append({**_issue('threat_model', 'unsupported_semantics',
                    '此攻击能力或泄露时机超出当前可执行威胁模型的支持范围；请明确支持的条件或保留为不支持，不能自动选择较弱攻击者。',
                    code='requirement_plan.threat_unsupported', recovery='clarify_requirement'),
                    'path': path.removeprefix('$.semantic_plan.')})
            else:
                diagnostics.append({**_issue(path, 'extraction_invalid', error['message'][:1200], code='review.schema_invalid'),
                                    **schema_details(error)})
        # Independent facts are diagnostic-only: this branch never calls the
        # complete elaborator or returns a filtered/repaired semantic plan.
        from sylph_tr.requirements.review_schema_projection import project_diagnostic_facts, diagnostic_reference_errors
        from sylph_tr.requirements.review_partial_checks import partial_semantic_errors
        facts = project_diagnostic_facts(raw_plan, contract['properties']['semantic_plan'], IDS)
        diagnostics.extend(_diagnostic(exc) for exc in diagnostic_reference_errors(facts,
            identities=IDS, outputs=VALUE_OUTPUT_FIELDS, value_fields=VALUE_REFERENCE_FIELDS,
            role_fields=ROLE_REFERENCE_FIELDS))
        diagnostics.extend(_diagnostic(exc) for exc in partial_semantic_errors(facts.collections, row_paths=facts.paths))
        if isinstance(threat, dict) and isinstance(threat.get('compromises'), list):
            from sylph_tr.requirements.threat_model import check_source_adversary_declarations
            try:
                check_source_adversary_declarations(source, threat,
                    role_names=[r.get('role_id') for r in facts.collections['roles']])
            except SemanticActionError as exc:
                diagnostics.append(_diagnostic(exc))
        if isinstance(threat, dict) and isinstance(threat.get('network'), str) and threat['network'] != 'active_dolev_yao' and not any(i['kind'] == 'unsupported_semantics' and i['target'] == 'threat_model' for i in diagnostics):
            diagnostics.append(_issue('threat_model', 'unsupported_semantics', 'Unsupported declared attacker network.', code='requirement_plan.threat_unsupported'))
        for diagnostic in diagnostics:
            diagnostic['schema_rejected'] = True
        diagnostics.extend(source_boundaries)
        return diagnostics, {}, None
    plan = proposal['semantic_plan']
    issues, provenance = list(source_boundaries), {}
    try:
        indexed, index_errors = {}, []
        for group, value in plan.items():
            try:
                indexed.update(nodes({group: value}))
            except (ValueError, SemanticActionError) as exc:
                # An ambiguous relation cannot receive semantic addresses, but
                # it must not hide diagnostics in independent categories.
                indexed[group] = value
                index_errors.append(_diagnostic(exc))
        issues.extend(index_errors)
        for position, row in enumerate(proposal['provenance']):
            path = f'provenance/{position}'
            try:
                target = _address(row['target'], indexed, path + '/target')
                if target in provenance:
                    raise ReviewDiagnosticError('review.provenance_duplicate', path + '/target', 'provenance target duplicated')
                try:
                    if 'source_citation_ids' in row:
                        from sylph_tr.requirements.source_interpretation import resolve_citations
                        spans = resolve_citations(row['source_citation_ids'], source,
                            catalog_sha256=row.get('source_catalog_sha256'))
                        if [s['quote'] for s in spans] != row['quotes']:
                            raise ValueError('source_anchor.quote_mismatch')
                    else:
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
                    previous = provenance.get(target, {})
                    provenance[target] = dict(origin='user_supplement_proposal', review_status='proposed', source_spans=[],
                        supplement_spans=spans, supplement_sha256=text_sha256(row['supplement_text']),
                        **({'prior_source_spans': deepcopy(previous['source_spans'])} if previous.get('source_spans') else {}))
                except ValueError as exc:
                    issues.append(_diagnostic(exc, path))
        required = [key for key in indexed if key.count('/') == 1]
        required += [key for key in ('threat_assumptions', 'threat_model', 'modeling_abstractions') if plan.get(key)]
        # The optional structured threat contract refines the same declared
        # threat assumptions. Reuse their exact spans, never invent a quote.
        if 'threat_model' in required and 'threat_model' not in provenance and 'threat_assumptions' in provenance:
            provenance['threat_model'] = {**deepcopy(provenance['threat_assumptions']),
                'evidence_inherited_from': 'threat_assumptions'}
        for target in required:
            if any(target == edit or target.startswith(edit + '/') for edit in user_targets):
                previous = provenance.get(target, {})
                provenance[target] = {**previous, 'origin': 'user_supplement',
                    'review_status': 'user_confirmed', 'source_spans': []}
                if previous.get('source_spans'):
                    provenance[target]['prior_source_spans'] = deepcopy(previous['source_spans'])
        missing = [key for key in required if key not in provenance]
        if missing:
            issues.extend(_issue(key, 'extraction_invalid', '此项缺少逐项原文依据；分类级引用不能代替具体关系的依据。',
                code='review.source_missing', recovery='provide_source_evidence') for key in missing)
        from sylph_tr.requirements.review_source_evidence import relation_evidence_review
        for target in required:
            evidence = provenance.get(target)
            if evidence is None:
                continue
            explicit_user = evidence['origin'] in ('user_supplement', 'user_supplement_proposal')
            field_evidence = {path.rsplit('/', 1)[-1]: dict(target=path, origin=row['origin'],
                spans=deepcopy(row.get('source_spans', []) + row.get('supplement_spans', [])))
                for path, row in provenance.items() if path.startswith(target + '/')
                and path.count('/') == target.count('/') + 1}
            coverage = relation_evidence_review(target, indexed[target],
                evidence.get('source_spans') or evidence.get('supplement_spans', []),
                source_text=source, explicit_user=explicit_user, field_evidence=field_evidence)
            evidence['evidence_review'] = coverage
            if coverage['status'] in ('insufficient', 'contradicted', 'scope_requires_review'):
                critical = coverage['status'] != 'insufficient' or any(c in coverage['missing_concepts'] for c in ('participant','producer_role','sender','receiver','owner'))
                kind = 'requirement_conflict' if coverage['status'] == 'contradicted' else 'needs_clarification' if critical else 'review_hint'
                issues.append({**_issue(target, kind,
                    '；'.join(c['question'] for c in coverage['clarifications']) + ' 词法检查不能证明原文保真。',
                    blocking=critical, code='review.source_semantic_conflict' if kind == 'requirement_conflict' else 'review.source_scope_unknown' if coverage['status'] == 'scope_requires_review' else 'review.source_evidence_insufficient', recovery='review_source_interpretation'),
                    'review_status': 'pending_human_review', 'evidence_review': deepcopy(coverage)})
        for position, row in enumerate(proposal['issues']):
            try:
                _address(row['target'], indexed, f'issues/{position}/target')
                from sylph_tr.requirements.review_question_scope import validate_scope, pending_values, scope_projection
                try:
                    validate_scope(row,indexed,proposal['issues'])
                except ValueError as exc:
                    raise ReviewDiagnosticError('review.question_scope_invalid',row['target'],str(exc)) from exc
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
                    'reported_source_spans': _quotes(row['quotes'], source),
                    'question_scope': scope_projection(row,plan,indexed,proposal['issues']),
                    'issue_id': issue_id, 'review_status': 'pending_human_review'})
                for path, value in pending_values(row, indexed):
                    issues.append({**_issue(path, 'needs_clarification',
                        '此语义选择已填值，但对应追问尚未解决；该值仅是提议，不能作为已确定需求。请修正或明确审核相关追问。',
                        code='review.unresolved_choice', recovery='review_model_question'),
                        'proposed_value': value, 'effective_value': None, 'source_issue_id': issue_id,
                        'basis': 'explicit_question_fields' if 'affected_fields' in row else 'typed_question_overlap_not_natural_language_contradiction_proof'})
        roles = {r['role_id'] for r in plan['roles']}
        try:
            issues.extend(_check_known_references(plan, schema=contract['properties']['semantic_plan'], collect=True))
        except ValueError as exc:
            issues.append(_diagnostic(exc))
        for row in plan['authentications']:
            if row['kind'] == 'mac' and row['verification_trust_source'] not in (None, 'initial', 'derived'):
                issues.append(_issue(f"authentications/{row['authentication_id']}/verification_trust_source", 'unsupported_semantics',
                    '当前 MAC 转换支持明确预配或显式派生的共享密钥，不能静默改变密钥来源。'))
        for row in plan['base_values']:
            if row['value_id'] in roles:
                issues.append(_diagnostic(ReviewDiagnosticError('review.role_value_collision',
                    f"base_values/{row['value_id']}/value_id", 'use a distinct identity value ID, not a role ID as data')))
        from sylph_tr.requirements.review_partial_checks import partial_semantic_errors
        issues.extend(_diagnostic(exc) for exc in partial_semantic_errors(plan))
        threat = plan.get('threat_model')
        if isinstance(threat, dict) and isinstance(threat.get('compromises'), list):
            from sylph_tr.requirements.threat_model import check_source_adversary_declarations
            try:
                check_source_adversary_declarations(source, threat,
                    role_names=[r.get('role_id') for r in plan['roles']])
            except SemanticActionError as exc:
                issues.append(_diagnostic(exc))
        def declared_null(target):
            field = target.rsplit('/', 1)[-1]
            row = indexed.get(target.rsplit('/', 1)[0], {})
            if not isinstance(row, dict):
                return False
            return (field == 'source_role' and row.get('source') == 'public'
                or row.get('kind') == 'message_occurrence' and field == 'guard_id' and row.get('occurrence') in {'required', 'optional'}
                or row.get('kind') == 'compare' and field in {'acceptance_id', 'input_message_id'}
                or row.get('kind') == 'secrecy' and field == 'session_ref' and row.get('scope') == 'global'
                or row.get('initial') is True and row.get('initialization_scope') in {'global','association'} and field == 'session_ref')
        for target, value in indexed.items():
            if value is None:
                # Closed complete schemas require these fields to be present;
                # explicit null means no owner/guard/target, never a default.
                if declared_null(target):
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
        threat_holes = _threat_holes(plan)
        if threat_holes:
            issues.append(_issue('threat_model', 'needs_clarification',
                '请补全可执行威胁模型中的未知选择：' + ', '.join(threat_holes),
                'explicit network, authentication and timing contract', code='requirement_plan.threat_unknown'))
        elaboration = None
        # Questions and evidence diagnostics cannot suppress structural checks.
        # Actual typed holes block only full elaboration; independent known-field
        # checks above still run. No projected partial plan reaches generation.
        has_holes = any(value is None or (isinstance(value, list) and any(item is None for item in value))
            for target, value in indexed.items() if not declared_null(target))
        has_incomplete_collections = any(len(plan[group]) < minimum for group, minimum in
            (('roles', 2), ('messages', 1), ('security_intents', 1), ('threat_assumptions', 1), ('modeling_abstractions', 1)))
        if not index_errors and not has_holes and not threat_holes and not has_incomplete_collections:
            try:
                elaboration = elaborate_requirement_semantic_plan(plan, source_text=source)
            except (ValueError, SemanticActionError) as exc:
                if not any(i.get('code') == getattr(exc, 'code', None) for i in issues):
                    issues.append(_diagnostic(exc))
        if any(i.get('blocking', True) for i in issues):
            elaboration = None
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
            if group not in groups or (target.count('/') != 1 and not (target in ('threat_assumptions', 'threat_model', 'modeling_abstractions'))):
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
    from sylph_tr.requirements.repair_obligations import notation_boundary_issues
    boundaries = notation_boundary_issues(source)
    if boundaries:
        issues.extend(boundaries)
        elaboration = None
    if not any(issue.get('schema_rejected') for issue in issues):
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
    raw_plan = proposal.get('semantic_plan') if isinstance(proposal, dict) else None
    plan = deepcopy(raw_plan) if isinstance(raw_plan, dict) else {}
    _locate_diagnostics(issues, plan)
    from sylph_tr.requirements.requirement_relation_analysis import review_relation_analysis
    relation_analysis = review_relation_analysis(plan, provenance, issues, source_sha256=text_sha256(source),
        task_mode=payload['task_mode'], protocol_id=payload['protocol_id'])
    _diagnostic_quotes(issues, proposal, source)
    invalid = any(i['kind'] == 'extraction_invalid' for i in issues)
    unsupported = any(i['kind'] == 'unsupported_semantics' for i in issues)
    body = dict(schema_version=VERSION, review_kind=KIND, review_version=REVIEW_VERSION,
        status='extraction_invalid' if invalid else 'unsupported_semantics' if unsupported else 'needs_outline_confirmation',
        input={key: payload[key] for key in ('natural_language', 'protocol_id', 'task_mode')},
        source_sha256=text_sha256(source), semantic_plan=plan, proposal=deepcopy(proposal),
        semantic_plan_sha256=canonical_sha256(plan), provenance=provenance, issues=issues,
        sections=sections(plan, provenance, issues),
        relation_analysis=relation_analysis, elaboration=elaboration,
        accepted=False, semantic_fidelity_passed=False, ready_to_resolve=not (invalid or unsupported),
        diagnostic_policy_version=DIAGNOSTIC_POLICY_VERSION, issue_decisions=decisions,
        coverage='source_locations_and_structural_checks_not_entailment_or_certification',
        inherited_user_targets=sorted(set(user_targets)), address_normalizations=address_audit,
        derived_symbols=symbol_audit, host_issue_resolutions=resolutions,
        relation_review_targets=[f"security_intents/{r['goal_id']}/verified_ref" for r in
            (plan.get('security_intents', []) if isinstance(plan.get('security_intents', []), list) else [])
            if isinstance(r, dict) and r.get('goal_id') and 'verified_ref' in r and r['verified_ref'] is None],
        summary={'objects': sum(len(v) for k, v in plan.items() if k in IDS and isinstance(v, list)),
                 'direct_errors': sum(i['authority'] == 'host_diagnostic' and i['kind'] == 'extraction_invalid' for i in issues),
                 'unknowns': sum(i['authority'] == 'host_diagnostic' and i['kind'] == 'needs_clarification' for i in issues),
                 'model_questions': sum(i['authority'] == 'model_proposal' for i in issues)},
        supplement_proposals=deepcopy(list(supplement_proposals)
            if isinstance(supplement_proposals, (tuple, list)) else supplement_proposals))
    try:
        body['editable_fields'] = editable_fields(plan)
    except (ValueError, TypeError, KeyError, AttributeError):
        body['editable_fields'] = editable_fields(plan, recovery=True)
        from sylph_tr.requirements.review_recovery import recovery_index
        body['recovery_projection'] = recovery_index(plan)[2]
    body['review_items'] = review_items(issues, plan, body['source_sha256'])
    body['diagnostic_summary'] = diagnostic_summary(issues, can_review=bool(plan))
    body['diagnostic_groups'] = diagnostic_groups(issues)
    questions = proposal.get('issues', []) if isinstance(proposal.get('issues'), list) else []
    body['question_ledger'] = dict(schema_version='sylph-tr.review-question-ledger/1.0',
        wire_limit=64, host_limit=HOST_QUESTION_LIMIT, total=len(questions),
        pages=[dict(offset=i, count=len(questions[i:i+64]), sha256=canonical_sha256(questions[i:i+64]))
               for i in range(0, len(questions), 64)],
        authority='host_retained_questions_not_user_answers')
    for item in body['review_items']:
        if item.get('control') == 'verification_relation':
            item['candidates'] = ([] if any(issue.get('schema_rejected') for issue in issues)
                                  else verification_candidates(plan, item['target'], provenance))
    # Keep raw values for audit/patch hashes, but never advertise a pending
    # proposal as an effective choice in an editing widget.
    for field in body['editable_fields']:
        if any(i.get('code') == 'review.unresolved_choice' and i['target'] == field['target'] for i in issues):
            field.update(proposed_value=deepcopy(field['value']), effective_value=None)
    attach_semantic_audit(body)
    body['draft_sha256'] = canonical_sha256(body)
    return body


def apply_edits(plan, patches, *, recovery=False):
    if not isinstance(patches, list) or len(patches) > 64:
        raise ValueError('review.patch: bounded local edits required')
    result = deepcopy(plan)
    if recovery:
        from sylph_tr.requirements.review_recovery import recovery_index
        original = recovery_index(plan)[0]
    else:
        original = nodes(plan)
    # This optional field can be added with an explicit bound human edit; its
    # absence must not force a new extraction or an implicit attacker default.
    original.setdefault('threat_model', None)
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
        allowed |= target in ('threat_assumptions', 'threat_model', 'modeling_abstractions')
        if not allowed or patch['before_sha256'] != canonical_sha256(original[target]):
            raise ValueError('review.patch: immutable identity, relation removal or stale edit')
        if target in ('threat_assumptions', 'threat_model', 'modeling_abstractions') and original[target] and not patch['value']:
            raise ValueError('review.patch: cannot delete assumptions or abstractions')
        if len(json.dumps(patch['value'], ensure_ascii=False)) > 16000:
            raise ValueError('review.patch: edit too large')
        if len(parts) == 1:
            result[parts[0]] = deepcopy(patch['value'])
        else:
            row = next(row for row in result[parts[0]]
                       if isinstance(row, dict) and row.get(IDS[parts[0]]) == parts[1])
            row[parts[2]] = deepcopy(patch['value'])
        seen.add(target)
        edits.append({**deepcopy(patch), 'before_value': deepcopy(original[target]), 'origin': 'user_supplement', 'review_status': 'user_confirmed'})
    return result, edits


def inherit_name_resolutions(parent, child):
    """Recheck host-issued naming dispositions against the new operation.

    Only the authenticated parent supplies this metadata, never model output.
    A changed authentication relation invalidates its old disposition.
    """
    if any(issue.get('schema_rejected') for issue in child.get('issues', [])):
        # Rejected diagnostic facts are not an AST on which inherited choices
        # or witness recommendations may acquire current authority.
        return
    try:
        old, new = nodes(parent['semantic_plan']), nodes(child['semantic_plan'])
    except (ValueError, TypeError, KeyError):
        return
    from sylph_tr.requirements.review_source_gaps import inherit_gap_reviews
    inherit_gap_reviews(parent, child)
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
    child['issue_decision_history'] = deepcopy(parent.get('issue_decision_history', []))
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
    child['diagnostic_summary'] = diagnostic_summary(child['issues'], can_review=bool(child.get('semantic_plan')))
    child['diagnostic_groups'] = diagnostic_groups(child['issues'])
    attach_semantic_audit(child)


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
        if (row.get('dependency_sha256') != verification_dependency_sha256(plan, target, row['value'], provenance)
                or not any(c['status'] == 'compatible' and c['verified_ref'] == row['value'] for c in candidates)):
            output.append(_issue(target, 'needs_clarification', '此前确认的关联依赖已改变或缺少依据；请修正依赖并重新审核。',
                code='review.choice_dependency_changed'))
    return output


def _inherit_confirmation_view(parent, child, old, new):
    """Display previous human review separately from current admission.

    This conservative structural dependency closure is not trace refinement.
    It never grants edit permission or independent fidelity authority.
    """
    from sylph_tr.requirements.review_dependencies import (
        dependency_model, dependency_digest, evidence_binding, DEPENDENCY_RULE_VERSION, GLOBALS)
    from sylph_tr.compiler.semantic_analysis import dependency_neighborhood
    from sylph_tr.requirements.review_source_gaps import gap_confirmation_binding
    before_model = dependency_model(parent['semantic_plan'])
    after_model = dependency_model(child['semantic_plan'])
    rows = {k: v for k, v in new.items() if k.count('/') == 1}
    changed = {k for k in set(old) | set(new) if k.count('/') == 1 and (
        old.get(k) != new.get(k) or evidence_binding(parent.get('provenance', {}), k)
        != evidence_binding(child.get('provenance', {}), k)
        or gap_confirmation_binding(parent, k) != gap_confirmation_binding(child, k))}
    changed.update(g for g in GLOBALS if parent['semantic_plan'].get(g) != child['semantic_plan'].get(g))
    changed.update(k for k in rows if any(i.get('blocking') and (
        i['target'] == k or i['target'].startswith(k + '/')) for i in child.get('issues', [])))
    previous = deepcopy(parent.get('confirmation_records', {}))
    if parent.get('resolution_sha256') and parent.get('status') == 'resolved_requires_fidelity_review':
        previous = {k: dict(value_sha256=canonical_sha256(v), resolution_sha256=parent['resolution_sha256'],
            dependency_rule_version=DEPENDENCY_RULE_VERSION,
            source_gap_review_sha256=gap_confirmation_binding(parent, k),
            dependency_sha256=dependency_digest(parent['semantic_plan'], k, parent.get('provenance'), _model=before_model))
            for k, v in old.items() if k.count('/') == 1}
        if (parent.get('diagnostic_policy_version') != DIAGNOSTIC_POLICY_VERSION
                or not semantic_audit_is_current(parent)):
            changed.update(previous)  # Readability of a historical confirmation grants no current authority.
    all_objects = {**before_model['objects'], **after_model['objects']}
    reach = dependency_neighborhood(all_objects, before_model['edges'] + after_model['edges'], changed)
    changed.update(reach['forward_impact'])
    records = {}
    for k, v in previous.items():
        if (k in rows and k not in changed and v.get('dependency_rule_version') == DEPENDENCY_RULE_VERSION
                and canonical_sha256(rows[k]) == v.get('value_sha256')
                and v.get('source_gap_review_sha256') == gap_confirmation_binding(child, k)
                and dependency_digest(child['semantic_plan'], k, child.get('provenance'), _model=after_model) == v.get('dependency_sha256')):
            records[k] = deepcopy(v)
        else:
            changed.add(k)
    child['confirmation_records'] = records
    invalidated = {k: v for k, v in previous.items() if k not in records}
    child['confirmation_history'] = deepcopy(parent.get('confirmation_history', []))
    if invalidated:
        child['confirmation_history'].append(dict(parent_draft_sha256=parent['draft_sha256'], records=invalidated))
    child['confirmation_impact'] = {'needs_reconfirmation': sorted(changed & set(previous)),
        'unchanged': sorted(records), 'scope': 'typed declaration, behaviour and evidence dependencies; current whole-draft confirmation still required'}
    for section in child['sections'].values():
        for row in section['rows']:
            if row['id'] in records: row['review_status'] = 'user_confirmed_unchanged'
            elif row['id'] in changed & set(previous): row['review_status'] = 'needs_reconfirmation'


def _issue_decisions(proposal, rows):
    if not isinstance(rows, (list, tuple)) or len(rows) > HOST_DECISION_LIMIT:
        raise ValueError('review.issue_decisions: bounded list required')
    if not rows:
        return []
    if not isinstance(proposal, dict) or not isinstance(proposal.get('issues'), list):
        raise ValueError('review.issue_decisions: model questions must be a list')
    known = {canonical_sha256(row) for row in proposal['issues']}
    rows=deepcopy(list(rows))
    seen = set()
    for row in rows:
        if isinstance(row, dict) and row.get('decision') == 'confirm_choice':
            fields = {'issue_id', 'decision', 'reason', 'target', 'value', 'parent_draft_sha256', 'origin'}
            relation = str(row.get('target', '')).startswith('security_intents/') and str(row.get('target', '')).endswith('/verified_ref')
            if relation: fields.update({'relation_context', 'dependency_sha256'})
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
        if (not isinstance(row, dict) or set(row) - {'prerequisite_binding_sha256'} != {'issue_id', 'decision', 'reason'}
            or not isinstance(row['issue_id'], str)
            or row['issue_id'] not in known or row['issue_id'] in seen
            or row['decision'] != 'dismiss_as_model_error'
            or not isinstance(row['reason'], str) or not row['reason'].strip() or len(row['reason']) > 2000):
            raise ValueError('review.issue_decisions: exact known model issue and explicit reason required')
        source_issue=next(i for i in proposal['issues'] if canonical_sha256(i)==row['issue_id'])
        if 'affected_fields' in source_issue:
            from sylph_tr.requirements.review_question_scope import validate_scope, scope_binding
            indexed=nodes(proposal['semantic_plan'])
            validate_scope(source_issue,indexed,proposal['issues'])
            binding=scope_binding(source_issue,proposal['semantic_plan'],indexed)
            if row.get('prerequisite_binding_sha256',binding)!=binding:
                raise ValueError('review.issue_decisions: stale question prerequisites require a new user review')
            row['prerequisite_binding_sha256']=binding
        elif 'prerequisite_binding_sha256' in row:
            raise ValueError('review.issue_decisions: legacy question cannot inherit typed prerequisite authority')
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
    if 'source_semantics' in generation['requirement_environment']:
        generation['requirement_environment']['source_semantics']['task_mode'] = input_data['task_mode']
    if input_data['task_mode'] == 'model_existing':
        from sylph_tr.requirements.protocol_document_contract import DOCUMENT_CONTRACT_VERSION, validate_document_contract
        from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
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
                    row['receiver'] == role and ref in row.get('receive_fields', row['fields']) for row in environment['messages']):
                continue
            allocated.add((ref, role))
            stem = (ref + 'LocalAt' + role)[:100]
            if transcripts.get(stem) == transcripts[ref]:
                continue  # An explicitly declared same-component local name already exists.
            name, suffix = stem, 2
            while name in used:
                name, suffix = stem + str(suffix), suffix + 1
            used.add(name)
            environment['values'].append({'id': name, 'type': {'kind': 'Transcript'},
                'creator': None, 'public': False, 'source': 'derived'})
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
                    'it does not prove entailment. Supported attacker capabilities are represented by '
                    'the closed threat_model contract; unsupported or unclear assumptions block generation. Fresh local reconstruction names '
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
    incoming = response.get('issue_decisions', [])
    if not isinstance(incoming, list) or len(incoming) > 64:
        raise ValueError('review.issue_decisions.batch: submit at most 64 decisions; retained history is not a new submission')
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
        raise ValueError(draft['status'] + ': correct the proposal before confirmation')
    from sylph_tr.requirements.requirement_relation_analysis import review_projection_is_current
    if not review_projection_is_current(draft):
        raise ValueError('needs_revalidation: historical or mismatched relation projection must be reviewed again')
    if not semantic_audit_is_current(draft):
        raise ValueError('needs_revalidation: missing or changed semantic audit must be reviewed again')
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
    if not any(issue.get('schema_rejected') for issue in issues):
        issues.extend(_relation_decision_issues(proposal, provenance, decisions, draft.get('supplement_proposals', ()),
            draft.get('relation_review_targets', ())))
    from sylph_tr.requirements.review_source_gaps import bind_gap_answers, gap_constraint_issues
    answer_record=dict(input=draft['input'],semantic_plan=plan,provenance=provenance,issues=issues,
        diagnostic_policy_version=DIAGNOSTIC_POLICY_VERSION,source_gap_reviews=draft.get('source_gap_reviews',[]))
    bind_gap_answers(draft,answer_record,edits)
    answer_record['correction_audit']=[*deepcopy(draft.get('correction_audit',draft.get('proposed_edits_confirmed',[]))),*edits]
    issues.extend(gap_constraint_issues(answer_record))
    _locate_diagnostics(issues, plan)
    if any(i.get('blocking', True) for i in issues): elaboration = None
    for target, row in provenance.items():
        evidence_pending = any(i.get('blocking', True) and i['target'] == target for i in issues)
        row['review_status'] = 'pending_human_review' if evidence_pending else 'user_confirmed'
        if row.get('evidence_review'):
            row['evidence_review']['review_status'] = 'pending_human_review' if evidence_pending else 'user_confirmed_interpretation'
        if target not in draft['provenance']:
            row.update(origin='user_supplement', source_spans=[])
    for edit in edits:
        previous = provenance.get(edit['target'], {})
        provenance[edit['target']] = {**previous, 'origin': 'user_supplement',
            'review_status': 'user_confirmed', 'source_spans': []}
        if previous.get('source_spans'):
            provenance[edit['target']]['prior_source_spans'] = deepcopy(previous['source_spans'])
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
        issue_decision_history=deepcopy(draft.get('issue_decision_history', [])),
        correction_audit=deepcopy(answer_record['correction_audit']),
        source_gap_reviews=deepcopy(draft.get('source_gap_reviews', [])),
        source_gap_review_history=deepcopy(draft.get('source_gap_review_history', [])),
        confirmed_supplement_sources=deepcopy(draft.get('confirmed_supplement_sources', [])),
        host_issue_resolutions=deepcopy(draft.get('host_issue_resolutions', [])),
        original_source=draft['input']['natural_language'], input=deepcopy(draft['input']),
        source_sha256=draft['source_sha256'],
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
    result['diagnostic_summary'] = diagnostic_summary(issues, can_review=True, can_generate=generation is not None)
    result['diagnostic_groups'] = diagnostic_groups(issues)
    result['question_ledger'] = deepcopy(draft.get('question_ledger'))
    attach_semantic_audit(result)
    result['resolution_sha256'] = canonical_sha256(result)
    return result
