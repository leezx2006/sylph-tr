"""Source-pinned, bounded host predicates; neither source review nor proof.

Version 1.3 binds JWS key identification; 1.4 adds selected-step event/message
checks over the existing compiler. All other source statements stay unresolved.
The translation of a source statement into this predicate needs card review.
"""
from collections.abc import Mapping
from copy import deepcopy
import hashlib

from sylph_tr.rag.operation_premise_binding import current_operation, resolve_reference

_FIELDS = ('preconditions', 'negative_conditions', 'abstractions')
_IDENTIFICATION_TEXT = 'The key used for signature verification is identified.'
_KEY_SELECTOR = {'scope': 'current_operation', 'field': 'key_ref',
                 'operation_kinds': ['verify_registered_signature']}
_ROLE_SELECTOR = {'scope': 'current_operation', 'field': 'role',
                  'operation_kinds': ['verify_registered_signature']}
_DECLARATION_VERSION = 'sylph-tr.public-knowledge/1.4'
_DECLARATION_PREDICATES = {
    'secret_event_local_scope': ('preconditions[1]',
        'A declared secret event_id has kind secret, the acting role is in emitter_roles, and every event argument is locally available at the selected step.', 'emit_secret'),
    'secret_session_key_guards': ('preconditions[2]',
        'For SessionKey arguments, key confirmation and authenticated peer-share checks must pass before emit_secret.', 'emit_secret'),
    'commit_declared_verification_guards': ('preconditions[1]',
        "Emit Commit only after the host's declared local verification conditions succeed.", 'emit_commit'),
    'receive_declared_sent_message': ('preconditions[1]',
        'The host receive operator requires a declared message previously sent; arbitrary attacker-crafted messages need separate host support.', 'receive_message'),
}


def validate_source_condition_checks(metadata):
    """Require complete field coverage and exact source text and residuals."""
    statements = []
    for field in _FIELDS:
        values = metadata.get(field)
        if (not isinstance(values, list) or any(not isinstance(text, str) or not text.strip()
                or len(text) > 1200 for text in values)):
            raise ValueError('source.condition: bounded source statement lists required')
        statements.extend((f'{field}[{index}]', text) for index, text in enumerate(values))
    records = metadata.get('source_condition_checks')
    if (not isinstance(records, list) or not 1 <= len(records) <= 64
            or len(records) != len(statements)):
        raise ValueError('source.condition: complete bounded source-field coverage required')
    prepared, unresolved = [], []
    for record, (path, text) in zip(records, statements):
        digest = hashlib.sha256(text.encode('utf-8')).hexdigest()
        if (not isinstance(record, Mapping) or set(record) != {'field_path', 'condition_sha256', 'check'}
                or record['field_path'] != path or record['condition_sha256'] != digest):
            raise ValueError('source.condition: exact ordered field path and source text digest required')
        predicate = record['check']
        if predicate is not None:
            if not isinstance(predicate, Mapping) or set(predicate) != {'kind'} or not isinstance(predicate['kind'], str):
                raise ValueError('source.condition: closed predicate required')
            if predicate['kind'] == 'verification_key_identified':
                supported = path == 'preconditions[0]' and text == _IDENTIFICATION_TEXT
            else:
                definition = _DECLARATION_PREDICATES.get(predicate['kind'])
                supported = (metadata.get('schema_version') == _DECLARATION_VERSION
                    and definition is not None and (path, text) == definition[:2])
            if not supported:
                raise ValueError('source.condition: unsupported predicate or source meaning')
        if predicate is None and text not in unresolved:
            unresolved.append(text)
        prepared.append({**deepcopy(dict(record)), 'text': text})
    if metadata.get('unresolved_conditions') != unresolved:
        raise ValueError('source.condition: all unchecked source statements must remain unresolved')
    return prepared


def _unique_object(environment, collection, reference):
    rows = environment.get(collection)
    if not isinstance(reference, str) or not isinstance(rows, list):
        return None
    matches = [row for row in rows if isinstance(row, Mapping) and row.get('id') == reference]
    return matches[0] if len(matches) == 1 else None


def _references(value):
    return (isinstance(value, list) and all(isinstance(ref, str) and ref for ref in value)
        and len(set(value)) == len(value))


def _assess_declaration(kind, *, environment, dependencies):
    operation_kind = _DECLARATION_PREDICATES[kind][2]
    frontier = current_operation(environment, dependencies, operation_kind=operation_kind)
    if frontier is None:
        return 'unknown', 'current_declaration_operation_not_identified', {}
    role = frontier.get('role')
    field, collection = ('message_id', 'messages') if operation_kind == 'receive_message' else ('event_id', 'events')
    reference = frontier['public_operation_bindings'].get(field)
    declaration = _unique_object(environment, collection, reference)
    if declaration is None or _unique_object(environment, 'roles', role) is None:
        return 'unknown', 'current_declaration_identity_not_established', {}
    bindings = {'declaration': {'resolved_id': reference, 'field': field, 'step_id': frontier['step_id'],
        'role': role, 'operation_index': frontier['operation_index'],
        'model_operation_index': frontier.get('model_operation_index'),
        'operation_sha256': frontier['operation_sha256'],
        'basis': 'host_observed_unique_operation_in_selected_step'}}
    if operation_kind == 'receive_message':
        receiver = declaration.get('receiver')
        if _unique_object(environment, 'roles', receiver) is None:
            return 'unknown', 'declared_receiver_not_identified', bindings
        if receiver != role:
            return 'conflict', 'current_actor_is_not_declared_receiver', bindings
        if (_unique_object(environment, 'roles', declaration.get('sender')) is None
                or not _references(declaration.get('fields'))
                or any(_unique_object(environment, 'values', ref) is None for ref in declaration['fields'])):
            return 'unknown', 'declared_message_fields_not_identified', bindings
        # The existing elaborator marks receive checked only after finding
        # this exact declared message in its sent set. No sender authenticity
        # or arbitrary attacker-input support follows from that local check.
        if frontier.get('checked') is True:
            return 'ready', 'current_declared_receive_passed_prior_send_check', bindings
        return 'unknown', 'current_receive_prior_send_check_not_passed', bindings
    expected_kind = 'secret' if operation_kind == 'emit_secret' else 'commit'
    event_kind = declaration.get('kind')
    if event_kind in {'secret', 'running', 'commit'} and event_kind != expected_kind:
        return 'conflict', 'current_event_kind_conflict', bindings
    emitters, arguments = declaration.get('emitter_roles'), declaration.get('arguments')
    if event_kind != expected_kind or not _references(emitters) or not _references(arguments):
        return 'unknown', 'current_event_contract_incomplete', bindings
    if role not in emitters:
        return 'conflict', 'current_actor_is_not_declared_event_emitter', bindings
    before_scope = frontier.get('before_scope')
    if (not _references(before_scope)
            or any(_unique_object(environment, 'values', ref) is None or ref not in before_scope for ref in arguments)):
        return 'unknown', 'current_event_arguments_not_locally_available', bindings
    if kind == 'secret_event_local_scope':
        return 'ready', 'current_secret_event_actor_and_argument_scope_checked', bindings
    guards, verified = declaration.get('guard_verified'), frontier.get('before_verified')
    if not _references(guards) or not _references(verified) or not set(guards) <= set(verified):
        return 'unknown', 'current_declared_event_guards_not_satisfied', bindings
    if frontier.get('checked') is not True:
        return 'unknown', 'current_event_host_checks_not_passed', bindings
    if kind == 'secret_session_key_guards':
        # checked=True comes after both confirmation and authenticated peer
        # share checks in the existing emit_secret implementation. Reusing
        # that result does not certify the protocol or the source mapping.
        bindings['session_key_arguments'] = [ref for ref in arguments
            if _unique_object(environment, 'values', ref).get('type', {}).get('kind') == 'SessionKey']
        return 'ready', 'current_secret_session_key_host_checks_passed', bindings
    return 'ready', 'current_commit_declared_local_guards_checked', bindings


def assess_source_conditions(metadata, *, environment, dependencies):
    """Scoped host observations; never infer source fidelity or security."""
    records = validate_source_condition_checks(metadata)
    frontier = current_operation(environment, dependencies)
    conditions = []
    for record in records:
        state, reason, bindings = 'unknown', 'source_condition_not_host_encoded', {}
        if record['check'] is not None and record['check']['kind'] in _DECLARATION_PREDICATES:
            state, reason, bindings = _assess_declaration(record['check']['kind'],
                environment=environment, dependencies=dependencies)
        elif record['check'] is not None:
            key, key_witness = resolve_reference(_KEY_SELECTOR, 'key',
                environment=environment, frontier=frontier)
            role, role_witness = resolve_reference(_ROLE_SELECTOR, 'role',
                environment=environment, frontier=frontier)
            if key is not None and role is not None:
                state, reason = 'ready', 'current_verification_key_identified'
                bindings = {'key': key_witness, 'role': role_witness}
            else:
                reason = 'current_verification_key_identity_not_established'
        conditions.append({**record, 'state': state, 'reason': reason, 'bindings': bindings})
    extended = metadata.get('schema_version') == _DECLARATION_VERSION
    return {'schema_version': 'sylph-tr.source-condition-assessment/1.1' if extended else 'sylph-tr.source-condition-assessment/1.0',
        'conditions': conditions, 'scope': ('current_task_event_message_guards_not_authentication_or_protocol_proof'
            if extended else 'current_task_key_identification_not_authenticated_origin'),
        'execution_authorized': False, 'proof_authority': 'none'}
