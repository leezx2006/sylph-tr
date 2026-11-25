"""Explicit per-goal shared-key exceptions, separate from attacker capabilities.

This bounded contract names an already declared global shared key and its exact
two participant roles. It never infers an exception from a reveal capability.
Dynamic identities and per-session key-instance exceptions need another profile.
"""
from sylph_tr.domain.semantic_types import SemanticActionError


def authentication_exception_schema(identifier):
    return {'type': 'array', 'minItems': 1, 'uniqueItems': True, 'items': {
        'type': 'object', 'additionalProperties': False,
        'properties': {'key_id': identifier, 'timing': {'type': 'string', 'enum': ['any_time', 'before_commit']}},
        'required': ['key_id', 'timing']},
        'description': 'Explicit goal alternatives for declared global shared-key disclosure. any_time has no order bound; before_commit requires strict precedence. Omit for unconditional agreement. Never infer from threat capabilities.'}


def validate_authentication_exceptions(environment):
    keys = {k['id']: k for k in environment['keys']}
    events = {e['id']: e for e in environment['events']}
    capabilities = environment.get('threat_model', {}).get('compromises', [])
    for goal in environment['security_goals']:
        if 'authentication_exceptions' not in goal:
            continue
        path = 'security_goals/' + goal['id'] + '/authentication_exceptions'
        def reject(detail):
            raise SemanticActionError('requirement.authentication_exceptions', path, detail)
        if goal['kind'] not in {'injective_agreement', 'noninjective_agreement'}:
            reject('only explicit authentication agreement supports these exceptions')
        rows = goal['authentication_exceptions']
        if not isinstance(rows, list) or not rows:
            reject('omit the field for unconditional agreement; otherwise provide explicit nonempty alternatives')
        roles = [events[goal[k]].get('emitter_roles', []) for k in ('running_event', 'commit_event')]
        if any(len(r) != 1 for r in roles) or roles[0] == roles[1]:
            reject('exceptions require two distinct independently declared participant roles')
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != {'key_id', 'timing'}:
                reject('closed key_id and timing fields are required')
            kid, timing = row['key_id'], row['timing']
            if not isinstance(kid, str) or not isinstance(timing, str) or timing not in {'any_time', 'before_commit'} or kid in seen:
                reject('each key needs one unambiguous explicit any_time or before_commit alternative')
            seen.add(kid); key = keys.get(kid, {})
            if (key.get('kind') != 'shared' or set(key.get('owners', [])) != {roles[0][0], roles[1][0]}
                    or key.get('initialization') != 'at_most_once' or key.get('instance_scope') != 'global'):
                reject('the exception key must be the declared global shared association of both goal participants')
            matches = [c for c in capabilities if c['key_id'] == kid]
            if len(matches) != 1 or matches[0]['timing'] != 'any_time':
                reject('the named key needs an explicit unrestricted disclosure capability; an exception cannot create one')
