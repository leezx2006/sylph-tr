"""Check association instances at the normalized-environment import boundary.

Public identities are names chosen at registration, not public constants or
globally available role knowledge. A key instance becomes local only through
the declared joint state and its continuations.
"""
from copy import deepcopy
from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.shared_associations import association_schema


def association_values(row):
    aid, kid = row['association_id'], row['key_id']
    owners = sorted(b['role'] for b in row['identity_bindings'])
    return [dict(id=b['value_ref'], type={'kind': 'Agent'}, creator=None,
                 public=False, source='association', association_id=aid)
            for b in row['identity_bindings']] + [
        dict(id=row['key_value_ref'], type=dict(kind='SharedKey', owners=owners, key_ref=kid),
             creator=None, public=False, source='association', association_id=aid)]


def association_key(row):
    return dict(id=row['key_id'], kind='shared', owner=None,
                owners=sorted(b['role'] for b in row['identity_bindings']), trust_source='initial',
                initialization='repeatable', instance_scope='association',
                association_id=row['association_id'], key_instance_ref=row['key_value_ref'])


def validate_association_environment(environment):
    """Recheck declarations against actual normalized values, keys and states.

    This also runs when the optional declarations are absent, so removing the
    field cannot convert an instance-bound input into a global shared key.
    """
    def fail(detail):
        raise SemanticActionError('requirement.association_instance', 'shared_associations', detail)
    rows = environment.get('shared_associations', [])
    if not validate_json_schema(rows, association_schema())['passed']:
        fail('closed association declarations required')
    roles = {r['id']: r for r in environment['roles']}
    values = {v['id']: v for v in environment['values']}
    keys = {k['id']: k for k in environment['keys']}
    states = {s['id']: s for s in environment['states']}
    seen_ids, expected_values, expected_keys, starts, state_bindings = set(), {}, {}, {}, {}
    for row in rows:
        aid, kid, key_ref = row['association_id'], row['key_id'], row['key_value_ref']
        owners = [b['role'] for b in row['identity_bindings']]
        fields = [b['value_ref'] for b in row['identity_bindings']] + [key_ref]
        if (aid in seen_ids or kid in expected_keys or len(set(owners)) != 2
                or not set(owners) <= set(roles) or len(set(fields)) != 3
                or set(fields) & set(expected_values)):
            fail('unique associations, key IDs, value references and two declared roles required')
        seen_ids.add(aid)
        expected_keys[kid] = association_key(row)
        for value in association_values(row):
            expected_values[value['id']] = value
            if values.get(value['id']) != value:
                fail('association value type, origin, key identity or ownership changed: ' + value['id'])
        if keys.get(kid) != expected_keys[kid]:
            fail('association key metadata does not preserve its source declaration: ' + kid)
        for owner, sid in zip(owners, row['initial_states']):
            expected = dict(id=sid, owner=owner, access_roles=[owner], persistent=False,
                            initial=True, fields=fields, initialization='repeatable',
                            initialization_scope='association', session_ref=None)
            if sid in starts or states.get(sid) != expected:
                fail('joint initial states must carry the same ordered identities and key')
            starts[sid] = aid
        for sid, state in states.items():
            if key_ref not in state['fields']:
                continue
            if (sid in state_bindings or state['owner'] not in owners
                    or state['access_roles'] != [state['owner']]
                    or state['fields'][:3] != fields
                    or (state['initial'] and sid not in row['initial_states'])):
                fail('instance state must belong to one association and carry its ordered identity/key prefix')
            state_bindings[sid] = aid
        threat = environment.get('threat_model', {})
        if threat.get('network') != 'active_dolev_yao':
            fail('association semantics require an explicit active symbolic network')
        actual = [c for c in threat.get('compromises', []) if c.get('key_id') == kid]
        expected = ([] if row['disclosure'] == 'none' else
                    [dict(id='ThreatReveal_' + kid, key_id=kid, timing='any_time')])
        if actual != expected:
            fail('per-identity disclosure must exactly match the executable threat declaration')
    for v in values.values():
        associated = v.get('source') == 'association' or 'association_id' in v
        if associated != (v['id'] in expected_values):
            fail('orphan or missing association value metadata')
    for k in keys.values():
        associated = (k.get('instance_scope') == 'association' or 'association_id' in k
                      or 'key_instance_ref' in k)
        if associated != (k['id'] in expected_keys):
            fail('orphan or missing association key metadata')
    if {s['id'] for s in states.values() if s.get('initialization_scope') == 'association'} != set(starts):
        fail('every association-scoped initializer must be jointly declared')
    if any(set(r['initial_values']) & set(expected_values) for r in roles.values()):
        fail('association values are not global role-initial knowledge')
    return dict(declarations=deepcopy(rows), state_bindings=state_bindings,
                initial_states=starts, value_ids=sorted(expected_values), key_ids=sorted(expected_keys))


def check_association_step(operations, role, environment, *, path):
    """Require actual state-origin evidence, not just network scope, for keys.

    An association state write also requires an entry state for that same
    association. This prevents replaying a revealed key to fabricate private
    continuation state. Ordinary explicit disclosure remains allowed.
    """
    contract = validate_association_environment(environment)
    if not contract['declarations']:
        return
    states = {s['id']: s for s in environment['states']}
    keys = {k['id']: k for k in environment['keys']}
    def fail(detail):
        raise SemanticActionError('capability.association_state_origin', path, detail)
    entered = set()
    for op in operations:
        if not isinstance(op, dict):
            fail('operations must be semantic objects')
        kind = op.get('kind')
        if kind in {'consume_state', 'read_persistent_state'}:
            sid = op.get('state_id')
            aid = contract['state_bindings'].get(sid)
            if aid and states[sid]['owner'] == role:
                entered.add(aid)
        if kind == 'fresh_value' and op.get('value_ref') in contract['value_ids']:
            fail('association values cannot be regenerated in a protocol transition')
        if op.get('output_ref') in contract['value_ids']:
            fail('association values cannot be overwritten by local constructors or destructors')
        if kind in {'encrypt_shared', 'decrypt_shared', 'verify_shared_ciphertext', 'compute_mac', 'verify_mac'}:
            key = keys.get(op.get('key_ref'), {})
            aid = key.get('association_id')
            if aid and aid not in entered:
                fail('shared-key operation needs an earlier read/consume of this association state')
        if kind == 'create_state':
            aid = contract['state_bindings'].get(op.get('state_id'))
            if aid and aid not in entered:
                fail('continuation state requires an entry state from the same association')
