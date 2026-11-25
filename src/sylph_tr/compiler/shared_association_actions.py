"""Closed DSL boundary for state-carried shared-association instances."""
from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.requirements.shared_associations import association_schema
from sylph_tr.compiler.shared_association_initialization import _name


def validate_association_dsl(dsl):
    def fail(detail):
        raise ValueError(detail)
    rows = dsl.get('shared_associations', [])
    if not validate_json_schema(rows, association_schema())['passed']:
        fail('closed shared-association declaration required')
    roles = {r['id']: r for r in dsl['roles']}
    terms = {r['id']: r for r in dsl['terms']}
    keys = {r['id']: r for r in dsl['shared_keys']}
    states = {r['id']: r for r in dsl['states']}
    aids, key_ids, value_ids, initial_states, state_bindings, sorts = set(), set(), set(), set(), {}, {}
    keys_by_ref = {}
    reserved = set()
    for row in rows:
        aid, kid = row['association_id'], row['key_id']
        owners = [b['role'] for b in row['identity_bindings']]
        fields = [b['value_ref'] for b in row['identity_bindings']] + [row['key_value_ref']]
        if (aid in aids or kid in key_ids or len(set(owners)) != 2 or not set(owners) <= set(roles)
                or len(set(fields)) != 3 or set(fields) & value_ids):
            fail('unique declared association identities, keys, values and owners required')
        aids.add(aid); key_ids.add(kid); value_ids.update(fields)
        if keys.get(kid) != dict(id=kid, owners=sorted(owners), initialization='repeatable'):
            fail('association keys must keep their declared owners and repeatable registration')
        for ref, typ, sort in zip(fields, ['agent', 'agent', 'symmetric_key'], ['pub', 'pub', 'fresh']):
            if terms.get(ref) != dict(id=ref, type=typ, owner=None, source='association'):
                fail('association term type/origin changed: ' + ref)
            sorts[ref] = sort
        keys_by_ref[fields[-1]] = aid
        for sid, owner in zip(row['initial_states'], owners):
            state = states.get(sid, {})
            expected = dict(id=sid, owner=owner, access_roles=[owner], persistent=False, initial=True,
                            initialization='repeatable', terminal=False,
                            fields=[dict(name=ref, type=typ) for ref, typ in zip(fields, ['agent', 'agent', 'symmetric_key'])])
            if sid in initial_states or state != expected:
                fail('joint association initial states must preserve the same identity/key tuple')
            initial_states.add(sid)
        for sid, state in states.items():
            actual_fields = [f['name'] for f in state['fields']]
            if fields[-1] not in actual_fields:
                continue
            if (sid in state_bindings or actual_fields[:3] != fields or state['owner'] not in owners
                    or state['access_roles'] != [state['owner']]
                    or any('initial_value' in f for f in state['fields'])
                    or (state['initial'] and sid not in row['initial_states'])):
                fail('association state must preserve its identity/key prefix and owner')
            state_bindings[sid] = aid
            reserved.add(_name('AssocState', aid, sid))
        reserved.update(_name(prefix, aid) for prefix in ('AssocIdentities', 'AssocRegister', 'AssocStart', 'AssocDisclose', 'AssocOwned', 'AssocReveal'))
        reserved.update(_name('AssocRole', aid, role) for role in owners)
    if {ref for ref, row in terms.items() if row.get('source') == 'association'} != value_ids:
        fail('orphan association terms or removed association declaration')
    if not rows:
        return dict(declarations=[], key_ids=set(), value_sorts={}, state_bindings={}, initial_states=set())
    if any(set(role['initial_knowledge']) & (value_ids | key_ids) for role in roles.values()):
        fail('association instances cannot be globally provisioned role knowledge')
    if any(c['key_id'] in key_ids for c in dsl['compromise_capabilities']):
        fail('association disclosure is per identity and cannot use a global shared-key reveal rule')
    from sylph_tr.compiler.protocol_dsl import _walk_terms
    for t in dsl['transitions']:
        pre = t.get('pre_state')
        entered = state_bindings.get(pre['state']) if pre else None
        for side in ('pre_state', 'post_state'):
            state_arg = t.get(side)
            if not state_arg or state_arg['state'] not in state_bindings:
                continue
            state = states[state_arg['state']]
            if t['role'] != state['owner']:
                fail('association states are local to their declared role')
            if state_bindings[state_arg['state']] != entered:
                fail('association continuation has no matching state origin')
            expected = [dict(kind='variable', name=f['name'], type=f['type']) for f in state['fields'][:3]]
            if state_arg['arguments'][:3] != expected:
                fail('association state identity/key arguments cannot be reordered or substituted')
        if set(t.get('requires_knowledge', [])) & key_ids:
            fail('association keys must not be selected from a global persistent key fact')
        for _, term in _walk_terms(t):
            if term.get('kind') == 'shared_key' and term.get('key_id') in key_ids:
                fail('shared_key constructor cannot replace a state-carried key instance')
            if term.get('kind') == 'variable' and term.get('name') in keys_by_ref:
                if keys_by_ref[term['name']] != entered or term.get('type') != 'symmetric_key':
                    fail('use of an association key lacks its typed state origin')
        for group in ('fresh', 'let_bindings'):
            if any(binding['name'] in value_ids for binding in t.get(group, [])):
                fail('a protocol action cannot rebind an association value')
        if any(a['name'] in reserved for a in t.get('emitted_actions', [])):
            fail('protocol actions cannot forge association registration/disclosure events')
    return dict(declarations=rows, key_ids=key_ids, value_sorts=sorts,
                state_bindings=state_bindings, initial_states=initial_states)
