"""Independent checks over known review fields; never an alternate elaborator.

Unknowns are not filled, and unknown types do not become permissive types. Each
check runs only when its own operands are known. The canonical elaborator must
still validate a complete plan before generation; this projection cannot issue
an environment or establish validity of a partial plan.
"""
from collections import defaultdict
from graphlib import CycleError, TopologicalSorter

from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.requirement_semantic_plan import BASE_TYPE_NAMES
from sylph_tr.requirements.review_dependencies import known_association_outputs, output_fields_for


def partial_semantic_errors(plan, *, row_paths=None):
    """Collect independent type and relation failures from a shape-checked plan."""
    errors, declarations, types = [], defaultdict(list), {}

    def fail(code, path, message):
        errors.append(SemanticActionError(code, path, message))

    def rows(group, identity):
        return [((row_paths[group][index] if row_paths is not None else
                  f"{group}/{r.get(identity) if isinstance(r.get(identity), str) else '@row-' + str(index)}"), r)
                for index, r in enumerate(plan.get(group, []))]

    def members(value):
        return value if isinstance(value, list) else []

    def duplicate_known(value):
        refs = [ref for ref in members(value) if isinstance(ref, str)]
        return len(set(refs)) != len(refs)

    def output(ref, path, kind=None):
        if ref is not None:
            declarations[ref].append(path)
            if kind is not None:
                types[ref] = kind

    for path, row in rows('base_values', 'value_id'):
        kind, source, owner = row.get('kind'), row.get('source'), row.get('source_role')
        output(row.get('value_id'), path, BASE_TYPE_NAMES.get(kind))
        if source == 'public' and owner is not None:
            fail('requirement_plan.public_owner', path + '/source_role', 'public values have no source_role')
        if source == 'fresh' and kind is not None and kind not in {'session_id', 'nonce', 'challenge'}:
            fail('requirement_plan.invalid_fresh_kind', path + '/kind', str(kind))
        if source == 'initial' and row.get('initialization') is None:
            fail('requirement_plan.value_initialization_unknown',path+'/initialization',
                'explicit provisioning policy, instance scope and holders required')
    for ref,path,kind in known_association_outputs(plan)[0]:output(ref,path,kind)

    specifications = []
    for group, identity, outputs, operand_fields, fixed in (
        ('transcripts', 'transcript_id', ['transcript_id'], ['components'], 'Transcript'),
        ('pairs', 'output_ref', ['output_ref'], ['left_ref', 'right_ref'], None),
        ('pair_projections', 'output_ref', ['output_ref'], ['pair_ref'], None),
        ('hash_bindings', 'output_ref', ['output_ref'], ['input_ref'], 'Hash'),
        ('public_key_values', 'output_ref', ['output_ref'], [], 'VerificationKey'),
        ('authentications', 'authentication_id', ['evidence_ref', 'verified_ref'], ['message_ref'], None),
        ('encryptions', 'encryption_id', ['ciphertext_ref', 'decrypted_ref'], ['message_ref'], None),
        ('dh_exchanges', 'exchange_id', ['exponent_a_ref', 'exponent_b_ref', 'share_a_ref', 'share_b_ref', 'session_key_ref'], [], None),
    ):
        for path, row in rows(group, identity):
            for field in output_fields_for(group,row) if group=='authentications' else outputs:
                # Decryption is allowed to restore the original plaintext ID.
                if group == 'encryptions' and field == 'decrypted_ref' and row.get(field) == row.get('message_ref'):
                    continue
                fixed_type = fixed
                if group == 'authentications':
                    fixed_type = ('Verified' if field == 'verified_ref' else None if field=='decrypted_ref'
                        else {'signature':'Signature','mac':'Mac','aead':'AeadCiphertext'}.get(row.get('kind')))
                elif group == 'encryptions' and field == 'ciphertext_ref':
                    fixed_type = 'Ciphertext'
                elif group == 'dh_exchanges':
                    fixed_type = 'SessionKey' if field == 'session_key_ref' else 'DhExponent' if field.startswith('exponent') else 'DhShare'
                output(row.get(field), path + '/' + field, fixed_type)
            specifications.append((group, path, row, operand_fields))

    for ref, paths in declarations.items():
        if len(paths) > 1:
            fail('requirement_plan.duplicate_value', paths[-1], f'{ref} is declared by {paths}')
            types.pop(ref, None)  # Ambiguous output types must not drive further checks.

    # A cycle in known edges is invalid even if an unrelated dependency or
    # trust choice is unknown. Missing operands never create synthetic edges.
    dependencies = {}
    for group, path, row, operand_fields in specifications:
        operands = [ref for field in operand_fields for ref in
                    (row.get(field) if isinstance(row.get(field), list) else [row.get(field)]) if isinstance(ref, str)]
        fields = {'transcripts': ['transcript_id'], 'authentications': output_fields_for(group,row),
                  'encryptions': ['ciphertext_ref', 'decrypted_ref'], 'dh_exchanges': []}.get(group, ['output_ref'])
        for field in fields:
            ref = row.get(field)
            if (ref is not None and len(declarations[ref]) == 1
                    and not (group in {'encryptions','authentications'} and field == 'decrypted_ref' and ref == row.get('message_ref'))):
                dependencies[ref] = set(operands)
    while dependencies:
        try:
            TopologicalSorter(dependencies).prepare()
            break
        except CycleError as exc:
            cycle = exc.args[1]
            fail('requirement_plan.derived_dependency', declarations[cycle[0]][0],
                 'known derived-relation dependency cycle: ' + ' -> '.join(cycle))
            dependencies = {ref: deps - set(cycle) for ref, deps in dependencies.items() if ref not in cycle}

    # Only pair/projection/decryption types require propagation. Fixed nominal
    # kinds (including local Verified) are known independently of other holes.
    for _ in range(len(specifications) + 1):
        changed = False
        for group, path, row, _ in specifications:
            ref, inferred = row.get('output_ref'), None
            if group == 'pairs' and row.get('left_ref') in types and row.get('right_ref') in types:
                inferred = ('Pair', types[row['left_ref']], types[row['right_ref']])
            elif group == 'pair_projections' and row.get('pair_ref') in types and row.get('index') in (0, 1):
                pair = types[row['pair_ref']]
                if isinstance(pair, tuple) and pair[0] == 'Pair':
                    inferred = pair[row['index'] + 1]
            elif group == 'encryptions' or group=='authentications' and row.get('kind')=='aead':
                ref = row.get('decrypted_ref')
                inferred = types.get(row.get('message_ref'))
            if ref is not None and inferred is not None and len(declarations.get(ref, [])) == 1 and ref not in types:
                types[ref] = inferred
                changed = True
        if not changed:
            break

    for group, path, row, operand_fields in specifications:
        if group == 'transcripts' and isinstance(row.get('components'), list):
            if len(row['components']) < 2 or duplicate_known(row['components']):
                fail('requirement_plan.transcript', path + '/components', 'transcript must bind at least two unique components')
        if group == 'pair_projections' and row.get('pair_ref') in types:
            operand = types[row['pair_ref']]
            if not (isinstance(operand, tuple) and operand[0] == 'Pair'):
                fail('type.pair_operand', path + '/pair_ref', 'field access requires a structural Pair, not an opaque value')
        if group in ('transcripts', 'encryptions') or group=='authentications' and row.get('kind')=='aead':
            operands = members(row.get('components')) if group == 'transcripts' else [row.get('message_ref')]
            if any(types.get(ref) == 'Verified' for ref in operands if isinstance(ref, str)):
                code = 'requirement_plan.local_evidence_in_transcript' if group == 'transcripts' else 'requirement_plan.local_evidence_in_encryption'
                fail(code, path, 'Verified evidence is local and cannot be payload material')
        participants = {'authentications': ('producer_role', 'verifier_role'),
                        'encryptions': ('producer_role', 'recipient_role'),
                        'dh_exchanges': ('role_a', 'role_b')}.get(group)
        if participants and all(row.get(f) is not None for f in participants) and row[participants[0]] == row[participants[1]]:
            fail('requirement_plan.' + {'authentications': 'authentication_roles', 'encryptions': 'encryption', 'dh_exchanges': 'dh_roles'}[group], path, 'participants must be distinct')

    # Key policy and key reuse checks require only the fields they compare.
    keys = defaultdict(list)
    for group, identity, kind, owner_field, trust_field in (
        ('authentications', 'authentication_id', 'signature', 'producer_role', 'verification_trust_source'),
        ('encryptions', 'encryption_id', None, 'recipient_role', 'encryption_trust_source'),
    ):
        for path, row in rows(group, identity):
            if kind is not None and row.get('kind') != kind:
                if row.get('kind') == 'mac' and ('key_pair_id' in row or 'key_initialization' in row):
                    fail('requirement_plan.signing_key_identity', path, 'MAC relations do not use asymmetric key-pair fields')
                continue
            pair_id = row.get('key_pair_id')
            if pair_id is not None:
                keys[(group, pair_id)].append((path, row.get(owner_field), row.get(trust_field), row.get('key_initialization')))
    for entries in keys.values():
        for field_index, code in ((1, 'requirement_plan.key_pair_conflict'), (2, 'requirement_plan.key_pair_conflict'), (3, 'requirement_plan.key_initialization_conflict')):
            known_entries = [(entry[0], entry[field_index]) for entry in entries if entry[field_index] is not None]
            if len({value for _, value in known_entries}) > 1:
                fail(code, known_entries[-1][0], 'reused key pair has inconsistent owner, trust, or initialization')

    signing_pairs = {row.get('key_pair_id') for row in plan.get('authentications', [])
                     if row.get('kind') == 'signature' and isinstance(row.get('key_pair_id'), str)}
    signing_complete = all(row.get('kind') is not None and
                          (row.get('kind') != 'signature' or isinstance(row.get('key_pair_id'), str))
                          for row in plan.get('authentications', []))
    for path, row in rows('public_key_values', 'output_ref'):
        pair = row.get('key_pair_id')
        if isinstance(pair, str) and pair not in signing_pairs and signing_complete:
            fail('requirement_plan.public_key_identity', path + '/key_pair_id',
                 'public-key values must name an explicitly declared signing key pair')

    for group, identity in (('messages', 'message_id'), ('states', 'state_id')):
        for path, row in rows(group, identity):
            fields = row.get('fields')
            if isinstance(fields, list) and (not fields or duplicate_known(fields)):
                fail('requirement_plan.message_fields' if group == 'messages' else 'requirement_plan.state_fields', path + '/fields', 'fields must be nonempty and unique')
            if group == 'messages':
                if row.get('sender') is not None and row['sender'] == row.get('receiver'):
                    fail('requirement_plan.message', path, 'message endpoints must be distinct')
                if any(types.get(ref) == 'Verified' for ref in members(fields) if isinstance(ref, str)):
                    fail('requirement_plan.local_evidence_on_wire', path + '/fields', 'Verified evidence is local and cannot be sent')

    authentications = {row['verified_ref']: row for row in plan.get('authentications', []) if row.get('verified_ref') is not None}
    for path, row in rows('security_intents', 'goal_id'):
        if row.get('kind') not in ('injective_agreement', 'noninjective_agreement', 'session_key_consistency'):
            continue
        agreement, verified = row.get('agreement_fields'), row.get('verified_ref')
        if isinstance(agreement, list) and not agreement:
            fail('requirement_plan.agreement_fields', path + '/agreement_fields', 'agreement fields must be nonempty')
        received = row.get('received_agreement_fields')
        if isinstance(received, list) and (duplicate_known(received) or
                isinstance(agreement, list) and len(received) != len(agreement)):
            fail('requirement_plan.agreement_correspondence', path + '/received_agreement_fields', 'receiver fields must be unique and pair with every sender field')
        if verified in types and types[verified] != 'Verified':
            fail('requirement_plan.goal_guard', path + '/verified_ref', 'agreement requires local Verified evidence')
        auth = authentications.get(verified)
        if auth is not None and any(row.get(field) is not None and auth.get(auth_field) is not None and row[field] != auth[auth_field]
                                    for field, auth_field in (('claimant_role', 'producer_role'), ('verifier_role', 'verifier_role'))):
            fail('requirement_plan.goal_guard_role', path + '/verified_ref', 'goal participants disagree with the authentication evidence')
    shared = {r.get('key_id'): r for r in plan.get('shared_keys', [])}
    association_outputs,associations_complete=known_association_outputs(plan)
    for row in plan.get('shared_associations',[]) if isinstance(plan.get('shared_associations',[]),list) else []:
        if isinstance(row,dict) and isinstance(row.get('key_id'),str) and isinstance(row.get('identity_bindings'),list):
            shared[row['key_id']]=dict(owners=[b.get('role') for b in row['identity_bindings'] if isinstance(b,dict)])
    keys_complete = associations_complete and all(isinstance(r.get('key_id'), str) for r in plan.get('shared_keys', []))
    for path, row in rows('authentications', 'authentication_id'):
        if row.get('kind') not in {'mac','aead'}: continue
        for field in ('shared_key_id', 'verification_key_id'):
            ref = row.get(field)
            if ref is not None and ref not in shared and keys_complete:
                fail('requirement_plan.shared_key_identity', path + '/' + field, 'MAC key identity is not declared')
            elif ref is not None and ref in shared and all(row.get(f) is not None for f in ('producer_role', 'verifier_role')):
                owners = shared[ref].get('owners')
                if isinstance(owners, list) and None not in owners and set(owners) != {row['producer_role'], row['verifier_role']}:
                    fail('requirement_plan.shared_key_identity', path + '/' + field, 'declared shared-key owners differ')
    for path, row in rows('shared_keys', 'key_id'):
        if row.get('kind') == 'derived':
            outputs={h.get('output_ref') for h in plan.get('hash_bindings',[]) if h.get('output_ref') is not None}
            if row.get('derivation_ref') is not None and row['derivation_ref'] not in outputs:
                fail('requirement_plan.semantics_unsupported', path, 'derived keys require an explicit hash output; they cannot be replaced with initially shared keys')
        elif row.get('kind') == 'initial' and row.get('instance_scope') == 'session':
            fail('requirement_plan.semantics_unsupported', path + '/instance_scope',
                 'session-bound shared-key registration requires instance-carrying key state; keep this declaration unsupported')
    # Support decisions with known local operands must not wait for unrelated
    # holes. These are diagnostics only: never elaborate a projected plan or
    # choose an alternative initialization policy on the user's behalf.
    for path, row in rows('base_values', 'value_id'):
        declaration = row.get('initialization')
        if (row.get('source') == 'initial' and isinstance(declaration, dict)
                and declaration.get('instance_scope') == 'session'):
            fail('requirement_plan.semantics_unsupported', path + '/initialization/instance_scope',
                 'session-bound value provisioning requires instance-carrying state; keep this declaration unsupported')
    for path, row in rows('states', 'state_id'):
        if row.get('initial') is True and row.get('initialization_scope') == 'session':
            fail('requirement_plan.semantics_unsupported', path + '/initialization_scope',
                 'session-bound state initialization is outside the executable subset; do not substitute global initialization')
    for path, row in rows('behavior_constraints', 'constraint_id'):
        if row.get('kind') == 'reject_on_failure':
            fail('requirement_plan.semantics_unsupported', path, 'verification-failure branches are outside the finite executable subset')
        if row.get('kind') == 'accept':
            state = next((s for s in plan.get('states', []) if s.get('state_id') == row.get('state_id')), None)
            if state is not None:
                access, role = state.get('access_roles'), row.get('role')
                persistent = (state['lifecycle']=='persistent' if state.get('lifecycle') in ('linear','persistent')
                              else state.get('persistent'))
                if (isinstance(access, list) and None not in access and isinstance(role, str) and role not in access
                    or isinstance(persistent, bool) and row.get('state_access') in ('consume_state', 'read_persistent_state')
                    and persistent != (row['state_access'] == 'read_persistent_state')):
                    fail('requirement_plan.behavior_conflict', path,
                         'acceptance contradicts known state permission or consume/read policy')
        if row.get('kind') in ('local_order', 'state_order'):
            for prefix in ('first', 'then'):
                if row.get(prefix+'_kind') in ('create_state', 'consume_state'):
                    state = next((s for s in plan.get('states', []) if s.get('state_id') == row.get(prefix+'_ref')), None)
                    if state and isinstance(state.get('access_roles'), list) and None not in state['access_roles'] and isinstance(row.get('role'), str) and row['role'] not in state['access_roles']:
                        fail('requirement_plan.behavior_conflict', path, 'state ordering requires the declared operation permission')
    for path, row in rows('atomic_groups', 'group_id'):
        if row.get('operations') == []:
            fail('requirement_plan.atomic_scope_unknown', 'atomic_groups', 'an atomic group must contain explicit operations')
        for op in members(row.get('operations')):
            if not isinstance(op,dict) or not isinstance(row.get('role'),str): continue
            if op.get('kind') in ('send_message','receive_message'):
                message = next((m for m in plan.get('messages',[]) if m.get('message_id')==op.get('ref')),None)
                endpoint = 'sender' if op['kind']=='send_message' else 'receiver'
                if message and isinstance(message.get(endpoint),str) and message[endpoint]!=row['role']:
                    fail('requirement_plan.atomic_scope',path+'/role','atomic operation contradicts the known message endpoint')
            elif op.get('kind') in ('create_state','consume_state','read_persistent_state'):
                state = next((s for s in plan.get('states',[]) if s.get('state_id')==op.get('ref')),None)
                if state and isinstance(state.get('access_roles'),list) and None not in state['access_roles'] and row['role'] not in state['access_roles']:
                    fail('requirement_plan.behavior_conflict',path+'/role','atomic state operation requires explicit permission')
    return errors
