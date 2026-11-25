"""Typed declaration dependencies for review projections and invalidation.

Edges describe input references, declared constraints or conservative behaviour
impact. They prove neither execution, source entailment nor edit permission.
The independent elaborator, source checker and acceptance gates remain separate.
"""
from collections import defaultdict
from copy import deepcopy
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.compiler.semantic_analysis import dependency_neighborhood
from sylph_tr.requirements.review_source_evidence import EVIDENCE_POLICY_VERSION

DEPENDENCY_RULE_VERSION = 'sylph-tr.review-dependencies/1.2'
IDS = {'roles': 'role_id', 'base_values': 'value_id', 'transcripts': 'transcript_id',
       'authentications': 'authentication_id', 'dh_exchanges': 'exchange_id',
       'hash_bindings': 'output_ref', 'pairs': 'output_ref', 'pair_projections': 'output_ref',
       'encryptions': 'encryption_id', 'messages': 'message_id', 'states': 'state_id',
       'security_intents': 'goal_id', 'shared_keys': 'key_id', 'shared_associations': 'association_id',
       'behavior_constraints': 'constraint_id', 'atomic_groups': 'group_id',
       'public_key_values': 'output_ref'}
VALUE_OUTPUT_FIELDS = {'transcripts': ['transcript_id'], 'authentications': ['evidence_ref', 'verified_ref'],
    'hash_bindings': ['output_ref'], 'pairs': ['output_ref'], 'pair_projections': ['output_ref'],
    'dh_exchanges': ['exponent_a_ref', 'exponent_b_ref', 'share_a_ref', 'share_b_ref', 'session_key_ref'],
    'encryptions': ['ciphertext_ref', 'decrypted_ref'], 'public_key_values': ['output_ref']}
GLOBALS = ('threat_assumptions', 'threat_model', 'modeling_abstractions')

# Only these schema fields are references. Enum strings and identity fields are
# never treated as inputs merely because they match another object's name.
ROLE_FIELDS = {
    'base_values': ('source_role',), 'authentications': ('producer_role', 'verifier_role'),
    'dh_exchanges': ('role_a', 'role_b'), 'encryptions': ('producer_role', 'recipient_role'),
    'messages': ('sender', 'receiver'), 'states': ('owner', 'access_roles'),
    'security_intents': ('claimant_role', 'verifier_role', 'observer_role'),
    'shared_keys': ('owners',), 'behavior_constraints': ('role',), 'atomic_groups': ('role',)}
VALUE_FIELDS = {
    'transcripts': ('components',), 'authentications': ('message_ref',),
    'hash_bindings': ('input_ref',), 'pairs': ('left_ref', 'right_ref'),
    'pair_projections': ('pair_ref',), 'encryptions': ('message_ref',),
    'messages': ('fields',), 'states': ('fields', 'session_ref'),
    'security_intents': ('agreement_fields', 'received_agreement_fields', 'verified_ref', 'secret_ref', 'session_ref', 'data_refs'),
    'shared_keys': ('derivation_ref',), 'behavior_constraints': ('verified_refs', 'left_ref', 'right_ref', 'receive_fields')}
SPECIAL_FIELDS = {'authentications': {'shared_key_id': 'shared_keys', 'verification_key_id': 'shared_keys'},
    'security_intents': {'acceptance_id': 'behavior_constraints'},
    'behavior_constraints': {'acceptance_id': 'behavior_constraints', 'guard_id': 'behavior_constraints',
        'input_message_id': 'messages', 'message_id': 'messages', 'state_id': 'states',
        'goal_id': 'security_intents', 'authentication_id': 'authentications'}}
MESSAGE_OPS = {'send_message', 'receive_message'}
STATE_OPS = {'create_state', 'consume_state', 'read_persistent_state'}


def output_fields_for(group, row):
    """Declared data outputs only; a destructor alias is not a new identity."""
    fields=list(VALUE_OUTPUT_FIELDS.get(group, ()))
    if group=='authentications' and row.get('kind')=='aead':fields.append('decrypted_ref')
    if (group in {'encryptions','authentications'} and row.get('decrypted_ref') is not None
            and row.get('decrypted_ref')==row.get('message_ref')):
        fields=[field for field in fields if field!='decrypted_ref']
    return fields


def known_association_outputs(plan):
    """Shape-checked declaration providers, never runtime identity/equality facts.

    Invalid or partial rows cannot manufacture declarations. The complete
    elaborator still checks roles, ownership, initializer fields and scope.
    """
    from sylph_tr.domain.json_schema import validate_json_schema
    from sylph_tr.requirements.shared_associations import association_schema
    raw=plan.get('shared_associations',[])
    if not isinstance(raw,list):return [],False
    result=[];complete=True;schema=association_schema()['items']
    for row in raw:
        if not isinstance(row,dict) or not validate_json_schema(row,schema)['passed']:
            complete=False;continue
        target='shared_associations/'+row['association_id']
        result.extend((binding['value_ref'],target+'/identity_bindings/'+str(i)+'/value_ref','Agent')
            for i,binding in enumerate(row['identity_bindings']))
        result.append((row['key_value_ref'],target+'/key_value_ref','SharedKey'))
    return result,complete


def evidence_binding(provenance, address):
    """Effective evidence, excluding presentation of the same review decision."""
    def strip(value):
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in ('review_status', 'prior_source_spans')}
        if isinstance(value, list): return [strip(v) for v in value]
        return value
    return {k: strip(v) for k, v in provenance.items() if k == address or k.startswith(address + '/')}


def dependency_model(plan):
    """Finite typed references plus declared constraint/effect edges.

    Unknown/ambiguous identities remain unresolved. Synthetic asymmetric-key
    nodes group explicit declarations; they allocate no protocol key or fact.
    """
    objects, omitted, edges, pending = {}, [], [], []
    for group, identity in IDS.items():
        rows = plan.get(group, [])
        if (not isinstance(rows, list) or any(not isinstance(r, dict) or not isinstance(r.get(identity), str)
                or re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', r[identity]) is None for r in rows)
                or len({r[identity] for r in rows}) != len(rows)):
            omitted.append(group)
            continue
        objects.update({f'{group}/{r[identity]}': deepcopy(r) for r in rows})
    for group in GLOBALS:
        if group in plan: objects[group] = deepcopy(plan[group])
    registries = {g: defaultdict(set) for g in (*IDS, 'values', 'events', 'key_pairs')}
    for address, row in list(objects.items()):
        group = address.split('/')[0]
        if group not in IDS: continue
        registries[group][row[IDS[group]]].add(address)
        for field in (['value_id'] if group == 'base_values' else output_fields_for(group,row)):
            if isinstance(row.get(field), str): registries['values'][row[field]].add(address)
        if group == 'security_intents':
            suffixes = ('Secret',) if row.get('kind') == 'secrecy' else ('Running', 'Commit')
            for suffix in suffixes: registries['events'][row['goal_id'] + suffix].add(address)
    for ref,path,_kind in known_association_outputs(plan)[0]:
        address='/'.join(path.split('/')[:2])
        if address in objects:registries['values'][ref].add(address)
    for address,row in list(objects.items()):
        if address.startswith('shared_associations/') and isinstance(row.get('key_id'),str):
            registries['shared_keys'][row['key_id']].add(address)
    key_groups = defaultdict(list)
    for address, row in list(objects.items()):
        group = address.split('/')[0]
        purpose = 'signature' if group == 'authentications' and row.get('kind') == 'signature' else 'encryption' if group == 'encryptions' else None
        if purpose and isinstance(row.get('key_pair_id'), str):
            key_groups[purpose, row['key_pair_id']].append(address)
    for (purpose, name), declarations in sorted(key_groups.items()):
        address = f'key_pairs/{purpose}/{name}'
        objects[address] = dict(purpose=purpose, key_pair_id=name, declarations=sorted(declarations))
        registries['key_pairs'][purpose + ':' + name].add(address)

    seen = set()
    def edge(source, target, kind, path, ref, dependency_type='reference'):
        if source == target: return
        row = dict(source=source, target=target, kind=kind, path=path, ref=ref,
            dependency_type=dependency_type, status='declared_not_runtime_proved',
            authority='review_ast_reference_not_sender_authentication')
        digest = canonical_sha256(row)
        if digest not in seen:
            edges.append({**row, 'relation_id': digest}); seen.add(digest)
    def resolve(category, ref, target, path, kind, nullable=False):
        if ref is None and nullable: return []
        matches = registries[category].get(ref, set()) if isinstance(ref, str) else set()
        if len(matches) != 1:
            pending.append(dict(target=target, path=path, ref=ref if isinstance(ref, (str, type(None))) else None,
                status='unknown' if ref is None else 'unresolved_reference', basis='typed_review_reference_registry'))
        for source in sorted(matches) if len(matches) == 1 else []:
            edge(source, target, kind, path, ref)
        return list(matches) if len(matches) == 1 else []
    def refs(category, raw, address, path, kind, nullable=False):
        if isinstance(raw, list):
            return [s for i, ref in enumerate(raw) for s in resolve(category, ref, address, path+f'/{i}', kind)]
        return resolve(category, raw, address, path, kind, nullable)
    def op_target(kind, ref, address, path):
        kind = kind if isinstance(kind, str) else None
        category = ('messages' if kind in MESSAGE_OPS else 'states' if kind in STATE_OPS else
            'security_intents' if kind == 'accept' else 'behavior_constraints' if kind == 'compare_bound_field' else
            'events' if kind in {'emit_running', 'emit_commit', 'emit_secret'} else 'values')
        return resolve(category, ref, address, path, 'operation_reference')

    for address, row in list(objects.items()):
        group = address.split('/')[0]
        if group not in IDS: continue
        if group == 'public_key_values':
            # A public counterpart depends on the signing registration, not
            # an encryption pair with the same spelling. This is a source
            # dependency only; it conveys no runtime availability or trust.
            pair = row.get('key_pair_id')
            refs('key_pairs', 'signature:' + pair if isinstance(pair, str) else None,
                 address, address+'/key_pair_id', 'public_key_identity')
        kind = ('goal_obligation' if group == 'security_intents' else 'declared_payload' if group == 'messages'
                else 'state_fields' if group == 'states' else 'verification_subject' if group == 'authentications' else 'data_recipe')
        for field in ROLE_FIELDS.get(group, ()):
            if field in row:
                refs('roles', row[field], address, address+'/'+field, 'role_reference',
                     nullable=group == 'base_values' and field == 'source_role' and row.get('source') == 'public')
        for field in VALUE_FIELDS.get(group, ()):
            if field in row:
                nullable = field == 'session_ref' and row.get('scope', row.get('initialization_scope')) in {'global','association'}
                refs('values', row[field], address, address+'/'+field, kind, nullable)
        for field, category in SPECIAL_FIELDS.get(group, {}).items():
            if field in row:
                refs(category, row[field], address, address+'/'+field, kind,
                     nullable=field in {'acceptance_id', 'input_message_id'} and row.get('kind') == 'compare'
                     or field == 'guard_id' and row.get('occurrence') in ('required', 'optional'))
        if group=='shared_associations':
            for i,binding in enumerate(row.get('identity_bindings',[]) if isinstance(row.get('identity_bindings'),list) else []):
                if isinstance(binding,dict):
                    refs('roles',binding.get('role'),address,address+f'/identity_bindings/{i}/role','association_role')
            refs('states',row.get('initial_states'),address,address+'/initial_states','association_initializer')
        if group == 'base_values' and isinstance(row.get('initialization'), dict):
            init = row['initialization']
            if 'holders' in init:
                refs('roles', init['holders'], address, address+'/initialization/holders', 'initial_holder_reference')
        if group == 'behavior_constraints':
            for field in ('first_ref', 'then_ref'):
                if field in row:
                    for target in op_target(row.get(field.replace('_ref', '_kind')), row[field], address, address+'/'+field):
                        edge(address, target, 'ordering_scope', address+'/'+field, row[field], 'constraint')
            if row.get('kind') == 'compare' and isinstance(row.get('acceptance_id'), str):
                for target in registries['behavior_constraints'].get(row['acceptance_id'], ()):
                    edge(address, target, 'acceptance_guard', address+'/acceptance_id', row['acceptance_id'], 'behavior')
            if row.get('kind') == 'message_occurrence':
                for target in registries['messages'].get(row.get('message_id'), ()) if isinstance(row.get('message_id'), str) else ():
                    edge(address, target, 'message_occurrence_scope', address+'/message_id', row.get('message_id'), 'constraint')
        if group == 'security_intents' and 'trigger_ref' in row:
            trigger = row.get('trigger_kind')
            category = 'messages' if trigger == 'receive_message' else 'states' if isinstance(trigger, str) and trigger in STATE_OPS else 'values'
            refs(category, row['trigger_ref'], address, address+'/trigger_ref', 'observation_trigger')
        if group == 'atomic_groups' and isinstance(row.get('operations'), list):
            for i, operation in enumerate(row['operations']):
                if not isinstance(operation, dict): continue
                path = address+f'/operations/{i}/ref'
                for target in op_target(operation.get('kind'), operation.get('ref'), address, path):
                    edge(address, target, 'atomic_scope', path, operation.get('ref'), 'constraint')
    # Shared non-asymmetric key identities already use shared_keys references.
    # For asymmetric keys, every declaration contributes to the common policy.
    for (purpose, name), declarations in sorted(key_groups.items()):
        key = f'key_pairs/{purpose}/{name}'
        for declaration in declarations:
            edge(key, declaration, 'key_identity', declaration+'/key_pair_id', name)
            edge(declaration, key, 'key_registration_constraint', declaration+'/key_initialization', name, 'constraint')
    # An input_message_id refers to receiver bindings, not just wire contents.
    occurrences = [(a, r) for a, r in objects.items() if a.startswith('behavior_constraints/')
                   and isinstance(r, dict) and r.get('kind') == 'message_occurrence' and r.get('direction') == 'receive_message']
    for address, row in objects.items():
        if not address.startswith('behavior_constraints/') or not isinstance(row, dict): continue
        if row.get('kind') == 'compare':
            for source, occurrence in occurrences:
                if row.get('input_message_id') == occurrence.get('message_id') and row.get('role') == occurrence.get('role'):
                    edge(source, address, 'received_observation', address+'/input_message_id', row['input_message_id'], 'behavior')
    for global_name in GLOBALS:
        if global_name not in objects: continue
        for target in objects:
            if target not in GLOBALS:
                edge(global_name, target, 'global_model_constraint', global_name, None, 'global_model')
    threat = plan.get('threat_model')
    if isinstance(threat, dict) and isinstance(threat.get('compromises'), list):
        for i, capability in enumerate(threat['compromises']):
            if not isinstance(capability, dict): continue
            for field, category in [('authentication_id', 'authentications'), ('key_id', 'shared_keys'), ('goal_id', 'security_intents')]:
                if field in capability:
                    refs(category, capability[field], 'threat_model', f'threat_model/compromises/{i}/{field}',
                         'compromise_reference', nullable=field == 'goal_id' and capability.get('timing') == 'any_time')
    return dict(objects=objects, edges=sorted(edges, key=lambda e: (e['source'], e['target'], e['path'], e['kind'])),
                unresolved=pending, omitted=omitted)


def dependency_digest(plan, target, provenance=None, *, _model=None):
    model = dependency_model(plan) if _model is None else _model
    focus = [target] if target in model['objects'] else []
    reach = dependency_neighborhood(model['objects'], model['edges'], focus)
    selected = set(focus + reach['backward_inputs'])
    return canonical_sha256(dict(rule_version=DEPENDENCY_RULE_VERSION, evidence_policy_version=EVIDENCE_POLICY_VERSION,
        target=target, declarations={k: model['objects'][k] for k in sorted(selected)},
        evidence={k: evidence_binding(provenance or {}, k) for k in sorted(selected)},
        edges=[e for e in model['edges'] if e['source'] in selected and e['target'] in selected],
        unresolved=[r for r in model['unresolved'] if r['target'] in selected]))
