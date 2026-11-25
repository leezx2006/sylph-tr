"""Independent decoded named contracts for the existing V6 source interpreter.

No compiler, planner, lowering or V6 exporter is called here. Source operations
and declarations are read from the supplied environment/plan. Actual programs
provide proposed binder allocations, which are checked for consistent, distinct
origins. Actual fact signatures come from the independently read target surface.
Python extraction/rendering remains in the TCB; this is not a JSON parser proof.
"""
from copy import deepcopy
import json

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.verification.proof_input_json import ProofInputError

VERSION = 'sylph-tr.decoded-source-contract/1.0'


def require(condition, code, message):
    if not condition:
        raise ProofInputError('source_contract.' + code, message)


def same(left, right, label):
    require(canonical_sha256(left) == canonical_sha256(right), 'mismatch', label + ' differs')


def exact(value, required, optional=()):
    require(type(value) is dict, 'type', 'object required')
    require(set(required) <= value.keys(), 'missing_field', 'required source fields are missing')
    require(value.keys() <= set(required) | set(optional), 'unknown_field', 'uninterpreted source fields')


def reference_map(names, proposed, label):
    require(type(proposed) is dict and set(proposed) == set(names), 'map_domain', label + ' domain differs')
    require(all(type(v) is int and v >= 0 for v in proposed.values()), 'map_type', label + ' requires natural indices')
    require(len(set(proposed.values())) == len(proposed), 'map_alias', label + ' aliases distinct declarations')
    return [[name, proposed[name]] for name in sorted(names)]


def prepare_source_contract(environment, plan, witness):
    """Propose a whole named executable contract, never grant proof authority.

    Valid older/unsupported environments retain their existing scoped exports.
    They cannot request the new whole-contract theorem. A mismatch within the
    represented fragment is rejected rather than silently omitted.
    """
    env = validate_requirement_environment(environment)
    result = {'schema_version': VERSION, 'environment_sha256': canonical_sha256(environment),
              'plan_sha256': canonical_sha256(plan), 'status': 'unsupported', 'complete': False,
              'programs': [], 'reasons': [], 'proof_authority': 'none', 'discharged_blockers': [],
              'raw_json_soundness_proved': False, 'official_semantics_proved': False,
              'scope': 'decoded named executable contract only; extraction and rendering remain trusted'}
    reasons = result['reasons']
    if environment.get('threat_model') != {'network': 'active_dolev_yao', 'compromises': []}:
        reasons.append('explicit_active_DY_without_compromise_required')
    if env.legacy_semantic_defaults:
        reasons.append('legacy_defaults_not_a_complete_explicit_contract')
    if environment.get('source_semantics', {}).get('schema_version') != 'sylph-tr.source-semantics/3.0':
        reasons.append('current_source_semantics_required')
    if witness['boundaries'] or witness['uncovered_candidate_rules']:
        reasons.append('unrepresented_source_or_target_rules')
    if any(env.initial_values.values()) or any(s.get('initial', False) for s in env.states.values()):
        reasons.append('nonempty_initial_knowledge_or_state_not_covered')
    if any(k['kind'] not in {'signing_private', 'verification_public'} for k in env.keys.values()):
        reasons.append('only_ordinary_signing_key_declarations')
    if any(k['kind'] == 'signing_private' and k.get('initialization') != 'repeatable' for k in env.keys.values()):
        reasons.append('explicit_repeatable_registration_required')
    if any(k['trust_source'] != ('initial' if k['kind'] == 'signing_private' else 'registered') for k in env.keys.values()):
        reasons.append('only_initial_private_and_registered_public_key_sources')
    if any(g['kind'] != 'injective_agreement' for g in env.security_goals):
        reasons.append('only_declared_injective_agreement_goal_connection')
    if reasons:
        return result

    exact(plan, {'schema_version', 'protocol_id', 'steps'})
    same(plan['schema_version'], 'sylph-tr.semantic-action-plan/1.0', 'plan version')
    same(plan['protocol_id'], env.protocol_id, 'protocol identity')
    values = reference_map(env.values, witness['value_references'], 'values')
    keys = reference_map(env.keys, witness['key_references'], 'keys')
    states = reference_map(env.states, witness['state_references'], 'states')
    atoms = witness['public_atoms']
    roles = reference_map(env.roles, {r: atoms["'"+r+"'"] for r in env.roles}, 'roles')
    public = reference_map(env.public_values, {v: atoms["'"+v+"'"] for v in env.public_values}, 'public values')
    actual_programs = witness['programs']
    identities = [(p['source_kind'], p['source_id']) for p in actual_programs]
    require(len(set(identities)) == len(identities), 'duplicate_program', 'actual source identities must be unique')
    steps = plan['steps']
    require(type(steps) is list and all(type(s) is dict for s in steps), 'steps', 'ordered source step list required')
    step_by_id = {s['step_id']: s for s in steps}
    require(len(step_by_id) == len(steps), 'duplicate_step', 'source step identities must be unique')
    expected = {('step', name) for name in step_by_id} | {
        ('key_initialization', name) for name, k in env.keys.items() if k['kind'] == 'signing_private'}
    same(sorted(identities), sorted(expected), 'complete source transaction inventory')

    facts = witness['actual_facts']
    def signature(name, arity, persistent=False):
        selected = [f['signature'] for f in facts if f['signature']['name'] == name]
        require(selected and all(s == selected[0] for s in selected), 'signature', 'one complete actual signature required')
        same(selected[0]['arity'], arity, 'declared fact arity')
        same(selected[0]['persistent'], persistent, 'declared fact persistence')
        same(selected[0]['kind'], 'ordinary', 'declared fact kind')
        return deepcopy(selected[0])

    def rule_for(event):
        rows = {f['rule'] for f in facts if f['position'] == 'action' and f['signature']['name'] == event}
        require(len(rows) == 1, 'rule_identity', 'source transaction must have one actual event-bearing rule')
        return next(iter(rows))

    named_keys = []
    for name, key in sorted(env.keys.items()):
        private = name if key['kind'] == 'signing_private' else key.get('paired_with')
        if private is None:
            choices = [n for n,k in env.keys.items() if k['kind'] == 'signing_private' and k['owner'] == key['owner']]
            require(len(choices) == 1, 'key_pairing', 'ambiguous key identity')
            private = choices[0]
        require(private in env.keys, 'key_pairing', 'unresolved private identity')
        public_key = key['kind'] == 'verification_public'
        named_keys.append({'name': name, 'owner': key['owner'], 'identity': private, 'public_key': public_key,
                           'signature': signature(('Pk_' if public_key else 'Ltk_')+private, 2, True)})
    named_states = [{'name': name, 'owner': s['owner'], 'access': sorted({s['owner'], *s.get('access_roles', [])},
                         key=lambda role: dict(roles)[role]), 'fields': list(s['fields']),
                     'signature': signature('State_'+name, len(s['fields'])+1, s['persistent'])} for name,s in sorted(env.states.items())]
    interfaces = {}
    for step in steps:
        interface = set()
        for op in step['operations']:
            if op['kind'] in {'receive_message','send_message'}:
                interface.update(env.messages[op['message_id']]['fields'])
            elif op['kind'] in {'create_state','consume_state','read_persistent_state'}:
                interface.update(env.states[op['state_id']]['fields'])
        interfaces[step['step_id']] = interface-env.public_values

    for program_index, actual in enumerate(actual_programs):
        kind, name = identities[program_index]
        binders, origins, inactive = {}, {}, []
        bound = set(env.public_values) if kind == 'step' else set()
        def bind(origin, number, useful=True):
            require(type(number) is int and number >= 0, 'binder_type', 'natural binder allocation required')
            if not useful:
                placeholder = '@already-bound:'+str(number)
                inactive.append((placeholder, number))
                return placeholder
            require(origin not in binders or binders[origin] == number, 'binder_rebind', 'one logical input origin changed binder')
            require(number not in origins or origins[number] == origin, 'binder_alias', 'distinct input origins share a binder')
            binders[origin], origins[number] = number, origin
            return origin

        def pairs(names, proposed):
            require(type(proposed) is list and len(proposed) == len(names) and
                    all(type(pair) is list and len(pair) == 2 for pair in proposed), 'bindings', 'complete ordered bindings required')
            same([p[0] for p in proposed], [dict(values)[n] for n in names], 'binding reference order')
            result_pairs = [[n, bind('value:'+n, pair[1], n not in bound)] for n,pair in zip(names,proposed)]
            bound.update(names)
            return result_pairs

        if kind == 'step':
            step = step_by_id[name]
            exact(step, {'step_id','role','operations'})
            actor = step['role']
            require(actor in env.roles, 'actor', 'declared actor required')
            ops = step['operations']
            require(len(ops) == len(actual['operations']), 'operation_count', 'whole source block required')
            named_ops = []
            for raw, encoded in zip(ops,actual['operations']):
                op = raw['kind']
                core = encoded.get('operation', {})
                if op == 'fresh_value':
                    exact(raw, {'kind','value_ref'});ref = raw['value_ref']
                    require(ref in env.values and env.value_creators[ref] == actor, 'fresh_creator', 'fresh actor differs')
                    same(encoded['kind'], 'fresh', 'fresh operation')
                    named = {'kind':'fresh', 'creator':actor, 'reference':ref,
                             'binder':bind('value:'+ref,encoded['binder'])}
                    bound.add(ref)
                elif op in {'create_state','consume_state','read_persistent_state'}:
                    exact(raw, {'kind','state_id'});state = raw['state_id']
                    require(state in env.states, 'state', 'unknown source state')
                    if op == 'create_state':
                        named = {'kind':'create','state':state}
                    else:
                        named = {'kind':'read','state':state,'consume':op == 'consume_state',
                                 'bindings':pairs(env.states[state]['fields'],encoded['bindings'])}
                elif op in {'receive_message','send_message'}:
                    exact(raw, {'kind','message_id'});m = env.messages[raw['message_id']]
                    if op == 'receive_message':
                        named = {'kind':'receive','receiver':m['receiver'],
                                 'fields':pairs(m.get('receive_fields',m['fields']),core['fields'])}
                    else:
                        named = {'kind':'send','sender':m['sender'],'fields':list(m['fields'])}
                elif op in {'build_transcript','bind_identity','bind_context'}:
                    if op == 'build_transcript':
                        exact(raw, {'kind','output_ref','components'});fields = list(raw['components'])
                    else:
                        other = 'identity_ref' if op == 'bind_identity' else 'context_ref'
                        exact(raw, {'kind','output_ref','transcript_ref',other});fields = [raw['transcript_ref'],raw[other]]
                    named = {'kind':'build','output':raw['output_ref'],'fields':fields};bound.add(raw['output_ref'])
                elif op in {'sign_registered','verify_registered_signature'}:
                    fields = {'kind','key_ref','message_ref','output_ref'}
                    verify = op == 'verify_registered_signature'
                    exact(raw, fields | ({'signature_ref'} if verify else set()))
                    named = {'kind':'verify' if verify else 'sign','key':raw['key_ref'],
                             'binder':bind('key:'+raw['key_ref'],core['binder']),
                             'message':raw['message_ref'],'output':raw['output_ref']}
                    if verify:named['signature'] = raw['signature_ref']
                    bound.add(raw['output_ref'])
                elif op == 'compare_bound_field':
                    exact(raw, {'kind','left_ref','right_ref'})
                    named = {'kind':'compare','left':raw['left_ref'],'right':raw['right_ref']}
                elif op in {'emit_running','emit_commit','emit_secret'}:
                    exact(raw, {'kind','event_id'});event = env.events[raw['event_id']]
                    require(actor in event['emitter_roles'], 'event_role', 'event actor not authorized')
                    same(event['kind'], {'emit_running':'running','emit_commit':'commit','emit_secret':'secret'}[op], 'event kind')
                    named = {'kind':'emit','signature':signature('Event_'+raw['event_id'], len(event['arguments'])),
                             'fields':list(event['arguments']),'verified':list(event.get('guard_verified',[]))}
                elif op == 'terminate':
                    exact(raw, {'kind'});named = {'kind':'terminate'}
                else:
                    raise ProofInputError('source_contract.unsupported_operation','source operation has no named interpretation')
                named_ops.append(named)
            completion_name = 'Event_HostStepReached_'+name
            shared = sorted(v for v in interfaces[name] if sum(v in s for s in interfaces.values()) > 1)
            initial_public, completion = deepcopy(public), True
        else:
            private = name
            public_keys = [k['name'] for k in named_keys if k['public_key'] and k['identity'] == private]
            require(len(public_keys) == 1, 'registration', 'one explicit paired public declaration required')
            actor = env.keys[private]['owner'];completion_name = 'Registered_'+private
            require(len(actual['operations']) == 1, 'registration', 'one registration operation required')
            allocation = bind('registration:'+private,actual['operations'][0]['binder'])
            named_ops = [{'kind':'register','private':private,'public':public_keys[0],
                          'binder':allocation,'event':signature(completion_name, 1)}]
            initial_public, shared, completion = [], [], False

        # Inert fill binders are ignored when that reference is already bound.
        # Reuse an existing binder spelling instead of inventing alias identities.
        replacements = {}
        for placeholder, number in inactive:
            resolved = origins.get(number, 'unused:'+str(number))
            replacements[placeholder] = resolved
            binders.setdefault(resolved,number)
        def replace(value):
            if type(value) is str:return replacements.get(value,value)
            if type(value) is list:return [replace(x) for x in value]
            if type(value) is dict:return {k:replace(v) for k,v in value.items()}
            return value
        named_program = {'maps':{'values':values,'roles':roles,'keys':keys,'states':states,
                                'binders':[[name,number] for name,number in sorted(binders.items())],'atoms':public},
                         'rule_id':rule_for(completion_name),'actor':actor,'keys':deepcopy(named_keys),
                         'states':deepcopy(named_states),'equality':signature('Eq',2),
                         'public_values':[[n,n] for n,_ in initial_public], 'operations':replace(named_ops),
                         'completion':completion,'completion_signature':signature(completion_name, len(shared) if completion else 1),
                         'completion_fields':shared}
        result['programs'].append({'source_kind':kind,'source_id':name,'actual_index':program_index,
                                   'named':named_program,'actual_program_sha256':canonical_sha256(actual)})
    result.update(status='closed_check_required',complete=True,
                  declaration_inventory=deepcopy(env.normalized),
                  source_step_order=[s['step_id'] for s in steps],
                  static_contract_scope={'threat':deepcopy(environment['threat_model']),
                    'goals':deepcopy(environment['security_goals']),
                    'semantics':deepcopy(environment['source_semantics']),
                    'note':'Python typed/source validation is trusted; these records alone are not Lean proofs'},
                  mathematical_scope='whole named operation/declaration evaluation and execution correspondence')
    return result


def _text(value):
    require(type(value) is str, 'render_type', 'named source string required')
    return json.dumps(value,ensure_ascii=False)


def _natural(value):
    require(type(value) is int and value >= 0, 'render_type', 'natural identity required')
    return str(value)


def _boolean(value):
    require(type(value) is bool, 'render_type', 'Boolean required')
    return 'true' if value else 'false'


def _list(values, render):return '['+', '.join(render(v) for v in values)+']'


def _signature(row):
    require(row['kind'] in {'ordinary','fresh','input','output'},'render_kind','known fact kind required')
    return '{name := '+_natural(row['fact_id'])+', arity := '+_natural(row['arity'])+', persistent := '+_boolean(row['persistent'])+', kind := .'+row['kind']+'}'


def _named_op(op):
    kind = op['kind'];text = lambda name:_text(op[name])
    pairs = lambda xs:_list(xs,lambda pair:'('+_text(pair[0])+', '+_text(pair[1])+')')
    if kind == 'receive':return '.receive '+text('receiver')+' '+pairs(op['fields'])
    if kind == 'build':return '.build '+text('output')+' '+_list(op['fields'],_text)
    if kind == 'sign':return '.sign '+' '.join(text(k) for k in ('key','binder','message','output'))
    if kind == 'verify':return '.verify '+' '.join(text(k) for k in ('key','binder','signature','message','output'))
    if kind == 'compare':return '.compare '+text('left')+' '+text('right')
    if kind == 'emit':return '.emit ('+_signature(op['signature'])+') '+_list(op['fields'],_text)+' '+_list(op['verified'],_text)
    if kind == 'send':return '.send '+text('sender')+' '+_list(op['fields'],_text)
    if kind == 'terminate':return '.terminate'
    if kind == 'fresh':return '.fresh '+' '.join(text(k) for k in ('creator','reference','binder'))
    if kind == 'read':return '.read '+text('state')+' '+_boolean(op['consume'])+' '+pairs(op['bindings'])
    if kind == 'create':return '.create '+text('state')
    if kind == 'register':return '.register '+' '.join(text(k) for k in ('private','public','binder'))+' ('+_signature(op['event'])+')'
    raise ProofInputError('source_contract.render_operation','unknown named operation')


def _named_program(p):
    maps='{'+', '.join(key+' := '+_list(p['maps'][key],lambda x:'('+_text(x[0])+', '+_natural(x[1])+')') for key in ('values','roles','keys','states','binders','atoms'))+'}'
    keys=_list(p['keys'],lambda k:'{name := '+_text(k['name'])+', owner := '+_text(k['owner'])+', identity := '+_text(k['identity'])+', publicKey := '+_boolean(k['public_key'])+', signature := '+_signature(k['signature'])+'}')
    states=_list(p['states'],lambda s:'{name := '+_text(s['name'])+', owner := '+_text(s['owner'])+', access := '+_list(s['access'],_text)+', fields := '+_list(s['fields'],_text)+', signature := '+_signature(s['signature'])+'}')
    return '{maps := '+maps+', ruleId := '+_natural(p['rule_id'])+', actor := '+_text(p['actor'])+', keys := '+keys+', states := '+states+', equality := '+_signature(p['equality'])+', publicValues := '+_list(p['public_values'],lambda x:'('+_text(x[0])+', '+_text(x[1])+')')+', operations := '+_list(p['operations'],_named_op)+', completion := '+_boolean(p['completion'])+', completionSignature := '+_signature(p['completion_signature'])+', completionFields := '+_list(p['completion_fields'],_text)+'}'


def lean_contract_declarations(contract):
    """Closed certificate checks; the generic semantic theorem is independent."""
    if not contract['complete']:return ''
    source='\n'
    for row in contract['programs']:
        i=_natural(row['actual_index']);name='actualNamedContract'+i;check='actualNamedContractCheck'+i
        source+='def '+name+' : SourceContractV7.Program := '+_named_program(row['named'])+'\n'
        source+='theorem '+check+' : SourceContractV7.checkB '+name+' sourceTransaction'+i+' = true := by decide\n'
        source+='theorem actualNamedEvaluation'+i+' (valuation) : SourceContractV7.evaluate '+name+' valuation = SourceStatefulV6.evaluate sourceTransaction'+i+' valuation :=\n  SourceContractV7.checked_evaluate '+name+' sourceTransaction'+i+' '+check+' valuation\n'
        source+='#print axioms '+check+'\n#print axioms actualNamedEvaluation'+i+'\n'
    source+='def actualNamedContracts : List SourceContractV7.Program := ['+', '.join('actualNamedContract'+str(r['actual_index']) for r in contract['programs'])+']\n'
    source+='theorem actualNamedContractsChecked : SourceContractV7.listCheckB actualNamedContracts sourceTransactions = true := by decide\n'
    source+='theorem actualNamedRunCorrespondence : SourceContractV7.Run actualNamedContracts before trace after ↔ SourceStatefulV6.SourceRun sourceTransactions before trace after :=\n  SourceContractV7.checked_run_iff actualNamedContracts sourceTransactions actualNamedContractsChecked before trace after\n'
    source+='#print axioms actualNamedContractsChecked\n#print axioms actualNamedRunCorrespondence\n'
    return source


def required_contract_declarations(contract):
    if not contract['complete']:
        return []
    return [name+str(row['actual_index']) for row in contract['programs']
            for name in ('actualNamedContractCheck','actualNamedEvaluation')] + [
                'actualNamedContractsChecked','actualNamedRunCorrespondence']
