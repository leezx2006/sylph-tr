"""Offline V6 source transactions, real rule inventory and actual formula ASTs.

The original environment/plan and independently parsed target remain distinct.
No production gate uses this exporter; requests confer no proof authority.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.compiler.symbols import source_variable_symbols
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.canonical_bisimulation import lean_bisimulation_declarations
from sylph_tr.verification.canonical_source_obligations import BridgeRejected, require
from sylph_tr.verification.checker_sources import source_manifest
from sylph_tr.verification.source_atomic_instance import _nat, _sig, _seq, _op, _program, SUPPORTED
from sylph_tr.verification.authentication_input_contract import prepare_contract, lean_declarations
from sylph_tr.verification.authentication_proposals import prepare_profiles
from sylph_tr.verification.source_contract_v7 import prepare_source_contract, lean_contract_declarations
from sylph_tr.verification.actual_surface_contract import prepare_surface
from sylph_tr.verification.surface_syntax_certificate import prepare_syntax, lean_syntax_declarations
from sylph_tr.verification.rule_core_certificate import prepare_rule_core, lean_rule_core_declarations
from sylph_tr.verification.full_theory_certificate import prepare_full_theory, lean_full_theory_declarations, lean_execution_declarations
from sylph_tr.verification.reference_syntax_certificate import prepare_reference, reference_identity, lean_reference_declarations
from sylph_tr.verification.intruder_reference_certificate import prepare_intruder, intruder_reference_identity, lean_intruder_declarations

ROOT = Path(__file__).resolve().parents[3]
VERSION = 'sylph-tr.source-stateful-refinement/1.9'
MODULES = ('WorldEquivalenceV6', 'RegistryProvenanceV6', 'IntruderExposureV6', 'KeySecrecyV6',
           'SourceStatefulV6', 'SourceComparisonV6', 'SourceRepairV13', 'SourceReflectionV6', 'FormulaSemanticsV6', 'ConcreteExecutionV6',
           'ExistentialFormulaV6', 'EqualityRestrictionV6', 'VerificationOriginV6',
           'AuthenticationInputV6', 'GuardRestrictionV6', 'AuthenticationOriginV6',
           'ChallengeUniquenessV6', 'AuthenticationFormulaV6', 'SourceContractV7', 'SurfaceSyntaxV8', 'RuleCoreV9', 'FormulaSyntaxV10', 'FullTheoryV10', 'RuleExecutionV10', 'ReferenceSyntaxV11', 'SigningReferenceV11', 'ReferenceIntruderV12', 'SortedSubstitutionV12', 'ReferenceExecutionV12')
OPERATIONS = SUPPORTED | {'fresh_value', 'create_state', 'consume_state', 'read_persistent_state'}
REMAINING = ['source_JSON_parser_schema_and_named_declaration_translation_soundness',
    'Verified_and_equality_capability_state_transfer', 'all_initialization_and_compromise_encryption_features',
    'official_parser_and_full_MSR_implementation_connection',
    'actual_protocol_TargetSafe_and_independent_fidelity']


def checker_files():
    files = source_manifest(ROOT)
    files.update(reference_identity())
    files.update(intruder_reference_identity())
    for name in ('SourceAtomicV5', *MODULES):
        rel = 'formal/SylphTRFormal/' + name + '.lean'
        files[rel] = hashlib.sha256((ROOT/rel).read_bytes()).hexdigest()
    for rel in ('src/sylph_tr/verification/source_atomic_instance.py',
                'tools/evaluation/check_source_proof_bundle.py',
                'tools/evaluation/export_source_stateful_v6.py',
                'src/sylph_tr/verification/proof_input_json.py',
                'src/sylph_tr/verification/authentication_input_contract.py',
                'src/sylph_tr/verification/authentication_proposals.py',
                'src/sylph_tr/verification/source_contract_v7.py',
                'src/sylph_tr/verification/actual_surface_contract.py',
                'src/sylph_tr/verification/surface_syntax_certificate.py',
                'src/sylph_tr/verification/rule_core_certificate.py',
                'src/sylph_tr/verification/full_theory_certificate.py',
                'src/sylph_tr/verification/reference_syntax_certificate.py',
                'src/sylph_tr/verification/intruder_reference_certificate.py',
                'src/sylph_tr/verification/lean_development.py',
                'src/sylph_tr/verification/source_proof_bundle.py',
                'src/sylph_tr/verification/source_stateful_v6.py'):
        files[rel] = hashlib.sha256((ROOT/rel).read_bytes()).hexdigest()
    return dict(sorted(files.items()))


def prepare(environment, plan, projection):
    env = validate_requirement_environment(environment)
    lowered = lower_candidate(environment, plan, projection=projection)
    witness = lowered['witness']
    atoms, facts = witness['public_atoms'], witness['surface']['facts']
    refs = {name: index for index, name in enumerate(sorted(env.values))}
    keys = {name: index for index, name in enumerate(sorted(env.keys))}
    state_ids = {name: index for index, name in enumerate(sorted(env.states))}
    symbols = source_variable_symbols(env.values)
    rules = {row['rule_name']: row for row in witness['rule_mapping']}

    def signature(name):
        rows = [row['signature'] for row in facts if row['signature']['name'] == name]
        require(bool(rows) and all(row == rows[0] for row in rows), 'v6.signature', 'one complete actual signature required: '+name)
        return deepcopy(rows[0])

    def atom(name):
        require(name in atoms, 'v6.atom', 'missing actual public atom: '+name)
        return atoms[name]

    def role(name): return atom("'"+name+"'")

    key_rows, identities = [], {}
    for name, key in sorted(env.keys.items()):
        if key['kind'] == 'signing_private': private = name
        elif key['kind'] == 'verification_public':
            candidates = [ref for ref, row in env.keys.items() if row['kind']=='signing_private' and row['owner']==key['owner']]
            private = key.get('paired_with') or (candidates[0] if len(candidates)==1 else None)
        else: raise BridgeRejected('v6.key_kind', 'only ordinary signing is currently interpreted', unsupported=True)
        require(private in env.keys, 'v6.key_identity', 'exact paired private declaration required')
        identities[name] = private
        key_rows.append({'reference':keys[name], 'source_key_ref':name, 'owner':role(key['owner']),
            'identity':keys[private], 'public_key':key['kind']=='verification_public',
            'signature':signature(('Pk_' if key['kind']=='verification_public' else 'Ltk_')+private)})

    states=[]
    for name, state in sorted(env.states.items()):
        states.append({'reference':state_ids[name], 'source_state_id':name, 'owner':role(state['owner']),
            'access':sorted({role(state['owner']), *map(role,state.get('access_roles',[]))}),
            'signature':signature('State_'+name), 'fields':[refs[ref] for ref in state['fields']]})

    interfaces={}
    for step in plan['steps']:
        interface=set()
        for op in step['operations']:
            if op['kind'] in {'receive_message','send_message'}: interface.update(env.messages[op['message_id']]['fields'])
            elif op['kind'] in {'create_state','consume_state','read_persistent_state'}: interface.update(env.states[op['state_id']]['fields'])
        interfaces[step['step_id']]=interface-env.public_values

    programs, boundaries = [], []
    for step in plan['steps']:
        outside=sorted({op['kind'] for op in step['operations']}-OPERATIONS)
        carried_verified=[op['state_id'] for op in step['operations'] if op['kind'] in {'consume_state','read_persistent_state'}
            and any(env.values[ref].kind=='Verified' for ref in env.states[op['state_id']]['fields'])]
        if outside or carried_verified:
            boundaries.append({'source_kind':'step','source_id':step['step_id'],'operations_sha256':canonical_sha256(step['operations']),
                'reason':'unsupported operations or carried verification capabilities','operations':outside,'carried_verified_states':carried_verified})
            continue
        mapping=rules['Step_'+step['step_id']]
        bound=set(env.public_values)

        def binder(ref, sort='message'):
            selected=[row for row in mapping['binders'] if row['name']==symbols.get(ref,ref) and row['sort']==sort]
            require(len(selected)==1,'v6.binder','one exact actual binder required: '+ref)
            return selected[0]['binder_id']

        def key_binder(key_ref):
            key=next(row for row in key_rows if row['source_key_ref']==key_ref)
            selected=[row for row in facts if row['rule']==mapping['rule_id'] and row['position']=='premise' and row['signature']==key['signature']]
            require(len(selected)==1 and len(selected[0]['arguments'])==2,'v6.key_binding','one exact key material premise required')
            material=selected[0]['arguments'][1]
            require(material.get('kind')=='var' and material.get('sort')=='message','v6.key_binding','message binder required')
            return material['binder']

        def value_refs(names):
            require(all(name in bound for name in names),'v6.source_scope','raw source use precedes binding')
            return [refs[name] for name in names]

        operations=[]
        for raw in step['operations']:
            kind=raw['kind']
            if kind=='fresh_value':
                ref=raw['value_ref']
                require(env.value_creators[ref] is not None,'v6.creator','fresh declaration must have an actor')
                operations.append({'kind':'fresh','creator':role(env.value_creators[ref]),'reference':refs[ref],'binder':binder(ref,'fresh')})
                bound.add(ref); continue
            if kind in {'create_state','consume_state','read_persistent_state'}:
                state=env.states[raw['state_id']]
                if kind=='create_state':
                    value_refs(state['fields'])
                    operations.append({'kind':'create','state':state_ids[raw['state_id']]})
                else:
                    bindings=[[refs[ref],binder(ref) if ref not in bound else 0] for ref in state['fields']]
                    operations.append({'kind':'read','state':state_ids[raw['state_id']],'consume':kind=='consume_state','bindings':bindings})
                    bound.update(state['fields'])
                continue
            if kind=='receive_message':
                message=env.messages[raw['message_id']]
                fields=message.get('receive_fields',message['fields'])
                op={'kind':'receive','receiver':role(message['receiver']),
                    'fields':[[refs[ref],binder(ref) if ref not in bound else 0] for ref in fields]}
                bound.update(fields)
            elif kind in {'build_transcript','bind_identity','bind_context'}:
                fields=raw['components'] if kind=='build_transcript' else [raw['transcript_ref'],raw['identity_ref' if kind=='bind_identity' else 'context_ref']]
                op={'kind':'build','fields':value_refs(fields),'output':refs[raw['output_ref']]}; bound.add(raw['output_ref'])
            elif kind in {'sign_registered','verify_registered_signature'}:
                value_refs([raw['message_ref']]+([raw['signature_ref']] if kind=='verify_registered_signature' else []))
                op={'kind':'sign' if kind=='sign_registered' else 'verify','key_ref':keys[raw['key_ref']],
                    'binder':key_binder(raw['key_ref']),'message':refs[raw['message_ref']],'output':refs[raw['output_ref']]}
                if kind=='verify_registered_signature': op['signature']=refs[raw['signature_ref']]
                bound.add(raw['output_ref'])
            elif kind=='compare_bound_field':
                left,right=value_refs([raw['left_ref'],raw['right_ref']]); op={'kind':'compare','left':left,'right':right}
            elif kind.startswith('emit_'):
                event=env.events[raw['event_id']]
                op={'kind':'emit','signature':signature('Event_'+raw['event_id']),'fields':value_refs(event['arguments']),
                    'verified':value_refs(event.get('guard_verified',[]))}
            elif kind=='send_message':
                message=env.messages[raw['message_id']]; op={'kind':'send','sender':role(message['sender']),'fields':value_refs(message['fields'])}
            else:
                require(kind=='terminate','v6.operation','unhandled original operation'); op={'kind':'terminate'}
            operations.append({'kind':'core','operation':op})
        shared=sorted(ref for ref in interfaces[step['step_id']] if sum(ref in names for names in interfaces.values())>1)
        base={'rule_id':mapping['rule_id'],'actor':role(step['role']),'keys':deepcopy(key_rows),
            'equality':signature('Eq'),'public_values':[[refs[name],atom("'"+name+"'")] for name in sorted(env.public_values)],
            'operations':[],'completion':signature('Event_HostStepReached_'+step['step_id']),'completion_fields':value_refs(shared)}
        programs.append({'source_kind':'step','source_id':step['step_id'],'base':base,'states':deepcopy(states),
            'operations':operations,'completion':True,'source_operations_sha256':canonical_sha256(step['operations'])})

    registrations=deepcopy(witness['trace_refinement']['registration_provenance']['registrations'])
    for registration in registrations:
        private=registration['source_key_id']; declaration=env.keys[private]
        public=[name for name in keys if env.keys[name]['kind']=='verification_public' and identities[name]==private]
        if declaration.get('initialization','repeatable')!='repeatable' or not public:
            boundaries.append({'source_kind':'key_initialization','source_id':private,'reason':'initialization mode or absent paired public declaration outside this setup interpreter'})
            continue
        base={'rule_id':registration['setup_rule'],'actor':registration['owner'],'keys':deepcopy(key_rows),
            'equality':signature('Eq'),'public_values':[],'operations':[],'completion':signature('Registered_'+private),'completion_fields':[]}
        programs.append({'source_kind':'key_initialization','source_id':private,'base':base,'states':deepcopy(states),
            'operations':[{'kind':'register','private_ref':keys[private],'public_ref':keys[public[0]],'binder':registration['binder'],
                           'event':signature('Registered_'+private)}], 'completion':False,
            'source_declaration_sha256':canonical_sha256(declaration)})
    covered_ids={program['base']['rule_id'] for program in programs}
    uncovered_rules=[row['rule_name'] for row in witness['rule_mapping'] if row['rule_id'] not in covered_ids]
    units,_=actual_units(projection['compiled_protocol'],env.protocol_id)
    formulas=[deepcopy(unit) for unit in units if unit['kind'] in {'restriction','lemma'}]
    value={'schema_version':VERSION,'binding':{'environment_sha256':canonical_sha256(env.normalized),'plan_sha256':canonical_sha256(plan),
        'ir_sha256':canonical_sha256(projection['typed_action_ir']),'model_sha256':text_sha256(projection['compiled_protocol']['model_spthy']),
        'checker_files':checker_files()},'value_references':refs,'key_references':keys,'state_references':state_ids,
        'public_atoms':deepcopy(atoms),'actual_facts':deepcopy(facts),'programs':programs,'registrations':registrations,
        'boundaries':boundaries,'uncovered_candidate_rules':uncovered_rules,
        'actual_target':{'target_rules':deepcopy(witness['bidirectional_refinement']['target_rules']),
                         'true_atom':witness['bidirectional_refinement']['true_atom']},
        'actual_formulas':formulas,'equality_signature':signature('Eq'),'remaining':list(REMAINING),'discharged_blockers':[],
        'official_Tamarin_refinement_proved':False,'protocol_security_proved':False,'proof_authority':'none'}
    value['formula_encodings']=[]
    for unit in formulas:
        try:
            value['formula_encodings'].append(encode_formula(unit,value))
        except BridgeRejected as error:
            value['formula_encodings'].append({'name':unit['name'],'status':'unsupported','reason':error.code,
                'actual_formula_sha256':canonical_sha256(unit)})
    def input_contains(wanted, term):
        return wanted == term or (term.get('kind') == 'pair' and (
            input_contains(wanted, term['left']) or input_contains(wanted, term['right'])))

    def opaque_or_fresh(term,rule,setup):
        kind=term['kind']
        if kind=='atom': return True
        if kind=='pair': return opaque_or_fresh(term['left'],rule,setup) and opaque_or_fresh(term['right'],rule,setup)
        if (kind,term.get('symbol')) in {('app1',0),('app2',1),('app3',2)}: return True
        return ((kind=='var' and term['sort']=='fresh' and rule['rule_id']!=setup and term['binder'] in rule['fresh_binders'])
                or any(input_contains(term, actual_input) for actual_input in rule['inputs']))
    value['key_secrecy_profiles']=[{'source_key_id':row['source_key_id'],
        'eligible':all(opaque_or_fresh(term,rule,row['setup_rule']) for rule in value['actual_target']['target_rules'] for term in rule['outputs']),
        'scope':'candidate output schema must still be checked by a closed Lean theorem; not a security receipt'} for row in registrations]
    value['verification_origin_sites'] = _verification_sites(value)
    value['authentication_input_contract'] = prepare_contract(environment, plan, value)
    value['authentication_profiles'] = prepare_profiles(value, env.security_goals)
    value['source_contract_v7'] = prepare_source_contract(environment, plan, value)
    value['surface_contract'] = prepare_surface(projection['compiled_protocol']['model_spthy'], units,
        surface_mapping=projection['compiled_protocol'].get('surface_mapping'))
    value['surface_syntax'] = prepare_syntax(projection['compiled_protocol']['model_spthy'], value['surface_contract'])
    value['rule_core'] = prepare_rule_core(value['surface_syntax'], witness['rule_mapping'], atoms, facts, value['actual_target'])
    value['full_theory'] = prepare_full_theory(projection['compiled_protocol']['model_spthy'], value['surface_syntax'], value['rule_core'], value['formula_encodings'])
    value['reference_connection'] = prepare_reference(value['full_theory'])
    value['intruder_connection'] = prepare_intruder(value)
    return value


def _verification_sites(value):
    """Locate actual verification guards, without constructing expected rules.

    These are certificate proposals. Lean independently checks network pair
    projection, the guard and the registered public-key premise at each site.
    Sites outside the sufficient private-key output profile remain explicit.
    """
    sites = []
    for rule_index, rule in enumerate(value['actual_target']['target_rules']):
        for equality_index, (left, right) in enumerate(rule['equalities']):
            if left.get('kind') != 'app3' or left.get('symbol') != 2:
                continue
            matches = []
            if right == {'kind': 'atom', 'slot': value['actual_target']['true_atom']}:
                public_key = left['arguments'][2]
                for index, registration in enumerate(value['registrations']):
                    premise = {'signature': registration['public_signature'], 'arguments': [
                        {'kind': 'atom', 'slot': registration['owner']}, public_key]}
                    if premise in rule['persistent_premises']:
                        matches.append(index)
            eligible = len(matches) == 1 and value['key_secrecy_profiles'][matches[0]]['eligible']
            sites.append({'rule_index': rule_index, 'rule_id': rule['rule_id'],
                'equality_index': equality_index, 'registration_index': matches[0] if len(matches) == 1 else None,
                'eligible': eligible, 'status': 'closed_check_required' if eligible else 'unsupported_site',
                'reason': None if eligible else 'registered_key_or_private_secrecy_profile_missing',
                'actual_rule_sha256': canonical_sha256(rule), 'actual_guard_sha256': canonical_sha256([left, right]),
                'scope': 'prior signature-bearing knowledge in the custom core; not Running/Commit authentication'})
    return sites


def verify_binding(value,environment,plan,projection):
    require(value==prepare(environment,plan,projection),'v6.binding','changed input, scope, source, actual formula or identity')
    return True


def _state(state):
    return ('{reference := '+_nat(state['reference'])+', owner := '+_nat(state['owner'])+', access := '+_seq(state['access'],_nat)
        +', signature := '+_sig(state['signature'])+', fields := '+_seq(state['fields'],_nat)+'}')


def _operation(op):
    kind=op['kind']
    if kind=='core': return '.core ('+_op(op['operation'])+')'
    if kind=='fresh': return '.fresh '+' '.join(_nat(op[key]) for key in ('creator','reference','binder'))
    if kind=='create': return '.create '+_nat(op['state'])
    if kind=='read':
        require(type(op['consume']) is bool,'v6.operation','consume must be Boolean')
        return '.read '+_nat(op['state'])+' '+str(op['consume']).lower()+' '+_seq(op['bindings'],lambda pair:'('+_nat(pair[0])+', '+_nat(pair[1])+')')
    require(kind=='register','v6.operation','unknown encoded operation')
    return '.register '+' '.join(_nat(op[key]) for key in ('private_ref','public_ref','binder'))+' ('+_sig(op['event'])+')'


def _transaction(program):
    require(type(program['completion']) is bool,'v6.completion','completion must be Boolean')
    return ('{base := '+_program(program['base'])+', states := '+_seq(program['states'],_state)
        +', operations := '+_seq(program['operations'],_operation)+', completion := '+str(program['completion']).lower()+'}')


def _registration(row):
    return ('{setupRule := '+_nat(row['setup_rule'])+', owner := '+_nat(row['owner'])+', binder := '+_nat(row['binder'])
        +', privateSig := '+_sig(row['private_signature'])+', publicSig := '+_sig(row['public_signature'])+'}')


def encode_formula(unit,value):
    """Encode the independently parsed formula without using a supplied AST."""
    message_ids,time_ids={},{}

    def gather(node):
        if isinstance(node,list):
            for child in node: gather(child)
        elif isinstance(node,dict):
            if node.get('kind')=='quantifier':
                for variable in node['variables']:
                    table=time_ids if variable['sort']=='time' else message_ids
                    table.setdefault(variable['name'],len(table))
            for child in node.values():
                if isinstance(child,(dict,list)): gather(child)
    gather(unit['formula'])

    def time(token,scope):
        require(token.startswith('#') and token[1:] in scope,'v6.formula_time','unbound or mistyped timepoint')
        return time_ids[token[1:]]

    def expression(token,scope):
        if token=='true': return {'kind':'truth'}
        if token.startswith("'"):
            require(token in value['public_atoms'],'v6.formula_atom','missing literal public name')
            return {'kind':'publicName','value':value['public_atoms'][token]}
        require(token in scope,'v6.formula_message','unbound or unsupported message expression')
        return {'kind':'bound','value':message_ids[token]}

    def walk(node,messages,times):
        kind=node['kind']
        if kind=='boolean': return {'kind':'boolean','value':node['value']}
        if kind=='quantifier':
            require(node['quantifier'] in {'all','exists'},'v6.formula_quantifier','unknown quantifier')
            m,t=set(messages),set(times)
            for variable in node['variables']:
                require(variable['sort'] in {'time','message'},'v6.formula_sort','unknown binder sort')
                (t if variable['sort']=='time' else m).add(variable['name'])
            body=walk(node['body'],m,t)
            for variable in reversed(node['variables']):
                is_time=variable['sort']=='time'
                name=('all' if node['quantifier']=='all' else 'exists')+('Time' if is_time else 'Message')
                body={'kind':name,'variable':(time_ids if is_time else message_ids)[variable['name']],'body':body}
            return body
        if kind=='action':
            fact=node['fact']
            selected=[row['signature'] for row in value['actual_facts'] if row['signature']['name']==fact['name']]
            require(bool(selected) and all(row==selected[0] for row in selected),'v6.formula_action','no exact actual action signature')
            require(not fact['persistent'] and selected[0]['arity']==len(fact['arguments']),'v6.formula_arity','action header mismatch')
            return {'kind':'action','signature':deepcopy(selected[0]),'arguments':[expression(arg,messages) for arg in fact['arguments']],
                    'time':time(node['timepoint'],times)}
        if kind=='order':
            require(node['operator']=='<','v6.formula_order','unsupported time relation')
            return {'kind':'before','left':time(node['left'],times),'right':time(node['right'],times)}
        if kind=='equality':
            require(node['operator'] in {'=','!='},'v6.formula_equality','unknown equality relation')
            timed=node['left'].startswith('#') or node['right'].startswith('#')
            encoded={'kind':'timeEqual' if timed else 'messageEqual',
                'left':time(node['left'],times) if timed else expression(node['left'],messages),
                'right':time(node['right'],times) if timed else expression(node['right'],messages)}
            return {'kind':'neg','body':encoded} if node['operator']=='!=' else encoded
        if kind=='not': return {'kind':'neg','body':walk(node['operand'],messages,times)}
        if kind in {'and','or'}:
            require(len(node['operands'])>=2,'v6.formula_boolean','nonbinary connective needs at least two operands')
            result=walk(node['operands'][0],messages,times)
            for operand in node['operands'][1:]:
                result={'kind':'conj' if kind=='and' else 'disj','left':result,'right':walk(operand,messages,times)}
            return result
        require(kind in {'implies','iff'},'v6.formula_kind','unsupported formula node')
        return {'kind':'imp' if kind=='implies' else 'equiv','left':walk(node['left'],messages,times),'right':walk(node['right'],messages,times)}
    return {'name':unit['name'],'status':'encoded','declaration_kind':unit['kind'],
        'trace_quantifier':unit.get('trace_quantifier'),'actual_formula_sha256':canonical_sha256(unit),
        'message_identifiers':message_ids,'time_identifiers':time_ids,'formula':walk(unit['formula'],set(),set())}


def _expression(expr):
    require(expr['kind'] in {'bound','publicName','truth'},'v6.formula_expr','unsupported expression')
    return '.'+expr['kind']+(' '+_nat(expr['value']) if expr['kind']!='truth' else '')


def _formula(node):
    kind=node['kind']
    if kind=='boolean':
        require(type(node['value']) is bool,'v6.formula_bool','Boolean required')
        return '.boolean '+str(node['value']).lower()
    if kind=='action': return '.action ('+_sig(node['signature'])+') '+_seq(node['arguments'],lambda x:'('+_expression(x)+')')+' '+_nat(node['time'])
    if kind=='messageEqual': return '.messageEqual ('+_expression(node['left'])+') ('+_expression(node['right'])+')'
    if kind in {'timeEqual','before'}: return '.'+kind+' '+_nat(node['left'])+' '+_nat(node['right'])
    if kind=='neg': return '.neg ('+_formula(node['body'])+')'
    if kind in {'conj','disj','imp','equiv'}: return '.'+kind+' ('+_formula(node['left'])+') ('+_formula(node['right'])+')'
    require(kind in {'allMessage','existsMessage','allTime','existsTime'},'v6.formula_kind','unknown encoded node')
    return '.'+kind+' '+_nat(node['variable'])+' ('+_formula(node['body'])+')'


def _proof_bodies(value):
    require(value['binding']['checker_files']==checker_files(),'v6.source_changed','proof source changed after preparation')
    names=('MessageTheoryV4','AdversaryV4','CanonicalTraceV4','PropertySemanticsV4','SourceAtomicV5',*MODULES)
    bodies=[]
    for name in names:
        body=(ROOT/'formal/SylphTRFormal'/(name+'.lean')).read_text(encoding='utf-8')
        lines=body.splitlines(keepends=True)
        while lines and lines[0].startswith('import '): lines.pop(0)
        require(not any(line.startswith('import ') for line in lines),'v6.module','unexpected non-leading dependency')
        bodies.append(''.join(lines))
    return 'import SylphTRFormal.TamarinConstruction\n'+'\n'.join(bodies)


def _concrete_execution(value):
    """Propose a bound public flow; Lean checks every source transaction.

    Values crossing phases are read from Lean's evaluated source locals, not
    precomputed Python expected terms. This is a specific existential witness.
    """
    programs=value['programs']
    by_id={(row['source_kind'],row['source_id']):(i,row) for i,row in enumerate(programs)}
    # Select the finite public witness by actual operation roles, never by
    # example-specific variable or step names. This remains a proposal only;
    # executionB checks its fresh allocation, DY inputs and actual guards.
    setup = [key for key, (_, p) in by_id.items() if p['source_kind'] == 'key_initialization']
    def core_kind(p, kind):
        return any(o['kind'] == 'core' and o['operation']['kind'] == kind for o in p['operations'])
    challenge = [key for key, (_, p) in by_id.items() if p['source_kind']=='step' and any(o['kind']=='fresh' for o in p['operations'])]
    signer = [key for key, (_, p) in by_id.items() if p['source_kind']=='step' and core_kind(p,'sign')]
    verifier = [key for key, (_, p) in by_id.items() if p['source_kind']=='step' and core_kind(p,'verify')]
    if any(len(rows) != 1 for rows in (setup,challenge,signer,verifier)): return ''
    required = setup + challenge + signer + verifier
    if len(set(required)) != 4 or value['uncovered_candidate_rules'] or set(by_id)!=set(required): return ''
    if len(value['registrations'])!=1 or len(value['state_references'])!=1: return ''
    source=''
    operations_by_phase=[]
    phase_bound=[]
    for phase,key in enumerate(required):
        index,program=by_id[key]
        bindings=[]
        bound={ref for ref,_ in program['base']['public_values']}

        def bind_input(ref,binder):
            if ref in bound: return
            prior=[i for i,refs in enumerate(phase_bound) if ref in refs]
            if not prior: raise BridgeRejected('v6.execution_proposal','no earlier evaluated source value for proposed input',unsupported=True)
            prior_phase=prior[-1]
            bindings.append((binder,'(SourceAtomicV5.lookup proposedEffect'+str(prior_phase)+'.core.locals '+_nat(ref)+').getD .truth'))
            bound.add(ref)

        for op in program['operations']:
            kind=op['kind']
            if kind=='register': bindings.append((op['binder'],'.freshName 0'))
            elif kind=='fresh': bindings.append((op['binder'],'.freshName 1')); bound.add(op['reference'])
            elif kind=='read':
                for ref,binder in op['bindings']: bind_input(ref,binder)
            elif kind=='core':
                core=op['operation']
                if core['kind']=='receive':
                    for ref,binder in core['fields']: bind_input(ref,binder)
                elif core['kind'] in {'sign','verify'}:
                    bindings.append((core['binder'],'.freshName 0' if core['kind']=='sign' else '.pk (.freshName 0)'))
                    bound.add(core['output'])
                elif core['kind']=='build': bound.add(core['output'])
        deduplicated={}
        for binder,term in bindings:
            require(binder not in deduplicated or deduplicated[binder]==term,'v6.execution_binding','inconsistent proposed ground binding')
            deduplicated[binder]=term
        phase_bound.append(bound)
        operations_by_phase.append((index,program))
        source+='\ndef proposedBindings'+str(phase)+' : List (Nat × MessageTheoryV4.Term) := ['+', '.join('('+_nat(binder)+', '+term+')' for binder,term in deduplicated.items())+']\n'
        before='CanonicalTraceV4.initialState MessageTheoryV4.Term' if phase==0 else 'proposedAfter'+str(phase-1)
        remainder='[]' if phase in {0,1,3} else '('+before+').linear'
        names='[0]' if phase==0 else '[1]' if phase==1 else '[]'
        source+='def proposedBefore'+str(phase)+' := '+before+'\n'
        source+='def proposedEffect'+str(phase)+' : SourceStatefulV6.Effect := (SourceStatefulV6.evaluate sourceTransaction'+str(index)+' (ConcreteExecutionV6.valuation proposedBindings'+str(phase)+')).getD {}\n'
        source+='def proposedEvents'+str(phase)+' := proposedEffect'+str(phase)+'.core.events.map SourceAtomicV5.normalizeFact\n'
        source+='def proposedAfter'+str(phase)+' := SourceStatefulV6.resultState proposedBefore'+str(phase)+' proposedEffect'+str(phase)+' '+remainder+' '+names+'\n'
        source+='theorem proposedExecutionCheck'+str(phase)+' : ConcreteExecutionV6.executionB sourceTransaction'+str(index)+' proposedBindings'+str(phase)+' proposedBefore'+str(phase)+' proposedEvents'+str(phase)+' proposedAfter'+str(phase)+' '+remainder+' '+names+' = true := by decide\n'
        source+='#print axioms proposedExecutionCheck'+str(phase)+'\n'
    source+='\ndef proposedTrace := [proposedEvents0, proposedEvents1, proposedEvents2, proposedEvents3]\n'
    source+='theorem actualSourceOperationalRun : SourceStatefulV6.SourceRun sourceTransactions (CanonicalTraceV4.initialState _) proposedTrace proposedAfter3 := by\n'
    for phase,(index,_) in enumerate(operations_by_phase):
        source+='  refine .cons (.block sourceTransaction'+str(index)+' (by decide) (ConcreteExecutionV6.execution_sound proposedExecutionCheck'+str(phase)+')) ?_\n'
    source+='  exact .nil _\n#print axioms actualSourceOperationalRun\n'
    host=[(i,row) for i,row in enumerate(value['formula_encodings']) if row['name']=='HostDerivedExecutability' and row['status']=='encoded']
    if not host: return source
    formula_index,host=host[0]
    original=next(row['formula'] for row in value['actual_formulas'] if row['name']==host['name'])
    time_candidates={}

    def gather_times(node):
        if isinstance(node,list):
            for child in node: gather_times(child)
        elif isinstance(node,dict):
            if node.get('kind')=='action' and node['fact']['name'].startswith('Event_HostStepReached_'):
                step=node['fact']['name'][len('Event_HostStepReached_'):]
                chosen=next((phase for phase,(_,program) in enumerate(operations_by_phase) if program['source_kind']=='step' and program['source_id']==step),None)
                require(chosen is not None,'v6.execution_time','host event has no proposed phase')
                variable=node['timepoint'][1:]
                require(variable not in time_candidates or time_candidates[variable]==chosen,'v6.execution_time','timepoint names disagree')
                time_candidates[variable]=chosen
            for child in node.values():
                if isinstance(child,(dict,list)): gather_times(child)
    gather_times(original)
    values={}
    for name,identifier in host['message_identifiers'].items():
        require(name in value['value_references'],'v6.execution_message','unrecognized host message variable')
        ref=value['value_references'][name]
        prior=[phase for phase,refs in enumerate(phase_bound) if ref in refs]
        require(bool(prior),'v6.execution_message','host variable has no evaluated source value')
        values[identifier]='(SourceAtomicV5.lookup proposedEffect'+str(prior[-1])+'.core.locals '+_nat(ref)+').getD .truth'

    def witness(node):
        if node['kind']=='existsMessage': return '.message ('+values[node['variable']]+') ('+witness(node['body'])+')'
        if node['kind']=='existsTime':
            names=[name for name,index in host['time_identifiers'].items() if index==node['variable']]
            require(len(names)==1 and names[0] in time_candidates,'v6.execution_time','missing bound time witness')
            return '.time '+_nat(time_candidates[names[0]])+' ('+witness(node['body'])+')'
        return '.leaf'
    source+='def proposedFormulaWitness : ExistentialFormulaV6.Witness := '+witness(host['formula'])+'\n'
    source+='theorem actualExecutabilityFormulaCheck : ExistentialFormulaV6.checkB proposedTrace (fun _ => .publicName 0) (fun _ => 0) actualFormula'+str(formula_index)+' proposedFormulaWitness = true := by decide\n'
    source+='theorem actualExecutabilityFormula : FormulaSemanticsV6.Interpret AdversaryV4.sourceAlgebra proposedTrace actualFormula'+str(formula_index)+' (fun _ => .publicName 0) (fun _ => 0) :=\n'
    source+='  ExistentialFormulaV6.checkB_sound actualExecutabilityFormulaCheck\n'
    source+='theorem actualOperationalExecutability : ∃ trace after, CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace after ∧\n'
    source+='    FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra trace actualFormula'+str(formula_index)+' (fun _ => .publicConst 0) (fun _ => 0) := by\n'
    source+='  obtain ⟨trace, after, run, observations, _⟩ := actualFiniteRun actualSourceOperationalRun\n'
    source+='  exact ⟨trace, after, run, (FormulaSemanticsV6.interpretation_corresponds observations actualFormula'+str(formula_index)+' (fun _ => .publicName 0) (fun _ => 0)).mpr actualExecutabilityFormula⟩\n'
    source+='#print axioms actualExecutabilityFormulaCheck\n#print axioms actualExecutabilityFormula\n#print axioms actualOperationalExecutability\n'
    return source


def render(value, *, rejection_index=None, include_execution=True):
    source=_proof_bodies(value)+'\nopen SylphTRFormal\n'
    target={**value['actual_target'],'source_rules':[]}
    declarations=lean_bisimulation_declarations({'bidirectional_refinement':target},include_registration=False)
    source+=declarations[declarations.index('\ndef probeV4Target'):]
    for index,program in enumerate(value['programs']):
        source+='\ndef sourceTransaction'+str(index)+' : SourceStatefulV6.Program := '+_transaction(program)+'\n'
    source+='\ndef sourceTransactions : List SourceStatefulV6.Program := ['+', '.join('sourceTransaction'+str(i) for i in range(len(value['programs'])))+']\n'
    for index,program in enumerate(value['programs']):
        selected=[i for i,row in enumerate(target['target_rules']) if row['rule_id']==program['base']['rule_id']]
        require(len(selected)==1,'v6.rule','one actual rule required')
        actual='CanonicalTraceV4.mapRule MessageTheoryV4.decode (probeV4Target['+str(selected[0])+"]'(by decide))"
        if rejection_index is not None:
            if index!=rejection_index: continue
            source+='theorem actualSourceRejection'+str(index)+' : SourceStatefulV6.checkB sourceTransaction'+str(index)+' ('+actual+') = false := by decide\n#print axioms actualSourceRejection'+str(index)+'\n'
            break
        source+='theorem actualTransactionCheck'+str(index)+' : SourceStatefulV6.checkB sourceTransaction'+str(index)+' ('+actual+') = true := by decide\n#print axioms actualTransactionCheck'+str(index)+'\n'
    if rejection_index is None:
        source+='\ntheorem actualTransactionsChecked : SourceStatefulV6.Checked sourceTransactions probeV4Target := by\n'
        if not value['programs']:
            source+='  simp [SourceStatefulV6.Checked, sourceTransactions]\n'
        else:
            source+='  intro program present\n  simp only [sourceTransactions, List.mem_cons, List.not_mem_nil, or_false] at present\n'
            source+='  rcases present with '+' | '.join('rfl' for _ in value['programs'])+'\n'
            for index,program in enumerate(value['programs']):
                selected=next(i for i,row in enumerate(target['target_rules']) if row['rule_id']==program['base']['rule_id'])
                source+='  · exact ⟨probeV4Target['+str(selected)+"]'(by decide), by decide, actualTransactionCheck"+str(index)+'⟩\n'
        source+='theorem actualFiniteRun (run : SourceStatefulV6.SourceRun sourceTransactions before trace after) :\n'
        source+='    ∃ targetTrace next, CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.mapState MessageTheoryV4.encode before) targetTrace next ∧\n'
        source+='      WorldEquivalenceV6.BatchEquivalent (CanonicalTraceV4.mapTrace MessageTheoryV4.encode trace) targetTrace ∧ WorldEquivalenceV6.Equivalent (CanonicalTraceV4.mapState MessageTheoryV4.encode after) next :=\n'
        source+='  SourceStatefulV6.finite_run_simulates actualTransactionsChecked (WorldEquivalenceV6.equivalent_refl _) run\n#print axioms actualTransactionsChecked\n#print axioms actualFiniteRun\n'
        if not value['uncovered_candidate_rules']:
            source+='theorem actualAllRulesCovered : ∀ rule ∈ probeV4Target, ∃ program ∈ sourceTransactions, SourceStatefulV6.checkB program (CanonicalTraceV4.mapRule MessageTheoryV4.decode rule) = true := by decide\n#print axioms actualAllRulesCovered\n'
            source+='theorem actualSourceRunReflects (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target before trace after) :\n'
            source+='    ∃ sourceTrace next, SourceStatefulV6.SourceRun sourceTransactions (CanonicalTraceV4.mapState MessageTheoryV4.decode before) sourceTrace next ∧\n'
            source+='      WorldEquivalenceV6.BatchEquivalent (CanonicalTraceV4.mapTrace MessageTheoryV4.encode sourceTrace) trace ∧ WorldEquivalenceV6.Equivalent (CanonicalTraceV4.mapState MessageTheoryV4.encode next) after :=\n'
            source+='  SourceReflectionV6.target_run_reflects actualAllRulesCovered run\n#print axioms actualSourceRunReflects\n'
        for index,row in enumerate(value['registrations']):
            source+='\ndef actualRegistration'+str(index)+' : RegistryProvenanceV6.Registration := '+_registration(row)+'\n'
            source+='theorem actualRegistryCheck'+str(index)+' : RegistryProvenanceV6.checkB (probeV4Target.map (CanonicalTraceV4.mapRule MessageTheoryV4.decode)) actualRegistration'+str(index)+' = true := by decide\n#print axioms actualRegistryCheck'+str(index)+'\n'
            source+='theorem actualRegistryOrigin'+str(index)+' (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace after) (present : fact ∈ after.persistent) (relevant : RegistryProvenanceV6.Relevant actualRegistration'+str(index)+' (CanonicalTraceV4.mapFact MessageTheoryV4.decode fact)) :\n'
            source+='    RegistryProvenanceV6.Origin actualRegistration'+str(index)+' (CanonicalTraceV4.mapState MessageTheoryV4.decode after) (CanonicalTraceV4.mapFact MessageTheoryV4.decode fact) :=\n'
            source+='  RegistryProvenanceV6.checked_target_origin actualRegistryCheck'+str(index)+' run present relevant\n#print axioms actualRegistryOrigin'+str(index)+'\n'
            if value['key_secrecy_profiles'][index]['eligible']:
                source+='theorem actualKeySecrecyCheck'+str(index)+' : KeySecrecyV6.checkB (probeV4Target.map (CanonicalTraceV4.mapRule MessageTheoryV4.decode)) actualRegistration'+str(index)+' = true := by decide\n'
                source+='theorem actualPrivateKeySecret'+str(index)+' (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace after)\n'
                source+='    (present : RegistryProvenanceV6.privateFact actualRegistration'+str(index)+' (.freshName name) ∈ (CanonicalTraceV4.mapState MessageTheoryV4.decode after).persistent) :\n'
                source+='    ¬ AdversaryV4.DY AdversaryV4.targetAlgebra after.knowledge (.freshConst name) :=\n'
                source+='  KeySecrecyV6.target_registered_private_not_deducible actualKeySecrecyCheck'+str(index)+' run present\n'
                source+='#print axioms actualKeySecrecyCheck'+str(index)+'\n#print axioms actualPrivateKeySecret'+str(index)+'\n'
        for index,row in enumerate(value['formula_encodings']):
            if row['status']!='encoded': continue
            source+='\ndef actualFormula'+str(index)+' : FormulaSemanticsV6.Formula := '+_formula(row['formula'])+'\n'
            source+='theorem actualFormulaMeaning'+str(index)+' (same : WorldEquivalenceV6.BatchEquivalent (CanonicalTraceV4.mapTrace MessageTheoryV4.encode sourceTrace) targetTrace) :\n'
            source+='    FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra targetTrace actualFormula'+str(index)+' (fun n => MessageTheoryV4.encode (valuation n)) times ↔\n'
            source+='      FormulaSemanticsV6.Interpret AdversaryV4.sourceAlgebra sourceTrace actualFormula'+str(index)+' valuation times :=\n'
            source+='  FormulaSemanticsV6.interpretation_corresponds same actualFormula'+str(index)+' valuation times\n#print axioms actualFormulaMeaning'+str(index)+'\n'
            if not value['uncovered_candidate_rules']:
                existential=row['trace_quantifier']=='exists-trace'
                quantifier='∃' if existential else '∀'
                connector=' ∧' if existential else ' →'
                source+='theorem actualPropertyRefinement'+str(index)+' (values : Nat → MessageTheoryV4.Term) (times : Nat → Nat) :\n'
                source+='    ('+quantifier+' trace after, CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace after'+connector+'\n'
                source+='      FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra trace actualFormula'+str(index)+' (fun n => MessageTheoryV4.encode (values n)) times) ↔\n'
                source+='    ('+quantifier+' trace after, SourceStatefulV6.SourceRun sourceTransactions (CanonicalTraceV4.initialState _) trace after'+connector+'\n'
                source+='      FormulaSemanticsV6.Interpret AdversaryV4.sourceAlgebra trace actualFormula'+str(index)+' values times) :=\n'
                source+='  FormulaSemanticsV6.'+('existential_refinement' if existential else 'universal_refinement')+' actualTransactionsChecked actualAllRulesCovered actualFormula'+str(index)+' values times\n#print axioms actualPropertyRefinement'+str(index)+'\n'
            if row['declaration_kind']=='restriction' and row['name']=='Equality':
                source+='theorem actualEqualityAST : actualFormula'+str(index)+' = EqualityRestrictionV6.equalityFormula ('+_sig(value['equality_signature'])+') := by decide\n'
                source+='theorem actualEqualitySchema : EqualityRestrictionV6.checkB ('+_sig(value['equality_signature'])+') probeV4Target = true := by decide\n'
                source+='theorem actualEqualityRestriction (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target before trace after) :\n'
                source+='    FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra trace actualFormula'+str(index)+' valuation times := by\n'
                source+='  rw [actualEqualityAST]\n  exact EqualityRestrictionV6.all_runs_satisfy actualEqualitySchema run\n'
                source+='#print axioms actualEqualityAST\n#print axioms actualEqualitySchema\n#print axioms actualEqualityRestriction\n'
                source+='theorem actualGuardEvents : GuardRestrictionV6.guardEventsB ('+_sig(value['equality_signature'])+') probeV4Target = true := by decide\n'
                source+='theorem actualGuardRestrictionCorrespondence : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target before trace after ↔\n'
                source+='    CanonicalTraceV4.Run AdversaryV4.targetAlgebra (probeV4Target.map GuardRestrictionV6.eraseGuards) before trace after ∧ EqualityRestrictionV6.TraceValid AdversaryV4.targetAlgebra ('+_sig(value['equality_signature'])+') trace :=\n'
                source+='  GuardRestrictionV6.run_equivalence actualEqualitySchema actualGuardEvents\n#print axioms actualGuardEvents\n#print axioms actualGuardRestrictionCorrespondence\n'
        source += _actual_verification_origins(value)
        source += lean_declarations(value['authentication_input_contract'])
        source += lean_contract_declarations(value['source_contract_v7'])
        source += lean_syntax_declarations(value['surface_syntax'])
        source += lean_rule_core_declarations(value['rule_core'])
        source += lean_full_theory_declarations(value['full_theory'])
        source += lean_reference_declarations(value)
        source += _actual_authentication(value)
        source += _actual_comparison_instances(value)
        source += _actual_transcript_instances(value)
        if include_execution: source+=_concrete_execution(value)
        source += lean_execution_declarations(value, source)
        if value['source_contract_v7']['complete']:
            source += _named_contract_consequences(value, source)
        source += lean_intruder_declarations(value, include_execution=include_execution)
    require(value['binding']['checker_files']==checker_files(),'v6.source_changed','proof source changed while rendering')
    return source


def _named_contract_consequences(value, declarations):
    """Transfer exact existing properties along the checked same-trace bridge."""
    source = ''
    for i, profile in enumerate(value['authentication_profiles']):
        if not profile['eligible'] or value['uncovered_candidate_rules']: continue
        name='actualNamedInjectiveAgreement'+str(i)
        source+='theorem '+name+' (run : SourceContractV7.Run actualNamedContracts (CanonicalTraceV4.initialState _) trace after) :\n'
        source+='    FormulaSemanticsV6.Interpret AdversaryV4.sourceAlgebra trace actualFormula'+_nat(profile['formula_index'])+' valuation times :=\n'
        source+='  actualSourceInjectiveAgreement'+str(i)+' (actualNamedRunCorrespondence.mp run)\n#print axioms '+name+'\n'
    if 'theorem actualOperationalExecutability :' in declarations:
        host=next(i for i,row in enumerate(value['formula_encodings']) if row['name']=='HostDerivedExecutability' and row['status']=='encoded')
        source+='theorem actualNamedOperationalExecutability : ∃ trace after, SourceContractV7.Run actualNamedContracts (CanonicalTraceV4.initialState _) trace after ∧ trace ≠ [] ∧\n'
        source+='    FormulaSemanticsV6.Interpret AdversaryV4.sourceAlgebra trace actualFormula'+str(host)+' (fun _ => .publicName 0) (fun _ => 0) := by\n'
        source+='  exact ⟨proposedTrace, proposedAfter3, actualNamedRunCorrespondence.mpr actualSourceOperationalRun, by simp [proposedTrace], actualExecutabilityFormula⟩\n'
        source+='#print axioms actualNamedOperationalExecutability\n'
    return source


def _actual_authentication(value):
    source = ''
    for i, profile in enumerate(value['authentication_profiles']):
        if not profile['eligible'] or value['uncovered_candidate_rules']:continue
        suffix=str(i); registration='actualRegistration'+_nat(profile['registration_index'])
        config='actualAuthConfig'+suffix; unique='actualChallengeProfile'+suffix
        decoded='(probeV4Target.map (CanonicalTraceV4.mapRule MessageTheoryV4.decode))'
        source+='\ndef '+config+' : AuthenticationOriginV6.Config := {sender := '+_nat(profile['sender'])+', recipient := '+_nat(profile['recipient'])+', commit := '+_sig(profile['commit'])+', running := '+_sig(profile['running'])+'}\n'
        source+='def '+unique+' : ChallengeUniquenessV6.Profile := {state := '+_sig(profile['state'])+', owner := '+_nat(profile['owner'])+', commit := '+_sig(profile['commit'])+', challengeIndex := '+_nat(profile['challenge_index'])+'}\n'
        source+='theorem actualAuthCheck'+suffix+' : AuthenticationOriginV6.checkB '+config+' '+registration+' '+decoded+' = true := by decide\n'
        source+='theorem actualUniqueCheck'+suffix+' : ChallengeUniquenessV6.checkB '+decoded+' '+unique+' = true := by decide\n'
        run=' (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace after)'
        source+='theorem actualAuthentication'+suffix+run+' : PropertySemanticsV4.Authentication false '+config+'.commit '+config+'.running trace :=\n'
        source+='  AuthenticationOriginV6.checked_target_authentication actualAuthCheck'+suffix+' actualKeySecrecyCheck'+_nat(profile['registration_index'])+' run\n'
        source+='theorem actualUniqueCommit'+suffix+run+' : PropertySemanticsV4.UniqueCommit '+unique+'.commit trace :=\n'
        source+='  ChallengeUniquenessV6.checked_target_unique_commit actualUniqueCheck'+suffix+' run\n'
        formula='actualFormula'+_nat(profile['formula_index'])
        source+='theorem actualAuthenticationFormula'+suffix+' : '+formula+' = AuthenticationFormulaV6.injectiveFormula '+config+'.sender '+config+'.recipient '+config+'.commit '+config+'.running := by decide\n'
        source+='theorem actualInjectiveAgreement'+suffix+run+' : FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra trace '+formula+' valuation times := by\n'
        source+='  rw [actualAuthenticationFormula'+suffix+']\n  exact AuthenticationFormulaV6.authentication_and_uniqueness (actualAuthentication'+suffix+' run) (actualUniqueCommit'+suffix+' run)\n'
        source+='theorem actualSourceInjectiveAgreement'+suffix+' (run : SourceStatefulV6.SourceRun sourceTransactions (CanonicalTraceV4.initialState _) trace after) :\n'
        source+='    FormulaSemanticsV6.Interpret AdversaryV4.sourceAlgebra trace '+formula+' valuation times :=\n'
        source+='  (actualPropertyRefinement'+_nat(profile['formula_index'])+' valuation times).mp (fun _ _ run => actualInjectiveAgreement'+suffix+' run) _ _ run\n'
        for name in ('actualAuthCheck','actualUniqueCheck','actualAuthentication','actualUniqueCommit','actualAuthenticationFormula','actualInjectiveAgreement','actualSourceInjectiveAgreement'):
            source+='#print axioms '+name+suffix+'\n'
    return source


def _actual_verification_origins(value):
    """Instantiate origin from an actual target rule/guard, never a source guess."""
    source = ''
    for index, site in enumerate(value['verification_origin_sites']):
        if not site['eligible']:
            continue
        suffix = str(index)
        rule = 'actualVerificationRule' + suffix
        name = 'actualVerificationSite' + suffix
        source += '\ndef ' + rule + ' : CanonicalTraceV4.Rule MessageTheoryV4.TargetTerm := probeV4Target[' + _nat(site['rule_index']) + "]'(by decide)\n"
        source += 'def ' + name + ' : VerificationOriginV6.Site :=\n'
        source += '  match ((CanonicalTraceV4.mapRule MessageTheoryV4.decode ' + rule + ').equalities[' + _nat(site['equality_index']) + ']? : Option (MessageTheoryV4.Term × MessageTheoryV4.Term)) with\n'
        source += '  | some (MessageTheoryV4.Term.verify signature message publicKey, MessageTheoryV4.Term.truth) => ⟨signature, message, publicKey⟩\n'
        source += '  | _ => ⟨.truth, .truth, .truth⟩\n'
        source += 'theorem actualVerificationSiteCheck' + suffix + ' : VerificationOriginV6.checkB actualRegistration' + _nat(site['registration_index']) + ' (CanonicalTraceV4.mapRule MessageTheoryV4.decode ' + rule + ') ' + name + ' = true := by decide\n'
        source += 'theorem actualVerificationOrigin' + suffix + ' (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace before)\n'
        source += '    (persistent : ∀ fact ∈ ' + rule + '.persistentPremises, CanonicalTraceV4.instFact AdversaryV4.targetAlgebra valuation fact ∈ before.persistent)\n'
        source += '    (guards : ∀ pair ∈ ' + rule + '.equalities, AdversaryV4.targetAlgebra.equal (AdversaryV4.targetAlgebra.instantiate valuation pair.1) (AdversaryV4.targetAlgebra.instantiate valuation pair.2))\n'
        source += '    (inputs : ∀ input ∈ ' + rule + '.inputs, AdversaryV4.DY AdversaryV4.targetAlgebra before.knowledge (AdversaryV4.targetAlgebra.instantiate valuation input)) :\n'
        source += '    ∃ name ∈ before.usedNames, AdversaryV4.sourceAlgebra.instantiate (fun n => MessageTheoryV4.decode (valuation n)) ' + name + '.publicKey = .pk (.freshName name) ∧\n'
        source += '      ∃ prior ∈ before.knowledge, (AdversaryV4.sourceAlgebra.instantiate (fun n => MessageTheoryV4.decode (valuation n)) ' + name + '.message, .freshName name) ∈ IntruderExposureV6.visibleSignatures (MessageTheoryV4.decode prior) :=\n'
        source += '  VerificationOriginV6.target_verification_has_prior_signature actualKeySecrecyCheck' + _nat(site['registration_index']) + ' actualVerificationSiteCheck' + suffix + ' run persistent guards inputs\n'
        source += '#print axioms actualVerificationSiteCheck' + suffix + '\n#print axioms actualVerificationOrigin' + suffix + '\n'
    return source


def _actual_comparison_instances(value):
    """Instantiate local comparison semantics from complete actual source blocks.

    The closed prefix-success and binding premises must compile; defaults below
    never establish them. Final target correspondence is checked independently
    by actualTransactionCheck and the existing finite-run theorems.
    """
    result = ''
    for index, program in enumerate(value['programs']):
        p = 'sourceTransaction'+str(index)
        valuation = '(SourceStatefulV6.symbolic '+p+')'
        for slot, operation in enumerate(program['operations']):
            if operation['kind'] != 'core' or operation['operation']['kind'] != 'compare':
                continue
            op = operation['operation']
            tag = str(index)+'_'+str(slot)
            effect = 'comparisonBefore'+tag
            prefix_eval = '(SourceStatefulV6.evalOps '+p+' '+valuation+' ('+p+'.operations.take '+str(slot)+') {core := SourceAtomicV5.initialEffect '+p+'.base})'
            result += '\ndef '+effect+' : SourceStatefulV6.Effect := '+prefix_eval+'.getD {}\n'
            result += 'theorem comparisonPrefix'+tag+' : '+prefix_eval+' = some '+effect+' := by decide\n'
            for side in ('left','right'):
                result += 'def comparison'+side+tag+' := (SourceAtomicV5.lookup '+effect+'.core.locals '+_nat(op[side])+').getD .truth\n'
            args = p+' '+effect+' comparisonleft'+tag+' comparisonright'+tag
            result += 'theorem actualComparisonEvaluation'+tag+' : SourceStatefulV6.evalOp '+p+' '+valuation+' (.core (.compare '+_nat(op['left'])+' '+_nat(op['right'])+')) '+effect+' = some (SourceComparisonV6.restored '+args+') :=\n'
            result += '  SourceComparisonV6.evaluate_comparison '+p+' '+valuation+' '+effect+' '+_nat(op['left'])+' '+_nat(op['right'])+' comparisonleft'+tag+' comparisonright'+tag+' (by decide) (by decide)\n'
            result += 'theorem actualComparisonGuard'+tag+' : (∀ pair ∈ (SourceComparisonV6.restored '+args+').core.guards, MessageTheoryV4.EqualModulo pair.1 pair.2) ↔ (∀ pair ∈ '+effect+'.core.guards, MessageTheoryV4.EqualModulo pair.1 pair.2) ∧ MessageTheoryV4.EqualModulo comparisonleft'+tag+' comparisonright'+tag+' :=\n'
            result += '  SourceComparisonV6.restored_guards_iff '+args+'\n'
            for name in ('comparisonPrefix','actualComparisonEvaluation','actualComparisonGuard'):
                result += '#print axioms '+name+tag+'\n'
    return result


def required_transcript_declarations(value):
    return [name + str(i) + '_' + str(j)
        for i, program in enumerate(value['programs']) for j, operation in enumerate(program['operations'])
        if operation['kind'] == 'core' and operation['operation']['kind'] == 'build'
        for name in ('transcriptPrefix', 'actualTranscriptOperation', 'actualTranscriptEvaluation',
                     'actualTranscriptBinding', 'actualTranscriptInvalidation')]


def _actual_transcript_instances(value):
    """Closed local semantics for EVERY actual build, not a hand-written model.

    Prefix/read/pack success are proved, so getD cannot grant missing premises.
    Python extraction remains trusted; actual target checks are retained.
    """
    result = ''
    for index, program in enumerate(value['programs']):
        p = 'sourceTransaction' + str(index)
        valuation = '(SourceStatefulV6.symbolic ' + p + ')'
        for slot, operation in enumerate(program['operations']):
            if operation['kind'] != 'core' or operation['operation']['kind'] != 'build':
                continue
            op = operation['operation']
            tag = str(index) + '_' + str(slot)
            effect, values, message = ['transcript' + name + tag for name in ('Before', 'Values', 'Message')]
            fields, output = json.dumps(op['fields']), _nat(op['output'])
            prefix = '(SourceStatefulV6.evalOps ' + p + ' ' + valuation + ' (' + p + '.operations.take ' + str(slot) + ') {core := SourceAtomicV5.initialEffect ' + p + '.base})'
            result += '\ndef ' + effect + ' : SourceStatefulV6.Effect := ' + prefix + '.getD {}\n'
            result += 'theorem transcriptPrefix' + tag + ' : ' + prefix + ' = some ' + effect + ' := by decide\n'
            result += 'def ' + values + ' := (SourceAtomicV5.readRefs ' + effect + '.core.locals ' + fields + ').getD []\n'
            result += 'def ' + message + ' := (SourceAtomicV5.pack ' + values + ').getD .truth\n'
            operation_expr = '(' + p + '.operations[' + str(slot) + "]'(by decide))"
            result += 'theorem actualTranscriptOperation' + tag + ' : SourceRepairV13.buildCheck ' + operation_expr + ' ' + output + ' ' + fields + ' = true := by decide\n'
            rebuilt = '(SourceRepairV13.rebuilt ' + effect + ' ' + output + ' ' + message + ')'
            result += 'theorem actualTranscriptEvaluation' + tag + ' : SourceStatefulV6.evalOp ' + p + ' ' + valuation + ' ' + operation_expr + ' ' + effect + ' = some ' + rebuilt + ' :=\n'
            result += '  SourceRepairV13.build_check_sound ' + operation_expr + ' ' + output + ' ' + fields + ' actualTranscriptOperation' + tag + ' ' + p + ' ' + valuation + ' ' + effect + ' ' + values + ' ' + message + ' (by decide) (by decide)\n'
            result += 'theorem actualTranscriptBinding' + tag + ' : SourceAtomicV5.lookup ' + rebuilt + '.core.locals ' + output + ' = some ' + message + ' := SourceRepairV13.rebuilt_binding _ _ _\n'
            result += 'theorem actualTranscriptInvalidation' + tag + ' : ' + output + ' ∉ ' + rebuilt + '.core.verified := SourceRepairV13.rebuilt_invalidates_old_verification _ _ _\n'
            for name in ('transcriptPrefix', 'actualTranscriptOperation', 'actualTranscriptEvaluation', 'actualTranscriptBinding', 'actualTranscriptInvalidation'):
                result += '#print axioms ' + name + tag + '\n'
    return result


def export(directory, environment, plan, projection):
    value=prepare(environment,plan,projection)
    source=render(value)
    directory=Path(directory); directory.mkdir(parents=True,exist_ok=True)
    names=('ActualSourceStatefulV6.lean','source-stateful-v6-request.json','source-stateful-v6-inputs.json','actual-model.spthy')
    require(not any((directory/name).exists() for name in names),'v6.output','preserve existing proof artifacts')
    request={'schema_version':VERSION,'witness':value,'witness_sha256':canonical_sha256(value),'lean_source_sha256':text_sha256(source),
        'model_utf8_sha256':hashlib.sha256(projection['compiled_protocol']['model_spthy'].encode('utf-8')).hexdigest(),
        'lean_file':names[0],'proof_status':'not_compiled','proof_authority':'none','discharged_blockers':[]}
    with (directory/names[0]).open('x',encoding='utf-8',newline='\n') as stream: stream.write(source)
    with (directory/names[3]).open('xb') as stream: stream.write(projection['compiled_protocol']['model_spthy'].encode('utf-8'))
    for name,document in ((names[1],request),(names[2],{'environment':environment,'plan':plan,'projection':projection})):
        with (directory/name).open('x',encoding='utf-8',newline='\n') as stream: json.dump(document,stream,ensure_ascii=False,indent=2)
    return {'lean_path':str(directory/names[0]),'request_path':str(directory/names[1]),**request}
