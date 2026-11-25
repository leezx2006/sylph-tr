"""Independent closed source/actual-rule check for the derived-AEAD control.

No compiler, planner, projection, generator or renderer is imported. This checks
finite constructor rules and formulas, not Tamarin semantics or trace refinement.
"""
from collections import Counter
import json,re
from sylph_tr.verification.tamarin_surface_parser import parse_tamarin_surface,parse_surface_term
from sylph_tr.verification.canonical_formula_surface import parse_formula,normalize_formula


class ControlRejected(ValueError):
    def __init__(self,code):self.code=code;super().__init__(code)


def require(test,code):
    if not test:raise ControlRejected(code)


def signature(value):return json.dumps(value,sort_keys=True,separators=(',',':'))
def fact(name,args=(),persistent=False):return dict(name=name,arguments=list(args),persistent=persistent)
def term(text):return parse_surface_term(text)
def app(name,*args):return dict(kind='application',symbol=name,arguments=list(args))
def tuple_term(args):return args[0] if len(args)==1 else dict(kind='tuple',arguments=list(args))
def encoded(text):return str(len(text))+'_'+text


def check(request,model):
    req=request['requirement_semantic_plan'];plan=request['semantic_action_plan']
    require(req['schema_version']=='sylph-tr.requirement-semantic-plan/3.0','source.version')
    require(req['protocol_id']==plan['protocol_id'],'source.identity')
    require(req['threat_model']==dict(network='active_dolev_yao',compromises=[]),'source.threat_scope')
    require(len(req.get('shared_associations',[]))==1 and len(req.get('shared_keys',[]))==1,'source.key_scope')
    association=req['shared_associations'][0];derived=req['shared_keys'][0]
    require(derived['kind']=='derived' and set(derived['owners'])=={'Alice','Bob'},'source.derived_key')
    require(association['registration']=='repeatable' and association['session_creation']=='joint_repeatable'
        and association['disclosure']=='none' and association['identity_source']=='attacker_selected_public_names','source.association_scope')
    require(len(req['authentications'])==2 and all(a['kind']=='aead' and a['shared_key_id']==a['verification_key_id']==derived['key_id']
        and a['verification_trust_source']=='derived' for a in req['authentications']),'source.authentication_scope')
    hash_binding=next((b for b in req['hash_bindings'] if b['output_ref']==derived['derivation_ref']),None)
    require(hash_binding is not None and len(req['hash_bindings'])==1,'source.hash_binding')
    aid=encoded(association['association_id']);prefix='assoc_'+aid+'_'
    alias={r['value_ref']:'$'+prefix+encoded(r['value_ref']) for r in association['identity_bindings']}
    alias[association['key_value_ref']]='~'+prefix+encoded(association['key_value_ref'])
    public={r['value_id'] for r in req['base_values'] if r['source']=='public'}
    messages={m['message_id']:m for m in req['messages']};states={s['state_id']:s for s in req['states']}
    transcripts={t['transcript_id']:t['components'] for t in req['transcripts']}
    require(transcripts[hash_binding['input_ref']]==[association['key_value_ref'],'nonce_a','nonce_b'],'source.kdf_inputs')
    require(len(plan['steps'])==4 and len(req['security_intents'])==4,'source.closed_profile')
    comparisons=[c for c in req['behavior_constraints'] if c['kind']=='compare']
    source_groups={g['group_id']:g for g in req['atomic_groups']}
    require(len(source_groups)==4,'source.atomic_group_count')
    identity_field={'fresh_value':'value_ref','build_transcript':'output_ref','hash_value':'output_ref',
        'encrypt_shared':'output_ref','decrypt_shared':'output_ref','verify_shared_ciphertext':'output_ref',
        'create_state':'state_id','consume_state':'state_id','read_persistent_state':'state_id',
        'send_message':'message_id','receive_message':'message_id','emit_running':'event_id','emit_commit':'event_id'}
    for step in plan['steps']:
        operations=[]
        for operation in step['operations']:
            if operation['kind']=='terminate':continue
            if operation['kind']=='compare_bound_field':
                matches=[c['constraint_id'] for c in comparisons if c['role']==step['role'] and
                    c['left_ref']==operation['left_ref'] and c['right_ref']==operation['right_ref']]
                require(len(matches)==1,'source.comparison_declaration');ref=matches[0]
            else:
                require(operation['kind'] in identity_field,'source.atomic_operation');ref=operation[identity_field[operation['kind']]]
            operations.append(dict(kind=operation['kind'],ref=ref))
        require(dict(group_id=step['step_id']+'Atomic',role=step['role'],operations=operations)==source_groups.get(step['step_id']+'Atomic'),'source.atomic_group')
    require(model.startswith('theory SylphTR_'+req['protocol_id']+'\nbegin\n\nbuiltins: hashing, symmetric-encryption\n'),'surface.header')
    require(len(re.findall(r'(?m)^builtins:',model))==1 and not re.search(r'(?m)^\s*(functions|equations|diff)\s*:',model),'surface.extra_crypto_declaration')
    parsed=parse_tamarin_surface(model);actual={r['name']:r for r in parsed['rules']}
    require(len(actual)==len(parsed['rules']),'surface.duplicate_rules')

    def atom(ref,fresh=()):
        return term(alias[ref] if ref in alias else "'"+ref+"'" if ref in public else '~'+ref if ref in fresh else ref)
    def source_fact(name,refs,fresh=(),persistent=False):return fact(name,[atom(r,fresh) for r in refs],persistent)
    def state_fact(sid,fresh=()):
        return source_fact('AssocState_'+aid+'_'+encoded(sid),states[sid]['fields'],fresh,states[sid]['lifecycle']=='persistent')
    def normalize_fact(f):return fact(f['name'],[term(x) for x in f['arguments']],f['persistent'])
    def compare_rule(name,lets,premises,actions,conclusions):
        require(name in actual,'surface.missing_rule')
        row=actual[name]
        require([(b['name'],term(b['term'])) for b in row['let_bindings']]==lets,'surface.let_relation')
        for side,expected in [('premises',premises),('actions',actions),('conclusions',conclusions)]:
            observed=Counter(signature(normalize_fact(f)) for f in row[side])
            require(observed==Counter(signature(f) for f in expected),'surface.'+side)

    id_refs=[r['value_ref'] for r in association['identity_bindings']]
    context=id_refs+[association['key_value_ref']]
    roles=[r['role'] for r in association['identity_bindings']]
    role_facts=[source_fact('AssocRole_'+aid+'_'+encoded(role),context,persistent=True) for role in roles]
    compare_rule('AssocIdentities_'+aid,[],[],[],[fact('Out',[tuple_term([atom(r) for r in id_refs])])])
    compare_rule('AssocRegister_'+aid,[],[fact('In',[tuple_term([atom(r) for r in id_refs])]),
        source_fact('Fr',[association['key_value_ref']])],[],role_facts+
        [source_fact('AssocOwned_'+aid,[ref,association['key_value_ref']],persistent=True) for ref in id_refs])
    compare_rule('AssocStart_'+aid,[],role_facts,[],[state_fact(sid) for sid in association['initial_states']])
    goals={g['goal_id']:g for g in req['security_intents']};events={};event_roles={}
    authentication_by_cipher={a['evidence_ref']:a for a in req['authentications']}
    constraints={c['constraint_id']:c for c in req['behavior_constraints']}
    for goal in goals.values():
        require(goal['kind'] in {'injective_agreement','noninjective_agreement'} and not goal.get('authentication_exceptions'),'source.goal_scope')
        auth=next((a for a in req['authentications'] if a['verified_ref']==goal['verified_ref']),None)
        require(auth is not None and auth['producer_role']==goal['claimant_role'] and auth['verifier_role']==goal['verifier_role'],'source.goal_participants')
        acceptance=constraints.get(goal['acceptance_id'],{})
        require(acceptance.get('kind')=='accept' and acceptance.get('role')==goal['verifier_role']
            and acceptance.get('goal_id')==goal['goal_id'] and acceptance.get('verified_refs')==[goal['verified_ref']],'source.acceptance')
        accepted_state=states.get(acceptance.get('state_id'),{})
        require(accepted_state.get('owner')==goal['verifier_role'] and goal['session_ref'] in accepted_state.get('fields',[])
            and goal['session_ref'] in goal['agreement_fields'],'source.goal_session')
        events[goal['goal_id']+'Running']=goal['agreement_fields']
        events[goal['goal_id']+'Commit']=goal.get('received_agreement_fields',goal['agreement_fields'])
        event_roles[goal['goal_id']+'Running']=goal['claimant_role']
        event_roles[goal['goal_id']+'Commit']=goal['verifier_role']
    host_arguments=[]
    for step in plan['steps']:
        fresh={op['value_ref'] for op in step['operations'] if op['kind']=='fresh_value'}
        lets=[];premises=[];actions=[];conclusions=[];host_refs=set()
        key=atom(derived['derivation_ref'])
        for operation in step['operations']:
            kind=operation['kind']
            if kind=='fresh_value':
                premises.append(source_fact('Fr',[operation['value_ref']],fresh));host_refs.add(operation['value_ref'])
            elif kind in {'consume_state','read_persistent_state','create_state'}:
                sid=operation['state_id'];target=conclusions if kind=='create_state' else premises
                require((kind!='read_persistent_state' or states[sid]['lifecycle']=='persistent') and
                    (kind!='consume_state' or states[sid]['lifecycle']=='linear'),'source.state_access')
                target.append(state_fact(sid,fresh if kind=='create_state' else ()));host_refs.update(states[sid]['fields'])
            elif kind in {'send_message','receive_message'}:
                message=messages[operation['message_id']];refs=message['fields']
                require(message['sender' if kind=='send_message' else 'receiver']==step['role'],'source.message_role')
                (conclusions if kind=='send_message' else premises).append(fact('Out' if kind=='send_message' else 'In',
                    [tuple_term([atom(r,fresh if kind=='send_message' else ()) for r in refs])]))
                host_refs.update(refs)
            elif kind=='build_transcript':
                require(operation['components']==transcripts[operation['output_ref']],'source.transcript')
                lets.append((operation['output_ref'],dict(kind='tuple',arguments=[atom(r,fresh) for r in operation['components']])))
            elif kind=='hash_value':
                require(operation['output_ref']==derived['derivation_ref'] and operation['input_ref']==hash_binding['input_ref'],'source.hash_operation')
                lets.append((operation['output_ref'],app('h',atom(operation['input_ref']))))
            elif kind in {'encrypt_shared','decrypt_shared','verify_shared_ciphertext'}:
                require(operation['key_ref']==derived['key_id'],'source.cipher_key_identity')
                output=operation['output_ref']
                auth=authentication_by_cipher.get(output if kind=='encrypt_shared' else operation['ciphertext_ref'])
                require(auth is not None and step['role']==auth['producer_role' if kind=='encrypt_shared' else 'verifier_role'],'source.crypto_role')
                if kind=='encrypt_shared':
                    require(operation['message_ref']==auth['message_ref'],'source.crypto_payload')
                    lets.append((output,app('senc',atom(operation['message_ref']),key)))
                elif kind=='decrypt_shared':
                    require(output==auth['decrypted_ref'],'source.crypto_payload')
                    lets.append((output,app('sdec',atom(operation['ciphertext_ref']),key)))
                    actions.append(fact('Eq',[atom(operation['ciphertext_ref']),app('senc',atom(output),key)]))
                else:
                    require(operation['message_ref']==auth['decrypted_ref'] and output==auth['verified_ref'],'source.crypto_payload')
                    lets.append((output,term("'verified'")))
                    actions.append(fact('Eq',[atom(operation['ciphertext_ref']),app('senc',atom(operation['message_ref']),key)]))
            elif kind=='compare_bound_field':actions.append(fact('Eq',[atom(operation['left_ref']),atom(operation['right_ref'])]))
            elif kind in {'emit_running','emit_commit'}:
                eid=operation['event_id'];require(eid in events,'source.event')
                require(step['role']==event_roles[eid],'source.event_role')
                if kind=='emit_commit':
                    goal=next(g for g in goals.values() if g['goal_id']+'Commit'==eid);accept=constraints[goal['acceptance_id']]
                    require(any(o['kind']==accept['state_access'] and o.get('state_id')==accept['state_id'] for o in step['operations']),'source.acceptance_state_path')
                    require(any(o['kind']=='verify_shared_ciphertext' and o.get('output_ref')==goal['verified_ref'] for o in step['operations']),'source.acceptance_verification_path')
                actions.append(source_fact('Event_'+eid,events[eid],fresh))
            elif kind!='terminate':raise ControlRejected('source.unsupported_operation')
        refs=sorted(host_refs-public)
        actions.append(source_fact('Event_HostStepReached_'+step['step_id'],refs,fresh))
        host_arguments.append((step['step_id'],[alias.get(ref,ref).lstrip('~$') for ref in refs]))
        compare_rule('Step_'+step['step_id'],lets,premises,actions,conclusions)
    expected_rules={'AssocIdentities_'+aid,'AssocRegister_'+aid,'AssocStart_'+aid}|{'Step_'+s['step_id'] for s in plan['steps']}
    require(set(actual)==expected_rules,'surface.extra_rule')
    headers=list(re.finditer(r'(?m)^(rule|restriction|lemma|end)\b',model))
    require(headers and model[:headers[0].start()].strip()==('theory SylphTR_'+req['protocol_id']+'\nbegin\n\nbuiltins: hashing, symmetric-encryption'),'surface.header_region')
    declarations=[]
    for i,header in enumerate(headers):
        section=model[header.start():headers[i+1].start() if i+1<len(headers) else len(model)].strip()
        kind=header.group(1)
        if kind=='rule':continue
        if kind=='end':require(i==len(headers)-1 and section=='end','surface.trailing_text');continue
        match=re.fullmatch(r'(restriction|lemma)\s+(\w+):\s*(?:(exists-trace|all-traces)\s*)?"([^"\n]*)"',section)
        require(match is not None,'formula.extra_text');declarations.append(match)
    try:
        formulas={(m.group(1),m.group(2)):(m.group(3) or 'all-traces',normalize_formula(parse_formula(m.group(4)))) for m in declarations}
    except ValueError as error:
        raise ControlRejected('formula.unsupported_surface') from error
    require(len(formulas)==len(declarations),'formula.duplicates')
    expected={('restriction','Equality'):('all-traces',normalize_formula(parse_formula('All x y #i. (Eq(x, y) @ #i) ==> (x = y)')))}
    for goal in goals.values():
        args=[f'agreement_value_{i}' for i in range(len(goal['agreement_fields']))];joined=', '.join(args);name=goal['goal_id']
        witness=f'Event_{name}Running({joined}) @ #i & #i < #j'
        if goal['kind']=='injective_agreement':witness+=f' & not (Ex #i2. (Event_{name}Commit({joined}) @ #i2 & not (#j = #i2)))'
        text=f'All {" ".join(args)} #j. (Event_{name}Commit({joined}) @ #j) ==> (Ex #i. ({witness}))'
        expected[('lemma',name)]=('all-traces',normalize_formula(parse_formula(text)))
    variables=[];clauses=[];times=['#i','#j','#k','#l']
    for (name,args),time in zip(host_arguments,times):
        variables.extend(arg for arg in args if arg not in variables)
        clauses.append('Event_HostStepReached_'+name+'('+', '.join(args)+') @ '+time)
    clauses.extend(times[i]+' < '+times[i+1] for i in range(3))
    text='Ex '+' '.join(variables+times)+'. ('+' & '.join(clauses)+')'
    expected[('lemma','HostDerivedExecutability')]=('exists-trace',normalize_formula(parse_formula(text)))
    require(formulas==expected,'formula.changed_or_extra')
    return dict(status='passed',rules=len(actual),goals=len(goals)+1,
        claim='Closed finite source/actual-MSR constructor and full-formula correspondence only',
        tamarin_semantics_proved=False,trace_refinement_proved=False,protocol_security_proved=False,
        compiler_or_projection_called=False)
