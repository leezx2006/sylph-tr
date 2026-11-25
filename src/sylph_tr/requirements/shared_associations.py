"""Explicit source declarations for repeatable identity/key associations.

This component validates the association and joint-initializer boundary. The
experimental action path separately checks state-carried key instances. The
full original-protocol goal profile and production refinement remain open;
declaration validation alone never grants either of them.
"""
from copy import deepcopy
from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.domain.semantic_types import SemanticActionError,parse_semantic_type

VERSION='sylph-tr.shared-association-component/1.0'

def association_schema():
    ident={'type':'string','pattern':'^[A-Za-z][A-Za-z0-9_]*$'}
    def obj(fields):return dict(type='object',additionalProperties=False,properties=fields,required=list(fields))
    row=obj(dict(association_id=ident,key_id=ident,key_value_ref=ident,
        identity_bindings=dict(type='array',minItems=2,maxItems=2,items=obj(dict(role=ident,value_ref=ident))),
        initial_states=dict(type='array',minItems=2,maxItems=2,uniqueItems=True,items=ident),
        identity_source={'const':'attacker_selected_public_names'},registration={'const':'repeatable'},
        session_creation={'const':'joint_repeatable'},disclosure={'type':'string','enum':['none','per_identity_any_time']}))
    return dict(type='array',items=row)

def _fail(code,path,detail):raise SemanticActionError('requirement_plan.association_'+code,path,detail)

def validate_shared_associations(plan):
    """Read current-v3 source declarations; all association values are derived.

    Distinct role labels and value references do not imply distinct runtime
    identities. An input pair may contain the same public name twice. A fresh
    association key is reused by any number of joint session initializations.
    """
    if not isinstance(plan,dict):_fail('shape','requirement_semantic_plan','an object is required')
    raw=plan.get('shared_associations',[])
    if plan.get('schema_version')!='sylph-tr.requirement-semantic-plan/3.0':
        _fail('version','shared_associations','only current v3 may declare association semantics')
    from sylph_tr.requirements.requirement_semantic_plan import requirement_semantic_plan_contract
    schema=requirement_semantic_plan_contract(plan.get('protocol_id'))
    if not validate_json_schema(plan,schema)['passed']:
        _fail('context_shape','requirement_semantic_plan','complete current-v3 schema required before component compilation')
    checked=validate_json_schema(raw,association_schema())
    if not checked['passed']:_fail('shape','shared_associations','closed explicit association declaration required')
    role_rows=plan.get('roles',[])
    from sylph_tr.domain.semantic_types import IDENTIFIER
    if not isinstance(role_rows,list) or any(not isinstance(r,dict) or set(r)!={'role_id'}
            or not isinstance(r['role_id'],str) or not IDENTIFIER.fullmatch(r['role_id']) for r in role_rows):
        _fail('roles','roles','declared role identifiers required')
    roles=[r['role_id'] for r in role_rows]
    if len(roles)!=len(set(roles)):_fail('roles','roles','duplicate role')
    states={}
    for row in plan.get('states',[]):
        if not isinstance(row,dict) or not isinstance(row.get('state_id'),str) or row['state_id'] in states:
            _fail('states','states','unique declared state identifiers required')
        states[row['state_id']]=row
    # Reserve every ordinary source output, not just base values, so an
    # association cannot overwrite a derived ciphertext, proof or projection.
    occupied=set()
    output_fields={'base_values':['value_id'],'transcripts':['transcript_id'],
        'pairs':['output_ref'],'pair_projections':['output_ref'],'hash_bindings':['output_ref'],
        'authentications':['evidence_ref','verified_ref','decrypted_ref'],
        'encryptions':['ciphertext_ref','decrypted_ref'],
        'dh_exchanges':['exponent_a_ref','exponent_b_ref','share_a_ref','share_b_ref','session_key_ref']}
    for collection,fields in output_fields.items():
        for row in plan.get(collection,[]):
            if isinstance(row,dict):occupied.update(row[k] for k in fields if isinstance(row.get(k),str))
    key_ids={r.get('key_id') for r in plan.get('shared_keys',[]) if isinstance(r,dict)}
    # Signing and encryption pair declarations also own their key namespace.
    for group in ('authentications','encryptions'):
        for row in plan.get(group,[]):
            if isinstance(row,dict):
                key_ids.update(row[k] for k in ('key_pair_id','private_key_ref','public_key_ref') if isinstance(row.get(k),str))
                if group=='authentications' and row.get('kind')=='signature':
                    pair=row.get('key_pair_id',row.get('authentication_id'))
                    if isinstance(pair,str):key_ids.update({pair+'SigningPrivateKey',pair+'VerificationKey'})
                if group=='encryptions' and isinstance(row.get('key_pair_id'),str):
                    pair=row['key_pair_id'];key_ids.update({pair+'DecryptionPrivateKey',pair+'EncryptionPublicKey'})
    associations=set();initializers=set();result=[]
    threat=plan.get('threat_model',{})
    if not isinstance(threat,dict) or not isinstance(threat.get('compromises',[]),list):
        _fail('disclosure','threat_model','explicit capability object/list required')
    compromises=threat.get('compromises',[])
    for index,row in enumerate(raw):
        path=f'shared_associations/{index}';aid,kid=row['association_id'],row['key_id']
        if aid in associations or kid in key_ids:_fail('identity',path,'unique association and key identifiers required')
        associations.add(aid);key_ids.add(kid)
        bindings=row['identity_bindings'];owners=[b['role'] for b in bindings]
        refs=[b['value_ref'] for b in bindings]+[row['key_value_ref']]
        if len(set(owners))!=2 or not set(owners)<=set(roles):_fail('owners',path,'exactly two distinct declared role labels required')
        if len(set(refs))!=3 or any(r in occupied for r in refs):_fail('value_identity',path,'association outputs must be fresh unique source identifiers')
        occupied.update(refs)
        for owner,sid in zip(owners,row['initial_states']):
            state=states.get(sid)
            if state is None or sid in initializers:_fail('initializer_identity',path,'each joint state must exist and have exactly one initializer')
            initializers.add(sid)
            if (set(state)!={'state_id','owner','access_roles','lifecycle','initial','initialization','initialization_scope','session_ref','fields'}
                    or state.get('owner')!=owner or state.get('access_roles')!=[owner]
                    or state.get('lifecycle')!='linear' or state.get('initial') is not True
                    or state.get('initialization')!='repeatable' or state.get('initialization_scope')!='association'
                    or state.get('session_ref','missing') is not None or state.get('fields')!=refs):
                _fail('initializer_binding',path,'joint initial states must carry the ordered public identities and the same key, with explicit repeatable association scope')
        related=[]
        for c in compromises:
            if not isinstance(c,dict):_fail('disclosure','threat_model/compromises','malformed capability')
            if c.get('key_id')==kid:related.append(c)
            if 'authentication_id' in c:
                auth=next((a for a in plan.get('authentications',[]) if a.get('authentication_id')==c['authentication_id']),{})
                if kid in (auth.get('shared_key_id'),auth.get('verification_key_id')):
                    _fail('disclosure',path,'association disclosure must select its key_id explicitly, not an authentication alias')
        expected=[] if row['disclosure']=='none' else [dict(key_id=kid,timing='any_time',goal_id=None)]
        if related!=expected:_fail('disclosure',path,'explicit association disclosure and threat capabilities disagree')
        if raw and plan.get('threat_model',{}).get('network')!='active_dolev_yao':
            _fail('network','threat_model','explicit active symbolic network required')
        values=[dict(id=b['value_ref'],type={'kind':'Agent'},origin='association_identity',association_id=aid,role=b['role'],tamarin_sort='pub') for b in bindings]
        values.append(dict(id=row['key_value_ref'],type={'kind':'SharedKey','owners':sorted(owners),'key_ref':kid},origin='association_key',association_id=aid,key_id=kid,tamarin_sort='fresh'))
        for v in values:parse_semantic_type(v['type'])
        result.append(dict(declaration=deepcopy(row),typed_values=values,
            key_identity=dict(key_id=kid,value_ref=row['key_value_ref'],association_id=aid,owners=sorted(owners)),
            initial_state_fields={s:list(refs) for s in row['initial_states']}))
    association_states={s['state_id'] for s in states.values() if s.get('initialization_scope')=='association'}
    if association_states!=initializers:_fail('initializer_coverage','states','every association initializer must belong to exactly one complete joint declaration')
    return dict(schema_version=VERSION,associations=result,full_action_profile_supported=False,
        experimental_state_bound_actions_supported=True,production_admission=False)
