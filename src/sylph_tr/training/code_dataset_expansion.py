"""Authored, plan-first multi-exchange development cases (not literature labels).

Every case remains in the original SignedChallenge ancestry split. Topologies
are distinct designs, not independent sources or claims about ISO/SASL/DPoP.
"""
from copy import deepcopy
from itertools import product
import json
import random

from .code_dataset_cases import FAMILY, make_case

TOPOLOGIES = {
    'reciprocal': [('Alice', 'Bob'), ('Bob', 'Alice')],
    'chain': [('Alice', 'Bob'), ('Bob', 'Carol')],
    'fanout': [('Alice', 'Bob'), ('Alice', 'Carol')],
    'fanin': [('Alice', 'Carol'), ('Bob', 'Carol')],
    'ring': [('Alice', 'Bob'), ('Bob', 'Carol'), ('Carol', 'Alice')],
    'star': [('Alice', 'Bob'), ('Alice', 'Carol'), ('Alice', 'Dave')],
}


def compose(seed, topology, spec, *, shared_key=False, linked=False):
    edges = TOPOLOGIES[topology]
    legs = []
    for i, (signer, verifier) in enumerate(edges):
        leg_spec = list(spec)
        # Vary actual goal kinds across legs, not their spelling.
        if i % 2:
            leg_spec[7] = not leg_spec[7]
        leg = make_case(seed, leg_spec)
        req = leg['requirement_semantic_plan']
        identifiers = set()
        for field, id_field in [('base_values','value_id'),('transcripts','transcript_id'),
            ('authentications','authentication_id'),('messages','message_id'),('states','state_id'),
            ('security_intents','goal_id'),('behavior_constraints','constraint_id'),('atomic_groups','group_id')]:
            identifiers.update(row[id_field] for row in req[field])
        identifiers.update(s['step_id'] for s in leg['semantic_action_plan']['steps'])
        identifiers.update(('alice_signature','verified_auth','AliceAuthenticationSigningPrivateKey',
            'AliceAuthenticationVerificationKey','InjectiveAgreementRunning','InjectiveAgreementCommit'))
        names = {v:f'Leg{i}{v}' for v in identifiers}
        names.update(Alice=signer, Bob=verifier, alice_id=signer.lower()+'_id', bob_id=verifier.lower()+'_id')
        if shared_key:
            for suffix in ('SigningPrivateKey','VerificationKey'):
                names['AliceAuthentication'+suffix] = signer+'SharedKey'+suffix
        def rename(value):
            if isinstance(value, str): return names.get(value, value)
            if isinstance(value, list): return [rename(v) for v in value]
            if isinstance(value, dict): return {k:(v if k in {'kind','source','schema_version','protocol_id',
                'lifecycle','key_initialization','verification_trust_source','condition','occurrence','direction',
                'state_access','network'} else rename(v)) for k,v in value.items()}
            return value
        leg = rename(leg)
        if shared_key:
            leg['requirement_semantic_plan']['authentications'][0]['key_pair_id'] = signer+'SharedKey'
        legs.append(leg)
    req = deepcopy(legs[0]['requirement_semantic_plan'])
    merged_fields = ('roles','base_values','transcripts','authentications','messages','states',
        'security_intents','behavior_constraints','atomic_groups')
    for field in merged_fields:
        req[field] = []
        for leg in legs:
            for row in leg['requirement_semantic_plan'][field]:
                if row not in req[field]: req[field].append(deepcopy(row))
    steps = [deepcopy(s) for leg in legs for s in leg['semantic_action_plan']['steps']]
    if linked:
        if topology != 'fanin': raise ValueError('linked acceptance requires shared verifier')
        first_final = next(s for s in reversed(legs[0]['semantic_action_plan']['steps']))
        first = next(s for s in steps if s['step_id']==first_final['step_id'])
        second = next(s for s in steps if s['step_id']==legs[1]['semantic_action_plan']['steps'][0]['step_id'])
        state = dict(state_id='AcceptedFirstExchange',owner='Carol',access_roles=['Carol'],
            lifecycle='linear',initial=False,fields=['Leg0challenge'])
        req['states'].append(state)
        first['operations'].insert(-1,dict(kind='create_state',state_id=state['state_id']))
        first['operations'].pop()  # The verifier continues through the next exchange.
        second['operations'].insert(0,dict(kind='consume_state',state_id=state['state_id']))
        for step, kind in [(first,'create_state'),(second,'consume_state')]:
            group = next(g for g in req['atomic_groups'] if g['group_id']==step['step_id']+'Atomic')
            operation = dict(kind=kind,ref=state['state_id'])
            if kind=='create_state': group['operations'].append(operation)
            else: group['operations'].insert(0,operation)
    req['protocol_id']='ComposedSignedAuthentication'
    req['threat_assumptions']=['Dolev-Yao network attacker; all private keys are not compromised.']
    req['modeling_abstractions']=[
        'Fixed public role identities.', 'Perfect symbolic signatures.',
        'Each declared exchange has its own fresh challenges and agreement events; no cross-exchange session binding is assumed.',
        'No global session bound or network scheduling restriction.']
    action=dict(schema_version='sylph-tr.semantic-action-plan/1.0',protocol_id=req['protocol_id'],steps=steps)
    assumptions = (
        'Key registration is repeatable: each registration creates a fresh private key owned by its declared producer, '
        'binds its verification key to that producer through the trusted registration mechanism, and publishes that public key. '
        'No private key is ever compromised. The network is controlled by an active Dolev-Yao attacker who may observe, block, '
        'replay, and construct messages using known terms and the declared symbolic signature operations. '
        'No additional signature-forging capability is granted. Registration and protocol rules may run repeatedly and concurrent sessions are permitted. '
        'No global session bound, no single-key-registration restriction, and no network scheduling restriction.\n')
    descriptions = []
    for i,(signer,verifier) in enumerate(edges):
        descriptions.append(f'Exchange {i}: {verifier} generates and stores its fresh challenges in the declared linear pending states and sends them to {signer}. '
            f'{signer} constructs the declared ordered transcript, signs with its declared key and emits its Running event. '
            f'{verifier} consumes its pending state, receives the response, compares the received transcript with the locally reconstructed transcript, '
            'verifies the registered signature and only then emits its matching Commit. Any declared accepted-state finish step must also execute.')
    source = ('Authored multi-exchange signature protocol specification.\n'+assumptions+'\n'+'\n'.join(descriptions)+'\n'
        + ('The same signer uses one shared key-pair declaration across its outgoing exchanges.\n' if shared_key else 'Each exchange uses a separately registered key pair owned by its signer.\n')
        + ('Carol must finish accepting the first exchange before starting the second: consume AcceptedFirstExchange before generating the second challenge.\n' if linked else 'Exchanges are independent; declaration order is a witness order, not a restriction on network scheduling.\n')
        + 'Require a trace reaching every declared step, and every declared agreement goal on its exact event fields. '
        'Each atomic group is one transition. The following declarations specify all roles, keys, messages, states, goals and operations.\n'
        + json.dumps(dict(declarations={k:req[k] for k in merged_fields},semantic_action_plan=action),ensure_ascii=False))
    return dict(source_text=source,requirement_semantic_plan=req,semantic_action_plan=action)


def expansion_cases(root, limit=240):
    seed=json.loads((root/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    choices=[]
    for n,context,partition,nested,accepted,injective in product((1,2),(0,1),(False,True),(False,True),(False,True),(False,True)):
        if n==1 and partition: continue
        choices.append((n,context,0,False,partition,nested,accepted,injective,False))
    random.Random(20261022).shuffle(choices)
    variants=[(t,shared,linked) for t in TOPOLOGIES for shared in ((False,True) if t in {'fanout','star'} else (False,))
              for linked in ((False,True) if t=='fanin' else (False,))]
    index=0
    for spec in choices:
        for topology,shared,linked in variants:
            if index>=limit: return
            yield dict(id=f'composed-signature-{index:04d}',split='train',split_group=FAMILY,family_id=FAMILY,
                category='composition',origin='authored_synthetic_composition',independent_protocol=False,
                topology=topology,shared_signing_key=shared,acceptance_dependency=linked,specification=list(spec),
                source_id='public-signed-challenge-v3',
                request=compose(seed,topology,spec,shared_key=shared,linked=linked))
            index+=1
