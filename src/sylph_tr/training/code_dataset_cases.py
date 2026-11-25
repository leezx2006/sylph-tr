"""Explicitly authored synthetic development designs, all in ONE split group.

These are semantic variants of the public SignedChallenge design. They are not
independent protocols, literature models, unseen holdouts, or renamed samples.
"""
from copy import deepcopy
from itertools import product
import json
import random

FAMILY = 'signed-challenge-development'
EXCLUSIONS = ('challenge_response', 'public_key_protocol', 'authenticated_key_exchange', 'tamarin_prover')


def structural_signature(request):
    """Coarse name-free shape; deliberately merges semantic near-neighbours."""
    req, action = request['requirement_semantic_plan'], request['semantic_action_plan']
    return dict(role_count=len(req['roles']),
        states=[(s['lifecycle'],len(s['fields'])) for s in req['states']],
        messages=[len(m['fields']) for m in req['messages']],
        steps=[[o['kind'] for o in s['operations']] for s in action['steps']],
        transcript_arities=[len(t['components']) for t in req['transcripts']])


def make_case(seed, spec):
    n, extra, identity_mode, reverse, partition, nested, accepted, injective, sig_first = spec
    req = deepcopy(seed['requirement_semantic_plan'])
    action = deepcopy(seed['semantic_action_plan'])
    # All declarations below are authored before compilation or retrieval.
    challenges = ['challenge'] + [f'challenge_{i}' for i in range(1, n)]
    contexts = [f'context_{i}' for i in range(extra)]
    identities = [['alice_id', 'bob_id'], ['alice_id'], ['bob_id']][identity_mode]
    components = identities + contexts + challenges
    if reverse:
        components.reverse()
    req['base_values'] = [r for r in req['base_values'] if r['value_id'] in ('alice_id', 'bob_id')]
    req['base_values'] += [dict(value_id=c, kind='challenge', source='fresh', source_role='Bob') for c in challenges]
    req['base_values'] += [dict(value_id=c, kind='payload', source='public', source_role=None) for c in contexts]
    state_fields = [challenges[:i+1] for i in range(n)] if partition else [challenges]
    state_ids = ['PendingChallenge'] + [f'PendingChallenge_{i}' for i in range(1, len(state_fields))]
    req['states'] = [dict(state_id=s, owner='Bob', access_roles=['Bob'], lifecycle='linear',
        initial=False, fields=f) for s, f in zip(state_ids, state_fields)]
    if accepted:
        req['states'].append(dict(state_id='AcceptedState', owner='Bob', access_roles=['Bob'],
            lifecycle='linear', initial=False, fields=challenges))
    req['transcripts'] = []
    alice_build, bob_build = [], []
    for side, output, operations in [('Alice', 'auth_transcript', alice_build),
                                     ('Bob', 'auth_transcriptLocalAtBob', bob_build)]:
        outer = list(components)
        if nested:
            inner = 'inner_' + side
            req['transcripts'].append(dict(transcript_id=inner, components=outer[:2]))
            operations.append(dict(kind='build_transcript', output_ref=inner, components=outer[:2]))
            outer = [inner, *outer[2:]]
        req['transcripts'].append(dict(transcript_id=output, components=outer))
        operations.append(dict(kind='build_transcript', output_ref=output, components=outer))
    reply_fields = ['alice_signature', 'auth_transcript'] if sig_first else ['auth_transcript', 'alice_signature']
    req['messages'][0]['fields'] = challenges
    req['messages'][1]['fields'] = reply_fields
    goal = req['security_intents'][0]
    goal['kind'] = 'injective_agreement' if injective else 'noninjective_agreement'
    goal['agreement_fields'] = ['alice_id', 'bob_id', *challenges, 'auth_transcript']
    for c in req['behavior_constraints']:
        if c['kind'] == 'accept':
            c['state_id'] = state_ids[-1]
        if c['kind'] == 'message_occurrence' and c['direction'] == 'receive_message':
            c['receive_fields'] = challenges if c['message_id'] == 'ChallengeMessage' else reply_fields
    original = seed['semantic_action_plan']['steps']
    first = [dict(kind='fresh_value', value_ref=c) for c in challenges]
    first += [dict(kind='create_state', state_id=s) for s in state_ids]
    first += [dict(kind='send_message', message_id='ChallengeMessage')]
    second = [dict(kind='receive_message', message_id='ChallengeMessage'), *alice_build,
        *deepcopy(original[1]['operations'][2:])]
    third = [dict(kind='consume_state', state_id=state_ids[-1])]
    third += [dict(kind='receive_message', message_id='AuthenticationMessage'), *bob_build,
        *deepcopy(original[2]['operations'][3:5])]
    if accepted:
        third.append(dict(kind='create_state', state_id='AcceptedState'))
    third += deepcopy(original[2]['operations'][5:6] if accepted else original[2]['operations'][5:])
    for step, operations in zip(action['steps'], (first, second, third)):
        step['operations'] = operations
    if partition:
        initial_steps = []
        for i, c in enumerate(challenges):
            ops = ([dict(kind='consume_state', state_id=state_ids[i-1])] if i else [])
            ops += [dict(kind='fresh_value', value_ref=c), dict(kind='create_state', state_id=state_ids[i])]
            if i == n-1:
                ops.append(dict(kind='send_message', message_id='ChallengeMessage'))
            initial_steps.append(dict(step_id=f'BobChallenge{i}', role='Bob', operations=ops))
        action['steps'] = initial_steps + action['steps'][1:]
    if accepted:
        action['steps'].append(dict(step_id='BobFinish', role='Bob', operations=[
            dict(kind='consume_state', state_id='AcceptedState'), dict(kind='terminate')]))
    ref_fields = {'fresh_value':'value_ref', 'create_state':'state_id', 'consume_state':'state_id',
        'send_message':'message_id', 'receive_message':'message_id', 'build_transcript':'output_ref',
        'sign_registered':'output_ref', 'verify_registered_signature':'output_ref',
        'emit_running':'event_id', 'emit_commit':'event_id'}
    # These atomic groups are part of the authored template, not inferred from generated code.
    req['atomic_groups'] = [dict(group_id=s['step_id']+'Atomic', role=s['role'], operations=[
        dict(kind=o['kind'], ref='CompareExpectedPayload' if o['kind']=='compare_bound_field' else o[ref_fields[o['kind']]])
        for o in s['operations'] if o['kind'] != 'terminate']) for s in action['steps']]
    req['modeling_abstractions'] = ['Authored symbolic development variant; no global session bound or network scheduling restriction.']
    source = (
        'Synthetic SignedChallenge development specification.\n' + seed['source_text'].split('\n\n')[1] + '\n'
        f'Bob creates fresh challenges {challenges}, stores them in linear states {list(zip(state_ids, state_fields))}, '
        + ('successively consuming the previous state when producing the next state, ' if partition else '') +
        f'and sends ChallengeMessage with fields {challenges}. Public context constants are {contexts}.\n'
        f'Alice receives those challenges and builds the ordered transcripts declared below. She signs auth_transcript, '
        f'emits the required Running event, and sends AuthenticationMessage with ordered fields {reply_fields}.\n'
        f'Bob consumes the final pending state exactly once, receives the response, reconstructs the expected transcript, '
        'compares it with the received transcript and verifies the signature with the registered public key. '
        + ('After successful checks he creates AcceptedState containing the challenges, emits Commit, then consumes AcceptedState in BobFinish before terminating. '
           if accepted else 'Only after these checks may he emit Commit and terminate. ')
        + 'Require an executable run reaching every declared step and '
        + goal['kind'] + ' on the exact agreement fields below. Each declared step is one atomic transition.\n'
        + 'Explicit authored declarations:\n' + json.dumps({k:req[k] for k in ('transcripts','states','security_intents','atomic_groups')}, ensure_ascii=False)
    )
    return dict(source_text=source, requirement_semantic_plan=req, semantic_action_plan=action)


def cases(root, limit=300):
    seed = json.loads((root/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    specs = list(product(range(1,4), range(3), range(3), (False,True), (False,True),
        (False,True), (False,True), (False,True), (False,True)))
    specs = [s for s in specs if not (s[0] == 1 and s[4])]
    random.Random(20261021).shuffle(specs)
    # Short baseline comes first; all pilot variants remain development/train.
    baseline = (1,0,0,False,False,False,False,True,False)
    specs.remove(baseline)
    specs.insert(0, baseline)
    for index, spec in enumerate(specs[:limit]):
        category = ('semantic_contrast' if spec[2] or spec[3] else 'state_lifecycle' if spec[4] or spec[6]
            else 'composition' if spec[0] > 1 or spec[5] else 'basic')
        yield dict(id=f'signed-challenge-{index:04d}', split='train', split_group=FAMILY,
            family_id=FAMILY, category=category, specification=list(spec),
            origin='authored_synthetic_semantic_variant', independent_protocol=False,
            request=make_case(seed,spec))
