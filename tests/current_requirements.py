"""Explicit current fixtures, never production defaults or frozen-data migration."""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256


def source_message_occurrences(messages):
    """Author both source directions for the tests' unconditional exchanges.

    This is an explicit fixture choice, never a production migration/default.
    One-sided/conditional fixtures must author their own declarations.
    """
    return [dict(constraint_id=message.get('message_id', message.get('id')) + suffix,
                 kind='message_occurrence', role=message[endpoint],
                 message_id=message.get('message_id', message.get('id')),
                 direction=direction, occurrence='required', guard_id=None,
                 receive_fields=list(message.get('receive_fields', message['fields'])) if direction == 'receive_message' else [])
            for message in messages for suffix, endpoint, direction in (
                ('Send', 'sender', 'send_message'), ('Receive', 'receiver', 'receive_message'))]


def source_atomic_groups(plan, comparisons=()):
    """Test authoring only: declare a known fixture's original atomic rules.

    Never called by a production importer/planner or used to bless a changed
    candidate. Mutated fixtures must explicitly author their changed source.
    """
    from sylph_tr.requirements.atomic_behavior import operation_identity
    return [dict(group_id=s['step_id']+'Atomic',role=s['role'],operations=[dict(kind=k,ref=r)
            for k,r in [operation_identity(o,s['role'],comparisons) for o in s['operations'] if o['kind']!='terminate']])
            for s in plan['steps'] if any(o['kind']!='terminate' for o in s['operations'])]


def current_import_fixture(environment, source_text, *, state_access='consume_state', agreement_goal=True):
    """A new, source-bound import of the hand-written SignedChallenge fixture.

    This deliberately chooses active Dolev-Yao, no compromise and repeatable
    Alice signing-key registration for this known fixture. It is not a generic
    legacy upgrader: other protocols/keys must define their semantics explicitly.
    Structural completeness proves neither source entailment nor final fidelity.
    """
    if (environment.get('schema_version') != 'sylph-tr.requirement-environment/1.0'
            or environment.get('protocol_id') != 'SignedChallenge'
            or {row['id'] for row in environment['keys'] if row['kind'] in {'signing_private', 'decryption_private'}} != {'alice_sk'}
            or not any(row['id'] == 'alice_sk' and row['kind'] == 'signing_private' and row['owner'] == 'Alice'
                       for row in environment['keys'])):
        raise ValueError('current_import_fixture only specifies the known SignedChallenge/Alice fixture')
    if not isinstance(source_text, str) or not source_text.strip():
        raise ValueError('explicit fixture source text is required')
    result = deepcopy(environment)
    for message in result['messages']:
        message.setdefault('receive_fields', list(message['fields']))
    initial_refs = {ref for role in result['roles'] for ref in role['initial_values']}
    for value in result['values']:
        # Explicit authoring for this fixed fixture, not an import upgrader.
        value.setdefault('source', 'public' if value['public'] else 'initial' if value['id'] in initial_refs
                         else 'fresh' if value.get('creator') is not None else 'derived')
    result.setdefault('threat_model', {'network': 'active_dolev_yao', 'compromises': []})
    next(row for row in result['keys'] if row['id'] == 'alice_sk').setdefault('initialization', 'repeatable')
    result.setdefault('semantic_relations', {
        'transcripts': {'auth_transcript': ['alice_id', 'bob_id', 'challenge']},
        'hash_bindings': {}, 'dh_exchanges': {}, 'authentications': {
            'verified_auth': {'kind': 'signature', 'producer_role': 'Alice', 'verifier_role': 'Bob',
                'message_ref': 'auth_transcript', 'evidence_ref': 'alice_signature'}},
    })
    # This fixture's independent Alice/Bob goal explicitly depends on this
    # authentication, even for tests which author additional transcript recipes.
    result['semantic_relations'].setdefault('authentications', {}).setdefault('verified_auth', {
        'kind': 'signature', 'producer_role': 'Alice', 'verifier_role': 'Bob',
        'message_ref': 'auth_transcript', 'evidence_ref': 'alice_signature'})
    result.setdefault('provenance', {
        'schema_version': 'sylph-tr.requirement-provenance/1.0', 'source_kind': 'trusted_import',
        'natural_language_sha256': canonical_sha256(source_text.strip()),
        'requirement_semantic_plan_sha256': canonical_sha256({'fixture': 'current_import_fixture', 'environment': result}),
        # The new import explicitly selects the executable object above. Do
        # not invent an additional free-text assumption for bounded profiles.
        'threat_assumptions': [],
        'modeling_abstractions': [],
    })
    agreement = [goal for goal in result['security_goals']
                 if goal.get('commit_event') == 'BobCommit' and goal.get('running_event') == 'AliceRunning']
    if agreement_goal and len(agreement) != 1:
        raise ValueError('the SignedChallenge fixture requires one explicitly declared Alice/Bob agreement')
    if not agreement_goal and any(g['kind']!='authentication_evidence' for g in result['security_goals']):
        raise ValueError('the evidence-only fixture must explicitly contain only its evidence goals')
    goal_id = agreement[0]['id'] if agreement_goal else None
    # This newly authored fixture explicitly chooses the known source goal and
    # local acceptance. It does not infer any context from selected witnesses.
    result.setdefault('source_semantics', {
        'schema_version': 'sylph-tr.source-semantics/3.0',
        'secrecy_contexts': [],
        'goal_contexts': [{'goal_id': goal_id, 'claimant_role': 'Alice', 'verifier_role': 'Bob',
                           'session_ref': 'challenge', 'acceptance_id': 'BobAcceptance'}] if agreement_goal else [],
        'behavior_constraints': ([{'constraint_id': 'BobAcceptance', 'kind': 'accept', 'role': 'Bob',
            'goal_id': goal_id, 'state_id': 'PendingChallenge', 'state_access': state_access, 'verified_refs': ['verified_auth'], 'condition': 'all_verified'}] if agreement_goal else [])
            + source_message_occurrences(result['messages']),
        'atomic_groups': _signed_atomic_groups(state_access),
    })
    for event in result['events']:
        if event['id'] == 'AliceRunning': event['emitter_roles'] = ['Alice']
        if event['id'] == 'BobCommit': event['emitter_roles'] = ['Bob']
    return result


def _signed_atomic_groups(state_access):
    from unit.test_semantic_action_plan import base_plan
    original = base_plan()
    for step in original['steps']:
        for operation in step['operations']:
            if operation.get('state_id')=='PendingChallenge' and operation['kind']=='consume_state':
                operation['kind'] = state_access
    return source_atomic_groups(original)
