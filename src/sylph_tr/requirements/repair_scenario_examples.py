"""Independent, authored teaching scenarios, not held-out model measurements.

No case is a security certificate. In particular the receipt relay deliberately
has no authentication; repair must preserve that source behavior.
"""
from copy import deepcopy

from sylph_tr.hashing import text_sha256
from sylph_tr.requirements.review_dependencies import IDS


def _plan(identity, roles):
    return dict(schema_version='sylph-tr.requirement-semantic-plan/3.0', protocol_id=identity,
        **{g: [] for g in IDS if g != 'roles'}, roles=[dict(role_id=r) for r in roles],
        threat_model=dict(network='active_dolev_yao', compromises=[]),
        threat_assumptions=['Active Dolev-Yao network; no key compromise.'],
        modeling_abstractions=['Symbolic constructors and the explicitly declared public-key registration.'])


def _occurrences(plan):
    for message in plan['messages']:
        for direction, role in [('send_message', message['sender']), ('receive_message', message['receiver'])]:
            plan['behavior_constraints'].append(dict(
                constraint_id=message['message_id'] + ('Send' if direction == 'send_message' else 'Receive'),
                kind='message_occurrence', role=role, message_id=message['message_id'], direction=direction,
                occurrence='required', guard_id=None, receive_fields=[] if direction == 'send_message' else deepcopy(message['fields'])))


def _group(identity, role, operations):
    return dict(group_id=identity, role=role, operations=[dict(kind=k, ref=r) for k, r in operations])


def _case(policy, identity, family, source, plan, patches, primitives, operators, quotes=None):
    provenance = [dict(target=f'{g}/{row[f]}', quotes=[(quotes or {}).get(f'{g}/{row[f]}', source)])
                  for g, f in IDS.items() for row in plan[g]]
    provenance += [dict(target=g, quotes=[source]) for g in ('threat_model', 'threat_assumptions', 'modeling_abstractions')]
    transaction = dict(patches=[dict(target=t, value=v, source_quotes=[q], supplement_quotes=[]) for t, v, q in patches])
    return dict(case_id='executable-' + identity, protocol_family=family, source_sha256=text_sha256(source),
        format='requirement_semantic_plan', schema_version=plan['schema_version'], case_policy_version=policy,
        quality='authored_executable_example', errors=['reference', 'crypto', 'payload'],
        groups=sorted({t.split('/')[0] for t, _, _ in patches}), primitives=primitives, roles=len(plan['roles']),
        allowed_operators=operators, split='case_library',
        guidance='Public authored teaching transaction, not a target answer. Preserve the current source and its flaws.',
        applicability=dict(type_mapping='explicit typed existing declarations', instance_mapping='preserve existing source instances',
            excludes=['ambiguous_source_mapping', 'different_key_or_instance', 'unknown_family_relation']),
        example=dict(source=source, before_proposal=dict(review_version='sylph-tr.structured-requirement-review/1.0',
            semantic_plan=plan, issues=[], provenance=provenance),
            targets=[t for t, _, _ in patches], transaction=transaction,
            identity_mapping='Only the uniquely located existing data, output and receive consumers are changed.',
            scope='Authored finite representation example; no source entailment, authentication or security certificate.'))


def independent_examples(policy):
    source = (
        'Courier generates the fresh nonce note. The tag is public payload data. Bundle is the ordered tuple (note, tag). '
        'Courier encrypts Bundle with Archive encryption key pair ArchiveStorage, using trusted registered public-key binding '
        'and repeatable key registration. Courier sends Box in Upload; Archive receives Box and decrypts it to Recovered. '
        'Archive creates persistent Stored with Recovered; only Archive may access Stored. Stored is not initial. '
        'Courier performs fresh generation, tuple construction, encryption and sending atomically. Archive performs receiving, '
        'decryption and state creation atomically. Both message occurrences are required, without a guard. '
        'Require an executable trace, with an active Dolev-Yao network and no key compromise. Use symbolic encryption.\n'
        'Courier -> Archive: {<note,tag>}pk(Archive)')
    plan = _plan('EnvelopeDelivery', ['Courier', 'Archive'])
    plan['base_values'] = [dict(value_id='note', kind='nonce', source='fresh', source_role='Courier'),
                           dict(value_id='tag', kind='payload', source='public', source_role=None)]
    plan['transcripts'] = [dict(transcript_id='Bundle', components=['note', 'tag'])]
    plan['encryptions'] = [dict(encryption_id='Seal', key_pair_id='ArchiveStorage', producer_role='Courier',
        recipient_role='Archive', message_ref='Upload', ciphertext_ref='Box', decrypted_ref='Recovered',
        encryption_trust_source='registered', key_initialization='repeatable')]
    plan['messages'] = [dict(message_id='Upload', sender='Courier', receiver='Archive', fields=['Box'])]
    plan['states'] = [dict(state_id='Stored', owner='Archive', access_roles=['Archive'],
                          lifecycle='persistent', initial=False, fields=['Recovered'])]
    plan['security_intents'] = [dict(goal_id='DeliveryTrace', kind='exists_trace')]
    _occurrences(plan)
    plan['atomic_groups'] = [
        _group('PackAndSend', 'Courier', [('fresh_value', 'note'), ('build_transcript', 'Bundle'),
            ('encrypt_registered', 'Box'), ('send_message', 'Upload')]),
        _group('ReceiveAndStore', 'Archive', [('receive_message', 'Upload'), ('decrypt_owned', 'Recovered'),
            ('create_state', 'Stored')])]
    envelope = _case(policy, 'envelope-input', 'envelopedelivery', source, plan,
        [('encryptions/Seal/message_ref', 'Bundle', source)], ['encryption'], ['connect_crypto'],
        {'messages/Upload': 'Courier -> Archive: {<note,tag>}pk(Archive)'})

    first, second = 'Recorder -> Reviewer: sample', 'Reviewer -> Recorder: H(observed,tag)'
    source = (
        'Recorder creates a fresh nonce sample, stores it in noninitial linear Pending, and sends Sample. '
        'Only Recorder may access Pending. Reviewer receives the nonce into distinct local observed, forms ordered '
        'ReceiptInput=(observed,tag), hashes it as Receipt, and returns Receipt in Reply. The tag is public payload data. '
        'Recorder consumes Pending and receives Reply. The reply is not authenticated or compared with an expected value. '
        'Generation, state creation and Sample sending are atomic. Reviewer receiving, tuple building, hashing and Reply sending '
        'are atomic. Recorder state consumption and Reply receiving are atomic. All message occurrences are required without guards. '
        'The goal is an executable trace, not authentication. Use an active Dolev-Yao network without key compromise and symbolic hashes.\n'
        + first + '\n' + second)
    plan = _plan('ReceiptRelay', ['Recorder', 'Reviewer'])
    plan['modeling_abstractions'] = ['Symbolic hashes; no authenticated receipt or comparison is assumed.']
    plan['base_values'] = [
        dict(value_id='sample', kind='nonce', source='fresh', source_role='Recorder'),
        dict(value_id='observed', kind='nonce', source='received', source_role='Reviewer'),
        dict(value_id='tag', kind='payload', source='public', source_role=None)]
    plan['transcripts'] = [dict(transcript_id='ReceiptInput', components=['observed', 'tag'])]
    plan['hash_bindings'] = [dict(binding_id='ReceiptHash', input_ref='ReceiptInput', output_ref='Receipt')]
    plan['messages'] = [dict(message_id='Sample', sender='Recorder', receiver='Reviewer', fields=['sample']),
                        dict(message_id='Reply', sender='Reviewer', receiver='Recorder', fields=['observed'])]
    plan['states'] = [dict(state_id='Pending', owner='Recorder', access_roles=['Recorder'],
                          lifecycle='linear', initial=False, fields=['sample'])]
    plan['security_intents'] = [dict(goal_id='ReceiptTrace', kind='exists_trace')]
    _occurrences(plan)
    plan['behavior_constraints'][1]['receive_fields'] = ['observed']
    plan['atomic_groups'] = [
        _group('RecordAndSend', 'Recorder', [('fresh_value', 'sample'), ('create_state', 'Pending'), ('send_message', 'Sample')]),
        _group('DigestAndReply', 'Reviewer', [('receive_message', 'Sample'), ('build_transcript', 'ReceiptInput'),
                                           ('hash_value', 'Receipt'), ('send_message', 'Reply')]),
        _group('ConsumeAndReadReply', 'Recorder', [('consume_state', 'Pending'), ('receive_message', 'Reply')])]
    receipt = _case(policy, 'receipt-consumer', 'receiptrelay', source, plan,
        [('messages/Reply/fields', ['Receipt'], second),
         ('behavior_constraints/ReplyReceive/receive_fields', ['Receipt'], second)],
        ['hash'], ['replace_reference', 'compose_inputs'],
        {'messages/Sample': first, 'messages/Reply': second})
    return [envelope, receipt]
