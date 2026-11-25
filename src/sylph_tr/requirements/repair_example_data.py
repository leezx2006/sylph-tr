"""Public SignedChallenge teaching fixture, not an experiment answer.

Frozen full v3 example used to run case-quality checks. Never imports tests or
provides target source facts. Protocol family is excluded during retrieval.
"""
SOURCE = "Bob creates a fresh challenge and sends it to Alice. Alice signs both identities and the challenge, returning that transcript and its signature. Bob stores the challenge in linear session state and consumes it when verifying before accepting. Both identities are public. Bob trusts Alice's registered key. AliceAuthentication identifies the signing key pair; key registration is repeatable. Require injective agreement. Use a Dolev-Yao network without key compromise and symbolic signatures."
PROPOSAL = {'review_version': 'sylph-tr.structured-requirement-review/1.0',
 'semantic_plan': {'schema_version': 'sylph-tr.requirement-semantic-plan/3.0',
                   'protocol_id': 'SignedChallenge',
                   'roles': [{'role_id': 'Alice'}, {'role_id': 'Bob'}],
                   'base_values': [{'value_id': 'alice_id',
                                    'kind': 'agent',
                                    'source': 'public',
                                    'source_role': None},
                                   {'value_id': 'bob_id',
                                    'kind': 'agent',
                                    'source': 'public',
                                    'source_role': None},
                                   {'value_id': 'challenge',
                                    'kind': 'challenge',
                                    'source': 'fresh',
                                    'source_role': 'Bob'}],
                   'transcripts': [{'transcript_id': 'auth_transcript',
                                    'components': ['alice_id', 'bob_id', 'challenge']}],
                   'authentications': [{'authentication_id': 'AliceAuthentication',
                                        'kind': 'signature',
                                        'producer_role': 'Alice',
                                        'verifier_role': 'Bob',
                                        'message_ref': 'auth_transcript',
                                        'evidence_ref': 'alice_signature',
                                        'verified_ref': 'verified_auth',
                                        'verification_trust_source': 'registered',
                                        'key_initialization': 'repeatable',
                                        'key_pair_id': 'AliceAuthentication'}],
                   'dh_exchanges': [],
                   'shared_keys': [],
                   'behavior_constraints': [{'constraint_id': 'BobAcceptance',
                                             'kind': 'accept',
                                             'role': 'Bob',
                                             'goal_id': 'InjectiveAgreement',
                                             'state_id': 'PendingChallenge',
                                             'state_access': 'consume_state',
                                             'verified_refs': ['verified_auth'],
                                             'condition': 'all_verified'},
                                            {'constraint_id': 'ChallengeMessageSend',
                                             'kind': 'message_occurrence',
                                             'role': 'Bob',
                                             'message_id': 'ChallengeMessage',
                                             'direction': 'send_message',
                                             'occurrence': 'required',
                                             'guard_id': None,
                                             'receive_fields': []},
                                            {'constraint_id': 'ChallengeMessageReceive',
                                             'kind': 'message_occurrence',
                                             'role': 'Alice',
                                             'message_id': 'ChallengeMessage',
                                             'direction': 'receive_message',
                                             'occurrence': 'required',
                                             'guard_id': None,
                                             'receive_fields': ['challenge']},
                                            {'constraint_id': 'AuthenticationMessageSend',
                                             'kind': 'message_occurrence',
                                             'role': 'Alice',
                                             'message_id': 'AuthenticationMessage',
                                             'direction': 'send_message',
                                             'occurrence': 'required',
                                             'guard_id': None,
                                             'receive_fields': []},
                                            {'constraint_id': 'AuthenticationMessageReceive',
                                             'kind': 'message_occurrence',
                                             'role': 'Bob',
                                             'message_id': 'AuthenticationMessage',
                                             'direction': 'receive_message',
                                             'occurrence': 'required',
                                             'guard_id': None,
                                             'receive_fields': ['auth_transcript', 'alice_signature']}],
                   'hash_bindings': [],
                   'messages': [{'message_id': 'ChallengeMessage',
                                 'sender': 'Bob',
                                 'receiver': 'Alice',
                                 'fields': ['challenge']},
                                {'message_id': 'AuthenticationMessage',
                                 'sender': 'Alice',
                                 'receiver': 'Bob',
                                 'fields': ['auth_transcript', 'alice_signature']}],
                   'states': [{'state_id': 'PendingChallenge',
                               'owner': 'Bob',
                               'access_roles': ['Bob'],
                               'lifecycle': 'linear',
                               'initial': False,
                               'fields': ['challenge']}],
                   'security_intents': [{'goal_id': 'InjectiveAgreement',
                                         'kind': 'injective_agreement',
                                         'claimant_role': 'Alice',
                                         'verifier_role': 'Bob',
                                         'agreement_fields': ['alice_id',
                                                              'bob_id',
                                                              'challenge',
                                                              'auth_transcript'],
                                         'verified_ref': 'verified_auth',
                                         'session_ref': 'challenge',
                                         'acceptance_id': 'BobAcceptance'}],
                   'threat_assumptions': ['Dolev-Yao network attacker; long-term signing key is not '
                                          'compromised.'],
                   'threat_model': {'network': 'active_dolev_yao', 'compromises': []},
                   'modeling_abstractions': ['The registration channel is represented as trusted '
                                             'initial public-key binding.'],
                   'atomic_groups': [{'group_id': 'BobChallengeAtomic',
                                      'role': 'Bob',
                                      'operations': [{'kind': 'fresh_value', 'ref': 'challenge'},
                                                     {'kind': 'create_state', 'ref': 'PendingChallenge'},
                                                     {'kind': 'send_message',
                                                      'ref': 'ChallengeMessage'}]},
                                     {'group_id': 'AliceResponseAtomic',
                                      'role': 'Alice',
                                      'operations': [{'kind': 'receive_message',
                                                      'ref': 'ChallengeMessage'},
                                                     {'kind': 'build_transcript',
                                                      'ref': 'auth_transcript'},
                                                     {'kind': 'sign_registered',
                                                      'ref': 'alice_signature'},
                                                     {'kind': 'emit_running',
                                                      'ref': 'InjectiveAgreementRunning'},
                                                     {'kind': 'send_message',
                                                      'ref': 'AuthenticationMessage'}]},
                                     {'group_id': 'BobAcceptAtomic',
                                      'role': 'Bob',
                                      'operations': [{'kind': 'consume_state',
                                                      'ref': 'PendingChallenge'},
                                                     {'kind': 'receive_message',
                                                      'ref': 'AuthenticationMessage'},
                                                     {'kind': 'verify_registered_signature',
                                                      'ref': 'verified_auth'},
                                                     {'kind': 'emit_commit',
                                                      'ref': 'InjectiveAgreementCommit'}]}]},
 'provenance': [{'target': 'roles/Alice',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'roles/Bob',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'base_values/alice_id',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'base_values/bob_id',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'base_values/challenge',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'transcripts/auth_transcript',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'authentications/AliceAuthentication',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'messages/ChallengeMessage',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'messages/AuthenticationMessage',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'states/PendingChallenge',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'security_intents/InjectiveAgreement',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'behavior_constraints/BobAcceptance',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'behavior_constraints/ChallengeMessageSend',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'behavior_constraints/ChallengeMessageReceive',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'behavior_constraints/AuthenticationMessageSend',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'behavior_constraints/AuthenticationMessageReceive',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'atomic_groups/BobChallengeAtomic',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'atomic_groups/AliceResponseAtomic',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'atomic_groups/BobAcceptAtomic',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'threat_assumptions',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']},
                {'target': 'modeling_abstractions',
                 'quotes': ['Bob creates a fresh challenge and sends it to Alice. Alice signs both '
                            'identities and the challenge, returning that transcript and its signature. '
                            'Bob stores the challenge in linear session state and consumes it when '
                            "verifying before accepting. Both identities are public. Bob trusts Alice's "
                            'registered key. AliceAuthentication identifies the signing key pair; key '
                            'registration is repeatable. Require injective agreement. Use a Dolev-Yao '
                            'network without key compromise and symbolic signatures.']}],
 'issues': []}
