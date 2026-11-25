"""Open concrete-refinement duties derived from actual validated semantics.

This policy grants no proof authority. Neither a kernel report nor a candidate
can clear these duties by deleting an output label. Discharging a duty requires
a future versioned, independently checked proof for that exact feature.
"""


def _potential_state_equality_transfer(environment, steps):
    """Conservatively retain the obligation without trusting a removable audit.

    This overapproximation deliberately joins source comparisons across steps:
    it may retain an unnecessary duty, but never proves a carried equality or
    discharges refinement. Public references form part of each carried frame.
    The compiler's rule-local evidence analysis remains a separate check.
    """
    parents, creates, consumes = {}, set(), set()

    def representative(ref):
        parents.setdefault(ref, ref)
        while parents[ref] != ref:
            ref = parents[ref]
        return ref

    for step in steps:
        for operation in step['operations']:
            kind = operation['kind']
            if kind == 'compare_bound_field':
                left, right = operation['left_ref'], operation['right_ref']
                parents[representative(right)] = representative(left)
            elif kind == 'create_state':
                creates.add(operation['state_id'])
            elif kind == 'consume_state':
                consumes.add(operation['state_id'])
    for state_id in creates & consumes:
        carried = set(environment.states[state_id]['fields']) | set(environment.public_values)
        representatives = [representative(ref) for ref in carried]
        if len(representatives) != len(set(representatives)):
            return True
    return False


def concrete_refinement_features(environment, typed_ir, semantic_action_plan=None):
    features = []
    steps = semantic_action_plan['steps'] if semantic_action_plan is not None else typed_ir['transitions']
    if any(op['kind'] in {'encrypt_registered', 'decrypt_owned'}
           for step in steps for op in step['operations']):
        features.append('typed_asymmetric_encryption')
    if any(op['kind'] in {'encrypt_shared', 'decrypt_shared', 'verify_shared_ciphertext'}
           for step in steps for op in step['operations']):
        features.append('typed_shared_aead')
    compromises = environment.normalized.get('threat_model', {}).get('compromises', [])
    if compromises:
        features.append('executable_threat_model')
    if any(row.get('timing') == 'after_commit' for row in compromises):
        features.append('compromise_timing')

    def contains(value, predicate):
        return (predicate(value) or any(contains(item, predicate) for item in value.items)
                or (value.message_type is not None and contains(value.message_type, predicate)))

    if (any(key['kind'] == 'verification_public' and 'paired_with' in key for key in environment.keys.values())
            or any(contains(value, lambda item: item.kind in {'Signature', 'VerificationKey'} and item.key_ref is not None)
                   for value in environment.values.values())):
        features.append('typed_signature_key_identity')
    if any(contains(value, lambda item: item.kind == 'Pair') for value in environment.values.values()):
        features.append('typed_pair_fields')
    if any(key.get('initialization') == 'at_most_once' for key in environment.keys.values()):
        features.append('key_initialization')
    if any(state.get('initialization') == 'at_most_once' for state in environment.states.values()):
        features.append('state_initialization')
    if any('argument_correspondence' in goal for goal in environment.security_goals):
        features.append('event_argument_correspondence')
    if any('authentication_exceptions' in goal for goal in environment.security_goals):
        features.append('authentication_goal_exceptions')
    if environment.normalized.get('shared_associations'):
        features.append('shared_association_instances')
    if any(environment.values[ref].kind == 'Verified' for state in environment.states.values() for ref in state['fields']):
        features.append('verified_state_transfer')
    if any(op['kind'] in {'create_state','consume_state'}
           and step['role'] != environment.states[op['state_id']]['owner']
           for step in steps for op in step['operations']):
        features.append('state_access_transfer')
    if (_potential_state_equality_transfer(environment, steps)
            or any(step.get('evidence_audit', {}).get('transferred_equalities') for step in typed_ir['transitions'])):
        features.append('state_equality_transfer')
    return features


def concrete_refinement_blockers(environment, typed_ir, semantic_action_plan=None):
    return [feature + '.concrete_refinement_unproved' for feature in concrete_refinement_features(environment, typed_ir, semantic_action_plan)]
