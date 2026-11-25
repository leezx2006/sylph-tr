"""Public synthetic experiment inputs, authored before observing run results.

The challenge cases are one protocol family, not independent benchmark tasks.
The receipt microprotocol is a second synthetic design, not a standard model.
No training corpus, hidden benchmark answer, or test fixture is imported.
"""
from copy import deepcopy
import json
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


def rename(value, replacements):
    if isinstance(value, dict):
        return {replacements.get(k, k): rename(v, replacements) for k, v in value.items()}
    if isinstance(value, list):
        return [rename(v, replacements) for v in value]
    return replacements.get(value, value) if isinstance(value, str) else value


def atomic_groups(env, plan):
    """Author the new synthetic input's boundaries, never repair a candidate."""
    comparisons = [c for c in env['source_semantics']['behavior_constraints'] if c['kind'] == 'compare']
    fields = {'fresh_value': 'value_ref', 'create_state': 'state_id', 'consume_state': 'state_id',
              'read_persistent_state': 'state_id', 'send_message': 'message_id',
              'receive_message': 'message_id', 'build_transcript': 'output_ref',
              'sign_registered': 'output_ref', 'verify_registered_signature': 'output_ref',
              'emit_running': 'event_id', 'emit_commit': 'event_id', 'emit_secret': 'event_id'}
    groups = []
    for step in plan['steps']:
        operations = []
        for op in step['operations']:
            if op['kind'] == 'terminate':
                continue
            if op['kind'] == 'compare_bound_field':
                matches = [c['constraint_id'] for c in comparisons if c['role'] == step['role']
                           and {c['left_ref'], c['right_ref']} == {op['left_ref'], op['right_ref']}]
                if len(matches) != 1:
                    raise ValueError('synthetic comparison needs one declared identity')
                ref = matches[0]
            else:
                ref = op[fields[op['kind']]]
            operations.append({'kind': op['kind'], 'ref': ref})
        if operations:
            groups.append({'group_id': step['step_id'] + 'Atomic', 'role': step['role'], 'operations': operations})
    return groups


def public_seed(root):
    path = root / 'benchmarks/public-trace-pilot-v3'
    source = (path / 'source.txt').read_text(encoding='utf-8')
    draft = json.loads((path / 'requirement-draft.json').read_text(encoding='utf-8'))
    env = elaborate_requirement_semantic_plan(draft, source_text=source)['requirement_environment']
    plan = json.loads((path / 'action-plan.json').read_text(encoding='utf-8'))
    # This new experiment authors the current source contract explicitly. The
    # historical public draft remains unchanged and is not silently upgraded.
    for v in env['values']:
        v['source'] = 'public' if v['public'] else 'fresh' if v['creator'] else 'derived'
    occurrences = []
    for m in env['messages']:
        m['receive_fields'] = list(m['fields'])
        for suffix, endpoint, direction in (('Send', 'sender', 'send_message'), ('Receive', 'receiver', 'receive_message')):
            occurrences.append({'constraint_id': m['id'] + suffix, 'kind': 'message_occurrence',
                'role': m[endpoint], 'message_id': m['id'], 'direction': direction,
                'occurrence': 'required', 'guard_id': None,
                'receive_fields': list(m['receive_fields']) if direction == 'receive_message' else []})
    env['source_semantics'] = {'schema_version': 'sylph-tr.source-semantics/3.0',
        'goal_contexts': [{'goal_id': 'InjectiveAgreement', 'claimant_role': 'Alice',
            'verifier_role': 'Bob', 'session_ref': 'challenge', 'acceptance_id': 'BobAcceptance'}],
        'secrecy_contexts': [], 'behavior_constraints': [
            {'constraint_id': 'BobAcceptance', 'kind': 'accept', 'role': 'Bob',
             'goal_id': 'InjectiveAgreement', 'state_id': 'PendingChallenge',
             'state_access': 'consume_state', 'verified_refs': ['verified_auth'], 'condition': 'all_verified'},
            {'constraint_id': 'BobTranscriptComparison', 'kind': 'compare', 'role': 'Bob',
             'left_ref': 'auth_transcriptLocalAtBob', 'right_ref': 'auth_transcript',
             'acceptance_id': 'BobAcceptance', 'input_message_id': 'AuthenticationMessage'}, *occurrences],
        'atomic_groups': []}
    env['source_semantics']['atomic_groups'] = atomic_groups(env, plan)
    return env, plan


def with_width(env, plan, width):
    env, plan = deepcopy(env), deepcopy(plan)
    refs = ['context_' + str(i) for i in range(width - 1)]
    env['values'].extend({'id': ref, 'type': {'kind': 'Payload'}, 'creator': None,
                          'public': True, 'source': 'public'} for ref in refs)
    for state in env['states']:
        state['fields'].extend(refs)
    for name in list(env['semantic_relations']['transcripts']):
        env['semantic_relations']['transcripts'][name].extend(refs)
    for step in plan['steps']:
        for op in step['operations']:
            if op['kind'] == 'build_transcript':
                op['components'].extend(refs)
    return env, plan


def extra_keys(env, count):
    env = deepcopy(env)
    private = next(k for k in env['keys'] if k['kind'] == 'signing_private')
    public = next(k for k in env['keys'] if k['kind'] == 'verification_public')
    for index in range(1, count):
        a, b = deepcopy(private), deepcopy(public)
        a['id'], b['id'] = 'backup_sk_' + str(index), 'backup_pk_' + str(index)
        b['paired_with'] = a['id']
        env['keys'].extend([a, b])
    # The newly authored executable threat contract names the empty capability
    # set for every key. The old singular-key prose is not an added assumption.
    env['provenance']['threat_assumptions'] = []
    return env


def receipt_case(env, plan):
    env, plan = deepcopy(env), deepcopy(plan)
    env['protocol_id'] = plan['protocol_id'] = 'SignedReceipt'
    env['states'] = []
    env['messages'] = [m for m in env['messages'] if m['sender'] == 'Alice']
    env['messages'][0]['fields'].insert(0, 'challenge')
    env['messages'][0]['receive_fields'].insert(0, 'challenge')
    next(v for v in env['values'] if v['id'] == 'challenge')['creator'] = 'Alice'
    plan['steps'] = [s for s in plan['steps'] if s['step_id'] != 'BobChallenge']
    for step in plan['steps']:
        if step['role'] == 'Alice':
            step['operations'] = [{'kind': 'fresh_value', 'value_ref': 'challenge'},
                                  *[o for o in step['operations'] if o['kind'] != 'receive_message']]
        else:
            step['operations'] = [o for o in step['operations'] if o['kind'] != 'consume_state']
    for goal in env['security_goals']:
        if goal['kind'] == 'injective_agreement':
            goal['kind'] = 'noninjective_agreement'
    behavior = env['source_semantics']['behavior_constraints']
    env['source_semantics']['behavior_constraints'] = [c for c in behavior if c['kind'] != 'message_occurrence'
        or c['message_id'] == env['messages'][0]['id']]
    for c in env['source_semantics']['behavior_constraints']:
        if c['kind'] == 'accept':
            c['state_id'], c['state_access'] = None, None
        if c['kind'] == 'message_occurrence' and c['direction'] == 'receive_message':
            c['receive_fields'] = list(env['messages'][0]['receive_fields'])
    return env, plan


def coverage_cases(root):
    base, plan = public_seed(root)
    rows = []

    def add(case_id, env, actions, *, supported=True, family='SignedChallenge', feature='base'):
        env, actions = deepcopy(env), deepcopy(actions)
        env['source_semantics']['atomic_groups'] = atomic_groups(env, actions)
        description = 'Public synthetic compiler experiment: ' + case_id + '. No human fidelity confirmation or benchmark-generalization claim.'
        env['provenance'] = {**env['provenance'], 'natural_language_sha256': text_sha256(description),
            'requirement_semantic_plan_sha256': canonical_sha256({'case_id': case_id,
                'environment': {k: v for k, v in env.items() if k != 'provenance'}, 'plan': actions})}
        expectation = {'stage': 'kernel', 'diagnostic_code': None,
            'obligation': 'actual_candidate_kernel_correspondence',
            'preconditions': ['compile', 'lowering'], 'witness': 'bound_kernel_checked'}
        if case_id == 'out-at-most-once':
            expectation = {'stage': 'lowering', 'diagnostic_code': 'profile.initialization',
                'obligation': 'repeatable_signing_registration',
                'preconditions': ['compile'], 'witness': 'explicit_at_most_once_signing_key'}
        elif case_id == 'signed-receipt':
            # No diagnostic for this intended profile exists yet: the current
            # source contract cannot express stateless acceptance. Keep the
            # unmet objective visible, without inventing a reachable assertion.
            expectation = {'stage': 'lowering', 'diagnostic_code': None,
                'obligation': 'stateless_noninjective_profile',
                'preconditions': ['compile'], 'witness': 'unimplemented_profile_obligation'}
        rows.append({'case_id': case_id, 'family': family, 'visibility': 'public_synthetic_development',
                     'expected_profile_supported': supported, 'feature': feature,
                      'expectation': expectation, 'environment': env, 'plan': actions})

    add('challenge-base', base, plan)
    add('role-alpha', rename(base, {'Alice': 'Signer', 'Bob': 'Verifier'}),
        rename(plan, {'Alice': 'Signer', 'Bob': 'Verifier'}), feature='role_alpha')
    add('reserved-value', rename(base, {'challenge': 'true'}), rename(plan, {'challenge': 'true'}),
        feature='identifier_hygiene')
    nested, nested_plan = deepcopy(base), deepcopy(plan)
    for ref, components in list(nested['semantic_relations']['transcripts'].items()):
        prefix = ref + 'Prefix'
        nested['values'].append({'id': prefix, 'type': {'kind': 'Transcript'}, 'creator': None,
                                 'public': False, 'source': 'derived'})
        nested['semantic_relations']['transcripts'][prefix] = components[:2]
        nested['semantic_relations']['transcripts'][ref] = [prefix, *components[2:]]
        for step in nested_plan['steps']:
            expanded = []
            for op in step['operations']:
                if op['kind'] == 'build_transcript' and op['output_ref'] == ref:
                    expanded.append({'kind': 'build_transcript', 'output_ref': prefix, 'components': components[:2]})
                    op = {**op, 'components': [prefix, *components[2:]]}
                expanded.append(op)
            step['operations'] = expanded
    add('nested-transcript', nested, nested_plan, feature='nested_terms')
    add('two-registered-keys', extra_keys(base, 2), plan, feature='key_identity')
    reordered = deepcopy(plan)
    reordered['steps'][0], reordered['steps'][1] = reordered['steps'][1], reordered['steps'][0]
    add('raw-step-order', base, reordered, feature='whole_atomic_schedule')
    for width in (4, 16):
        a, b = with_width(base, plan, width)
        add('state-width-' + str(width), a, b, feature='ordered_state_payload')
    a, b = receipt_case(base, plan)
    add('signed-receipt', a, b, family='SignedReceipt', feature='stateless_noninjective', supported=False)
    once = deepcopy(base)
    next(k for k in once['keys'] if k['kind'] == 'signing_private')['initialization'] = 'at_most_once'
    add('out-at-most-once', once, plan, supported=False, feature='key_initialization')
    persistent, pplan = deepcopy(base), deepcopy(plan)
    persistent['states'][0]['persistent'] = True
    for step in pplan['steps']:
        for op in step['operations']:
            if op['kind'] == 'consume_state':
                op['kind'] = 'read_persistent_state'
    for c in persistent['source_semantics']['behavior_constraints']:
        if c['kind'] == 'accept':
            c['state_access'] = 'read_persistent_state'
    # Persistent origins now have an independent finite source/target profile;
    # this is capability coverage, not strict protocol or trace certification.
    add('persistent-state', persistent, pplan, feature='persistent_state')
    return rows


FAULTS = ('state_persistent', 'state_duplicated', 'state_consume_removed', 'event_arguments_swapped',
          'event_argument_duplicated', 'verification_removed', 'wrong_key_identity', 'private_key_published',
          'output_duplicated', 'setup_removed', 'owner_changed', 'goal_weakened', 'extra_restriction',
          'missing_end')
CONTROLS = ('unchanged', 'whitespace', 'premise_order', 'private_binder_alpha')


def target_variant(projection, environment, variant, *, accept_rule_name='Step_BobAccept'):
    """Inject a fault into actual target bytes and independently reparse metadata."""
    from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
    from sylph_tr.verification.canonical_formula_surface import actual_units
    result = deepcopy(projection)
    compiled = result['compiled_protocol']
    model = compiled['model_spthy']
    units, _ = actual_units(compiled, environment['protocol_id'])
    rules = [u for u in units if u['kind'] == 'rule']
    accept = next(u for u in rules if u['name'] == accept_rule_name)
    setup = next(u for u in rules if u['name'].startswith('SetupLtk_') and 'backup' not in u['name'])
    if variant == 'whitespace':
        model = model.replace(', ', ',  ').replace('  [ ', '\t[ ')
    elif variant == 'missing_end':
        model = re.sub(r'\bend\s*$', '', model)
    elif variant == 'goal_weakened':
        model = re.sub(r'(lemma InjectiveAgreement:\s*)"[^"\n]*"', r'\1"T"', model)
    elif variant == 'extra_restriction':
        model = model.replace('lemma ', 'restriction Extra:\n  "F"\n\nlemma ', 1)
    elif variant != 'unchanged':
        if variant == 'state_persistent':
            for u in rules:
                for section in ('premises', 'conclusions'):
                    for f in u[section]:
                        if f['name'].startswith('State_'):
                            f['persistent'] = True
        elif variant == 'state_duplicated':
            producer = next(u for u in rules if any(f['name'].startswith('State_') for f in u['conclusions']))
            producer['conclusions'].append(deepcopy(next(f for f in producer['conclusions'] if f['name'].startswith('State_'))))
        elif variant == 'state_consume_removed':
            frame = next(f for f in accept['premises'] if f['name'].startswith('State_'))
            # Keep the nonce bound while removing its one-use state resource.
            frame.update(name='In', persistent=False, arguments=[frame['arguments'][1]])
        elif variant in {'event_arguments_swapped', 'event_argument_duplicated'}:
            event = next(f for f in accept['actions'] if f['name'].startswith('Event_') and 'HostStepReached' not in f['name'])
            if variant == 'event_arguments_swapped':
                event['arguments'][0], event['arguments'][1] = event['arguments'][1], event['arguments'][0]
            else:
                event['arguments'].append(event['arguments'][-1])
        elif variant == 'verification_removed':
            aliases = {b['name'] for b in accept['let_bindings'] if b['term'].lstrip().startswith('verify(')}
            prior = len(accept['actions'])
            accept['actions'] = [f for f in accept['actions'] if not (f['name'] == 'Eq'
                and (f['arguments'][0] in aliases or f['arguments'][0].startswith('verify(')))]
            if len(accept['actions']) == prior:
                raise ValueError('verification fault did not change a guard')
        elif variant == 'wrong_key_identity':
            next(f for f in accept['premises'] if f['name'].startswith('Pk_'))['name'] = 'Pk_backup_sk_1'
        elif variant == 'private_key_published':
            out = next(f for f in setup['conclusions'] if f['name'] == 'Out')
            out['arguments'][0] = out['arguments'][0][3:-1]
        elif variant == 'output_duplicated':
            producer = next(u for u in rules if u['name'] == 'Step_AliceResponse')
            producer['conclusions'].append(deepcopy(next(f for f in producer['conclusions'] if f['name'] == 'Out')))
        elif variant == 'setup_removed':
            units.remove(setup)
        elif variant == 'owner_changed':
            next(f for f in accept['premises'] if f['name'].startswith('State_'))['arguments'][0] = "'Alice'"
        elif variant == 'premise_order':
            for u in rules:
                u['premises'].reverse()
        elif variant == 'private_binder_alpha':
            # Select the actual signing rule, not a historical display name.
            # A rule-local rename is valid only for its bound private material.
            candidates = [u for u in rules if any(f['name'].startswith('Ltk_') for f in u['premises'])]
            if len(candidates) != 1:
                raise ValueError('private alpha control requires one actual signing rule')
            u = candidates[0]
            private = next(f for f in u['premises'] if f['name'].startswith('Ltk_'))['arguments'][-1]
            u.update(json.loads(re.sub(r'\b' + re.escape(private) + r'\b', 'experiment_private', json.dumps(u))))
        else:
            raise ValueError('unknown target intervention: ' + variant)
        header = model[:re.search(r'(?m)^rule\b', model).start()]
        model = header + '\n\n'.join(render_tamarin_unit(u) for u in units) + '\n\nend\n'
    compiled.update(model_spthy=model, model_sha256=text_sha256(model), external_model_candidate=True)
    try:
        actual, _ = actual_units(compiled, environment['protocol_id'])
        compiled['codegen_units'] = actual
        lemmas = {u['name']: u for u in actual if u['kind'] == 'lemma'}
        for prop in compiled['property_ast']['properties']:
            if prop['id'] in lemmas:
                prop['formula_ast'] = deepcopy(lemmas[prop['id']]['formula'])
                prop['trace_quantifier'] = lemmas[prop['id']]['trace_quantifier']
        doc = compiled['property_ast']
        doc['property_ast_sha256'] = canonical_sha256({k: v for k, v in doc.items() if k != 'property_ast_sha256'})
        metadata_rebound, parse_error = True, None
    except ValueError as exc:
        metadata_rebound, parse_error = False, str(exc)
    return result, {'metadata_rebound': metadata_rebound, 'parse_error': parse_error}
