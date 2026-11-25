"""Association controls are development fixtures, not full ISO labels."""
from copy import deepcopy
import pytest
from unit.test_semantic_shared_aead import aead_fixture, elaborate
from current_requirements import source_atomic_groups, source_message_occurrences
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan, project_semantic_action_plan_to_protocol_dsl
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl, compile_protocol_dsl
from sylph_tr.domain.semantic_types import SemanticActionError


def association_actions_fixture(disclosure='none', kind='aead'):
    req, plan = aead_fixture()
    req['protocol_id'] = plan['protocol_id'] = 'Association' + kind.title() + 'Challenge'
    req['base_values'] = [v for v in req['base_values'] if v['value_id'] not in {'alice', 'bob'}]
    req['shared_keys'] = []
    req['shared_associations'] = [dict(association_id='ABAssociation', key_id='AB', key_value_ref='kAB',
        identity_bindings=[dict(role='Alice', value_ref='alice'), dict(role='Bob', value_ref='bob')],
        initial_states=['StartA', 'StartB'], identity_source='attacker_selected_public_names',
        registration='repeatable', session_creation='joint_repeatable', disclosure=disclosure)]
    fields = ['alice', 'bob', 'kAB']
    req['states'][0]['fields'] = [*fields, 'challenge']
    req['states'].extend(dict(state_id=sid, owner=role, access_roles=[role], lifecycle='linear', initial=True,
        fields=list(fields), initialization='repeatable', initialization_scope='association', session_ref=None)
        for sid, role in [('StartA', 'Alice'), ('StartB', 'Bob')])
    plan['steps'][0]['operations'].insert(0, dict(kind='consume_state', state_id='StartB'))
    plan['steps'][1]['operations'].insert(0, dict(kind='consume_state', state_id='StartA'))
    req['threat_assumptions'] = []
    req['threat_model']['compromises'] = ([] if disclosure == 'none' else [dict(key_id='AB', timing='any_time', goal_id=None)])
    req['modeling_abstractions'] = ['Development control with repeatable public identity associations; not the complete ISO source protocol.']
    if kind == 'mac':
        auth = req['authentications'][0]
        auth['kind'] = 'mac'; auth.pop('decrypted_ref')
        req['behavior_constraints'] = [c for c in req['behavior_constraints'] if c['kind'] != 'compare']
        for step in plan['steps']:
            ops = []
            for op in step['operations']:
                op = deepcopy(op)
                if op['kind'] in {'decrypt_shared', 'compare_bound_field'}:
                    continue
                if op['kind'] == 'encrypt_shared': op['kind'] = 'compute_mac'
                if op['kind'] == 'verify_shared_ciphertext':
                    op['kind'] = 'verify_mac'; op['mac_ref'] = op.pop('ciphertext_ref'); op['message_ref'] = 'payload'
                ops.append(op)
            step['operations'] = ops
    req['atomic_groups'] = source_atomic_groups(plan, [c for c in req['behavior_constraints'] if c['kind'] == 'compare'])
    return req, plan


@pytest.mark.parametrize('kind', ['aead', 'mac'])
@pytest.mark.parametrize('disclosure', ['none', 'per_identity_any_time'])
def test_instance_key_is_carried_from_joint_start_through_acceptance(kind, disclosure):
    req, plan = association_actions_fixture(disclosure, kind)
    env = elaborate(req)
    result = compile_semantic_action_plan(plan, env)
    code = result['compiled_protocol']['model_spthy']
    assert 'Shared_AB(' not in code and 'SetupShared_AB' not in code and 'UniqueRegistration_AB' not in code
    assert 'SetupState_Start' not in code and 'Initialized_Start' not in code
    assert ('AssocDisclose_' in code) == (disclosure != 'none')
    assert "'alice'" not in code and "'bob'" not in code
    assert 'shared_association_instances.concrete_refinement_unproved' in result['compiled_protocol']['compiler_report']['certification_blockers']
    transitions = {t['id']: t for t in result['protocol_dsl']['transitions']}
    for t in transitions.values():
        assert 'AB' not in t['requires_knowledge']
        assert t['pre_state']['arguments'][2] == dict(kind='variable', name='kAB', type='symmetric_key')
    assert validate_requirement_environment(env).normalized == env
    records = validate_protocol_dsl(result['protocol_dsl'])['knowledge_flow']['records']
    transitions_with_knowledge = [r for r in records if 'available_from_persistent_facts' in r]
    assert len(transitions_with_knowledge) == 3
    assert all('AB' not in r['available_from_persistent_facts'] for r in transitions_with_knowledge)


@pytest.mark.parametrize('mutation', ['remove_declaration', 'drop_value_origin', 'change_key_id', 'change_key_scope',
    'missing_identity_prefix', 'cross_role_state', 'separate_initializer', 'orphan_state_scope', 'initial_knowledge',
    'invent_disclosure', 'drop_disclosure', 'duplicate_association', 'cross_association_key_type'])
def test_imported_environment_cannot_erase_instance_binding(mutation):
    req, _ = association_actions_fixture('per_identity_any_time'); env = elaborate(req)
    key = env['keys'][0]; val = next(v for v in env['values'] if v['id'] == 'kAB')
    if mutation == 'remove_declaration': env.pop('shared_associations')
    elif mutation == 'drop_value_origin': val.pop('association_id'); val['source'] = 'derived'
    elif mutation == 'change_key_id': key['key_instance_ref'] = 'alice'
    elif mutation == 'change_key_scope': key['instance_scope'] = 'transition'
    elif mutation == 'missing_identity_prefix': env['states'][0]['fields'].remove('alice')
    elif mutation == 'cross_role_state': env['states'][0]['access_roles'] = ['Alice', 'Bob']
    elif mutation == 'separate_initializer': env['states'][1]['initialization_scope'] = 'global'
    elif mutation == 'orphan_state_scope': env['states'][0].update(initial=True, initialization_scope='association')
    elif mutation == 'initial_knowledge': env['roles'][0]['initial_values'].append('kAB')
    elif mutation == 'invent_disclosure': env['shared_associations'][0]['disclosure'] = 'none'
    elif mutation == 'drop_disclosure': env['threat_model']['compromises'] = []
    elif mutation == 'duplicate_association': env['shared_associations'].append(deepcopy(env['shared_associations'][0]))
    elif mutation == 'cross_association_key_type': val['type']['key_ref'] = 'OtherKey'
    with pytest.raises(SemanticActionError): validate_requirement_environment(env)


@pytest.mark.parametrize('step', [0, 1, 2])
def test_crypto_and_continuations_require_actual_entry_state(step):
    req, plan = association_actions_fixture(); env = elaborate(req)
    plan['steps'][step]['operations'] = [o for o in plan['steps'][step]['operations'] if o['kind'] != 'consume_state']
    with pytest.raises(SemanticActionError): elaborate_semantic_action_plan(plan, env)


def test_receiving_the_key_does_not_manufacture_association_state_origin():
    req, plan = association_actions_fixture()
    req['messages'][0]['fields'].extend(['alice', 'bob', 'kAB'])
    req['behavior_constraints'] = [c for c in req['behavior_constraints'] if c['kind'] != 'message_occurrence'] + source_message_occurrences(req['messages'])
    plan['steps'][1]['operations'] = [o for o in plan['steps'][1]['operations'] if o['kind'] != 'consume_state']
    # Explicitly update the authored atomic group so rejection must come from
    # the key/state boundary, not merely from a stale atomic declaration.
    req['atomic_groups'] = source_atomic_groups(plan, [c for c in req['behavior_constraints'] if c['kind'] == 'compare'])
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, elaborate(req))
    assert caught.value.code == 'capability.association_state_origin'


@pytest.mark.parametrize('mutation', ['global_key', 'global_dependency', 'reordered_identity', 'wrong_key_argument',
    'key_overwrite', 'global_reveal', 'new_key_per_state', 'source_removed', 'declaration_removed', 'forged_reveal'])
def test_direct_dsl_cannot_substitute_or_reselect_instance(mutation):
    req, plan = association_actions_fixture(); env = elaborate(req)
    dsl = project_semantic_action_plan_to_protocol_dsl(plan, env)['protocol_dsl']
    t = next(t for t in dsl['transitions'] if t['id'] == 'Respond')
    cipher = next(b for b in t['let_bindings'] if b['name'] == 'cipher')
    if mutation == 'global_key': cipher['term']['key'] = dict(kind='shared_key', key_id='AB')
    elif mutation == 'global_dependency': t['requires_knowledge'].append('AB')
    elif mutation == 'reordered_identity': t['pre_state']['arguments'][:2] = list(reversed(t['pre_state']['arguments'][:2]))
    elif mutation == 'wrong_key_argument': t['pre_state']['arguments'][2]['name'] = 'other'
    elif mutation == 'key_overwrite': t['let_bindings'].append(dict(name='kAB', term=dict(kind='variable', name='cipher', type='ciphertext'), result_type='symmetric_key'))
    elif mutation == 'global_reveal': dsl['compromise_capabilities'].append(dict(id='RevealAB', key_id='AB', kind='reveal_shared_key'))
    elif mutation == 'new_key_per_state': next(s for s in dsl['states'] if s['id'] == 'StartA')['fields'][2]['initial_value'] = dict(kind='public_constant', value='x', type='symmetric_key')
    elif mutation == 'source_removed': next(v for v in dsl['terms'] if v['id'] == 'kAB')['source'] = 'derived'
    elif mutation == 'declaration_removed': dsl.pop('shared_associations')
    elif mutation == 'forged_reveal': t['emitted_actions'].append(dict(name='AssocReveal_13_ABAssociation', arguments=[]))
    assert not validate_protocol_dsl(dsl)['passed']


def test_strict_bridge_still_rejects_and_direct_compiler_requires_opt_in():
    req, plan = association_actions_fixture(); env = elaborate(req)
    projection = compile_semantic_action_plan(plan, env)
    with pytest.raises(ValueError, match='experimental_shared_associations'):
        compile_protocol_dsl(projection['protocol_dsl'])
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    from sylph_tr.verification.canonical_source_obligations import BridgeRejected
    with pytest.raises(BridgeRejected) as caught:
        lower_candidate(env, plan, projection=projection)
    assert caught.value.code == 'profile.shared_association_instances' and caught.value.unsupported


def test_runtime_identity_named_like_role_is_not_normalized_to_role_constant():
    req, plan = association_actions_fixture()
    def rename(x):
        if isinstance(x, str): return 'Alice' if x == 'alice' else x
        if isinstance(x, list): return [rename(v) for v in x]
        if isinstance(x, dict): return {k:rename(v) for k,v in x.items()}
        return x
    req,plan=rename(req),rename(plan)
    result=compile_semantic_action_plan(plan,elaborate(req))
    code=result['compiled_protocol']['model_spthy']
    assert '$assoc_13_ABAssociation_5_Alice' in code
    assert "'Alice'" not in code


def test_generated_association_variable_cannot_capture_user_value():
    req, plan = association_actions_fixture()
    collision = 'assoc_13_ABAssociation_5_alice'
    # An unused public source identifier still occupies the source namespace.
    req['base_values'].append(dict(value_id=collision,kind='payload',source='public',source_role=None))
    result=compile_semantic_action_plan(plan,elaborate(req))
    code=result['compiled_protocol']['model_spthy']
    assert '$'+collision+',' not in code and '$'+collision+', ' not in code
    assert '$'+collision+'_' in code


@pytest.mark.parametrize('kind', ['mac', 'aead'])
def test_real_rag_context_preserves_association_declarations_without_private_goals(kind):
    import json
    from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    from sylph_tr.training.code_prompt import query_from_plans, context_from_retrieval, generation_messages
    req, plan = association_actions_fixture(kind=kind); env = elaborate(req)
    public = public_requirement_environment(env)
    assert public['shared_associations'] == env['shared_associations']
    assert 'security_goals' not in public
    result = prepare_retrieval_search_context(natural_language=query_from_plans(req, plan),
        candidate_id='association-rag-' + kind, phase='initial', rag_enabled=True, atomic_only=True,
        requirement_environment=env, plan=plan)
    context = context_from_retrieval(result, None, req, plan, env)
    body = json.loads(generation_messages(req, plan, context)[1]['content'])
    assert set(body) == {'requirement_semantic_plan', 'semantic_action_plan', 'rag_context'}
    assert body['requirement_semantic_plan'] == req and body['semantic_action_plan'] == plan
    assert body['rag_context']['references']


@pytest.mark.parametrize('mutation', ['remove_declaration', 'drop_value_origin', 'change_key_id'])
def test_real_rag_context_rejects_broken_association_origins(mutation):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    req, plan = association_actions_fixture(); env = elaborate(req)
    if mutation == 'remove_declaration': env.pop('shared_associations')
    elif mutation == 'drop_value_origin': next(v for v in env['values'] if v['id'] == 'kAB').pop('association_id')
    else: env['keys'][0]['key_instance_ref'] = 'undeclaredKeyValue'
    with pytest.raises(SemanticActionError):
        prepare_retrieval_search_context(natural_language='Explicit shared-association state and key usage',
            candidate_id='bad-association-rag', phase='initial', rag_enabled=True, atomic_only=True,
            requirement_environment=env, plan=plan)
