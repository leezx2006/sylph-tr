"""Decoded named rules must connect to the actual core, never grant admission."""
from copy import deepcopy
import json

import pytest
from unit.test_actual_authentication import current
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.source_stateful_v6 import prepare, render, export
from sylph_tr.verification.source_proof_bundle import check_bundle, reconstruct_bundle
from sylph_tr.verification.rule_core_certificate import (
    interpret_tree, term_value, RuleCoreScopeError, required_rule_core_declarations)


def actual():
    env, plan, projection = current()
    value = prepare(env, plan, projection)
    assert value['rule_core']['complete'], value['rule_core']
    return env, plan, projection, value


def interpret(value, index, mutate=lambda t, m: None):
    report = value['rule_core']
    tree = deepcopy(value['surface_syntax']['rules'][index]['tree'])
    row = report['rules'][index]
    mapping = dict(binders=deepcopy(row['variables']))
    mutate(tree, mapping)
    return interpret_tree(tree, mapping, report['atoms'], report['signatures'])


def test_actual_four_rules_and_all_requested_meanings():
    _, _, _, value = actual()
    report = value['rule_core']
    assert len(report['rules']) == 4
    for i, row in enumerate(report['rules']):
        assert interpret(value, i) == row['image']
    source = render(value)
    assert len(required_rule_core_declarations(report)) == 12
    assert all('theorem ' + n in source and '#print axioms ' + n in source for n in required_rule_core_declarations(report))
    assert not report['run_correspondence_proved'] and not report['official_semantics_proved']
    assert report['proof_authority'] == 'none' and report['discharged_blockers'] == []


@pytest.mark.parametrize('case', ['forward', 'duplicate', 'shadow', 'sort', 'alias_ids'])
def test_local_binding_failures_reach_independent_interpreter(case):
    _, _, _, value = actual()
    def mutate(t, m):
        if case == 'forward': t['bindings'].reverse()
        elif case == 'duplicate': t['bindings'].append(deepcopy(t['bindings'][0]))
        elif case == 'shadow': t['bindings'][0]['name'] = m['binders'][0]['name']
        elif case == 'sort': m['binders'][0]['sort'] = 'fresh'
        else: m['binders'][1]['binder_id'] = m['binders'][0]['binder_id']
    with pytest.raises(RuleCoreScopeError, match={'forward': 'unbound', 'duplicate': 'duplicate', 'shadow': 'shadow', 'sort': 'sort mismatch', 'alias_ids': 'aliased'}[case]):
        interpret(value, 2, mutate)


@pytest.mark.parametrize('case', ['state_persistence', 'event_order', 'message_order', 'missing_fact', 'duplicate_fact', 'wrong_atom', 'changed_let'])
def test_valid_syntax_mutations_do_not_match_actual_occurrences(case):
    _, _, _, value = actual()
    def mutate(t, m):
        if case == 'state_persistence': t['premises'][1]['persistent'] = True
        elif case == 'event_order': t['actions'][1]['arguments'].reverse()
        elif case == 'message_order': t['premises'][2]['arguments'][0]['arguments'].reverse()
        elif case == 'missing_fact': t['actions'].pop()
        elif case == 'duplicate_fact': t['premises'].append(deepcopy(t['premises'][1]))
        elif case == 'wrong_atom': t['bindings'][0]['term']['arguments'][0]['name'] = 'Bob'
        else: t['bindings'][1]['term']['arguments'][1] = deepcopy(t['bindings'][0]['term']['arguments'][2])
    if case == 'state_persistence':
        with pytest.raises(RuleCoreScopeError, match='fact header mismatch'):
            interpret(value, 3, mutate)
    else:
        changed = interpret(value, 3, mutate)
        assert changed != value['rule_core']['rules'][3]['image']


def test_same_name_in_different_rules_is_not_a_session_identity():
    node = dict(kind='variable', sort='message', name='challenge')
    a = term_value(node, {'challenge': dict(sort='message', binder_id=0)}, {}, {})
    b = term_value(node, {'challenge': dict(sort='message', binder_id=7)}, {}, {})
    assert a == dict(kind='var', sort='message', binder=0)
    assert b == dict(kind='var', sort='message', binder=7)
    with pytest.raises(RuleCoreScopeError, match='sort mismatch'):
        term_value({**node, 'sort': 'fresh'}, {'challenge': dict(sort='message', binder_id=0)}, {}, {})


@pytest.mark.parametrize('case', ['rehashed_map', 'missing_theorem', 'wrong_core'])
def test_reconstruction_rejects_cross_candidate_and_rehashed_rule_evidence(tmp_path, case):
    env, plan, projection, _ = actual()
    directory = tmp_path/'bundle'
    export(directory, env, plan, projection)
    if case == 'missing_theorem':
        path = directory/'ActualSourceStatefulV6.lean'
        path.write_text(path.read_text(encoding='utf-8').replace('#print axioms actualRuleMeaning0', ''), encoding='utf-8')
    else:
        path = directory/'source-stateful-v6-request.json'
        data = json.loads(path.read_text(encoding='utf-8'))
        rule = data['witness']['rule_core']['rules'][0]
        if case == 'rehashed_map': rule['variables'][0]['binder_id'] += 1
        else: rule['target_index'] = 1
        data['witness_sha256'] = canonical_sha256(data['witness'])
        path.write_text(json.dumps(data), encoding='utf-8')
    with pytest.raises(ValueError) as failure:
        reconstruct_bundle(directory, env, plan, projection)
    assert failure.value.code == ('v6.bundle_source' if case == 'missing_theorem' else 'v6.bundle_request')


def test_required_rule_core_option_is_strict_boolean(tmp_path):
    with pytest.raises(ValueError, match='require_rule_core must be Boolean'):
        check_bundle(tmp_path, {}, {}, {}, output=tmp_path/'out', require_rule_core=1)


@pytest.mark.real_lean
def test_actual_interpretation_and_old_authentication_compile_together(tmp_path):
    env, plan, projection, _ = actual()
    export(tmp_path/'bundle', env, plan, projection)
    report = check_bundle(tmp_path/'bundle', env, plan, projection, output=tmp_path/'check',
        require_rule_core=True, require_surface_syntax=True, require_authentication=True, require_input_contract=True)
    assert report['kernel_checked'], report
    assert report['decoded_rule_core_components_proved'] and report['custom_core_authentication_proved']
    assert report['named_contract_executability_proved']
    assert not report['accepted'] and not report['official_tamarin_refinement_proved']
    assert not report['raw_json_correctness_proved'] and not report['discharged_blockers']


@pytest.mark.real_lean
def test_faulty_proposer_cannot_substitute_wrong_actual_core(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    _, _, _, value = actual()
    # Grammar and raw AST stay untouched. Only the core selected for rule 0 drifts.
    value['rule_core']['rules'][0]['target_index'] = 1
    path = tmp_path/'FaultyRuleCore.lean'
    path.write_text(render(value), encoding='utf-8')
    result = LeanDevelopmentTool().run([str(path)], timeout=60)
    # The transport labels every nonzero compiler exit abnormal_exit. Require
    # an actual Lean predicate failure below, not merely a failing process.
    assert result.returncode == 1 and result.execution['status'] == 'abnormal_exit'
    if result.execution.get('process_lifetime_guard', '').startswith('wsl_'):
        assert result.execution['supervisor_receipt']['reason'] == 'exited'
        assert result.execution['supervisor_receipt']['cleanup']['live_members_after'] == 0
    assert 'error:' in result.stdout and 'actualRuleCoreCheck0' in result.stdout
    assert 'RuleCoreV9.checkB' in result.stdout
