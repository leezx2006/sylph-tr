"""Actual source/compiler artifacts at the independent canonical kernel gate.

Synthetic transport rows are control-flow checks, not formal proof evidence.
The explicitly marked real_lean case must execute the installed Lean kernel.
"""
from copy import deepcopy
from dataclasses import replace

import pytest

from current_requirements import current_import_fixture
from kernel_double import SyntheticKernel
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_event_compilation_check import rerender
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_kernel_bridge import (
    check_canonical_kernel, lower_candidate, verify_report_binding, discover_canonical_kernel, _declarations)
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment


def fixture():
    environment = current_import_fixture(base_environment(), 'Public independent canonical signature fixture.')
    plan = base_plan()
    return environment, plan, compile_semantic_action_plan(plan, environment)


def check(env, plan, projection):
    return check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())


@pytest.mark.parametrize('loader', [
    'importlib.import_module(".helper", "sylph_tr.verification")',
    'load(".helper", package="sylph_tr.verification")',
    'load(".helper", package=__package__)',
])
def test_checker_identity_covers_relative_literal_imports(tmp_path, monkeypatch, loader):
    from sylph_tr.verification import checker_sources
    monkeypatch.setattr(checker_sources, 'PYTHON_ROOTS', ('sylph_tr.verification.entry',))
    monkeypatch.setattr(checker_sources, 'LEAN_ROOTS', ())
    monkeypatch.setattr(checker_sources, 'FILE_ROOTS', ())
    package = tmp_path / 'src/sylph_tr/verification'
    package.mkdir(parents=True)
    (package.parent / '__init__.py').write_text('ROOT = 1\n', encoding='utf-8')
    (package / '__init__.py').write_text('PACKAGE = 1\n', encoding='utf-8')
    (package / 'entry.py').write_text(
        'import importlib\nfrom importlib import import_module as load\nvalue = ' + loader + '\n', encoding='utf-8')
    helper = package / 'helper.py'
    helper.write_text('VALUE = 1\n', encoding='utf-8')
    before = checker_sources.source_manifest(tmp_path)
    assert 'src/sylph_tr/verification/helper.py' in before
    helper.write_text('VALUE = 2\n', encoding='utf-8')
    assert checker_sources.source_manifest(tmp_path) != before


def test_checker_closure_initializers_data_and_byte_cache_invalidate_reports(tmp_path, monkeypatch):
    from sylph_tr.verification import checker_sources, canonical_kernel_bridge as bridge
    package = tmp_path / 'src/sylph_tr'
    package.mkdir(parents=True)
    entry = package / 'entry.py'
    entry.write_text('def deferred():\n    from . import helper\n', encoding='utf-8')
    (package / 'helper.py').write_text('VALUE = 1\n', encoding='utf-8')
    initializer = package / '__init__.py'
    initializer.write_text('from . import side_effect\n', encoding='utf-8')
    side = package / 'side_effect.py'
    side.write_text('VALUE = 1\n', encoding='utf-8')
    data = tmp_path / 'semantics.json'
    data.write_text('{"version":1}', encoding='utf-8')
    monkeypatch.setattr(checker_sources, 'PYTHON_ROOTS', ('sylph_tr.entry',))
    monkeypatch.setattr(checker_sources, 'LEAN_ROOTS', ())
    monkeypatch.setattr(checker_sources, 'FILE_ROOTS', ('semantics.json',))
    monkeypatch.setattr(bridge, 'ROOT', tmp_path)
    env, plan, projection = fixture()
    report = check(env, plan, projection)
    assert report['status'] == 'passed'
    before = checker_sources.source_manifest(tmp_path)
    assert set(before) == {'src/sylph_tr/entry.py', 'src/sylph_tr/helper.py',
                           'src/sylph_tr/__init__.py', 'src/sylph_tr/side_effect.py', 'semantics.json'}
    assert checker_sources.source_manifest(tmp_path) == before  # warm AST cache
    for file, content in [(side, 'VALUE = 2\n'), (initializer, '# revised\nfrom . import side_effect\n'),
                          (data, '{"version":2}'), (entry, 'from . import replacement\n')]:
        original = file.read_bytes()
        file.write_text(content, encoding='utf-8')
        changed = checker_sources.source_manifest(tmp_path)
        assert changed != before
        if file == entry:
            assert 'src/sylph_tr/helper.py' not in changed
        with pytest.raises(ValueError, match='stale or bound'):
            verify_report_binding(report, projection, env, plan)
        file.write_bytes(original)
        assert checker_sources.source_manifest(tmp_path) == before
    data.unlink()
    with pytest.raises(FileNotFoundError):
        checker_sources.source_manifest(tmp_path)


def rebind_source_metadata(env, plan, projection):
    """Adversary coordinates all source identities; actual model stays fixed."""
    ir = projection['typed_action_ir']
    by_id = {s['step_id']: s for s in plan['steps']}
    for transition in ir['transitions']:
        transition['operations'] = deepcopy(by_id[transition['step_id']]['operations'])
        transition['terminal'] = any(op['kind'] == 'terminate' for op in transition['operations'])
    try:
        normalized = validate_requirement_environment(env).normalized
    except ValueError:
        # An adversary can also hash an internally contradictory AST. The
        # independent gate, rather than this test's metadata writer, rejects it.
        normalized = env
    ir['requirement_sha256'] = canonical_sha256(normalized)
    ir['model_semantic_action_plan_sha256'] = canonical_sha256(plan)
    ir['semantic_action_plan_sha256'] = canonical_sha256({**plan, 'steps': [
        {k: t[k] for k in ('step_id', 'role', 'operations')} for t in ir['transitions']]})
    ir['emitted_events'] = [op['event_id'] for t in ir['transitions'] for op in t['operations']
        if op['kind'] in {'emit_running', 'emit_commit', 'emit_secret'}]
    ir['typed_action_ir_sha256'] = canonical_sha256({k: v for k, v in ir.items() if k != 'typed_action_ir_sha256'})


def test_frozen_ordered_transcript_cannot_be_rebound_to_weaker_compilation():
    env, plan, _ = fixture()
    env['semantic_relations'] = {'transcripts': {'auth_transcript': ['alice_id', 'bob_id', 'challenge']},
        'hash_bindings': {}, 'authentications': deepcopy(env['semantic_relations']['authentications']), 'dh_exchanges': {}}
    plan['steps'][1]['operations'][1]['components'] = ['alice_id', 'challenge', 'bob_id']
    with pytest.raises(ValueError, match='transcript_component_mismatch'):
        compile_semantic_action_plan(plan, env)
    weak = deepcopy(env); weak.pop('semantic_relations'); weak.pop('source_semantics')
    projection = compile_semantic_action_plan(plan, weak)
    rebind_source_metadata(env, plan, projection)
    result = check(env, plan, projection)
    assert result['status'] == 'rejected' and 'kernel_execution' not in result, result
    assert result['diagnostics'][0]['code'] == 'source.transcript_relation'


@pytest.mark.parametrize('mutation', ['producer_role', 'verifier_role', 'message_ref', 'evidence_ref', 'kind'])
def test_frozen_authentication_relation_is_independently_checked(mutation):
    env, plan, _ = fixture()
    for source, extra in [('auth_transcript', 'other_transcript'), ('alice_signature', 'other_signature')]:
        row = deepcopy(next(v for v in env['values'] if v['id'] == source)); row['id'] = extra
        env['values'].append(row)
    projection = compile_semantic_action_plan(plan, env)
    relation = {'kind': 'signature', 'producer_role': 'Alice', 'verifier_role': 'Bob',
        'message_ref': 'auth_transcript', 'evidence_ref': 'alice_signature'}
    if mutation in {'producer_role', 'verifier_role'}:
        # Keep the declaration structurally well typed, but contradict both actual roles.
        relation.update(producer_role='Bob', verifier_role='Alice')
    else:
        relation[mutation] = {'message_ref': 'other_transcript', 'evidence_ref': 'other_signature', 'kind': 'mac'}[mutation]
    env['semantic_relations'] = {'transcripts': {}, 'hash_bindings': {},
        'authentications': {'verified_auth': relation}, 'dh_exchanges': {}}
    rebind_source_metadata(env, plan, projection)
    result = check(env, plan, projection)
    assert result['status'] in {'rejected', 'unsupported'} and 'kernel_execution' not in result, result


@pytest.mark.parametrize('mutation', ['missing_relation', 'identity_type', 'context_type', 'prefix_type'])
def test_binding_operations_check_declared_relation_and_input_categories(mutation):
    from unit.test_semantic_action_plan import staged_binding_fixture
    env, plan = staged_binding_fixture()
    env = current_import_fixture(env, 'Public staged transcript boundary fixture.')
    from current_requirements import source_atomic_groups
    env['source_semantics']['atomic_groups']=source_atomic_groups(plan)
    projection = compile_semantic_action_plan(plan, env)
    if mutation == 'missing_relation':
        del env['semantic_relations']['transcripts']['identity_bound']
    else:
        operation = plan['steps'][1]['operations'][2 if mutation != 'prefix_type' else 3]
        if mutation == 'identity_type':
            operation['kind'] = 'bind_context'; operation['context_ref'] = operation.pop('identity_ref')
        elif mutation == 'context_type':
            operation = plan['steps'][1]['operations'][3]
            operation['kind'] = 'bind_identity'; operation['identity_ref'] = operation.pop('context_ref')
        else:
            # Preserve the actual tuple while changing the declared prefix type in the frozen source.
            next(v for v in env['values'] if v['id'] == 'identity_bound')['type'] = {'kind': 'Payload'}
            del env['semantic_relations']['transcripts']['identity_bound']
    rebind_source_metadata(env, plan, projection)
    result = check(env, plan, projection)
    assert result['status'] == 'rejected' and 'kernel_execution' not in result, result


@pytest.mark.parametrize('context_kind', ['Request', 'Payload', 'SessionId'])
def test_declared_nested_binding_profile_preserves_supported_categories(context_kind):
    from unit.test_semantic_action_plan import staged_binding_fixture
    env, plan = staged_binding_fixture(context_kind)
    env = current_import_fixture(env, 'Public staged transcript positive fixture.')
    from current_requirements import source_atomic_groups
    env['source_semantics']['atomic_groups']=source_atomic_groups(plan)
    projection = compile_semantic_action_plan(plan, env)
    report = check(env, plan, projection)
    assert report['status'] == 'passed', report['diagnostics']
    assert verify_report_binding(report, projection, env, plan)


def test_confirmed_authentication_alias_needs_actual_prior_equality():
    from unit.test_structured_requirement_review import confirm
    from sylph_tr.requirements.requirement_outline import build_outline
    from integration.test_existing_review_handoff import model_plan, review_request, semantic_proposal
    review = confirm(build_outline({**review_request(), 'task_mode': 'model_existing'}, semantic_proposal()))
    env, plan = review['generation_input']['requirement_environment'], model_plan()
    projection = compile_semantic_action_plan(plan, env)
    report = check(env, plan, projection)
    assert report['status'] == 'passed', report['diagnostics']
    assert verify_report_binding(report, projection, env, plan)
    operations = plan['steps'][2]['operations']
    comparison = operations.pop(3); operations.insert(4, comparison)
    with pytest.raises(ValueError, match='authentication_relation_mismatch'):
        compile_semantic_action_plan(plan, env)
    rebind_source_metadata(env, plan, projection)
    rejected = check(env, plan, projection)
    assert rejected['status'] == 'rejected' and 'kernel_execution' not in rejected, rejected
    assert rejected['diagnostics'][0]['code'] == 'source.authentication_relation'


@pytest.mark.parametrize('category', ['transcripts', 'authentications'])
def test_unrealized_relation_declaration_does_not_become_a_passed_obligation(category):
    env, plan, _ = fixture()
    env['semantic_relations'] = {'transcripts': {}, 'hash_bindings': {},
        'authentications': deepcopy(env['semantic_relations']['authentications']), 'dh_exchanges': {}}
    source = 'auth_transcript' if category == 'transcripts' else 'verified_auth'
    row = deepcopy(next(v for v in env['values'] if v['id'] == source)); row['id'] = 'unused_declaration'
    env['values'].append(row)
    env['semantic_relations'][category]['unused_declaration'] = (
        ['alice_id', 'challenge'] if category == 'transcripts' else {
            'kind': 'signature', 'producer_role': 'Alice', 'verifier_role': 'Bob',
            'message_ref': 'auth_transcript', 'evidence_ref': 'alice_signature'})
    projection = compile_semantic_action_plan(plan, env)
    report = check(env, plan, projection)
    assert report['status'] == 'unsupported' and not report['source_target']['passed'], report
    assert 'kernel_execution' not in report
    assert verify_report_binding(report, projection, env, plan)


@pytest.mark.parametrize('mutation', ['terminal_state_output', 'no_terminal', 'duplicate_running',
    'duplicate_consume', 'duplicate_create', 'same_transition_state'])
def test_rehashed_lifecycle_and_operation_multiplicity_cannot_authorize_original_model(mutation):
    env, plan, projection = fixture()
    if mutation == 'terminal_state_output': plan['steps'][0]['operations'].append({'kind': 'terminate'})
    elif mutation == 'no_terminal': plan['steps'][2]['operations'].pop()
    elif mutation == 'duplicate_running': plan['steps'][1]['operations'].insert(4, deepcopy(plan['steps'][1]['operations'][3]))
    elif mutation == 'duplicate_consume': plan['steps'][2]['operations'].insert(1, deepcopy(plan['steps'][2]['operations'][0]))
    elif mutation == 'duplicate_create': plan['steps'][0]['operations'].insert(2, deepcopy(plan['steps'][0]['operations'][1]))
    else: plan['steps'][0]['operations'].insert(2, {'kind': 'consume_state', 'state_id': 'PendingChallenge'})
    with pytest.raises(ValueError): compile_semantic_action_plan(plan, env)
    rebind_source_metadata(env, plan, projection)
    result = check(env, plan, projection)
    assert result['status'] == 'rejected' and 'kernel_execution' not in result, result


def test_real_canonical_projection_enters_numeric_kernel_and_preserves_scope():
    env, plan, projection = fixture()
    result = check(env, plan, projection)
    assert result['status'] == 'passed', result['diagnostics']
    assert result['kernel_authority'] == 'test_double'
    assert result['kernel_execution']['execution']['kernel_process_calls'] == 0
    assert all(not result[k] for k in ('full_refinement_proved', 'protocol_security_proved', 'natural_language_fidelity_proved'))
    assert result['proof_authority'] == 'none'
    assert result['static_kernel']['contract_covered']
    assert {o['kind'] for o in result['source_target']['obligations']} >= {
        'fresh_value', 'key_registration', 'create_state', 'consume_state', 'sign_registered', 'verify_registered_signature', 'emit_commit'}
    numeric = result['direct_state']
    assert len(numeric['sealed_rules']) == 4
    assert any(row['name'] == 'State_PendingChallenge' and row['persistent'] is False for row in numeric['fact_signatures'])
    assert any(row['name'] == 'canonical_verify_3' for row in numeric['functions'])
    assert verify_report_binding(result, projection, env, plan)


def test_verification_rebuilds_actual_rules_and_formula_without_generator_metadata(monkeypatch):
    env, plan, projection = fixture()
    report = check(env, plan, projection)
    import sylph_tr.generation.planning.semantic_action_plan as compiler
    monkeypatch.setattr(compiler, 'compile_semantic_action_plan', lambda *a, **k: pytest.fail('checker called generator'))
    small = {'schema_version': projection['schema_version'], 'typed_action_ir': projection['typed_action_ir'],
        'protocol_dsl': projection['protocol_dsl'], 'compiled_protocol': {key: projection['compiled_protocol'][key]
            for key in ('model_spthy', 'model_sha256', 'property_ast')}}
    assert verify_report_binding(report, small, env, plan)
    assert check(env, plan, small)['status'] == 'passed'


@pytest.mark.parametrize('mutation', ['key_owner', 'signed_fields', 'fresh_source', 'persistent_state',
    'state_fields', 'event_fields', 'goal_weakening', 'extra_restriction', 'extra_rule'])
def test_coordinated_actual_model_and_codegen_mutations_are_rejected(mutation):
    env, plan, projection = fixture()
    compiled = projection['compiled_protocol']
    units = compiled['codegen_units']
    alice = next(u for u in units if u.get('name') == 'Step_AliceResponse')
    bob = next(u for u in units if u.get('name') == 'Step_BobAccept')
    if mutation == 'key_owner': alice['premises'][0]['arguments'][0] = "'Bob'"
    elif mutation == 'signed_fields': alice['let_bindings'][0]['term'] = "<'alice_id', challenge>"
    elif mutation == 'fresh_source': next(u for u in units if u.get('name') == 'Step_BobChallenge')['premises'][0]['name'] = 'In'
    elif mutation == 'persistent_state': next(f for f in bob['premises'] if f['name'].startswith('State_'))['persistent'] = True
    elif mutation == 'state_fields': next(f for f in bob['premises'] if f['name'].startswith('State_'))['arguments'][-1] = 'alice_signature'
    elif mutation == 'event_fields': bob['actions'][0]['arguments'] = bob['actions'][0]['arguments'][:-1]
    elif mutation == 'goal_weakening':
        prop = next(p for p in compiled['property_ast']['properties'] if p['id'] == 'InjectiveAgreement')
        prop['formula_ast'] = {'kind': 'boolean', 'value': True}
        next(u for u in units if u.get('name') == prop['id'])['formula'] = deepcopy(prop['formula_ast'])
        doc = compiled['property_ast']; doc['property_ast_sha256'] = canonical_sha256({k: v for k, v in doc.items() if k != 'property_ast_sha256'})
    elif mutation == 'extra_restriction':
        row = deepcopy(next(u for u in units if u['kind'] == 'restriction')); row['name'] = 'ExtraAssumption'; units.append(row)
    else:
        row = deepcopy(alice); row['name'] = 'UndeclaredBehavior'; units.append(row)
    rerender(compiled)
    compiled['model_sha256'] = text_sha256(compiled['model_spthy'])
    report = check(env, plan, projection)
    assert report['status'] == 'rejected', report
    assert report['passed'] is False and not report['static_kernel']['checked']
    assert 'kernel_execution' not in report


@pytest.mark.parametrize('field', ['source_obligations', 'binding', 'surface', 'direct_state'])
def test_tampered_witness_cannot_authorize_the_kernel(field):
    env, plan, projection = fixture()
    original = check(env, plan, projection)
    witness = deepcopy(original['witness'])
    if field == 'source_obligations': witness[field][0]['owner'] = 'Bob'
    elif field == 'binding': witness[field]['source_plan_sha256'] = '0'*64
    elif field == 'surface': witness[field]['facts'][0]['arguments'][0]['binder'] += 1
    else: witness[field]['sealed_rules'][0]['facts'] = []
    report = check_canonical_kernel(projection, env, plan, witness=witness, kernel=SyntheticKernel())
    assert report['status'] == 'rejected' and not report['passed']
    assert 'kernel_execution' not in report


def test_boolean_numeric_substitution_and_unknown_witness_fields_are_not_coerced():
    env, plan, projection = fixture()
    report = check(env, plan, projection)
    witness = deepcopy(report['witness'])
    witness['surface']['facts'][0]['arguments'][0]['binder'] = False
    assert check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel(), witness=witness)['status'] == 'rejected'
    report['witness']['claimed_authority'] = True
    report['binding']['witness_sha256'] = canonical_sha256(report['witness'])
    with pytest.raises(ValueError): verify_report_binding(report, projection, env, plan)


def test_cyclic_or_excessively_nested_input_never_dispatches_a_kernel():
    env, plan, projection = fixture()
    malformed = {}; malformed['self'] = malformed
    report = check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel(), witness=malformed)
    assert report['status'] == 'rejected' and 'kernel_execution' not in report


@pytest.mark.kernel_transport_boundary
def test_discovery_preserves_legacy_host_setting_and_rejects_conflicting_tools(monkeypatch):
    import sylph_tr.verification.canonical_kernel_bridge as bridge
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    monkeypatch.delenv('SYLPH_TR_LEAN_LAKE_PATH', raising=False)
    monkeypatch.setenv('SYLPH_TR_LAKE_PATH', 'D:/known-host-lake.cmd')
    calls = []
    monkeypatch.setattr(bridge.LeanKernelClient, 'discover', lambda **kwargs: calls.append(kwargs) or 'selected')
    assert discover_canonical_kernel() == 'selected'
    assert calls[0]['lake_path'] == 'D:/known-host-lake.cmd'
    monkeypatch.setenv('SYLPH_TR_LEAN_LAKE_PATH', 'D:/other-lake.cmd')
    with pytest.raises(LeanKernelError, match='different tools'): discover_canonical_kernel()
    assert len(calls) == 1


@pytest.mark.parametrize('field', ['source', 'witness_binding', 'passed', 'static', 'formal', 'probe', 'authority', 'full_refinement'])
def test_rehashed_report_tampering_is_detected(field):
    env, plan, projection = fixture()
    report = check(env, plan, projection)
    if field == 'source':
        report['witness']['source_obligations'][0]['owner'] = 'Bob'
        report['source_target']['obligations'] = deepcopy(report['witness']['source_obligations'])
    elif field == 'witness_binding': report['witness']['binding']['model_sha256'] = '0'*64
    elif field == 'passed': report['passed'] = False
    elif field == 'static': report['static_kernel']['contract_covered'] = False
    elif field == 'formal': report['formal_reflection']['checked'] = False
    elif field == 'probe': report['kernel_execution']['probe_sha256'] = '0'*64
    elif field == 'authority': report['kernel_authority'] = 'lean_kernel'
    else: report['full_refinement_proved'] = True
    report['binding']['witness_sha256'] = canonical_sha256(report['witness'])
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, env, plan)


def test_profile_preserves_unsupported_policy_and_report_binding():
    env, plan, projection = fixture()
    next(k for k in env['keys'] if k['kind'] == 'signing_private')['initialization'] = 'at_most_once'
    projection = compile_semantic_action_plan(plan, env)
    report = check(env, plan, projection)
    assert report['status'] == 'unsupported' and report['applicable'] is False and not report['passed']
    assert not report['static_kernel']['checked']
    assert verify_report_binding(report, projection, env, plan)


def test_unknown_operation_or_field_never_disappears():
    env, plan, projection = fixture()
    plan['steps'][0]['operations'][0]['extra_capability'] = True
    assert check(env, plan, projection)['status'] == 'rejected'
    plan['steps'][0]['operations'][0] = {'kind': 'forge_signatures'}
    result = check(env, plan, projection)
    assert result['status'] == 'unsupported' and not result['passed']


def test_dependency_timeout_and_cancellation_are_not_static_rejection():
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
    env, plan, projection = fixture()
    class Missing:
        def evaluate_bool_checked(self, *args, **kwargs):
            raise LeanKernelError('probe exhausted wall time', status='timeout', execution={'kernel_process_calls': 1, 'status': 'timeout'})
    report = check_canonical_kernel(projection, env, plan, kernel=Missing())
    assert report['status'] == 'dependency_unavailable' and not report['passed']
    assert report['kernel_execution']['execution']['status'] == 'timeout'
    class Cancelled:
        def evaluate_bool_checked(self, *args, **kwargs): raise TaskCancelledError('cancelled')
    report = check_canonical_kernel(projection, env, plan, kernel=Cancelled())
    assert report['status'] == 'cancelled' and not report['passed']
    assert not report['static_kernel']['checked']


@pytest.mark.real_lean
def test_actual_canonical_signature_reflection_and_changed_claim_are_checked_by_real_lean(tmp_path):
    env, plan, projection = fixture()
    kernel = discover_canonical_kernel()
    report = check_canonical_kernel(projection, env, plan, kernel=kernel)
    assert report['status'] == 'passed', report['diagnostics']
    assert report['kernel_authority'] == 'lean_kernel'
    assert report['kernel_execution']['execution']['kernel_process_calls'] == 1
    assert report['kernel_execution']['execution']['lean_version'] == '4.33.0'
    assert verify_report_binding(report, projection, env, plan)
    material = lower_candidate(env, plan, projection=projection)
    state = material['state']
    # Removing a fact can remain locally well formed. It must nevertheless fail
    # exact correspondence to the independently encoded actual target surface.
    changed_rule = replace(state.sealed_rules[0], facts=state.sealed_rules[0].facts[:-1])
    changed = replace(state, sealed_rules=(changed_rule, *state.sealed_rules[1:]))
    response = kernel.evaluate_bool_checked(_declarations(changed, material['witness']),
        'CanonicalBridgeV1.checkB probeSurface probeState probeContract')
    assert response['value'] is False
    assert response['execution']['kernel_process_calls'] == 1
    (tmp_path/'real-lean-check.json').write_text(__import__('json').dumps({'positive': report, 'changed_claim': response}, indent=2), encoding='utf-8')
