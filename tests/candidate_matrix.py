"""Actual UTF-8 target mutations; development controls, not compiler proof.

Inputs are frozen per fixture. Metadata is rebuilt *from the mutated target*,
never by recompiling its unchanged source. Unknown syntax remains a parse or
fragment failure and is not counted as a semantic rejection.
"""
from copy import deepcopy
import re

from kernel_double import SyntheticKernel
from unit.test_canonical_kernel_bridge import fixture
from unit.test_generated_symbol_hygiene import rename
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_formula_surface import actual_units
from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel
from sylph_tr.verification.lean_kernel_client import LeanKernelError
from sylph_tr.verification.tamarin_surface_parser import parse_tamarin_surface


CASES = {
    'baseline': 'positive',
    'rule_whitespace': 'positive',
    'formula_parentheses': 'positive',
    'explicit_all_traces': 'positive',
    'premise_permutation': 'positive',
    'key_binder_alpha': 'positive',
    'fact_kind': 'semantic',
    'ordered_payload': 'semantic',
    'duplicate_output': 'semantic',
    'duplicate_key_premise': 'semantic',
    'paired_key_identity': 'semantic',
    'setup_owner': 'semantic',
    'setup_removed': 'semantic',
    'setup_public_origin': 'semantic',
    'private_publication': 'semantic',
    'private_network_origin': 'semantic',
    'public_network_origin': 'semantic',
    'persistent_state': 'semantic',
    'duplicate_state': 'semantic',
    'event_vector_order': 'semantic',
    'event_vector_duplicate': 'semantic',
    'goal_quantifier': 'semantic',
    'goal_formula': 'semantic',
    'restriction_formula': 'semantic',
    'extra_restriction': 'semantic',
    'escaped_key_capture': 'semantic',
    'escaped_source_control': 'positive',
    'missing_end': 'parse',
    'unbalanced_fact': 'parse',
    'unknown_declaration': 'fragment',
    'unknown_rule_attribute': 'fragment',
    'tool_error': 'tool_error',
}


def inputs(escaped=False):
    env, plan, _ = fixture()
    # Two registered keys with the same owner ensure that checking only the
    # owner's spelling is insufficient to validate the selected key identity.
    env['keys'][1]['paired_with'] = 'alice_sk'
    next(v for v in env['values'] if v['id'] == 'alice_signature')['type']['key_ref'] = 'alice_sk'
    for old, new in [('alice_sk', 'backup_sk'), ('alice_pk', 'backup_pk')]:
        row = deepcopy(next(k for k in env['keys'] if k['id'] == old))
        row['id'] = new
        if new == 'backup_pk': row['paired_with'] = 'backup_sk'
        env['keys'].append(row)
    if escaped:
        env, plan = rename(env, 'challenge', 'true'), rename(plan, 'challenge', 'true')
    return env, plan, compile_semantic_action_plan(plan, env)


def replace_once(model, old, new):
    assert old in model, old
    return model.replace(old, new, 1)


def mutate(name, model):
    if name in {'baseline', 'tool_error', 'escaped_source_control'}: return model
    if name == 'rule_whitespace': return model.replace('  [ ', ' \t [  ').replace(', ', ',  ')
    if name == 'formula_parentheses':
        return re.sub(r'(?m)^  "([^"\n]*)"$', lambda m: '  "(' + m[1] + ')"', model)
    if name == 'explicit_all_traces':
        return replace_once(model, 'lemma InjectiveAgreement:\n', 'lemma InjectiveAgreement:\n  all-traces\n')
    if name == 'premise_permutation':
        return replace_once(model, "!Ltk_alice_sk('Alice', ltk_alice_sk), In(challenge)", "In(challenge), !Ltk_alice_sk('Alice', ltk_alice_sk)")
    if name in {'key_binder_alpha', 'escaped_key_capture'}:
        start, end = model.index('rule Step_AliceResponse:'), model.index('rule Step_BobAccept:')
        new = 'renamed_private' if name == 'key_binder_alpha' else 'sylph_value_74727565'
        return model[:start] + re.sub(r'\bltk_alice_sk\b', new, model[start:end]) + model[end:]
    substitutions = {
        'fact_kind': ('In(challenge)', 'Fr(challenge)'),
        'ordered_payload': ("<'alice_id', 'bob_id', challenge>", "<'bob_id', 'alice_id', challenge>"),
        'duplicate_output': ('[ Out(alice_signature) ]', '[ Out(alice_signature), Out(alice_signature) ]'),
        'duplicate_key_premise': ("!Ltk_alice_sk('Alice', ltk_alice_sk)", "!Ltk_alice_sk('Alice', ltk_alice_sk), !Ltk_alice_sk('Alice', ltk_alice_sk)"),
        'paired_key_identity': ("!Pk_alice_sk('Alice', pk_alice_sk)", "!Pk_backup_sk('Alice', pk_alice_sk)"),
        'setup_owner': ("!Ltk_alice_sk('Alice', ~ltk_alice_sk)", "!Ltk_alice_sk('Bob', ~ltk_alice_sk)"),
        'private_publication': ('Out(pk(~ltk_alice_sk))', 'Out(~ltk_alice_sk)'),
        'private_network_origin': ("!Ltk_alice_sk('Alice', ltk_alice_sk)", 'In(ltk_alice_sk)'),
        'public_network_origin': ("!Pk_alice_sk('Alice', pk_alice_sk)", 'In(pk_alice_sk)'),
        'duplicate_state': ("State_PendingChallenge('Bob', ~challenge)", "State_PendingChallenge('Bob', ~challenge), State_PendingChallenge('Bob', ~challenge)"),
        'event_vector_order': ("Event_AliceRunning('alice_id', 'bob_id', challenge, auth_transcript)", "Event_AliceRunning('bob_id', 'alice_id', challenge, auth_transcript)"),
        'event_vector_duplicate': ("Event_AliceRunning('alice_id', 'bob_id', challenge, auth_transcript)", "Event_AliceRunning('alice_id', 'alice_id', challenge, auth_transcript)"),
        'goal_quantifier': ('lemma InjectiveAgreement:\n', 'lemma InjectiveAgreement:\n  exists-trace\n'),
        'goal_formula': ('lemma InjectiveAgreement:\n', 'lemma InjectiveAgreement:\n'),
        'restriction_formula': ('(x = y)', '(x = x)'),
        'unbalanced_fact': ('[ Out(alice_signature) ]', '[ Out(alice_signature) '),
        'unknown_declaration': ('builtins: signing', 'builtins: signing\nequations: pk(x) = x'),
        'unknown_rule_attribute': ('rule Step_AliceResponse:', 'rule Step_AliceResponse [no_derivcheck]:'),
    }
    if name == 'persistent_state': return model.replace('State_PendingChallenge(', '!State_PendingChallenge(')
    if name == 'missing_end': return model.rsplit('end', 1)[0]
    if name == 'setup_removed':
        start, end = model.index('rule SetupLtk_alice_sk:'), model.index('rule SetupLtk_backup_sk:')
        return model[:start] + model[end:]
    if name == 'setup_public_origin':
        start, end = model.index('rule SetupLtk_alice_sk:'), model.index('rule SetupLtk_backup_sk:')
        return model[:start] + model[start:end].replace('~ltk_alice_sk', "'public_material'") + model[end:]
    if name == 'extra_restriction':
        return replace_once(model, 'lemma HostDerivedExecutability:', 'restriction Extra:\n  "F"\n\nlemma HostDerivedExecutability:')
    if name == 'goal_formula':
        return re.sub(r'(lemma InjectiveAgreement:\n)  "[^"\n]*"', r'\1  "T"', model)
    old, new = substitutions[name]
    return replace_once(model, old, new)


def rebind_target(compiled, model, protocol_id):
    compiled.update(model_spthy=model, model_sha256=text_sha256(model), external_model_candidate=True)
    units, _ = actual_units(compiled, protocol_id)
    compiled['codegen_units'] = units
    lemmas = {u['name']: u for u in units if u['kind'] == 'lemma'}
    doc = compiled['property_ast']
    for prop in doc['properties']:
        if prop['id'] in lemmas:
            prop.update(formula_ast=deepcopy(lemmas[prop['id']]['formula']), trace_quantifier=lemmas[prop['id']]['trace_quantifier'])
    doc['property_ast_sha256'] = canonical_sha256({k: v for k, v in doc.items() if k != 'property_ast_sha256'})


class CountingKernel(SyntheticKernel):
    def __init__(self, error=False):
        self.calls, self.error = 0, error

    def evaluate_bool_checked(self, *args, **kwargs):
        self.calls += 1
        if self.error: raise LeanKernelError('matrix controlled tool failure', status='execution_error')
        return super().evaluate_bool_checked(*args, **kwargs)


def evaluate(name, *, kernel=None):
    escaped_source = name in {'escaped_key_capture', 'escaped_source_control'}
    env, plan, projection = inputs(escaped=escaped_source)
    source_before = canonical_sha256([env, plan, projection['typed_action_ir'], projection['protocol_dsl']])
    compiled = projection['compiled_protocol']
    original = compiled['model_spthy']
    model = mutate(name, original)
    if name not in {'baseline', 'tool_error', 'escaped_source_control'}: assert model != original
    parse_error = None
    try:
        rebind_target(compiled, model, env['protocol_id'])
        metadata_rebound = True
    except ValueError as exc:
        # Syntax outside the parser has no legal complete metadata to rebind.
        # Still bind the actual bytes and demand rejection at the public gate.
        parse_error, metadata_rebound = str(exc), False
    supplied = {'compiler_report': {'passed': True}, 'event_compilation_check': {'passed': True}}
    compiled.update(deepcopy(supplied))
    projection['compiler_report'] = {'passed': True}
    counting = kernel or CountingKernel(error=name == 'tool_error')
    report = check_canonical_kernel(projection, env, plan, kernel=counting)
    assert source_before == canonical_sha256([env, plan, projection['typed_action_ir'], projection['protocol_dsl']])
    code = report['diagnostics'][0]['code'] if report['diagnostics'] else None
    layer = ('rule_parse' if parse_error and CASES[name] == 'parse' else 'fragment_parse' if parse_error else
             'tool_error' if name == 'tool_error' else 'accepted' if report['status'] == 'passed' else
             'local_refinement' if code and code.startswith('refinement.') else
             'trace_refinement' if code and code.startswith('trace.') else 'source_target_check')
    return {'case': name, 'expected_kind': CASES[name], 'source_sha256': source_before,
            'original_target_sha256': text_sha256(original), 'actual_target_sha256': text_sha256(model),
            'metadata_rebound': metadata_rebound, 'parse_error': parse_error, 'layer': layer,
            'status': report['status'], 'diagnostic_code': code, 'report': report,
            'tools_started': {'lean': report.get('kernel_authority') == 'lean_kernel' and 'kernel_execution' in report,
                              'tamarin': False, 'kernel_test_double': bool(getattr(counting, 'calls', 0))},
            'model': model, 'environment': env, 'plan': plan, 'projection': projection}
