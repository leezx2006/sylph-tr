"""Fault injection in actual target bytes with immutable source controls."""
import pytest

from candidate_matrix import CASES, evaluate
from sylph_tr.verification.canonical_kernel_bridge import verify_report_binding


@pytest.mark.parametrize('name', CASES)
def test_actual_target_candidate_matrix(name):
    row = evaluate(name)
    kind = row['expected_kind']
    if kind == 'positive':
        assert row['metadata_rebound'] and row['status'] == 'passed', row['report']['diagnostics']
        assert row['tools_started']['kernel_test_double']
        assert verify_report_binding(row['report'], row['projection'], row['environment'], row['plan'])
    elif kind == 'tool_error':
        assert row['status'] == 'dependency_unavailable'
        assert row['layer'] == 'tool_error' and row['tools_started']['kernel_test_double']
    elif kind in {'parse', 'fragment'}:
        assert row['status'] == 'unsupported', row['report']
        assert row['diagnostic_code'] == 'surface.unparsed_representation'
        assert row['parse_error'] is not None and not row['metadata_rebound']
        assert row['layer'] == ('rule_parse' if kind == 'parse' else 'fragment_parse')
        assert not any(row['tools_started'].values())
        assert not row['report']['passed'] and not row['report']['applicable']
        assert not row['report']['source_target']['checked']
        assert 'kernel_execution' not in row['report'] and 'witness' not in row['report']
        assert verify_report_binding(row['report'], row['projection'], row['environment'], row['plan'])
    else:
        assert row['status'] == 'rejected', row['report']
        assert not any(row['tools_started'].values()), row
        if kind == 'semantic':
            assert row['metadata_rebound'] and row['parse_error'] is None, row
            assert row['layer'] in {'source_target_check', 'local_refinement', 'trace_refinement'}, row


def test_candidate_matrix_keeps_each_target_mutation_in_a_fixed_source_cohort():
    baseline = evaluate('baseline')['source_sha256']
    escaped_source = evaluate('escaped_source_control')['source_sha256']
    assert baseline != escaped_source
    for name in CASES:
        row = evaluate(name)
        expected = escaped_source if name in {'escaped_key_capture', 'escaped_source_control'} else baseline
        assert row['source_sha256'] == expected, name


def test_independent_gate_never_requests_generator_answers(monkeypatch):
    from candidate_matrix import inputs
    from kernel_double import SyntheticKernel
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel
    env, plan, projection = inputs()
    def forbidden(*args, **kwargs):
        pytest.fail('independent checker requested a generator answer')
    for module, names in [
        ('sylph_tr.generation.planning.semantic_action_plan', ['compile_semantic_action_plan', 'elaborate_semantic_action_plan']),
        ('sylph_tr.compiler.protocol_dsl', ['compile_protocol_dsl', '_compile_protocol_properties', 'render_typed_term']),
    ]:
        for name in names: monkeypatch.setattr(module + '.' + name, forbidden)
    report = check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())
    assert report['status'] == 'passed', report['diagnostics']
    assert verify_report_binding(report, projection, env, plan)


def test_local_checker_independently_rejects_escaped_data_key_capture():
    from candidate_matrix import inputs, mutate, rebind_target
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    from sylph_tr.verification.canonical_kernel_bridge import _surface_encoding
    from sylph_tr.verification.canonical_local_refinement import build_local_refinement
    env, plan, projection = inputs(escaped=True)
    compiled = projection['compiled_protocol']
    model = mutate('escaped_key_capture', compiled['model_spthy'])
    rebind_target(compiled, model, env['protocol_id'])
    checked_env = validate_requirement_environment(env)
    _, witness = _surface_encoding(model, checked_env)
    with pytest.raises(ValueError, match='key binder captures source data'):
        build_local_refinement(checked_env, projection['typed_action_ir']['transitions'], witness)
