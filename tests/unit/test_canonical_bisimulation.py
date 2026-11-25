"""V4 authority controls and real positive/negative Lean instances."""
from copy import deepcopy
import json
from pathlib import Path
import re

import pytest

from kernel_double import SyntheticKernel
from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_bisimulation import (
    export_bisimulation_instance, lean_bisimulation_declarations)
from sylph_tr.verification.canonical_kernel_bridge import (
    check_canonical_kernel, verify_report_binding, lower_candidate,
    discover_canonical_kernel, _declarations, _EXPRESSION)


def material():
    env, plan, projection = fixture()
    lowered = lower_candidate(env, plan, projection=projection)
    return env, plan, projection, lowered


def test_v4_is_a_required_independent_check_with_no_synthetic_authority():
    env, plan, projection, lowered = material()
    report = check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())
    assert report['schema_version'] == 'sylph-tr.canonical-kernel-check/4.0'
    assert report['witness']['schema_version'] == 'sylph-tr.canonical-kernel-witness/4.0'
    assert 'CanonicalTraceV4.checkB probeV4Source probeV4Target' in _EXPRESSION
    value = report['bidirectional_refinement']
    assert value['checked'] and value['passed']
    assert not value['kernel_checked'] and not any(value['layers'].values())
    assert value['direction'] == 'source_core_iff_target_core'
    assert value['contract']['functions'] == {
        'pk': 1, 'sign': 2, 'mac': 2, 'verify': 3, 'true': 0, 'pair': 2, 'fst': 1, 'snd': 1}
    assert not value['full_compiler_correctness_proved'] and not value['protocol_security_proved']
    assert value['discharged_blockers'] == []
    assert verify_report_binding(report, projection, env, plan)
    declarations = lean_bisimulation_declarations(lowered['witness'])
    assert '.app3 .verify' in declarations and '.verify' in declarations
    assert '.truth' in declarations and '.trueConst' in declarations
    assert '3 *' not in declarations


@pytest.mark.parametrize('layer', ['source_schedule_equivalence', 'constructor_trace_equivalence',
    'official_tamarin_trace_equivalence', 'property_semantics_transfer', 'actual_surface_binding'])
def test_report_cannot_upgrade_any_unproved_layer(layer):
    env, plan, projection, _ = material()
    report = check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())
    report['bidirectional_refinement']['layers'][layer] = True
    with pytest.raises(ValueError, match='V4 claims differ'):
        verify_report_binding(report, projection, env, plan)


@pytest.mark.parametrize('field', ['source_rules', 'target_rules', 'contract', 'atomic_inventory'])
def test_rehashing_changed_v4_witness_cannot_rebind_actual_source_and_bytes(field):
    env, plan, projection, _ = material()
    report = check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())
    report['witness']['bidirectional_refinement'][field] = []
    report['binding']['witness_sha256'] = canonical_sha256(report['witness'])
    with pytest.raises(ValueError, match='numeric witness differs'):
        verify_report_binding(report, projection, env, plan)


def test_previous_report_version_does_not_inherit_bidirectional_claims():
    env, plan, projection, _ = material()
    report = check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())
    report['schema_version'] = 'sylph-tr.canonical-kernel-check/3.0'
    with pytest.raises(ValueError, match='unknown kernel report'):
        verify_report_binding(report, projection, env, plan)


def test_unfinished_execution_keeps_every_v4_proof_layer_open():
    from sylph_tr.verification.lean_kernel_client import LeanKernelError

    class Unavailable:
        def evaluate_bool_checked(self, *args, **kwargs):
            raise LeanKernelError('public offline timeout', status='timeout')

    env, plan, projection, _ = material()
    report = check_canonical_kernel(projection, env, plan, kernel=Unavailable())
    assert report['status'] == 'dependency_unavailable'
    assert not report['bidirectional_refinement']['checked']
    assert not report['bidirectional_refinement']['kernel_checked']
    assert not any(report['bidirectional_refinement']['layers'].values())
    assert verify_report_binding(report, projection, env, plan)
    report['bidirectional_refinement']['attacker_deduction_equivalence'] = True
    with pytest.raises(ValueError, match='V4 claims differ'):
        verify_report_binding(report, projection, env, plan)


@pytest.mark.parametrize('mutation', ['symbol', 'arity', 'binder', 'boolean_atom'])
def test_renderer_rejects_outside_signature_or_non_numeric_lean_inputs(mutation):
    from sylph_tr.verification.canonical_source_obligations import BridgeRejected
    *_, lowered = material()
    witness = deepcopy(lowered['witness'])
    rules = witness['bidirectional_refinement']['source_rules']
    term = next(r['outputs'][0] for r in rules if r['outputs'])
    if mutation == 'symbol':
        term.update(kind='app1', symbol=99, arguments=[{'kind': 'atom', 'slot': 0}])
    elif mutation == 'arity':
        term.update(kind='app3', symbol=2, arguments=[{'kind': 'atom', 'slot': 0}])
    elif mutation == 'binder':
        term.clear(); term.update(kind='var', binder='0; unsafe', sort='message')
    else:
        term.clear(); term.update(kind='atom', slot=True)
    with pytest.raises(BridgeRejected) as rejected:
        lean_bisimulation_declarations(witness)
    assert rejected.value.code in {'v4.signature', 'v4.term'}


def test_closed_export_is_immutable_and_carries_its_remaining_duties(tmp_path):
    *_, lowered = material()
    exported = export_bisimulation_instance(tmp_path, lowered['witness'])
    source = Path(exported['lean_path']).read_text(encoding='utf-8')
    record = json.loads(Path(exported['record_path']).read_text(encoding='utf-8'))
    assert exported['lean_source_sha256'] == text_sha256(source) == record['lean_source_sha256']
    assert record['proof_status'] == 'not_compiled'
    assert not record['full_compiler_correctness_proved'] and record['remaining']
    assert 'theorem actualV4TraceEquivalence' in source and ' := by decide' in source
    with pytest.raises(ValueError, match='instance artifacts already exist'):
        export_bisimulation_instance(tmp_path, lowered['witness'])


def test_public_projection_includes_scope_and_open_duties_without_numeric_witnesses():
    from sylph_tr.runtime.storage.workflow_models import _canonical_kernel_projection
    env, plan, projection, _ = material()
    report = check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())
    public = _canonical_kernel_projection({'canonical_kernel_check': report})
    assert public['bidirectional_refinement'] == report['bidirectional_refinement']
    assert 'witness' not in public and 'kernel_execution' not in public
    assert not any(public['bidirectional_refinement']['layers'].values())


def test_v4_audit_covers_all_theorems_and_identity_covers_all_new_modules():
    from sylph_tr.verification.canonical_kernel_bridge import checker_identity, ROOT
    module_names = ('MessageTheoryV4', 'AdversaryV4', 'CanonicalTraceV4',
                    'RuleSchedulingV4', 'PropertySemanticsV4', 'RegistrationPolicyV4', 'SharedRegistrationV4')
    expected = set()
    identity = checker_identity()['files']
    for name in module_names:
        relative = 'formal/SylphTRFormal/' + name + '.lean'
        assert relative in identity
        source = (ROOT / relative).read_text(encoding='utf-8')
        expected.update('SylphTRFormal.' + name + '.' + theorem for theorem in
                        re.findall(r'^(?:@\[simp\]\s+)?theorem\s+(\w+)', source, re.M))
        assert not re.search(r'\b(sorry|admit)\b|^\s*axiom\s+', source, re.M)
    audit = (ROOT / 'formal/CanonicalV4Audit.lean').read_text(encoding='utf-8')
    actual = re.findall(r'^#print axioms (\S+)', audit, re.M)
    assert set(actual) == expected and len(actual) == len(expected)
    assert 'src/sylph_tr/verification/canonical_bisimulation.py' in identity


@pytest.mark.real_lean
def test_real_v4_closed_instance_and_mutated_rule_inventory(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    env, plan, projection, lowered = material()
    kernel = discover_canonical_kernel()
    results = []
    for mutation in ('positive', 'event_arguments', 'remove_rule', 'guard', 'fresh_binder'):
        witness = deepcopy(lowered['witness'])
        rules = witness['bidirectional_refinement']['target_rules']
        if mutation == 'event_arguments':
            fact = next(f for r in rules for f in r['events'] if len(f['arguments']) > 1)
            fact['arguments'].reverse()
        elif mutation == 'remove_rule':
            rules.pop()
        elif mutation == 'guard':
            equation = next(r['equalities'][0] for r in rules if r['equalities'])
            equation[1] = {'kind': 'atom', 'slot': 9999}
        elif mutation == 'fresh_binder':
            next(r for r in rules if r['fresh_binders'])['fresh_binders'][0] += 9999
        result = kernel.evaluate_bool_checked(_declarations(lowered['state'], witness), _EXPRESSION)
        assert result['value'] is (mutation == 'positive'), (mutation, result)
        assert result['execution']['kernel_process_calls'] == 1
        results.append({'mutation': mutation, 'result': result})
    exported = export_bisimulation_instance(tmp_path / 'closed', lowered['witness'])
    compiled = LeanDevelopmentTool().run([exported['lean_path']])
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    assert 'sorryAx' not in compiled.stdout and "'actualV4TraceEquivalence'" in compiled.stdout
    report = check_canonical_kernel(projection, env, plan, kernel=kernel)
    assert report['status'] == 'passed', report['diagnostics']
    assert verify_report_binding(report, projection, env, plan)
    v4 = report['bidirectional_refinement']
    assert v4['kernel_checked'] and v4['layers']['constructor_trace_equivalence']
    assert sum(v4['layers'].values()) == 1
    assert not report['full_refinement_proved'] and v4['discharged_blockers'] == []
    (tmp_path / 'v4-kernel-evidence.json').write_text(json.dumps({
        'report': report, 'controls': results, 'closed_instance': exported,
        'compile_stdout': compiled.stdout}, indent=2), encoding='utf-8')
