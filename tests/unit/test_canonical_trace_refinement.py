"""Versioned trace evidence is diagnostic until its exact checks complete.

These cases use a synthetic transport to exercise content and authority
boundaries. Actual Lean and HTTP execution are tested separately.
"""
from copy import deepcopy

import pytest

from kernel_double import SyntheticKernel
from unit.test_canonical_kernel_bridge import fixture
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
from sylph_tr.verification.canonical_kernel_bridge import (
    check_canonical_kernel, verify_report_binding,
)
from sylph_tr.verification.lean_kernel_client import LeanKernelError


class UnavailableKernel:
    def __init__(self, status):
        self.status = status

    def evaluate_bool_checked(self, *args, **kwargs):
        raise LeanKernelError('public offline transport failure', status=self.status)


class CancelledKernel:
    def evaluate_bool_checked(self, *args, **kwargs):
        raise TaskCancelledError('public offline transport cancellation')


def _report(kind='passed'):
    environment, plan, projection = fixture()
    kernel = SyntheticKernel()
    kwargs = {}
    if kind == 'unsupported':
        environment['keys'][0]['initialization'] = 'at_most_once'
        projection = compile_semantic_action_plan(plan, environment)
    elif kind == 'cancelled':
        kernel = CancelledKernel()
    elif kind == 'cancelled_before_lowering':
        kwargs['cancelled'] = lambda: True
    elif kind != 'passed':
        kernel = UnavailableKernel(kind)
    report = check_canonical_kernel(projection, environment, plan, kernel=kernel, **kwargs)
    return environment, plan, projection, report


def test_current_trace_summary_is_bound_without_granting_synthetic_authority():
    environment, plan, projection, report = _report()
    assert report['status'] == 'passed', report
    trace = report['trace_refinement']
    assert trace['kernel_checked'] is False
    assert trace['all_traces_correspond'] is False
    assert trace['discharged_blockers'] == []
    assert report['full_refinement_proved'] is False
    assert report['protocol_security_proved'] is False
    assert report['proof_authority'] == 'none'
    assert verify_report_binding(report, projection, environment, plan)


@pytest.mark.parametrize('kind', ['unsupported', 'timeout', 'unknown', 'cleanup_unconfirmed',
                                 'cancelled', 'cancelled_before_lowering'])
def test_unfinished_trace_reports_are_verifiable_but_grant_no_authority(kind):
    environment, plan, projection, report = _report(kind)
    expected = ('unsupported' if kind == 'unsupported' else
                'cancelled' if kind.startswith('cancelled') else 'dependency_unavailable')
    assert report['status'] == expected, report
    assert report['passed'] is False
    assert report['full_refinement_proved'] is False
    assert report['protocol_security_proved'] is False
    assert report['proof_authority'] == 'none'
    if 'witness' in report:
        assert report['trace_refinement']['kernel_checked'] is False
        assert report['trace_refinement']['all_traces_correspond'] is False
        assert report['trace_refinement']['discharged_blockers'] == []
    else:
        assert 'trace_refinement' not in report
        assert 'local_refinement' not in report
    assert verify_report_binding(report, projection, environment, plan)


@pytest.mark.parametrize('kind', ['unsupported', 'timeout', 'unknown', 'cleanup_unconfirmed',
                                 'cancelled', 'cancelled_before_lowering'])
@pytest.mark.parametrize('layer', ['trace_refinement', 'local_refinement'])
def test_unfinished_reports_cannot_carry_forged_refinement_authority(kind, layer):
    environment, plan, projection, report = _report(kind)
    report[layer] = {
        'kernel_checked': True, 'lean_checked': True,
        'all_traces_correspond': True, 'protocol_security_proved': True,
        'discharged_blockers': ['typed_signature_key_identity.concrete_refinement_unproved'],
    }
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, environment, plan)


@pytest.mark.parametrize('kind', ['unsupported', 'cancelled_before_lowering'])
@pytest.mark.parametrize('field,value', [
    ('kernel_authority', 'lean_kernel'),
    ('kernel_execution', {'status': 'checked', 'value': True}),
    ('witness', {'schema_version': 'sylph-tr.canonical-kernel-witness/3.0'}),
])
def test_unlowered_reports_cannot_smuggle_checked_artifacts(kind, field, value):
    environment, plan, projection, report = _report(kind)
    report[field] = deepcopy(value)
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, environment, plan)


@pytest.mark.parametrize('field,value', [
    ('kernel_checked', True), ('all_traces_correspond', True),
    ('discharged_blockers', ['typed_signature_key_identity.concrete_refinement_unproved']),
    ('scope', 'unbounded real Tamarin protocol security'),
    ('unchecked_extra_authority', True),
])
def test_trace_summary_cannot_upgrade_synthetic_or_limited_evidence(field, value):
    environment, plan, projection, report = _report()
    report['trace_refinement'][field] = value
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, environment, plan)


@pytest.mark.parametrize('mutation', ['remove', 'unknown', 'replace'])
def test_trace_witness_cannot_be_removed_or_rehashed(mutation):
    environment, plan, projection, report = _report()
    witness = report['witness']
    if mutation == 'remove':
        witness.pop('trace_refinement')
    elif mutation == 'unknown':
        witness['trace_refinement']['unchecked_extra_authority'] = True
    else:
        witness['trace_refinement'] = {'source_rules': [], 'target_rules': []}
    report['binding']['witness_sha256'] = canonical_sha256(witness)
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, environment, plan)


@pytest.mark.parametrize('report_version,witness_version', [
    ('sylph-tr.canonical-kernel-check/2.0', None),
    (None, 'sylph-tr.canonical-kernel-witness/2.0'),
])
def test_previous_local_reports_do_not_inherit_trace_semantics(report_version, witness_version):
    environment, plan, projection, report = _report()
    if report_version:
        report['schema_version'] = report_version
    if witness_version:
        report['witness']['schema_version'] = witness_version
        report['binding']['witness_sha256'] = canonical_sha256(report['witness'])
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, environment, plan)


def test_trace_reverification_does_not_ask_the_generator_for_expected_semantics(monkeypatch):
    environment, plan, projection, report = _report()
    import sylph_tr.generation.planning.semantic_action_plan as compiler
    monkeypatch.setattr(compiler, 'compile_semantic_action_plan',
                        lambda *args, **kwargs: pytest.fail('independent verifier called generator'))
    assert verify_report_binding(report, projection, environment, plan)


def test_trace_query_checks_both_actual_source_and_actual_target():
    from sylph_tr.verification.canonical_kernel_bridge import _EXPRESSION
    assert 'CanonicalTraceV3.checkB probeTraceSource probeTraceTarget' in _EXPRESSION


@pytest.mark.parametrize('source_ref,new_name', [
    ('challenge', 'true'), ('challenge', 'sign'), ('auth_transcript', 'verify'),
    ('alice_signature', 'pk'),
])
def test_completion_observations_resolve_escaped_source_variables(source_ref, new_name):
    from unit.test_generated_symbol_hygiene import rename
    environment, plan, _ = fixture()
    environment = rename(environment, source_ref, new_name)
    for rows in environment.get('semantic_relations', {}).values():
        if source_ref in rows:
            rows[new_name] = rows.pop(source_ref)
    plan = rename(plan, source_ref, new_name)
    projection = compile_semantic_action_plan(plan, environment)
    report = check_canonical_kernel(projection, environment, plan, kernel=SyntheticKernel())
    assert report['status'] == 'passed', report['diagnostics']
    assert verify_report_binding(report, projection, environment, plan)
    assert report['trace_refinement']['coverage']['actual_fact_count'] == report['trace_refinement']['coverage']['covered_fact_count']


def _trace_material():
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    environment, plan, projection = fixture()
    material = lower_candidate(environment, plan, projection=projection)
    return validate_requirement_environment(environment), projection['typed_action_ir']['transitions'], material['witness']


def test_every_actual_target_occurrence_is_covered_including_host_observations():
    from sylph_tr.verification.canonical_trace_refinement import build_trace_refinement
    environment, transitions, witness = _trace_material()
    trace = build_trace_refinement(environment, transitions, witness)
    assert trace['source_rules'] == trace['target_rules']
    assert trace['coverage']['actual_fact_count'] == len(witness['surface']['facts'])
    assert trace['coverage']['covered_fact_count'] == len(witness['surface']['facts'])
    assert trace['coverage']['host_observations'] == len(transitions)
    assert trace['preconditions']['network'] == {'network': 'active_dolev_yao', 'compromises': []}
    assert trace['preconditions']['session_bound'] is None
    assert trace['preconditions']['trace_bound'] is None
    assert trace['discharged_blockers'] == []


@pytest.mark.parametrize('mutation', ['extra_target', 'missing_source', 'boolean_index',
                                     'out_of_range_index', 'reused_linear', 'reused_persistent_output'])
def test_trace_inventory_rejects_uncovered_or_reused_occurrences(mutation):
    from sylph_tr.verification.canonical_trace_refinement import build_trace_refinement
    environment, transitions, witness = _trace_material()
    obligations = witness['local_refinement']['fact_obligations']
    if mutation == 'extra_target':
        witness['surface']['facts'].append(deepcopy(witness['surface']['facts'][0]))
    elif mutation == 'missing_source':
        row = next(row for row in obligations if row['leaf'] == 'linear_consume')
        obligations.remove(row)
    elif mutation == 'boolean_index':
        obligations[0]['target_index'] = False
    elif mutation == 'out_of_range_index':
        obligations[0]['target_index'] = len(witness['surface']['facts'])
    else:
        row = next(row for row in obligations if (
            row['leaf'] == 'linear_consume' if mutation == 'reused_linear'
            else row['source']['signature']['persistent'] and row['source']['position'] == 'conclusion'))
        obligations.append(deepcopy(row))
    with pytest.raises(ValueError):
        build_trace_refinement(environment, transitions, witness)


def test_only_identical_persistent_key_inputs_share_an_occurrence():
    from sylph_tr.verification.canonical_trace_refinement import build_trace_refinement
    environment, transitions, witness = _trace_material()
    original = build_trace_refinement(environment, transitions, witness)
    obligations = witness['local_refinement']['fact_obligations']
    row = next(row for row in obligations if row['source']['position'] == 'premise'
               and row['source']['signature']['persistent'])
    obligations.append(deepcopy(row))
    shared = build_trace_refinement(environment, transitions, witness)
    assert shared['source_rules'] == original['source_rules']
    assert shared['coverage']['covered_fact_count'] == original['coverage']['covered_fact_count']
    obligations[-1]['source']['arguments'][0] = {'kind': 'atom', 'slot': 9999}
    with pytest.raises(ValueError):
        build_trace_refinement(environment, transitions, witness)


@pytest.mark.parametrize('leaf', ['signing_identity', 'verification_identity', 'verification_guard',
                                 'linear_create', 'linear_consume', 'event_observation'])
def test_trace_projection_detects_actual_target_change_independently(leaf):
    from sylph_tr.verification.canonical_trace_refinement import build_trace_refinement
    environment, transitions, witness = _trace_material()
    row = next(row for row in witness['local_refinement']['fact_obligations'] if row['leaf'] == leaf)
    witness['surface']['facts'][row['target_index']]['arguments'][-1] = {'kind': 'atom', 'slot': 9999}
    with pytest.raises(ValueError):
        build_trace_refinement(environment, transitions, witness)


@pytest.mark.parametrize('mutation', ['missing', 'duplicate', 'changed'])
def test_host_completion_is_an_independent_source_interface_observation(mutation):
    from sylph_tr.verification.canonical_trace_refinement import build_trace_refinement
    environment, transitions, witness = _trace_material()
    facts = witness['surface']['facts']
    fact = next(row for row in facts if row['signature']['name'].startswith('Event_HostStepReached_'))
    if mutation == 'missing':
        facts.remove(fact)
    elif mutation == 'duplicate':
        facts.append(deepcopy(fact))
    else:
        fact['arguments'][-1] = {'kind': 'atom', 'slot': 9999}
    with pytest.raises(ValueError):
        build_trace_refinement(environment, transitions, witness)


def test_registration_witness_binds_source_identity_and_actual_fact_signatures():
    environment, transitions, witness = _trace_material()
    trace = witness['trace_refinement']
    registration = trace['registration_provenance']
    assert registration['schema_version'] == 'sylph-tr.canonical-registration-provenance/1.0'
    rows = registration['registrations']
    assert {row['source_key_id'] for row in rows} == {
        key_id for key_id, key in environment.keys.items() if key['kind'] == 'signing_private'}
    for row in rows:
        key_id = row['source_key_id']
        assert row['source_owner'] == environment.keys[key_id]['owner']
        assert row['owner'] == witness['public_atoms']["'" + row['source_owner'] + "'"]
        assert row['private_signature']['name'] == 'Ltk_' + key_id
        assert row['public_signature']['name'] == 'Pk_' + key_id
        assert row['private_signature']['fact_id'] != row['public_signature']['fact_id']
        setup = next(rule for rule in trace['source_rules'] if rule['rule_id'] == row['setup_rule'])
        assert setup['fresh_binders'] == [row['binder']]
    assert registration['discharged_blockers'] == []


@pytest.mark.parametrize('mutation', ['extra_producer', 'wrong_material', 'wrong_owner',
                                     'missing_ltk', 'not_fresh', 'wrong_signature', 'wrong_setup'])
def test_registration_checks_all_producers_even_if_source_and_target_match(mutation):
    from sylph_tr.verification.canonical_trace_refinement import build_registration_witness
    environment, transitions, witness = _trace_material()
    rules = deepcopy(witness['trace_refinement']['source_rules'])
    row = witness['trace_refinement']['registration_provenance']['registrations'][0]
    setup = next(rule for rule in rules if rule['rule_id'] == row['setup_rule'])
    public = next(f for f in setup['persistent_conclusions'] if f['signature'] == row['public_signature'])
    if mutation == 'extra_producer':
        extra = deepcopy(setup)
        extra.update(rule_id=9999, fresh_binders=[], persistent_conclusions=[deepcopy(public)])
        rules.append(extra)
    elif mutation == 'wrong_material':
        public['arguments'][1]['arguments'][0] = {'kind': 'atom', 'slot': 9999}
    elif mutation == 'wrong_owner':
        public['arguments'][0]['slot'] += 1
    elif mutation == 'missing_ltk':
        setup['persistent_conclusions'] = [public]
    elif mutation == 'not_fresh':
        setup['fresh_binders'] = []
    elif mutation == 'wrong_signature':
        public['signature']['fact_id'] += 9999
    else:
        setup['rule_id'] += 9999
    # Both inventories still match. Equality of inventories is insufficient.
    with pytest.raises(ValueError) as rejected:
        build_registration_witness(environment, witness, rules, deepcopy(rules))
    assert rejected.value.code.startswith('registration.')


@pytest.mark.parametrize('mutation', ['remove', 'empty', 'key_id', 'source_owner', 'owner',
                                     'binder', 'setup', 'signature', 'version', 'authority'])
def test_registration_witness_cannot_be_omitted_or_rebound_by_rehashing(mutation):
    environment, plan, projection, report = _report()
    trace = report['witness']['trace_refinement']
    registration = trace['registration_provenance']
    row = registration['registrations'][0]
    if mutation == 'remove':
        trace.pop('registration_provenance')
    elif mutation == 'empty':
        registration['registrations'] = []
    elif mutation in {'key_id', 'source_owner'}:
        row['source_key_id' if mutation == 'key_id' else mutation] = 'forged'
    elif mutation in {'owner', 'binder'}:
        row[mutation] += 1
    elif mutation == 'setup':
        row['setup_rule'] += 1
    elif mutation == 'signature':
        row['public_signature']['persistent'] = False
    elif mutation == 'version':
        registration['schema_version'] = 'sylph-tr.canonical-registration-provenance/0.0'
    else:
        registration['discharged_blockers'] = ['typed_signature_key_identity.concrete_refinement_unproved']
    report['binding']['witness_sha256'] = canonical_sha256(report['witness'])
    report['trace_refinement']['witness_sha256'] = canonical_sha256(trace)
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, environment, plan)


@pytest.mark.parametrize('kind', ['passed', 'timeout', 'unknown', 'cleanup_unconfirmed', 'cancelled'])
def test_registration_summary_grants_no_synthetic_or_unfinished_authority(kind):
    environment, plan, projection, report = _report(kind)
    registration = report['trace_refinement']['registration_provenance']
    assert registration['kernel_checked'] is False
    assert registration['typed_key_feature_discharged'] is False
    assert registration['discharged_blockers'] == []
    report['trace_refinement']['registration_provenance']['kernel_checked'] = True
    with pytest.raises(ValueError, match='canonical kernel report binding rejected'):
        verify_report_binding(report, projection, environment, plan)


def test_public_registration_summary_preserves_scope_without_exporting_local_witness():
    from sylph_tr.runtime.storage.workflow_models import _canonical_kernel_projection
    _, _, _, report = _report()
    expected = deepcopy(report['trace_refinement']['registration_provenance'])
    report['trace_refinement']['registration_provenance'].update(
        registrations=report['witness']['trace_refinement']['registration_provenance']['registrations'],
        local_path='local-sensitive-proof-path', raw_output='private process log')
    public = _canonical_kernel_projection({'canonical_kernel_check': report})
    assert public['trace_refinement']['registration_provenance'] == expected
    assert 'witness' not in public and 'kernel_execution' not in public


def test_same_owner_distinct_keys_have_distinct_registration_identities_and_keep_blocker():
    from unit.test_semantic_signature_key_identity import two_signatures_fixture
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    environment, plan = two_signatures_fixture(shared=False)
    projection = compile_semantic_action_plan(plan, environment)
    material = lower_candidate(environment, plan, projection=projection)
    rows = material['witness']['trace_refinement']['registration_provenance']['registrations']
    assert len(rows) == 2 and rows[0]['owner'] == rows[1]['owner']
    assert len({row['source_key_id'] for row in rows}) == 2
    assert len({row['setup_rule'] for row in rows}) == 2
    assert len({row['public_signature']['fact_id'] for row in rows}) == 2
    assert 'typed_signature_key_identity.concrete_refinement_unproved' in concrete_refinement_blockers(
        validate_requirement_environment(environment), projection['typed_action_ir'], plan)


@pytest.mark.real_lean
def test_real_registration_check_rejects_bad_metadata_and_identical_forged_producers(tmp_path):
    import json
    from sylph_tr.verification.canonical_kernel_bridge import (
        lower_candidate, discover_canonical_kernel, _declarations, _EXPRESSION)
    environment, plan, projection = fixture()
    material = lower_candidate(environment, plan, projection=projection)
    kernel = discover_canonical_kernel()
    results = []
    for mutation in ('positive', 'owner', 'binder', 'setup_rule', 'signature_persistence', 'extra_producer'):
        witness = deepcopy(material['witness'])
        trace = witness['trace_refinement']
        row = trace['registration_provenance']['registrations'][0]
        if mutation in {'owner', 'binder', 'setup_rule'}:
            row[mutation] += 9999
        elif mutation == 'signature_persistence':
            row['public_signature']['persistent'] = False
        elif mutation == 'extra_producer':
            for key in ('source_rules', 'target_rules'):
                extra = deepcopy(next(r for r in trace[key] if r['rule_id'] == row['setup_rule']))
                extra.update(rule_id=9999, fresh_binders=[])
                trace[key].append(extra)
        result = kernel.evaluate_bool_checked(_declarations(material['state'], witness), _EXPRESSION)
        results.append({'mutation': mutation, 'result': result})
        assert result['status'] == 'checked' and result['value'] is (mutation == 'positive'), results
        assert result['execution']['kernel_process_calls'] == 1
    (tmp_path/'registration-kernel-evidence.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
