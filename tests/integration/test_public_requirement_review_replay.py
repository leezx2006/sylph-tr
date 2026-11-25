"""Real review HTTP/storage/admission, with all external dispatch forbidden."""
import importlib.util
from copy import deepcopy
import json
from pathlib import Path
import subprocess

import pytest

from unit.test_structured_requirement_review import semantic_proposal, SOURCE

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('public_review_replay', ROOT / 'tools/evaluation/replay_public_requirement_reviews.py')
replay = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(replay)


def public_input(tmp_path):
    cases = tmp_path / 'public'
    directory = cases / 'example'
    (directory / 'interpretation').mkdir(parents=True)
    (directory / 'source.txt').write_text(SOURCE, encoding='utf-8')
    (directory / 'interpretation/review-proposal.json').write_text(json.dumps(semantic_proposal()), encoding='utf-8')
    # These filenames must never be discovered or loaded by this runner.
    (directory / 'hidden-answer.json').write_text('{invalid hidden bytes', encoding='utf-8')
    return cases


def test_dry_run_only_copies_two_registered_public_inputs(tmp_path, monkeypatch):
    cases = public_input(tmp_path)
    def forbidden(*args, **kwargs): pytest.fail('dry run dispatched runtime or subprocess')
    monkeypatch.setattr(replay, '_offline_runtime', forbidden)
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    result = replay.run_replay(ROOT, tmp_path / 'prepared', cases_root=cases, case_ids=['example'], dry_run=True)
    assert result['status_counts'] == {'prepared': 1}
    assert result['valid_snapshot'] and not result['denied_dispatch_attempts']
    assert result['totals']['manual_interventions'] is None
    assert len(result['rows'][0]['input_bindings']) == 2
    assert not list((tmp_path / 'prepared').rglob('hidden-answer.json'))
    with pytest.raises(FileExistsError):
        replay.run_replay(ROOT, tmp_path / 'prepared', cases_root=cases, case_ids=['example'])


def test_http_revalidation_readback_and_workflow_admission_without_calls(tmp_path, monkeypatch):
    from sylph_tr.runtime.api import runtime_clarification
    original = runtime_clarification.build_review
    seen = []
    def observed(*args, **kwargs):
        seen.append('production_http_build_review')
        return original(*args, **kwargs)
    monkeypatch.setattr(runtime_clarification, 'build_review', observed)
    def forbidden(*args, **kwargs): pytest.fail('model or prover subprocess requested')
    monkeypatch.setattr(subprocess, 'Popen', forbidden)
    output = tmp_path / 'observed'
    result = replay.run_replay(ROOT, output, cases_root=public_input(tmp_path), case_ids=['example'], dry_run=False)
    assert result['status_counts'] == {'completed': 1}, result['rows']
    assert seen and result['model_calls'] == result['tamarin_calls'] == result['lean_calls'] == 0
    assert not result['denied_dispatch_attempts'] and result['valid_snapshot']
    row = result['rows'][0]
    assert row['http_review'] == 'completed' and row['workflow_admission'] == 'blocked_unconfirmed'
    assert row['planning'] == 'not_executed' and not row['user_confirmed'] and not row['strict_accepted']
    assert row['review_metrics']['manual_seconds'] is None
    exchanges = json.loads((output / 'cases/example/http-exchanges.json').read_text(encoding='utf-8'))
    assert [r['status'] for r in exchanges] == [200, 200, 400]
    assert 'Authorization' not in json.dumps(exchanges)
    assert not list(output.rglob('*key*'))


def test_missing_inputs_remain_in_registered_denominator(tmp_path):
    result = replay.run_replay(ROOT, tmp_path / 'prepared', cases_root=tmp_path / 'missing',
                              case_ids=['example', 'nspk'], dry_run=True)
    assert result['registered'] == 2 and result['status_counts'] == {'input_unavailable': 2}
    assert result['totals']['raw_diagnostics'] == 0
    assert result['rows'][0]['manual_interventions'] is None


def test_http_conservative_readback_projection_preserves_confirmation_gate(tmp_path, monkeypatch):
    """Fault injection: a historical-policy draft is readable, never executable."""
    from sylph_tr.runtime.api import runtime_clarification
    original = runtime_clarification.build_review
    def historical_policy(*args, **kwargs):
        draft = original(*args, **kwargs)
        draft['diagnostic_policy_version'] = 'explicit_test_historical_policy'
        return draft
    monkeypatch.setattr(runtime_clarification, 'build_review', historical_policy)
    output = tmp_path / 'historical'
    result = replay.run_replay(ROOT, output, cases_root=public_input(tmp_path), case_ids=['example'], dry_run=False)
    assert result['status_counts'] == {'completed': 1}, result['rows']
    row = result['rows'][0]
    assert row['readback_mode'] == 'conservative_revalidation_projection'
    assert row['review_status'] == 'needs_revalidation'
    assert row['workflow_admission'] == 'blocked_revalidation'
    assert row['workflow_http_error'] == 'invalid_request'
    assert row['workflow_diagnostic_code'] == 'needs_revalidation'
    exchanges = json.loads((output / 'cases/example/http-exchanges.json').read_text(encoding='utf-8'))
    created, shown = exchanges[0]['response'], exchanges[1]['response']
    for field in ('input', 'source_sha256', 'semantic_plan', 'draft_sha256', 'issues'):
        assert created[field] == shown[field]
    assert shown['input']['natural_language'] == SOURCE
    assert shown['generation_input'] is None and not shown['ready_to_resolve'] and not shown['accepted']
    assert result['model_calls'] == result['tamarin_calls'] == result['user_confirmations'] == 0
    assert not result['denied_dispatch_attempts']


@pytest.mark.parametrize('field,changed', [
    ('original_source', 'changed source'), ('source_sha256', 'recomputed-other-source'),
    ('semantic_plan', {'protocol_id': 'other'}), ('issues', [{'code': 'omitted_or_new'}]),
    ('draft_sha256', 'another-candidate'), ('generation_input', {'unauthorized': True}),
    ('accepted', True), ('ready_to_resolve', True), ('historical_status', 'fabricated'),
])
def test_readback_projection_rejects_any_unrelated_or_authority_increasing_change(field, changed):
    from sylph_tr.requirements.structured_requirement_review import build_review
    created = json.loads(json.dumps(build_review({'natural_language': SOURCE,
        'protocol_id': 'SignedChallenge', 'task_mode': 'model_existing'}, semantic_proposal())))
    created['diagnostic_policy_version'] = 'explicit_test_historical_policy'
    shown = {**deepcopy(created), 'historical_status': created['status'], 'status': 'needs_revalidation',
             'generation_input': None, 'ready_to_resolve': False, 'accepted': False,
             'semantic_fidelity_passed': False}
    assert replay.readback_contract(created, shown) == 'conservative_revalidation_projection'
    shown[field] = changed
    with pytest.raises(ValueError, match='exact conservative projection'):
        replay.readback_contract(created, shown)


def test_current_review_cannot_be_arbitrarily_relabelled_stale():
    from sylph_tr.requirements.structured_requirement_review import build_review
    created = json.loads(json.dumps(build_review({'natural_language': SOURCE,
        'protocol_id': 'SignedChallenge', 'task_mode': 'model_existing'}, semantic_proposal())))
    shown = {**deepcopy(created), 'historical_status': created['status'], 'status': 'needs_revalidation',
             'generation_input': None, 'ready_to_resolve': False, 'accepted': False,
             'semantic_fidelity_passed': False}
    with pytest.raises(ValueError, match='exact conservative projection'):
        replay.readback_contract(created, shown)


def test_declared_dependency_work_is_not_inferred_human_effort():
    result = replay.review_metrics({'issues': [
        {'blocking': True, 'code': 'root', 'question_scope': {'mode': 'explicit_fields', 'parent_issue_id': None}},
        {'blocking': True, 'code': 'child', 'question_scope': {'mode': 'explicit_fields', 'parent_issue_id': 'root'},
         'dependent_stage': 'requirement_elaboration'}],
        'source_gaps': {'items': [{'target': 'base_values/x'}]}})
    assert result['raw_diagnostics'] == 2 and result['field_or_relation_work_items'] == 1
    assert result['root_question_items'] == result['dependent_question_items'] == result['dependency_blocking_diagnostics'] == 1
    assert result['manual_interventions'] is result['manual_seconds'] is None


def test_finite_notation_audit_is_json_stable_without_relaxing_recomputation(tmp_path):
    from sylph_tr.requirements.structured_requirement_review import build_review
    from sylph_tr.requirements.review_semantic_audit import semantic_audit_is_current
    from sylph_tr.hashing import canonical_sha256
    source = SOURCE + '\n1. Bob --> Alice: {Bob,challenge}K\n'
    draft = build_review({'natural_language': source, 'protocol_id': 'SignedChallenge',
                          'task_mode': 'model_existing'}, semantic_proposal())
    assert semantic_audit_is_current(draft)
    notation = draft['semantic_audit']['finite_notation']
    assert notation['source_to_plan'], 'must exercise a parsed nonempty nested expression'
    restored = json.loads(json.dumps(draft))
    assert semantic_audit_is_current(restored), 'JSON storage must not make a fresh audit stale'
    assert restored['semantic_audit'] == draft['semantic_audit']
    tampered = deepcopy(restored)
    tampered['semantic_audit']['finite_notation']['source_to_plan'][0]['source_span']['expression'] = ['atom', 'different']
    ledger = tampered['semantic_audit']['finite_notation']
    ledger['mapping_sha256'] = canonical_sha256({k: v for k, v in ledger.items() if k != 'mapping_sha256'})
    audit = tampered['semantic_audit']
    audit['audit_sha256'] = canonical_sha256({k: v for k, v in audit.items() if k != 'audit_sha256'})
    assert not semantic_audit_is_current(tampered), 'rehashing cannot authorize altered notation'
    cases = public_input(tmp_path)
    (cases / 'example/source.txt').write_text(source, encoding='utf-8')
    result = replay.run_replay(ROOT, tmp_path / 'notation-http', cases_root=cases,
                              case_ids=['example'], dry_run=False)
    assert result['status_counts'] == {'completed': 1}, result['rows']
    row = result['rows'][0]
    assert row['readback_mode'] == 'unchanged'
    assert row['workflow_admission'] == 'blocked_unconfirmed'
