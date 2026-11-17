"""Revision output preserves frozen inputs and carries conditions in proposals."""
import hashlib
import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def revision():
    script = ROOT / 'tools/evaluation/revise_rfc_source_candidates.py'
    assert script.exists(), 'versioned source-context revision builder is missing'
    spec = importlib.util.spec_from_file_location('rfc_revision', script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.prepare_revision(ROOT)


def facts(case):
    return {f['id']: f for buckets in case['proposal']['structure']['modules'].values()
            for rows in buckets.values() for f in rows}


def test_revision_rebases_sources_and_does_not_change_frozen_candidates():
    folder = ROOT / 'artifacts/layer1-handoff-20260922/real-source-review-candidates'
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.is_file()}
    cases = revision()
    assert before == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.is_file()}
    for case in cases.values():
        assert case['draft']['accepted'] is False
        assert case['audit']['human_confirmation'] is False
        source = case['request']['natural_language']
        for f in facts(case).values():
            for span in f['source']['spans']:
                assert source[span['start']:span['end']] == span['quote']
    assert cases['rfc9449_fragment']['audit']['source_context_expanded'] is True


def test_rfc_conditions_survive_in_the_proposal_not_only_in_audit_notes():
    cases = revision()
    totp = facts(cases['rfc6238_fragment'])
    assert 'same OTP' in totp['reject_second_acceptance']['fields']['predicate']['value']
    assert 'same OTP' in totp['one_time_acceptance']['fields']['when']['value']
    assert 'Either' in totp['shared_secret_requirement']['fields']['acquisition']['value']
    assert totp['shared_secret_requirement']['fields']['knowers']['status'] != 'specified'
    dpop = facts(cases['rfc9449_fragment'])
    assert dpop['jwt_signature_check']['fields']['actor']['value'] == 'Server'
    condition = dpop['nonce_replay_condition']['fields']['when']['value']
    assert all(word in condition for word in ('jti', 'duplicates', 'lifetime'))
    assert dpop['server_jti_tracking']['fields']['subject']['value'] == 'Server'
    assert dpop['server_jti_tracking']['fields']['behavior']['value'].startswith('May ')
    assert 'duplicate_jti_check' not in dpop


def test_all_original_unknowns_have_a_classified_disposition_without_auto_approval():
    cases = revision()
    for identity, count in [('rfc6238_fragment', 32), ('rfc9449_fragment', 31)]:
        audit = cases[identity]['audit']
        assert len(audit['original_unknown_dispositions']) == count
        assert all(r['cause'] and r['resolution'] and r['basis'] for r in audit['original_unknown_dispositions'])
        assert audit['normal_generation_eligible'] is False
        assert audit['task_sufficiency']['status'] == 'incomplete'
    dpop = cases['rfc9449_fragment']['audit']
    actor = next(r for r in dpop['original_unknown_dispositions'] if r['id'] == 'jwt_signature_check/actor')
    assert actor['cause'] == 'source_context_missing'
    assert actor['disposition'] == 'resolved_in_revision_pending_review'
