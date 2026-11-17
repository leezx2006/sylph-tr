"""The live acceptance cap counts actual transport attempts across stages."""

from copy import deepcopy
import json
from pathlib import Path

import pytest

from tools.evaluation.run_rfc_v21_observed_extraction import (
    BoundedProviderAttempts, classify_failure_status, structure_observation_metrics,
)
from tools.evaluation.summarize_layer1_bounded_runs import summarize
from tools.evaluation.reassess_layer1_observed_metrics import verify_durable_attempts


def test_case_budget_blocks_eighth_transport_attempt_across_calls():
    calls = []

    def transport(request, *, timeout):
        calls.append((request, timeout))
        return object()

    bounded = BoundedProviderAttempts(transport, limit=7)
    for index in range(7):
        bounded(f'request-{index}', timeout=1)
    with pytest.raises(RuntimeError, match='case provider-attempt limit'):
        bounded('request-7', timeout=1)
    assert bounded.attempts == 7
    assert bounded.blocked_attempts == 1
    assert len(calls) == 7


def test_failed_transport_still_spends_case_budget():
    def transport(request, *, timeout):
        raise OSError('fixture transport failure')

    bounded = BoundedProviderAttempts(transport, limit=1)
    with pytest.raises(OSError, match='fixture transport failure'):
        bounded('first', timeout=1)
    with pytest.raises(RuntimeError, match='case provider-attempt limit'):
        bounded('second', timeout=1)
    assert bounded.attempts == 1


def test_provider_failure_before_first_response_is_not_called_extraction_rejection():
    ledger = {'outline-a': [{'provider_called': True, 'success': False}]}
    assert classify_failure_status('extraction_rejected', [], ledger) == 'provider_call_failed'
    assert classify_failure_status('extraction_rejected', [{'round_index': 0}], ledger) == 'extraction_rejected'


def test_structure_metrics_do_not_count_unobserved_provider_failure_as_rejection():
    missing = structure_observation_metrics([])
    assert missing == {
        'first_pass_observed': False,
        'first_pass_structure_passed': None,
        'first_pass_draft_created': None,
        'automatic_repair_attempted': False,
        'repair_response_observed': False,
        'repair_after_structure_passed': None,
    }
    failed_call = structure_observation_metrics([{
        'round_index': 0, 'role': 'first_pass',
        'original_response_sha256': None, 'schema_passed': False,
        'structural_conflicts': 0, 'source_or_outline_error': None,
        'draft_created': False,
    }])
    assert failed_call == missing


def test_structure_metrics_separate_truncated_first_response_and_unattempted_repair():
    first = {'round_index': 0, 'role': 'first_pass',
        'original_response_sha256': 'a' * 64, 'schema_passed': False,
        'structural_conflicts': 0, 'source_or_outline_error': None,
        'draft_created': False}
    observed = structure_observation_metrics([first])
    assert observed['first_pass_observed'] is True
    assert observed['first_pass_structure_passed'] is False
    assert observed['first_pass_draft_created'] is False
    assert observed['automatic_repair_attempted'] is False
    assert observed['repair_response_observed'] is False
    assert observed['repair_after_structure_passed'] is None

    repaired = structure_observation_metrics([first, {
        'round_index': 1, 'role': 'automatic_repair',
        'raw_patch_response_sha256': 'b' * 64,
        'schema_passed': True, 'structural_conflicts': 0,
        'source_or_outline_error': None, 'draft_created': True,
    }])
    assert repaired['first_pass_structure_passed'] is False
    assert repaired['automatic_repair_attempted'] is True
    assert repaired['repair_response_observed'] is True
    assert repaired['repair_after_structure_passed'] is True

    provider_failed = structure_observation_metrics([first, {
        'round_index': 1, 'role': 'automatic_repair',
        'raw_patch_response_sha256': None, 'decision': None,
        'schema_passed': False, 'structural_conflicts': 0,
        'source_or_outline_error': None, 'draft_created': False,
    }])
    assert provider_failed['automatic_repair_attempted'] is True
    assert provider_failed['repair_response_observed'] is False
    assert provider_failed['repair_after_structure_passed'] is None


@pytest.mark.parametrize('folder,expected', [
    ('live-totp-post-fix-20260927', (False, None, None)),
    ('live-dpop-current-20260927', (True, False, None)),
])
def test_frozen_live_responses_reclassify_unobserved_structure_without_provider_calls(
        folder, expected):
    root = Path(__file__).resolve().parents[2]
    report = json.loads((root / 'artifacts/layer1-backend-audit-20260925'
                         / folder / 'report.json').read_text(encoding='utf8'))
    metrics = structure_observation_metrics(report['attempts'])
    assert (metrics['first_pass_observed'],
            metrics['first_pass_structure_passed'],
            metrics['repair_after_structure_passed']) == expected


def test_bounded_run_summary_uses_observed_denominators():
    root = Path(__file__).resolve().parents[2]
    summary = summarize(root / 'artifacts/layer1-backend-repair-20260925')
    assert summary['schema_version'] == 'sylph-tr.layer1-bounded-live-comparison/1.1'
    assert summary['first_structure_observed_count'] == 2
    assert summary['first_structure_passed_count'] == 0
    assert summary['repair_attempted_count'] == 1
    assert summary['repair_response_observed_count'] == 1
    assert summary['repair_after_structure_passed_count'] == 0
    dpop = next(row for row in summary['cases'] if row['case'] == 'dpop')
    assert dpop['repair_after_structure_passed'] is None


def test_reassessment_rejects_rehashed_attempt_that_disagrees_with_host_record():
    root = Path(__file__).resolve().parents[2]
    directory = root / 'artifacts/layer1-backend-audit-20260925/live-dpop-current-20260927'
    report = json.loads((directory / 'report.json').read_text(encoding='utf8'))
    verify_durable_attempts(directory, report)
    tampered = deepcopy(report)
    tampered['attempts'][0]['attempt_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='durable record'):
        verify_durable_attempts(directory, tampered)
