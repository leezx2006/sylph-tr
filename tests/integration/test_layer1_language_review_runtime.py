"""Only the local review action can persist source-anchored relation opinions."""
from pathlib import Path
from shutil import copytree
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.requirements.layer1_language_review import create_language_review
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.runtime.api.runtime_clarification import resolve_requirement_clarification


def test_local_relation_review_persists_without_editing_candidate(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    root = Path(__file__).parents[2]
    saved = root / 'artifacts/layer1-backend-audit-20260925/live-totp-recharged-20260927/runtime'
    copytree(saved, tmp_path / 'artifacts')
    identity = next((saved / 'host-trust-v1/clarifications').iterdir()).name
    runtime = _runtime(tmp_path)
    try:
        before = runtime._contract_store.load_extraction_attempt(identity, 0)
        current = runtime.get_requirement_clarification(identity)
        candidate = current['revision_editor']['candidate']
        source = current['input']['natural_language']
        record = build_language_relation_record(source)
        report = check_language_alignment(record, candidate, source=source)
        review = create_language_review(record, report, candidate, source=source)
        finding = next(row for row in review['findings'] if
            any(d['source_statement_id'] == row['statement_id'] for d in report['diagnostics']))
        statement = next(row for row in record['statements'] if row['statement_id'] == finding['statement_id'])
        diagnostic = next(d for d in report['diagnostics']
                          if d['source_statement_id'] == finding['statement_id'])
        payload = {'action': 'review_language_relation',
            'review_sha256': review['review_sha256'], 'decisions': [{
                'relation_id': finding['relation_id'],
                'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
                'evidence_start': statement['start'], 'evidence_end': statement['end'],
                'quote': statement['text'], 'candidate_path': diagnostic['candidate_path'],
                'reason': 'This source qualifier is absent from the mapped candidate.'}]}
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('Review must not call a model')):
            updated = resolve_requirement_clarification(runtime, identity, payload)
        assert updated['revision'] == 1
        assert updated['repair_authorized_paths'] == []
        assert runtime._contract_store.load_clarification(identity, 'language-review-1') == updated
        assert runtime._contract_store.load_extraction_attempt(identity, 0) == before
        refreshed = runtime.get_requirement_clarification(identity)
        assert refreshed['language_relation_preview']['review']['review_sha256'] == updated['review_sha256']
    finally:
        runtime.close()


def _decision_from_preview(current):
    preview = current['language_relation_preview']
    record, report, review = preview['record'], preview['alignment'], preview['review']
    finding = next(f for f in review['findings'] if
                   any(d['source_statement_id'] == f['statement_id'] for d in report['diagnostics']))
    statement = next(s for s in record['statements'] if s['statement_id'] == finding['statement_id'])
    diagnostic = next(d for d in report['diagnostics'] if d['source_statement_id'] == finding['statement_id'])
    return {'action': 'review_language_relation', 'review_sha256': review['review_sha256'],
        'decisions': [{'relation_id': finding['relation_id'], 'source_state': 'confirmed',
            'alignment_state': 'confirmed_error', 'evidence_start': statement['start'],
            'evidence_end': statement['end'], 'quote': statement['text'],
            'candidate_path': diagnostic['candidate_path'], 'reason': 'Synthetic local review control.'}]}


def test_extractor_upgrade_preserves_old_review_and_starts_an_unapproved_chain(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    root = Path(__file__).parents[2]
    saved = root / 'artifacts/layer1-backend-audit-20260925/live-totp-recharged-20260927/runtime'
    copytree(saved, tmp_path / 'artifacts')
    identity = next((saved / 'host-trust-v1/clarifications').iterdir()).name
    runtime = _runtime(tmp_path)
    try:
        before = runtime._contract_store.load_extraction_attempt(identity, 0)
        old_payload = _decision_from_preview(runtime.get_requirement_clarification(identity))
        old_review = resolve_requirement_clarification(runtime, identity, old_payload)
        with patch('sylph_tr.requirements.layer1_language_relations.EXTRACTOR_VERSION', 'extractor-upgrade-test'):
            current = runtime.get_requirement_clarification(identity)
            preview = current['language_relation_preview']
            fresh = preview['review']
            assert fresh['revision'] == 0
            assert all(f['source_state'] == 'pending_review' for f in fresh['findings'])
            assert preview['review_refresh']['status'] == 'prior_context_invalidated'
            assert preview['review_refresh']['prior_review_sha256'] == old_review['review_sha256']
            with pytest.raises(ValueError, match='stale|binding'):
                resolve_requirement_clarification(runtime, identity, old_payload)
            payload = _decision_from_preview(current)
            with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('No model calls')):
                updated = resolve_requirement_clarification(runtime, identity, payload)
                repeated = resolve_requirement_clarification(runtime, identity, payload)
            assert updated == repeated
            assert runtime.get_requirement_clarification(identity)['language_relation_preview']['review'] == updated
            assert runtime._contract_store.load_clarification(identity, 'language-review-1') == old_review
            assert runtime._contract_store.load_extraction_attempt(identity, 0) == before
        assert runtime.get_requirement_clarification(identity)['language_relation_preview']['review'] == old_review
    finally:
        runtime.close()
