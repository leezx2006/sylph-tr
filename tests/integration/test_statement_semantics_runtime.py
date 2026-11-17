"""Read-only semantic previews use the saved candidate and make no model call."""
import json
from pathlib import Path
from shutil import copytree
from unittest.mock import patch
import pytest
from integration.test_semantic_action_server_adapter import _runtime


@pytest.mark.parametrize('name,expected_code', [('totp','semantic.algorithm_as_role_suspect'),
    ('dpop','semantic.object_kind_suspect'), ('sigfox','semantic.check_target_suspect')])
def test_get_exposes_current_semantic_diagnostics_without_mutating_saved_attempt(tmp_path, name, expected_code):
    root = Path(__file__).parents[2]
    saved = root/f'artifacts/layer1-backend-audit-20260925/live-{name}-recharged-20260927/runtime'
    copytree(saved, tmp_path/'artifacts')
    identity = next((saved/'host-trust-v1/clarifications').iterdir()).name
    runtime = _runtime(tmp_path)
    try:
        before = runtime._contract_store.load_extraction_attempt(identity, 0)
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('Read-only GET must not call a model')):
            current = runtime.get_requirement_clarification(identity)
        report = current.get('statement_semantic_preview')
        assert report is not None, 'GET must expose semantic checks for the current candidate'
        assert expected_code in {row['code'] for row in report['diagnostics']}
        assert report['candidate_sha256'] == current['revision_editor']['candidate_sha256']
        assert report['handoff_authorized'] is False
        assert report['semantic_fidelity_passed'] is False
        assert before == runtime._contract_store.load_extraction_attempt(identity, 0)
    finally:
        runtime.close()
