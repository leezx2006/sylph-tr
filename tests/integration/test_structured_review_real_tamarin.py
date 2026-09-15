"""Opt-in independent real prover test; only the requirement model response is fixed."""
import json
import os
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_structured_requirement_review_runtime import extract, resolve, queue


@pytest.mark.skipif(not os.environ.get('SYLPH_REVIEW_REAL_TEST_DIR'), reason='explicit independent artifact directory required')
def test_confirmed_review_through_actual_canonical_tamarin():
    output = Path(os.environ['SYLPH_REVIEW_REAL_TEST_DIR']).resolve()
    output.mkdir(parents=True, exist_ok=False)  # never reuse user queues/evidence
    runtime = _runtime(output)
    runtime.tamarin = str(Path('tools/environment/tamarin-wsl.cmd').resolve())
    try:
        draft = extract(runtime)
        confirmed = resolve(runtime, draft)
        job = queue(runtime, confirmed, proof_timeout_seconds=180,
            rule_seal_timeout_seconds=120, static_timeout_seconds=120, operator_cegis_enabled=False)
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('No paid calls in real verifier test')):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        final = runtime.get_generation_workflow(job.workflow_id)
        result = final.result or {}
        report = {'review': draft, 'confirmation': confirmed, 'job': final.public_dict(),
            'result': result, 'fixed_extraction_responses': 1, 'real_llm_calls': 0,
            'review_boundary': 'user confirmation only, no independent fidelity certificate'}
        (output / 'review-to-tamarin.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        assert result.get('rule_seal_report', {}).get('passed') is True, final.error or result
        assert result.get('executability_proved') is True, result
        assert result.get('security_goal_proved') is True, result
        assert result.get('semantic_fidelity_passed') is False
        assert not final.public_dict()['accepted']
        assert len(result['proofs']) >= 2
        assert all(row['status'] == 'verified' and row['return_code'] == 0 for row in result['proofs'])
    finally:
        runtime.close()
