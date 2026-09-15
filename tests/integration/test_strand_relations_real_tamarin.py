"""Opt-in new canonical proof, never a production service or real LLM call."""
import json
import os
import threading
from unittest.mock import patch
import pytest

from integration.test_review_provider_boundary_recovery import host, request, inline_proposal
from integration.test_structured_requirement_review_runtime import resolve, queue


@pytest.mark.skipif(os.environ.get('SYLPH_STRAND_REAL') != '1', reason='explicit new proof authorization required')
def test_review_relations_through_canonical_tamarin(host):
    runtime, http = host
    runtime.tamarin = str(runtime.repository_root / 'tools/environment/tamarin-wsl.cmd')
    http.enqueue(inline_proposal())
    draft = request(runtime)
    confirmed = resolve(runtime, draft)
    assert draft['relation_analysis']['stage'] == 'requirement_partial'
    assert confirmed['relation_analysis']['stage'] == 'requirement_confirmed'
    job = queue(runtime, confirmed, proof_timeout_seconds=180,
        static_timeout_seconds=120, rule_seal_timeout_seconds=120, operator_cegis_enabled=False)
    with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('No real LLM')):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    final = runtime.get_generation_workflow(job.workflow_id)
    result = final.result or {}
    record = {'review': draft, 'confirmation': confirmed, 'workflow': final.public_dict(),
        'result': result, 'real_llm_calls': 0, 'fixed_transport_responses': 1}
    (runtime.artifacts_root / 'canonical-real.json').write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding='utf-8')
    assert result.get('rule_seal_report', {}).get('passed') is True, final.error or result
    assert result.get('executability_proved') is True, final.error or result
    assert result.get('security_goal_proved') is True, final.error or result
    assert not result.get('semantic_fidelity_passed') and not final.public_dict()['accepted']
    assert len(result['proofs']) >= 2
    assert all(p['status'] == 'verified' and p['return_code'] == 0 for p in result['proofs'])
    assert len(http.requests) == 1
