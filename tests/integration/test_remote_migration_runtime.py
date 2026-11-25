"""Actual host review/pipeline boundaries; provider and prover are test doubles."""
from copy import deepcopy
import json
from unittest.mock import patch

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_review_provenance_transport import inline_proposal
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity
from integration.test_existing_review_handoff import review_request, semantic_proposal, model_plan
from unit.test_remote_migration_native import reviewed
from sylph_tr.runtime.workflow.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig


def test_host_requests_anchored_extraction_and_saves_source_evidence(tmp_path):
    runtime = _runtime(tmp_path)
    wire = inline_proposal(semantic_proposal())
    for value in wire['semantic_plan'].values():
        if isinstance(value,list):
            for row in value:
                if isinstance(row,dict) and 'source_quotes' in row:
                    row.pop('source_quotes'); row['source_citation_ids']=['source_0001']
    wire['assumption_citation_ids']={k:['source_0001'] for k in wire.pop('assumption_quotes')}
    seen=[]
    def respond(**kwargs):
        seen.append(kwargs)
        return {'choices':[{'message':{'content':json.dumps(wire)},'finish_reason':'stop'}]}
    try:
        with patch.object(runtime,'_codex_app_readiness',return_value={'ready':True}), patch.object(
                runtime,'_call_generation_chat',side_effect=respond):
            result=runtime.prepare_requirement_clarification(review_request())
        prompt=json.loads(seen[0]['messages'][1]['content'])
        assert prompt['source_catalog']['segments'][0]['id']=='source_0001'
        assert 'assumption_citation_ids' in seen[0]['response_schema']['required']
        assert result['source_interpretation']['summary']['field_locations']>0
        assert runtime.get_requirement_clarification(result['clarification_id'])['source_interpretation']==result['source_interpretation']
        assert result['accepted'] is False
    finally:
        runtime.close()


def test_bound_candidate_keeps_native_kernel_and_source_lineage(tmp_path):
    review=reviewed()
    result=run_semantic_action_pipeline(run_id='migrated-native',
        requirement_environment=review['generation_input']['requirement_environment'],
        semantic_action_plan=model_plan(),source_text=review['generation_input']['natural_language'],source_review=review,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)),artifact_dir=tmp_path/'artifacts'))
    assert 'source_compiler_lineage' in result, result.get('diagnostic')
    assert 'canonical_kernel_check' in result, result.get('diagnostic')
    assert result['source_compiler_lineage']['binding']['model_sha256']==result['model_sha256']
    assert result['accepted'] is False  # Navigation never supplies independent fidelity.
    assert not result['source_compiler_lineage']['security_verified']


def test_source_mutation_blocks_lineage_before_prover(tmp_path):
    review=reviewed(); changed=deepcopy(review)
    changed['input']['natural_language']='A different protocol.'
    result=run_semantic_action_pipeline(run_id='stale-native',
        requirement_environment=review['generation_input']['requirement_environment'],
        semantic_action_plan=model_plan(),source_text=review['generation_input']['natural_language'],source_review=changed,
        config=SemanticActionPipelineConfig(tamarin='must-not-run',artifact_dir=tmp_path/'artifacts'))
    assert result['status']=='compilation_evidence_rejected'
    assert result['diagnostic']['code']=='source_lineage.binding'
    assert not result['accepted']
