"""Capturing G0/G1 at the production boundary must not call a provider."""
import importlib
import json
from pathlib import Path
import sys
from unittest.mock import patch
from sylph_tr.hashing import text_sha256
from sylph_tr.requirements.object_registry import build_registry
from integration.test_semantic_action_server_adapter import _runtime
from tests.layer1_constraint_cases import wire_case
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools/evaluation'))


def test_captured_pair_uses_same_registry_schema_and_actual_generation_parameters(tmp_path):
    api=importlib.import_module('layer1_controlled_runtime')
    evaluation=importlib.import_module('layer1_controlled_evaluation')
    request,candidate=wire_case()
    request.update(intent='extract_protocol_requirements',task_mode='model_existing',
        provider='deepseek',model='deepseek-chat',confirm_model_calls=True)
    source=request['natural_language']
    registry=build_registry({'objects':candidate['structure']['objects']},source)
    unit={'unit_id':'u','important':True,'assertion':source,'source_sha256':text_sha256(source),
        'source_evidence':[{'start':0,'end':len(source),'quote':source}],
        'reference_authority':'model_assisted_source_interpretation_not_independent_gold','human_decision':None}
    case={'case_id':'example','protocol':'example','request':request,
        'source_sha256':text_sha256(source),'registry':registry,'registry_provenance':{},
        'units':[unit],'context':[]}
    plan=evaluation.freeze_plan([case],code_versions={'fixture.py':'a'*64})
    runtime=_runtime(tmp_path)
    try:
        with patch('sylph_tr.runtime.api.server.urlopen',side_effect=AssertionError('No network permitted')):
            captured=api.capture_requests(plan,runtime)
        assert len(captured)==2 and all(x['status']=='captured_not_executed' for x in captured)
        diff=api.compare_requests(*captured)
        assert diff['inner_schema_equal'] and diff['shared_body_equal']
        assert diff['shared_parameters_equal'] and diff['registry_equal']
        assert diff['joint_treatment_only'] is True
        bodies=[json.loads(x['arguments']['messages'][1]['content']) for x in captured]
        assert all(body['object_registry']==registry for body in bodies)
        assert 'statement_generation_plan' not in bodies[0]
        assert bodies[1]['statement_generation_plan']['statements']
        assert all(x['arguments']['max_tokens']==32000 for x in captured)
        assert all(x['external_provider_calls']==0 for x in captured)
    finally:
        runtime.close()

