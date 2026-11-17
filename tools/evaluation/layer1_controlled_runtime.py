"""Production-boundary capture and request-control comparison, with no network.

Captures are actual host provider arguments. They are not submitted HTTP
requests or real model responses. The runtime store is owned by the caller.
"""
from copy import deepcopy
import json
from unittest.mock import patch

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_statement_generation import INSTRUCTIONS, OUTPUT_VERSION
from sylph_tr.runtime.api.runtime_clarification import _prepare_requirement_clarification
from layer1_controlled_evaluation import validate_plan


class CaptureOnly(RuntimeError):
    pass


def capture_requests(plan, runtime):
    validate_plan(plan)
    cases={c['case_id']:c for c in plan['cases']}
    results=[]
    for scheduled in plan['schedule']:
        case=cases[scheduled['case_id']]
        row={**deepcopy(scheduled), 'plan_sha256':plan['plan_sha256'],
            'external_provider_calls':0, 'origin':'production_boundary_capture',
            'wire_request_sent':False, 'structured_output_mode_expected':'json_object',
            'arguments':None, 'model_context':None}
        if case['registry'] is None:
            row.update(status='prerequisite_missing',reason='Shared frozen registry is unavailable.')
            results.append(row);continue
        identity=canonical_sha256([plan['plan_sha256'],scheduled['sample_id'],'capture-only'])[:24]
        observed=[]
        def capture(**kwargs):
            if observed:
                raise AssertionError('Capture must stop before another model request.')
            observed.append({'arguments':deepcopy(kwargs),
                'model_context':deepcopy(vars(runtime._model_call_context))})
            raise CaptureOnly('comparison.capture_only: model execution deliberately not performed')
        with patch.dict('os.environ', {
                'SYLPH_TR_LAYER1_STATEMENT_GENERATION_MODE':scheduled['statement_generation_mode'],
                'SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE':'off'}), \
             patch.object(runtime,'_call_generation_chat',side_effect=capture):
            try:
                _prepare_requirement_clarification(runtime,case['request'],identity,
                    registry_override=case['registry'])
            except Exception as exc:
                row['host_capture_stop']=str(exc)
        if observed:
            row.update(status='captured_not_executed',**observed[0])
            row['arguments_sha256']=canonical_sha256(row['arguments'])
            row['checkpoint']=runtime._contract_store.load_clarification(identity,'extraction-request')
            assert row['checkpoint']['call_sha256']==row['arguments_sha256']
        else:
            row.update(status='capture_failed',reason=row.get('host_capture_stop','No host request captured.'))
        results.append(row)
    return results


def _inner(schema):
    if schema.get('properties',{}).get('schema_version',{}).get('const')==OUTPUT_VERSION:
        inner=deepcopy(schema['properties']['candidate'])
        inner['$defs']=deepcopy(schema.get('$defs',{}))
        return inner
    return deepcopy(schema)


def compare_requests(first, second):
    by_arm={r['arm']:r for r in (first,second)}
    if set(by_arm)!={'G0','G1'} or first['case_id']!=second['case_id']:
        raise ValueError('comparison.control: paired case and both arms required')
    if any(r['status']!='captured_not_executed' for r in (first,second)):
        return {'case_id':first['case_id'],'status':'prerequisite_or_capture_missing',
            'joint_treatment_only':None}
    a,b=[by_arm[k]['arguments'] for k in ('G0','G1')]
    body_a=json.loads(a['messages'][-1]['content'])
    body_b=json.loads(b['messages'][-1]['content'])
    plan_b=body_b.pop('statement_generation_plan',None)
    shared_params_a={k:v for k,v in a.items() if k not in {'messages','response_schema'}}
    shared_params_b={k:v for k,v in b.items() if k not in {'messages','response_schema'}}
    system_a=a['messages'][0]['content'];system_b=b['messages'][0]['content']
    suffix='\n'+INSTRUCTIONS
    normalized_b=system_b[:-len(suffix)] if system_b.endswith(suffix) else system_b
    checks={'inner_schema_equal':_inner(a['response_schema'])==_inner(b['response_schema']),
        'shared_body_equal':body_a==body_b,
        'shared_parameters_equal':shared_params_a==shared_params_b,
        'registry_equal':body_a.get('object_registry')==body_b.get('object_registry'),
        'shared_system_prompt_equal':system_a==normalized_b,
        'treatment_present':plan_b is not None and b['response_schema']['properties']['schema_version']['const']==OUTPUT_VERSION}
    result={'case_id':first['case_id'],'status':'compared',**checks,
        'joint_treatment_only':all(checks.values()),
        'difference':{'G1_added_user_keys':['statement_generation_plan'],
            'G1_added_system_instruction':INSTRUCTIONS,
            'G0_output':'existing inner candidate','G1_output':'candidate plus statement accounting envelope'},
        'input_character_counts':{'G0':sum(len(m['content']) for m in a['messages']),
            'G1':sum(len(m['content']) for m in b['messages'])},
        'output_schema_character_counts':{'G0':len(json.dumps(a['response_schema'],ensure_ascii=False)),
            'G1':len(json.dumps(b['response_schema'],ensure_ascii=False))},
        'token_counts':None,'latency_effect':None,'semantic_effect':None}
    if not result['joint_treatment_only']:
        raise ValueError('comparison.control: unplanned arm differences '+str(checks))
    return result

