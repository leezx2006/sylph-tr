"""Controlled execution helpers. External execution requires separate authorization.

Fee reservations are conservative operator-approved ceilings, not provider
invoices. No unknown outcome is retried and reservations are never refunded.
"""
from copy import deepcopy
from decimal import Decimal, InvalidOperation
import hashlib
import json
import os
from pathlib import Path

from sylph_tr.hashing import canonical_sha256


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def write_once(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    try:
        with path.open('x',encoding='utf-8') as stream:
            json.dump(value,stream,ensure_ascii=False,indent=2)
            stream.write('\n');stream.flush();os.fsync(stream.fileno())
    except FileExistsError:
        if read(path)!=value:
            raise ValueError('comparison.binding: immutable record changed '+str(path))
    return value


class AttemptBudgetTransport:
    def __init__(self,transport,root,authorization,plan_sha256,operation_key):
        if (not isinstance(authorization,dict)
                or authorization.get('authorization')!='operator_asserts_user_approval'):
            raise ValueError('comparison.authorization: separately approved budget required')
        if authorization.get('plan_sha256')!=plan_sha256:
            raise ValueError('comparison.binding: authorization belongs to another plan')
        try:
            maximum=Decimal(str(authorization['max_fee_cny']))
            per=Decimal(str(authorization['reserved_fee_per_attempt_cny']))
            limit=authorization['max_attempts']
            valid=maximum.is_finite() and per.is_finite() and maximum>0 and per>0
            endpoint=authorization['endpoint']
        except (KeyError,InvalidOperation):
            raise ValueError('comparison.budget: explicit call and fee ceilings required') from None
        if (type(limit) is not int or limit<1 or not valid
                or not isinstance(endpoint,str) or not endpoint.startswith('https://')):
            raise ValueError('comparison.budget: positive call and fee ceilings required')
        self.limit=min(limit,int(maximum//per))
        if self.limit<1:
            raise ValueError('comparison.budget: fee ceiling cannot reserve one attempt')
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        write_once(self.root/'authorization.json',authorization)
        self.transport=transport;self.authorization=deepcopy(authorization)
        self.operation_key=operation_key;self.per=per
        self.authorization_sha256=canonical_sha256(authorization)

    def used_attempts(self):
        return len(list(self.root.glob('attempt-*.reserve.json')))

    def reserved_fee(self):
        return self.per*self.used_attempts()

    def __call__(self,request,*,timeout):
        if request.get_full_url()!=self.authorization['endpoint']:
            raise ValueError('comparison.binding: endpoint differs from approved transport')
        key=canonical_sha256(self.operation_key())
        operation=self.root/('operation-'+key+'.json')
        try:
            with operation.open('x',encoding='utf-8') as stream:
                json.dump({'operation_key_sha256':key,'authorization_sha256':self.authorization_sha256},stream)
                stream.flush();os.fsync(stream.fileno())
        except FileExistsError:
            raise ValueError('comparison.call_uncertain: duplicate operation suppressed') from None
        claim={'operation_key_sha256':key,'authorization_sha256':self.authorization_sha256,
            'request_body_sha256':hashlib.sha256(request.data or b'').hexdigest(),
            'endpoint':request.get_full_url(),'reserved_fee_cny':str(self.per)}
        slot=None
        for number in range(1,self.limit+1):
            path=self.root/f'attempt-{number:04d}.reserve.json'
            try:
                with path.open('x',encoding='utf-8') as stream:
                    json.dump(claim,stream);stream.flush();os.fsync(stream.fileno())
                slot=number;break
            except FileExistsError:
                continue
        if slot is None:
            raise ValueError('comparison.budget: approved attempts or reserved fee exhausted')
        try:
            response=self.transport(request,timeout=timeout)
        except Exception as exc:
            write_once(self.root/f'attempt-{slot:04d}.outcome.json',
                {'status':'transport_failed_or_unknown','error_type':type(exc).__name__,'error':str(exc),
                 'fee_cny':None,'reservation_refunded':False})
            raise
        write_once(self.root/f'attempt-{slot:04d}.outcome.json',
            {'status':'response_handle_returned','fee_cny':None,'reservation_refunded':False,
             'note':'Actual response, token usage and completion status are read from the host records.'})
        return response

from contextlib import contextmanager
import re
import time
from unittest.mock import patch

from sylph_tr.hashing import text_sha256
from sylph_tr.runtime.api.layer1_workflow import save_once,budget_count
from sylph_tr.runtime.api.runtime_clarification import _prepare_requirement_clarification,_unreserved_first_repair_ready
from layer1_controlled_evaluation import validate_plan,blank_runs
from layer1_semantic_evaluation import validate_rows


@contextmanager
def _calls(runtime,trace,*,transport=None,provider_double=None):
    from sylph_tr.runtime.api import server
    original=runtime._call_generation_chat
    if provider_double is None and not isinstance(transport,AttemptBudgetTransport):
        raise ValueError('comparison.authorization: bounded transport or explicit provider double required')
    def observe(**kwargs):
        event={'arguments':deepcopy(kwargs),'arguments_sha256':canonical_sha256(kwargs),
            'model_context':deepcopy(vars(runtime._model_call_context)),
            'origin':'provider_double' if provider_double is not None else 'real_provider'}
        started=time.perf_counter();trace.append(event)
        try:
            raw=(provider_double(**kwargs) if provider_double is not None else original(**kwargs))
            event.update(raw_response=deepcopy(raw),raw_response_sha256=canonical_sha256(raw))
            return raw
        except Exception as exc:
            event.update(error_type=type(exc).__name__,error=str(exc));raise
        finally:
            event['elapsed_seconds']=time.perf_counter()-started
    def deny(*args,**kwargs):
        raise AssertionError('comparison.provider_double: external transport prohibited')
    with patch.object(runtime,'_call_generation_chat',side_effect=observe), \
         patch.object(server,'urlopen',side_effect=deny if provider_double is not None else transport):
        yield


def _subject(plan,sample_id):
    validate_plan(plan)
    scheduled=next((s for s in plan['schedule'] if s['sample_id']==sample_id),None)
    if scheduled is None:
        raise ValueError('comparison.coverage: unknown scheduled sample')
    case=next(c for c in plan['cases'] if c['case_id']==scheduled['case_id'])
    identity=canonical_sha256([plan['plan_sha256'],sample_id,'execution'])[:24]
    return scheduled,case,identity


def _mechanical(first):
    inspection=first.get('inspection',{})
    return {'json_parsed':inspection.get('json_passed'),'schema_passed':inspection.get('schema_passed',False),
        'structure_passed':bool(inspection.get('schema_passed') and not inspection.get('structural_conflicts')
            and not inspection.get('nonlocal_error_paths') and not inspection.get('source_or_outline_error')),
        'source_traceability_is_semantic_truth':False,'semantic_fidelity_passed':False,'security_verified':False}


def execute_first(plan,sample_id,runtime,*,transport=None,provider_double=None):
    scheduled,case,identity=_subject(plan,sample_id)
    run=next(r for r in blank_runs(plan) if r['sample_id']==sample_id)
    if case['registry'] is None:
        run.update(status='prerequisite_missing',reason='Shared registry unavailable.')
        return run
    # A fixed object control is a research input, never a new object extraction
    # or an independent source review. Recovery uses this same authenticated ID.
    save_once(runtime._contract_store,identity,'object-registry', {
        'schema_version':'sylph-tr.controlled-object-input/1.0','request':deepcopy(case['request']),
        'source_sha256':case['source_sha256'],'registry':deepcopy(case['registry']),
        'authority':'frozen_historical_control_not_semantic_gold'})
    trace=[];before=transport.used_attempts() if transport is not None else 0
    started=time.perf_counter();error=None
    with patch.dict('os.environ',{
            'SYLPH_TR_LAYER1_STATEMENT_GENERATION_MODE':scheduled['statement_generation_mode'],
            'SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE':'off'}), \
         _calls(runtime,trace,transport=transport,provider_double=provider_double):
        try:
            _prepare_requirement_clarification(runtime,case['request'],identity,
                registry_override=case['registry'],defer_automatic_repairs=True)
        except Exception as exc:
            error={'type':type(exc).__name__,'message':str(exc)}
    first=runtime._contract_store.load_extraction_attempt(identity,0)
    if first is None:
        run.update(status='prerequisite_missing',reason='No first response record; inspect pre-call error.',
            host_error=error,provider_trace=trace,clarification_id=identity)
        return run
    candidate=first.get('candidate') if isinstance(first.get('candidate'),dict) else None
    raw=runtime._contract_store.load_clarification(identity,'extraction-raw')
    run.update(status='executed_candidate' if candidate is not None else 'executed_no_candidate',
        candidate=deepcopy(candidate),candidate_sha256=canonical_sha256(candidate),
        first_record=deepcopy(first),first_record_stage='extraction-0',
        first_attempt_sha256=first['attempt_sha256'],original_response=deepcopy(raw),
        clarification_id=identity,provider_trace=trace,host_error=error,
        origin='provider_double' if provider_double is not None else 'real_provider',
        external_provider_calls=0 if provider_double is not None else transport.used_attempts()-before,
        provider_double_invocations=len(trace) if provider_double is not None else 0,
        provider_evidence_verified=provider_double is None,
        elapsed_seconds=time.perf_counter()-started,mechanical=_mechanical(first),
        usage=(first.get('original_response') or {}).get('usage'),
        automatic_reservations_used=budget_count(runtime,identity))
    run['result_sha256']=canonical_sha256(run)
    return run


def _position(item):
    positions=[p.get('start',p.get('start_line',10**9)) for p in item.get('source_positions',[])]
    return min((p for p in positions if type(p) is int),default=10**9)


def _select_isolated(runtime,identity,*,previous=None):
    from sylph_tr.runtime.api import layer1_experiment_workflow as workflow
    from sylph_tr.requirements.layer1_language_repair import _CELL,_LEAF
    view=workflow.preview_experiment_subject(runtime,identity,previous_experiment_id=previous)
    eligible=[i for i in view['review_items']['items']
        if i['classification'] in {'unconfirmed_semantic_suspicion','unresolved_observation'}]
    eligible.sort(key=lambda i:(_position(i),i.get('code',''),tuple(sorted(i.get('candidate_paths',[]))),i['item_id']))
    considered=[]
    for item in eligible[:10]:
        paths=sorted(p for p in item.get('candidate_paths',[]) if _CELL.fullmatch(p) or _LEAF.fullmatch(p))
        for path in paths[:1]:
            selection={'item_id':item['item_id'],'review_items_sha256':view['review_items']['report_sha256'],
                'parent_candidate_sha256':view['candidate_sha256'],'allowed_paths':[path]}
            if previous is not None:selection['previous_experiment_id']=previous
            try:
                prepared=workflow.prepare_semantic_experiment(runtime,identity,selection)
            except ValueError as exc:
                considered.append({'item_id':item['item_id'],'path':path,'reason':str(exc)})
                continue
            return prepared,{'selection':selection,'considered_rejections':considered,
                'rule':'source position/code/path/ID; first legal item among first ten; one existing leaf/cell'}
    return None,{'considered_rejections':considered,'reason':'No legal item under the frozen automatic selection policy.'}


def execute_repairs(plan,run,first_rows,runtime,*,transport=None,provider_double=None):
    scheduled,case,identity=_subject(plan,run['sample_id'])
    if run.get('plan_sha256')!=plan['plan_sha256'] or run.get('clarification_id')!=identity:
        raise ValueError('comparison.binding: repair requires its executed parent')
    try:
        validate_rows(case['units'],first_rows,case['request']['natural_language'],run['candidate'])
    except (ValueError,TypeError,KeyError) as exc:
        raise ValueError('comparison.assessment: complete source-led first assessment required: '+str(exc)) from exc
    first=runtime._contract_store.load_extraction_attempt(identity,0)
    if first!=run.get('first_record'):
        raise ValueError('comparison.binding: immutable first record changed')
    if run['candidate'] is None:
        return {**deepcopy(run),'repair_status':'no_readable_parent','first_assessment_sha256':canonical_sha256(first_rows)}
    result=deepcopy(run);trace=[];errors=[];selection_notes=[];isolated=[]
    before=transport.used_attempts() if transport is not None else 0;started=time.perf_counter()
    with patch.dict('os.environ',{
            'SYLPH_TR_LAYER1_STATEMENT_GENERATION_MODE':scheduled['statement_generation_mode'],
            'SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE':'off'}), \
         _calls(runtime,trace,transport=transport,provider_double=provider_double):
        if _unreserved_first_repair_ready(first):
            try:
                runtime.resolve_requirement_clarification(identity,{'action':'retry_content_repair',
                    'parent_candidate_sha256':run['candidate_sha256'],'confirm_model_calls':True})
            except Exception as exc:
                errors.append({'phase':'production_repair','error_type':type(exc).__name__,'error':str(exc)})
        current=runtime.get_requirement_clarification(identity)
        editor=current.get('revision_editor',{})
        production_before=canonical_sha256(editor.get('candidate'))
        previous=None
        while budget_count(runtime,identity)<2:
            try:
                prepared,note=_select_isolated(runtime,identity,previous=previous)
            except (ValueError,KeyError,TypeError) as exc:
                selection_notes.append({'reason':str(exc)});break
            selection_notes.append(note)
            if prepared is None:break
            op=prepared['operation_id']
            outcome=runtime.resolve_requirement_clarification(identity,{'action':'execute_semantic_experiment',
                'operation_id':op,'confirm_model_calls':True})
            proposal=runtime._contract_store.load_clarification(identity,f'semantic-experiment-{op}-proposal')
            raw=runtime._contract_store.load_clarification(identity,f'repair-op-{op}-generation-result')
            isolated.append({'stage_id':f'semantic-experiment-{op}-result','role':'isolated_model_repair',
                'prepared':deepcopy(prepared),'proposal':deepcopy(proposal),'raw_result':deepcopy(raw),
                **deepcopy(outcome),'host_result':deepcopy(outcome),
                'host_response_origin':outcome.get('origin'),
                'origin':'provider_double' if provider_double is not None else 'real_provider'})
            if outcome['status']!='applied_isolated':break
            previous=op
        after=runtime.get_requirement_clarification(identity).get('revision_editor',{}).get('candidate')
    production=[]
    for round_index in (1,2):
        record=runtime._contract_store.load_extraction_attempt(identity,round_index)
        if record is not None:
            production.append({**deepcopy(record),'stage_id':f'extraction-{round_index}',
                'origin':'provider_double' if provider_double is not None else 'real_provider'})
    if runtime._contract_store.load_extraction_attempt(identity,0)!=first:
        raise AssertionError('comparison.preservation: first response was mutated')
    if canonical_sha256(after)!=production_before:
        raise AssertionError('comparison.preservation: isolated patch changed production candidate')
    result.update(repairs=[*production,*isolated],repair_errors=errors,repair_selection=selection_notes,
        repair_provider_trace=trace,first_assessment_sha256=canonical_sha256(first_rows),
        production_candidate_unchanged_by_isolated=True,
        automatic_reservations_used=budget_count(runtime,identity),
        repair_elapsed_seconds=time.perf_counter()-started,
        repair_external_provider_calls=0 if provider_double is not None else transport.used_attempts()-before,
        repair_provider_double_invocations=len(trace) if provider_double is not None else 0)
    result.pop('result_sha256',None);result['result_sha256']=canonical_sha256(result)
    return result
