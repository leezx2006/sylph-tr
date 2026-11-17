"""Generation envelope at the actual provider boundary, with immutable sidecars."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements import layer1_statement_generation as generation
from sylph_tr.runtime.api.layer1_workflow import save_once

PLAN_STAGE = 'statement-generation-plan'
ACCOUNTING_STAGE = 'statement-generation-accounting'


def prepare_statement_call(runtime, identity, payload, kwargs, *, source_version=None):
    mode = os.environ.get('SYLPH_TR_LAYER1_STATEMENT_GENERATION_MODE', 'on').strip().lower()
    if mode not in {'off', 'on'}:
        raise ValueError('layer1.statement_generation.mode: expected off or on')
    if mode == 'off':
        return kwargs
    call = deepcopy(kwargs)
    source = source_version if source_version is not None else payload['natural_language']
    body = json.loads(call['messages'][-1]['content'])
    registry = body.get('object_registry')
    plan = generation.build_statement_generation_plan(source, registry=registry)
    schema = generation.statement_generation_schema(call['response_schema'], plan)
    body['statement_generation_plan'] = plan
    call['messages'][-1]['content'] = json.dumps(body, ensure_ascii=False)
    call['messages'][0]['content'] += '\n' + generation.INSTRUCTIONS
    call['response_schema'] = schema
    save_once(runtime._contract_store, identity, PLAN_STAGE, {
        'schema_version': 'sylph-tr.layer1-statement-generation-sidecar/1.0',
        'mode': mode, 'plan': plan, 'plan_sha256': plan['plan_sha256'],
        'request_sha256': canonical_sha256(payload),
        'response_schema_sha256': canonical_sha256(schema),
        'implementation_sha256': canonical_sha256({name: hashlib.sha256(Path(path).read_bytes()).hexdigest()
            for name, path in [('runtime', __file__), ('generation', generation.__file__)]}),
        'authority': 'generation_guidance_not_source_semantic_review'})
    return call


def extract_first_candidate(runtime, identity, output, *, save_accounting=False):
    parsed = runtime._extract_deepseek_result(output)
    candidate, wrapped = generation.split_statement_generation_output(parsed)
    saved = runtime._contract_store.load_clarification(identity, PLAN_STAGE)
    if wrapped and saved is None:
        raise ValueError('layer1.statement_generation.binding: output has no saved generation plan')
    if saved is not None:
        plan = saved['plan']
        if (saved.get('plan_sha256') != plan.get('plan_sha256')
                or plan['plan_sha256'] != canonical_sha256({k:v for k,v in plan.items() if k != 'plan_sha256'})):
            raise ValueError('layer1.statement_generation.binding: saved plan changed')
        if save_accounting:
            report = generation.inspect_statement_accounting(parsed, plan, candidate)
            save_once(runtime._contract_store, identity, ACCOUNTING_STAGE, {
                'schema_version': 'sylph-tr.layer1-statement-accounting-sidecar/1.0',
                'original_response_sha256': canonical_sha256(output),
                'candidate_sha256': canonical_sha256(candidate), 'report': report,
                'human_decision': None, 'semantic_fidelity_passed': False,
                'handoff_authorized': False})
    return candidate


def attach_attempt_review_items(runtime, identity, record):
    from sylph_tr.requirements.layer1_review_items import build_review_items
    raw = runtime._contract_store.load_clarification(identity, 'extraction-raw') or {}
    request = record.get('request') or raw.get('request') or {}
    source = runtime._contract_store.load_clarification(identity, 'source-manifest-2')
    source = source if source is not None else request.get('natural_language')
    if source is None:
        return record
    accounting = runtime._contract_store.load_clarification(identity, ACCOUNTING_STAGE)
    try:
        record['review_items'] = build_review_items(record.get('candidate'), source=source,
            inspection=record.get('inspection', {}),
            accounting=accounting.get('report') if accounting else None)
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        # Review presentation must not prevent preserving the first response.
        record['review_items_error'] = {'message': str(exc), 'handoff_authorized': False}
    return record


def attach_current_review_items(runtime, identity, current):
    from sylph_tr.requirements.layer1_language_repair import inspect_language_repair_candidate
    from sylph_tr.requirements.layer1_review_items import build_review_items
    editor = current.get('revision_editor')
    source = current.get('source_manifest', current.get('input', {}).get('natural_language'))
    if not isinstance(editor, dict) or source is None:
        return current
    accounting = runtime._contract_store.load_clarification(identity, ACCOUNTING_STAGE)
    try:
        candidate = editor['candidate']
        inspection = inspect_language_repair_candidate(candidate, source)
        current['review_items'] = build_review_items(candidate, source=source, inspection=inspection,
            accounting=accounting.get('report') if accounting else None)
        if accounting:
            current['generation_accounting'] = deepcopy(accounting['report'])
            current['generation_accounting_status'] = current['review_items']['accounting_status']
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        current['review_items_error'] = {'message': str(exc), 'handoff_authorized': False}
    return current
