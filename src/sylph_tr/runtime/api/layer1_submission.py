"""Durable, idempotent submission using the host's bounded task executor.

Disconnecting stops observation, not extraction. An interrupted process never
silently reissues a paid request; saved candidates use the existing recovery API.
"""
from copy import deepcopy
import re
import uuid
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_outline import validate_outline_request


def _owner(runtime):
    with runtime._lock:
        if not hasattr(runtime, '_layer1_submission_owner'):
            runtime._layer1_submission_owner = uuid.uuid4().hex
        return runtime._layer1_submission_owner


def execution(runtime, identity):
    store = runtime._contract_store
    request = store.load_clarification(identity, 'async-submission')
    if request is None:
        return None
    result = store.load_clarification(identity, 'async-result')
    if result is not None:
        if result['request_sha256'] != request['request_sha256']:
            raise ValueError('layer1.submission.binding: result belongs to another request')
        status, error = result['status'], result.get('error')
    elif request['owner'] != _owner(runtime) or runtime._task_executor.stats()['closed']:
        status, error = 'interrupted', 'The extraction owner is no longer active; no model call was reissued. Inspect saved recovery records.'
    else:
        status = 'running' if store.load_clarification(identity, 'async-started') else 'queued'
        error = None
    return {'schema_version': 'sylph-tr.layer1-submission/1.0', 'clarification_id': identity,
            'status': status, 'review_kind': 'protocol_requirement_outline',
            'input': deepcopy(request['request']), 'draft_sha256': None,
            'ready_to_resolve': False, 'accepted': False, 'semantic_fidelity_passed': False,
            'execution': {'status': status, 'error': error,
                          'disconnect_policy': 'continue_with_same_identity',
                          'restart_policy': 'explicit_recovery_no_automatic_provider_retry'}}


def submit(runtime, payload):
    from sylph_tr.runtime.api.runtime_clarification import _prepare_requirement_clarification
    from sylph_tr.runtime.api.layer1_workflow import save_once
    identity = payload.get('submission_id')
    if not isinstance(identity, str) or re.fullmatch(r'[0-9a-f]{24}', identity) is None:
        raise ValueError('layer1.submission.identity: 24 lowercase hex characters required')
    request = {k: deepcopy(v) for k, v in payload.items() if k not in {'execution_mode', 'submission_id'}}
    validate_outline_request(request)
    store = runtime._contract_store
    digest = canonical_sha256(request)
    owner = _owner(runtime)
    record = {'schema_version': 'sylph-tr.layer1-submission-request/1.0',
              'request': request, 'request_sha256': digest, 'owner': owner}
    previous = store.load_clarification(identity, 'async-submission')
    if previous is not None:
        if previous.get('request') != request or previous.get('request_sha256') != digest:
            raise ValueError('layer1.submission.binding: ID already binds a different request')
        return runtime.get_requirement_clarification(identity)
    if store.load_clarification(identity, 'draft') is not None or store.load_extraction_attempt(identity, 0) is not None:
        raise ValueError('layer1.submission.binding: ID already belongs to a candidate')
    try:
        store.save_clarification(identity, 'async-submission', record)
    except FileExistsError:
        return submit(runtime, payload)

    def finish(status, error=None):
        save_once(store, identity, 'async-result', {'request_sha256': digest, 'status': status, 'error': error})

    def work(cancel_event):
        save_once(store, identity, 'async-started', {'request_sha256': digest, 'owner': owner})
        if cancel_event.is_set():
            finish('interrupted', 'Host stopped before extraction began; no provider request issued.')
            return
        try:
            _prepare_requirement_clarification(runtime, request, identity)
        except Exception as exc:
            finish('failed', str(exc))
        else:
            finish('complete')
    try:
        runtime._task_executor.submit('layer1:' + identity, work)
    except Exception as exc:
        finish('failed', str(exc))
    return runtime.get_requirement_clarification(identity)
