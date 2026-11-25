"""Authenticated, append-only interpretation repair on the existing host executor.

Events reuse the host HMAC store. OS leases exclude concurrent writers, including
another host process. Restart is read-only until an explicit bounded resume.
"""
from copy import deepcopy
import os
import re
import threading
import time
import uuid
from concurrent.futures import CancelledError
from contextlib import nullcontext
from collections import Counter

from sylph_tr.execution.budget import ExecutionBudget, ExecutionBudgetExceeded, execution_budget_scope
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_review_correction import correction_fields
from sylph_tr.requirements.review_auto_repair import (
    REPAIR_POLICY_VERSION, candidate_key, policy_binding, repair_assessment, validate_transition,
    confirmed_repair_supplement,
    issue_key,
)
from sylph_tr.requirements.repair_obligations import repair_work_plan, patch_fingerprint
from sylph_tr.requirements.repair_equivalence import representation_fingerprint
from sylph_tr.requirements.repair_operators import (
    deterministic_patch, OPERATOR_CATALOGUE, complete_work_items, completion_dependency,
)
from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
from sylph_tr.requirements.repair_cases import (
    CASE_GUIDED, STRATEGIES, case_snapshot, retrieve_case, retain_case, feedback_context,
)

KIND = 'requirement_auto_repair'
INTENTS = ('start_requirement_auto_repair', 'resume_requirement_auto_repair')
_TERMINAL = {'stopped', 'cancelled'}


def _id(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{24}', value):
        raise ValueError('repair.identity: expected a 24-character lowercase hexadecimal identity')
    return value


def _event_id(identity, index):
    return canonical_sha256(dict(repair=identity, event=index))[:24]


def _lease(runtime, root):
    """Return an owned release callback; no stale-file deletion or stolen lease."""
    store_root = getattr(runtime._contract_store, 'root', None)
    if store_root is None:  # In-memory unit-test store only, not a production fallback.
        locks = vars(runtime).setdefault('_repair_test_leases', {})
        lock = locks.setdefault(root, threading.Lock())
        if not lock.acquire(blocking=False):
            raise ValueError('repair.busy: another operation owns this review lineage')
        return lock.release
    directory = store_root / 'requirement-repair-locks'
    directory.mkdir(exist_ok=True)
    path = directory / (_id(root) + '.lock')
    if directory.is_symlink() or path.is_symlink():
        raise ValueError('repair.lease: invalid host lock path')
    handle = path.open('a+b')
    try:
        handle.seek(0)
        if os.name == 'nt':
            import msvcrt
            if path.stat().st_size == 0:
                handle.write(b'0'); handle.flush(); handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        handle.close()
        raise ValueError('repair.busy: another operation owns this review lineage') from exc
    return handle.close


def _lineage_parent(runtime, identity):
    seen = set()
    current = None
    while identity not in seen and len(seen) < 128:
        seen.add(identity)
        row = runtime._contract_store.load_clarification(_id(identity), 'draft')
        if len(seen) == 1:
            current = row
        if not row or not row.get('parent_clarification_id'):
            return identity, current
        identity = row['parent_clarification_id']
    raise ValueError('repair.lineage: ambiguous or cyclic ancestry')


def _root(runtime, identity):
    return _lineage_parent(runtime, identity)[0]


def guard_manual_edit(runtime, identity):
    """Public manual changes cannot race an automatic transaction in this lineage."""
    root, parent = _lineage_parent(runtime, identity)
    release = _lease(runtime, root)
    release()
    return parent  # Authenticated immutable snapshot; callers may reuse under their host lock.


def _journal(runtime, receipt):
    state = deepcopy(receipt['initial'])
    previous = canonical_sha256(receipt)
    for index in range(128):
        event = runtime._contract_store.load_clarification(_event_id(receipt['clarification_id'], index), 'extraction')
        if event is None:
            if any(runtime._contract_store.load_clarification(_event_id(receipt['clarification_id'], later), 'extraction')
                    is not None for later in range(index + 1, 128)):
                raise ValueError('repair.journal: missing event inside authenticated history')
            return state, index, previous
        if event.get('previous_sha256') != previous or event.get('index') != index or event.get('repair_id') != receipt['clarification_id']:
            raise ValueError('repair.journal: invalid event chain')
        state = deepcopy(event['snapshot']); previous = canonical_sha256(event)
    raise ValueError('repair.journal: finite event limit exhausted')


def _append(runtime, receipt, state, event_type):
    _, index, previous = _journal(runtime, receipt)
    runtime._contract_store.save_clarification(_event_id(receipt['clarification_id'], index), 'extraction',
        dict(repair_id=receipt['clarification_id'], index=index, previous_sha256=previous,
             event_type=event_type, snapshot=deepcopy(state)))


def _current_policy(runtime, receipt):
    return (receipt.get('policy_version') == REPAIR_POLICY_VERSION
        and receipt.get('provider_binding') == _provider_binding(runtime, receipt['request'])
        and receipt.get('source_fingerprint') == getattr(runtime._contract_store, 'source_fingerprint', 'in-memory-test')
        and receipt.get('binding') == policy_binding(_parent(runtime, receipt['request']), receipt['request']['allowed_targets'],
            receipt['request'].get('strategy', CASE_GUIDED)))


def _provider_binding(runtime, request):
    """Configuration identity without credentials; omitted models resolve once."""
    provider = request['provider']
    model = request.get('model') or getattr(runtime, 'deepseek_model' if provider == 'deepseek' else 'codex_model')
    config = ({'base_url': str(getattr(runtime, 'deepseek_base_url', 'in-memory-test'))} if provider == 'deepseek'
        else {'cli_path': str(getattr(runtime, 'codex_cli_path', 'in-memory-test')),
              'isolated_generation': getattr(runtime, 'codex_isolated_generation', True)})
    config['host_call_ceiling'] = getattr(getattr(runtime, 'security', None), 'max_model_calls_per_workflow', 10)
    return dict(provider=provider, resolved_model=model, reasoning_effort=request.get('reasoning_effort', 'low'),
        configuration_sha256=canonical_sha256(config))


def get_repair(runtime, identity, *, _locked=False):
    receipt = runtime._contract_store.load_clarification(_id(identity), 'extraction')
    if not receipt or receipt.get('review_kind') != KIND:
        raise KeyError(identity)
    with nullcontext() if _locked else runtime._lock:
        state, _, digest = _journal(runtime, receipt)
        active = runtime._task_executor.task_snapshot('workflow:repair-' + identity)
        result = dict(clarification_id=identity, review_kind=KIND, policy_version=receipt.get('policy_version'),
            strategy=receipt['request'].get('strategy', CASE_GUIDED),
            job_sha256=digest, source_sha256=receipt['request']['source_sha256'],
            provider_binding=deepcopy(receipt.get('provider_binding')),
            parent_clarification_id=receipt['request']['clarification_id'],
            parent_draft_sha256=receipt['request']['draft_sha256'],
            authorized_targets=receipt['request']['allowed_targets'], **state,
            max_rounds=receipt['request']['max_rounds'],
            accepted=False, semantic_fidelity_passed=False, ready_to_resolve=False,
            end_to_end_completed=False, extraction_accuracy=None)
        result['cost'] = None
        result['lineage_usage'] = deepcopy(receipt.get('continuation') or {})
        result['lineage_usage'].update(total_host_calls=result['lineage_usage'].get('previous_spent_calls', 0) + state['budget']['host_model_calls'],
            total_observed_tokens=result['lineage_usage'].get('previous_observed_tokens', 0) + state['budget']['observed_provider_tokens'],
            exact_usage_available=False)
        result['usage_completeness'] = 'not_established' if state['budget']['host_model_calls'] else 'no_calls'
        # A durable reservation may survive without a response or a usage event.
        # Observed tokens and missing-response counts never prove completeness.
        if state['budget']['host_model_calls']:
            result['budget']['exact_token_usage_available'] = False
        if state['status'] not in _TERMINAL:
            result['state'] = active['state'] if active else 'interrupted'
            if active is None:
                result.update(status='interrupted', stop_reason='explicit_resume_required')
        else:
            result['state'] = 'completed'
        try:
            valid = _current_policy(runtime, receipt)
            from sylph_tr.runtime.api.runtime_clarification import get_requirement_clarification
            candidate = get_requirement_clarification(runtime, state['current_clarification_id'])
            valid = valid and candidate.get('draft_sha256') == state['current_draft_sha256'] and candidate.get('status') != 'needs_revalidation'
            result['statistics'] = dict(starting_draft_diagnostics=receipt['initial'].get('starting_draft_diagnostics'),
                current_draft_diagnostics=dict(Counter(i.get('kind') for i in candidate.get('issues', []))),
                attempted_rounds=len(state['rounds']), proposed_rounds=sum(r.get('outcome') == 'proposed' for r in state['rounds']),
                progress_categories=dict(Counter((r.get('checks') or {}).get('progress_kind') for r in state['rounds'] if r.get('outcome') == 'proposed')),
                incomplete_proposals=sum((r.get('checks') or {}).get('quality') == 'incomplete_proposal' for r in state['rounds']),
                completed_scoped_targets=len(state.get('completed_proposal_targets', [])),
                rejected_content_regressions=sum(any(str(v.get('code', '')).startswith(('repair.content_', 'repair.protection_', 'repair.known_fact_'))
                    for v in r.get('violations', [])) for r in state['rounds']),
                initial_extraction_measured=False, unit='one_repair_task_and_raw_diagnostics_not_protocol_accuracy',
                end_to_end_completed=False, extraction_accuracy=None)
        except (KeyError, ValueError):
            valid = False
        if not valid:
            result.update(status='needs_revalidation', state='completed', stop_reason='binding_or_policy_changed')
        result['read_only'] = not valid
        return result


def _parent(runtime, request):
    from sylph_tr.runtime.api.runtime_clarification import get_requirement_clarification
    parent = get_requirement_clarification(runtime, request['clarification_id'])
    if (parent.get('draft_sha256') != request['draft_sha256'] or parent.get('source_sha256') != request['source_sha256']
            or parent.get('resolution_sha256') or parent.get('status') not in ('needs_outline_confirmation', 'extraction_invalid')
            or parent.get('correction_failed')):
        raise ValueError('repair.binding: current editable unconfirmed parent required')
    body = {k: v for k, v in parent.items() if k not in ('draft_sha256', 'clarification_id', 'extraction')}
    if canonical_sha256(body) != parent['draft_sha256']:
        raise ValueError('repair.binding: changed parent record')
    return parent


def _request(runtime, payload):
    required = {'intent', 'request_id', 'clarification_id', 'draft_sha256', 'source_sha256', 'allowed_targets',
        'provider', 'confirm_model_calls', 'max_rounds', 'max_model_calls', 'max_wall_seconds'}
    if set(payload) - (required | {'model', 'reasoning_effort', 'strategy', 'continuation_of', 'continuation_job_sha256'}) or not required <= payload.keys():
        raise ValueError('repair.request: missing or unknown fields')
    if payload.get('strategy', CASE_GUIDED) not in STRATEGIES:
        raise ValueError('repair.strategy: unknown repair strategy')
    _id(payload['request_id']); _id(payload['clarification_id'])
    if payload['confirm_model_calls'] is not True:
        raise ValueError('repair.authorization: explicit bounded model-call authorization required')
    for key, ceiling in (('max_rounds', 5), ('max_model_calls', 10), ('max_wall_seconds', 600)):
        if type(payload[key]) is not int or not 1 <= payload[key] <= ceiling:
            raise ValueError(f'repair.budget: {key} must be between 1 and {ceiling}')
    parent = _parent(runtime, payload)
    from sylph_tr.requirements.requirement_outline import validate_outline_request
    validate_outline_request(dict(intent='extract_protocol_requirements', **parent['input'],
        provider=payload['provider'], model=payload.get('model'), reasoning_effort=payload.get('reasoning_effort', 'low'), confirm_model_calls=True))
    targets = payload['allowed_targets']
    advertised = {f['target'] for f in correction_fields(parent)}
    if (not isinstance(targets, list) or not 1 <= len(targets) <= 16
            or any(not isinstance(t, str) or t not in advertised for t in targets) or len(set(targets)) != len(targets)):
        raise ValueError('repair.scope: select 1-16 distinct host-authorized targets')
    eligible = repair_assessment(parent, targets, strategy=payload.get('strategy', CASE_GUIDED))['eligible_targets']
    blocked = set(repair_work_plan(parent, targets)['blocked_targets'])
    runnable = [t for t in eligible if t not in blocked]
    if runnable and not deterministic_patch(parent, runnable):
        if payload['provider'] == 'deepseek' and not runtime.deepseek_api_key:
            raise ValueError('repair.provider: DeepSeek provider is not configured')
        if payload['provider'] == 'codex_app_cli' and not runtime._codex_app_readiness()['ready']:
            raise ValueError('repair.provider: Codex provider is not ready')
    return parent


def prepare_repair(runtime, payload, *, asynchronous=False):
    payload = deepcopy(dict(payload))
    resume = payload.get('intent') == INTENTS[1]
    if not resume:
        payload.setdefault('strategy', CASE_GUIDED)
    with runtime._lock:
        if resume:
            if set(payload) != {'intent', 'clarification_id', 'job_sha256', 'confirm_model_calls'} or payload['confirm_model_calls'] is not True:
                raise ValueError('repair.resume: explicit authorization and current job digest required')
            identity = _id(payload['clarification_id'])
            current = get_repair(runtime, identity, _locked=True)
            if current['job_sha256'] != payload['job_sha256'] or current['status'] != 'interrupted' or current['read_only']:
                raise ValueError('repair.resume: only a current interrupted job can resume with its original budget')
            receipt = runtime._contract_store.load_clarification(identity, 'extraction')
        else:
            identity = _id(payload.get('request_id'))
            existing = runtime._contract_store.load_clarification(identity, 'extraction')
            if existing is not None:
                if existing.get('review_kind') != KIND or existing.get('request') != payload:
                    raise ValueError('repair.idempotency: request identity already binds another transaction')
                return get_repair(runtime, identity, _locked=True)
            if any(runtime._contract_store.load_clarification(identity, stage) is not None for stage in ('draft', 'resolution')):
                raise ValueError('repair.idempotency: identity already belongs to a review record')
            _request(runtime, payload)
            parent = _parent(runtime, payload)
            continuation = None
            if payload.get('continuation_of') or payload.get('continuation_job_sha256'):
                prior = get_repair(runtime, _id(payload.get('continuation_of')), _locked=True)
                if (prior['job_sha256'] != payload.get('continuation_job_sha256') or prior['read_only']
                        or prior['status'] != 'stopped' or prior['current_clarification_id'] != parent['clarification_id']
                        or prior['current_draft_sha256'] != parent['draft_sha256']):
                    raise ValueError('repair.continuation: current stopped job and exact remaining candidate required')
                continuation = dict(clarification_id=prior['clarification_id'], job_sha256=prior['job_sha256'],
                    previous_spent_calls=prior.get('lineage_usage', {}).get('previous_spent_calls', 0) + prior['budget']['host_model_calls'],
                    previous_observed_tokens=prior.get('lineage_usage', {}).get('previous_observed_tokens', 0) + prior['budget']['observed_provider_tokens'],
                    previous_usage_missing_host_calls=prior.get('lineage_usage', {}).get('previous_usage_missing_host_calls', 0) + prior['budget']['usage_missing_host_calls'],
                    previous_attempted_rounds=prior.get('lineage_usage', {}).get('previous_attempted_rounds', 0) + len(prior['rounds']),
                    previous_elapsed_seconds=prior.get('lineage_usage', {}).get('previous_elapsed_seconds', 0) + prior['budget']['elapsed_seconds'],
                    previous_usage_completeness='not_established', authorization='new_explicit_segment_caps_no_old_receipt_mutation')
                continuation['new_segment_authorized_caps'] = {k:payload[k] for k in ('max_rounds', 'max_model_calls', 'max_wall_seconds')}
            cap = min(payload['max_model_calls'], getattr(getattr(runtime, 'security', None), 'max_model_calls_per_workflow', 10))
            budget = ExecutionBudget('repair-' + identity, payload['max_wall_seconds'], cap, 0)
            receipt = dict(review_kind=KIND, clarification_id=identity, request=payload,
                provider_binding=_provider_binding(runtime, payload),
                policy_version=REPAIR_POLICY_VERSION, binding=policy_binding(parent, payload['allowed_targets'], payload['strategy']),
                case_base=case_snapshot(runtime._contract_store) if payload['strategy'] == CASE_GUIDED else [],
                continuation=continuation,
                source_fingerprint=getattr(runtime._contract_store, 'source_fingerprint', 'in-memory-test'),
                started_epoch=time.time(), initial=dict(status='running', stop_reason=None, rounds=[],
                    current_clarification_id=parent['clarification_id'], current_draft_sha256=parent['draft_sha256'],
                    budget=budget.report(), candidate_fingerprints=[candidate_key(parent)],
                    representation_fingerprints=[representation_fingerprint(parent['semantic_plan'])['fingerprint']],
                    patch_fingerprints=[], completed_proposal_targets=[], cancellation_requested=False,
                    owned_new_rows=[], completion_records={},
                    host_operator_fingerprints=[],
                    work_plan=repair_work_plan(parent, payload['allowed_targets']),
                    assessment=repair_assessment(parent, payload['allowed_targets'], strategy=payload['strategy'])))
            receipt['initial']['starting_draft_diagnostics'] = dict(Counter(i.get('kind') for i in parent['issues']))
        release = _lease(runtime, _root(runtime, receipt['request']['clarification_id']))
        try:
            if not resume:
                runtime._contract_store.save_clarification(identity, 'extraction', receipt)
            else:
                state, _, _ = _journal(runtime, receipt)
                _append(runtime, receipt, state, 'explicit_resume')
            control = runtime._task_executor.submit('workflow:repair-' + identity,
                lambda cancelled: _work(runtime, receipt, cancelled, release), public_metadata={'clarification_id': identity},
                on_complete=lambda future: release() if future.cancelled() else None)
        except BaseException:
            release(); raise
    if not asynchronous:
        try:
            control.future.result()
        except CancelledError:
            pass
    return get_repair(runtime, identity)


def cancel_repair(runtime, identity):
    with runtime._lock:
        receipt = runtime._contract_store.load_clarification(_id(identity), 'extraction')
        state, _, _ = _journal(runtime, receipt)
        if state['status'] not in _TERMINAL:
            state.update(cancellation_requested=True, status='cancelled', stop_reason='cancelled')
            _append(runtime, receipt, state, 'cancelled')
        runtime._task_executor.cancel('workflow:repair-' + identity)
    return get_repair(runtime, identity)


def _work(runtime, receipt, cancelled, release):
    from sylph_tr.runtime.api.runtime_clarification import (
        _prepare_requirement_clarification_now, _prepare_host_repair_candidate, get_requirement_clarification,
    )
    request = receipt['request']; identity = receipt['clarification_id']
    strategy = request.get('strategy', CASE_GUIDED)
    with runtime._lock:
        state, _, _ = _journal(runtime, receipt)
    budget = ExecutionBudget('repair-' + identity, request['max_wall_seconds'],
        receipt['initial']['budget']['max_host_model_calls'], 0)
    counters = state['budget']
    budget.restore(model_calls=counters['host_model_calls'], tamarin_calls=0,
        elapsed_seconds=max(counters['elapsed_seconds'], max(0, time.time() - receipt['started_epoch'])),
        observed_tokens=counters['observed_provider_tokens'], usage_missing_calls=counters['usage_missing_host_calls'])

    def checkpoint():
        with runtime._lock:
            current, _, _ = _journal(runtime, receipt)
            if cancelled.is_set() or current['cancellation_requested']:
                raise TaskCancelledError('interpretation repair cancelled')
            if not _current_policy(runtime, receipt):
                raise ValueError('repair.binding: source, provider or policy changed before dispatch')
            state['budget'] = budget.report()
            _append(runtime, receipt, state, 'budget_checkpoint')  # durable BEFORE dispatch, including retries
    budget.checkpoint = checkpoint

    def stop(reason):
        state.update(status='stopped', stop_reason=reason, budget=budget.report())

    try:
        with execution_budget_scope(budget):
            while state['status'] not in _TERMINAL:
                checkpoint()
                if not _current_policy(runtime, receipt):
                    stop('binding_or_policy_changed'); break
                parent = get_requirement_clarification(runtime, state['current_clarification_id'])
                if parent['draft_sha256'] != state['current_draft_sha256'] or parent.get('resolution_sha256'):
                    stop('stale_candidate'); break
                authorized = list(request['allowed_targets'])
                owned_fields = [r['target'] for r in correction_fields(parent)
                    if any(r['target'].startswith(root + '/') and root.split('/')[0] in request['allowed_targets']
                           for root in state.get('owned_new_rows', []))]
                authorized += [t for t in owned_fields if t not in authorized]
                assessment = repair_assessment(parent, authorized, strategy=strategy); state['assessment'] = assessment
                state['work_plan'] = repair_work_plan(parent, authorized)
                # Completion is bound to actual dependencies, not a permanently
                # remembered "field touched" bit from an earlier candidate.
                for item in state['work_plan']['items']:
                    record = state.get('completion_records', {}).get(item['work_id'])
                    if (record and record.get('completion_dependency_sha256')
                            != completion_dependency(parent, item)):
                        record['status'] = 'dependency_recheck_required'
                state['completed_proposal_targets'] = sorted(r['selected_target']
                    for r in state.get('completion_records', {}).values()
                    if r['status'] == 'work_item_satisfied_pending_review')
                targets = assessment['eligible_targets']
                if strategy == CASE_GUIDED:
                    targets = [t for t in targets if t not in state.get('completed_proposal_targets', [])]
                    # A collection grant permits completing only rows created by
                    # this task. Existing rows never acquire this authority.
                    for group in request['allowed_targets']:
                        pending_owned = [t for t in targets if any(t.startswith(root + '/') for root in state.get('owned_new_rows', []) if root.split('/')[0] == group)]
                        if pending_owned and group in targets:
                            targets.remove(group)
                    targets = targets[:16]
                    scope_blocked = set(state['work_plan']['blocked_targets'])
                    targets = [t for t in targets if t not in scope_blocked]
                    # Never cut a required atomic work item at the wire cap.
                    while True:
                        target_set = set(targets)
                        targets = [t for t in targets if next((set(i['targets']) <= target_set
                            for i in state['work_plan']['items'] if i['selected_target'] == t), True)]
                        if target_set == set(targets):
                            break
                if not targets:
                    blocking = [i for i in assessment['items'] if i.get('blocking', True)]
                    from sylph_tr.requirements.review_auto_repair import overlap
                    scoped_blocking = [i for i in blocking if any(overlap(i.get('target', ''), t) for t in request['allowed_targets'])]
                    active_scope_gap = any(i['missing_authorization'] and
                        i['selected_target'] in assessment['eligible_targets'] and
                        i['selected_target'] not in state['completed_proposal_targets']
                        for i in state['work_plan']['items'])
                    stop('scope_incomplete' if active_scope_gap else
                        'unsupported_remaining' if blocking and all(i['action'] == 'unsupported' for i in blocking)
                        else 'scope_completed_remaining_issues' if blocking and not scoped_blocking
                        else 'human_review_required' if blocking else 'ready_for_user_review'); break
                if len(state['rounds']) >= request['max_rounds']:
                    stop('round_budget_exhausted'); break
                operator = deterministic_patch(parent, targets) if strategy == CASE_GUIDED else None
                operator_fingerprint = canonical_sha256(operator) if operator else None
                if operator_fingerprint in state.get('host_operator_fingerprints', []):
                    operator = None  # Failed deterministic proposals are never retried unchanged.
                if operator is None and budget.model_calls >= budget.max_model_calls:
                    stop('call_budget_exhausted'); break
                round_index = len(state['rounds']) + 1
                binding = policy_binding(parent, targets, strategy)
                state['rounds'].append(dict(round_index=round_index, binding=binding, targets=targets,
                    phase='host_operator' if operator else 'bounded_model_adaptation',
                    work_items=[deepcopy(i) for i in state['work_plan']['items'] if i['selected_target'] in targets],
                    parent_draft_sha256=parent['draft_sha256'], audit_offset=len(parent.get('correction_audit', [])),
                    parent_issue_keys=[issue_key(i) for i in parent.get('issues', [])],
                    parent_clarification_id=parent['clarification_id'], outcome='reserved'))
                case_guidance = None
                if strategy == CASE_GUIDED:
                    retrieval = retrieve_case(parent, targets, receipt['case_base'])
                    case_guidance = dict(retrieval=retrieval, previous_failure=feedback_context(state['rounds'][:-1]),
                        work_plan=dict(policy_version=state['work_plan']['policy_version'],
                            items=state['rounds'][-1]['work_items']),
                        operator_contracts=deepcopy(OPERATOR_CATALOGUE))
                    state['rounds'][-1]['retrieval'] = retrieval
                    state['rounds'][-1]['preconditioning'] = 'typed error profile and current dependency context'
                checkpoint()
                correction = dict(intent='extract_protocol_requirements',
                    **parent['input'], provider=request['provider'], model=receipt['provider_binding']['resolved_model'],
                    reasoning_effort=request.get('reasoning_effort', 'low'), confirm_model_calls=True,
                    correction_of=parent['clarification_id'], correction_draft_sha256=parent['draft_sha256'], correction_targets=targets)
                supplement = confirmed_repair_supplement(parent, targets)
                if supplement:
                    correction['supplement'] = supplement
                if operator is not None:
                    state['host_operator_fingerprints'].append(operator_fingerprint)
                    state['rounds'][-1]['operator'] = deepcopy(operator)
                    try:
                        child = _prepare_host_repair_candidate(runtime, parent, operator, targets, binding)
                    except (ValueError, KeyError, TypeError) as exc:
                        state['rounds'][-1].update(outcome='patch_rejected',
                            reason_code=str(exc).split(':', 1)[0], reason=str(exc)[:1500],
                            attempted_candidate=dict(failed_patch=deepcopy(operator['output'])))
                        _append(runtime, receipt, state, 'host_operator_rejected')
                        continue
                else:
                    child = _prepare_requirement_clarification_now(runtime, correction,
                        identity=uuid.uuid4().hex[:24], cancel_event=cancelled,
                        repair_context=dict(workflow_id='repair-' + identity, model_call_budget=budget.max_model_calls,
                            round_index=round_index, binding=binding, repair_id=identity, case_guidance=case_guidance))
                attempt = state['rounds'][-1]
                attempt['attempted_candidate'] = deepcopy(child)
                changes = child.get('correction_audit', [])[len(parent.get('correction_audit', [])):]
                fingerprint = patch_fingerprint(changes)
                with runtime._lock:
                    current, _, _ = _journal(runtime, receipt)
                    if cancelled.is_set() or current['cancellation_requested']:
                        raise TaskCancelledError('cancelled before candidate publication')
                    if not _current_policy(runtime, receipt):
                        stop('binding_or_policy_changed'); break
                    latest_parent = get_requirement_clarification(runtime, parent['clarification_id'])
                    if latest_parent['draft_sha256'] != parent['draft_sha256'] or latest_parent.get('resolution_sha256'):
                        stop('stale_candidate'); break
                    if child.get('correction_failed') or child['status'] in ('provider_error', 'internal_error', 'cancelled'):
                        attempt['outcome'] = 'execution_failure' if child['status'] == 'provider_error' else 'patch_rejected'
                        reason = next((i.get('code') for i in child.get('issues', []) if str(i.get('code', '')).startswith('provider.')), None)
                        attempt['reason_code'] = reason
                        recoverable_format = reason in ('provider.output_format_error', 'provider.output_incomplete')
                        if strategy == CASE_GUIDED and (child.get('correction_failed') or recoverable_format) and (child['status'] != 'provider_error' or recoverable_format):
                            raw_patch = child.get('failed_patch')
                            failed_fingerprint = patch_fingerprint(raw_patch['patches']) if isinstance(raw_patch, dict) and isinstance(raw_patch.get('patches'), list) else canonical_sha256(child.get('untrusted_raw_output', raw_patch))
                            if failed_fingerprint in state['patch_fingerprints']:
                                stop('repeated_candidate_or_patch'); break
                            state['patch_fingerprints'].append(failed_fingerprint)
                            _append(runtime, receipt, state, 'rejected_attempt_feedback')
                            continue
                        stop(reason if reason == 'provider.insufficient_balance' else
                             'call_budget_exhausted' if budget.model_calls >= budget.max_model_calls else reason or attempt['outcome']); break
                    if fingerprint in state['patch_fingerprints'] or candidate_key(child) in state['candidate_fingerprints']:
                        attempt['outcome'] = 'repeated_candidate_or_patch'; stop(attempt['outcome']); break
                    try:
                        attempt['checks'] = validate_transition(parent, child, targets, strategy=strategy)
                    except (ValueError, KeyError, TypeError) as exc:
                        attempt['outcome'] = 'preservation_or_progress_rejected'
                        attempt['reason_code'] = str(exc).split(':', 1)[0]
                        attempt['reason'] = str(exc)[:1500]
                        attempt['violations'] = deepcopy(getattr(exc, 'diagnostics', []))
                        attempt['checks'] = deepcopy(getattr(exc, 'checks', None))
                        if attempt['reason_code'] == 'repair.representation_only':
                            stop(attempt['reason_code']); break
                        if strategy == CASE_GUIDED:
                            state['patch_fingerprints'].append(fingerprint)
                            _append(runtime, receipt, state, 'rejected_attempt_feedback')
                            continue
                        stop(attempt['reason_code']); break
                    representation = attempt['checks']['representation_comparison']['after']['fingerprint']
                    if (representation is not None and representation in state['representation_fingerprints']
                            and attempt['checks']['progress_kind'] != 'metadata_progress'):
                        attempt['outcome'] = 'repeated_candidate_or_patch'
                        stop(attempt['outcome']); break
                    attempt['completion_records'] = complete_work_items(parent, child,
                        attempt['work_items'], attempt['checks'], changes)
                    if attempt['checks']['content_checks']['incomplete_obligations']:
                        # Retain the attempted candidate in the authenticated
                        # journal, but never publish it as the current draft.
                        attempt.update(outcome='incomplete_transaction', reason_code='repair.incomplete_transaction')
                        state['patch_fingerprints'].append(fingerprint)
                        _append(runtime, receipt, state, 'incomplete_attempt_feedback')
                        continue
                    # Only fully checked children become publicly confirmable drafts.
                    runtime._contract_store.save_clarification(child['clarification_id'], 'draft', child)
                    attempt.update(outcome='proposed', child_clarification_id=child['clarification_id'])
                    state.update(current_clarification_id=child['clarification_id'], current_draft_sha256=child['draft_sha256'])
                    state['patch_fingerprints'].append(fingerprint)
                    state['candidate_fingerprints'].append(candidate_key(child))
                    if representation is not None:
                        state['representation_fingerprints'].append(representation)
                    state['completion_records'].update(attempt['completion_records'])
                    if strategy == CASE_GUIDED:
                        state['completed_proposal_targets'] = sorted(r['selected_target']
                            for r in state['completion_records'].values()
                            if r['status'] == 'work_item_satisfied_pending_review')
                        for row in changes:
                            if row.get('operation') == 'append_rows' and row['target'] in request['allowed_targets']:
                                from sylph_tr.requirements.review_dependencies import IDS
                                state['owned_new_rows'] = sorted(set(state.get('owned_new_rows', [])) |
                                    {f"{row['target']}/{r[IDS[row['target']]]}" for r in row['value']})
                        attempt['retention'] = retain_case(runtime._contract_store, parent, child, targets, attempt['checks'])
                    _append(runtime, receipt, state, 'candidate_proposed')
    except TaskCancelledError:
        state.update(status='cancelled', stop_reason='cancelled')
    except ExecutionBudgetExceeded:
        stop('execution_budget_exhausted')
    except (ValueError, KeyError) as exc:
        code = str(exc).split(':', 1)[0]
        state['host_failure'] = dict(exception=type(exc).__name__, code=code if code.startswith(('repair.', 'review.')) else 'host.invalid_record',
            recovery='return_to_current_parent_and_review_bound_scope')
        stop(code if code.startswith(('repair.', 'review.')) else 'binding_or_request_invalid')
    except Exception as exc:
        state['host_failure'] = dict(exception=type(exc).__name__, code='host.internal_error')
        stop('internal_error')
    finally:
        try:
            with runtime._lock:
                latest, _, _ = _journal(runtime, receipt)
                if latest['cancellation_requested']:
                    state.update(status='cancelled', cancellation_requested=True, stop_reason='cancelled')
                state['budget'] = budget.report()
                _append(runtime, receipt, state, 'execution_stopped')
        finally:
            release()
