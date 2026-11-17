"""Append-only repair operations, shared lineage budget and resumable commits.

The existing host-authenticated store remains the trust boundary. Operation
records are not source approvals; prepared candidates cannot be handed off.
"""
from collections import Counter
from copy import deepcopy
import json
import time

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.runtime.api.layer1_repair_response import parse_durable_repair_response


def save_once(store, identity, stage, record):
    previous = store.load_clarification(identity, stage)
    if previous is None:
        try:
            store.save_clarification(identity, stage, record)
            return
        except FileExistsError:
            previous = store.load_clarification(identity, stage)
    if previous != record:
        raise ValueError('layer1.operation.binding: existing immutable stage differs')


def claim_model_request(store, identity, stage, record, *, binding_error, uncertain_error):
    """Only the process that publishes a request may invoke its provider."""
    try:
        store.save_clarification(identity, stage, record)
    except FileExistsError as exc:
        if store.load_clarification(identity, stage) != record:
            raise ValueError(binding_error) from exc
        raise ValueError(uncertain_error) from exc


def _consistent_parent(*references, error_prefix):
    parents = [value for value in references if value is not None]
    if any(not isinstance(value, str) or not value for value in parents):
        raise ValueError(error_prefix + ': invalid ancestry')
    if len(set(parents)) > 1:
        raise ValueError(error_prefix + ': conflicting ancestry')
    return parents[0] if parents else None


def _lineage(runtime, identity):
    seen = set(); inherited = 0; local_total = 0; initial_total = 0
    while True:
        if identity in seen:
            raise ValueError('layer1.budget.binding: cyclic ancestry')
        seen.add(identity)
        store = runtime._contract_store
        draft = store.load_clarification(identity, 'draft') or {}
        extraction = draft.get('extraction', {})
        first = store.load_extraction_attempt(identity, 0) or {}
        initial_total += sum(store.load_extraction_attempt(identity, i) is not None for i in (1, 2))
        local_total += sum(store.load_clarification(identity, f'source-repair-{i}') is not None for i in (1, 2))
        inherited = max(inherited, extraction.get('automatic_repair_count', 0))
        registry_parent = store.load_clarification(identity, 'registry-lineage') or {}
        source_parent = store.load_clarification(identity, 'source-lineage') or {}
        source_version = store.load_clarification(identity, 'source-version') or {}
        parent = _consistent_parent(extraction.get('parent_clarification_id'),
            first.get('parent_clarification_id'), registry_parent.get('parent_clarification_id'),
            source_parent.get('parent_clarification_id'),
            source_version.get('parent_clarification_id'), error_prefix='layer1.budget.binding')
        if not parent:
            return identity, max(inherited, initial_total + local_total)
        identity = parent


def budget_count(runtime, identity):
    root, legacy = _lineage(runtime, identity)
    used = sum(runtime._contract_store.load_clarification(root, f'repair-budget-{i}') is not None for i in (1, 2))
    return max(legacy, used)


def _candidate_lineage(runtime, identity):
    """Walk the saved parent chain; branch siblings are accounted separately."""
    store = runtime._contract_store
    seen = set(); lineage = []
    while identity:
        if identity in seen or len(lineage) >= 256:
            raise ValueError('layer1.calls.binding: cyclic or oversized candidate lineage')
        seen.add(identity); lineage.append(identity)
        draft = store.load_clarification(identity, 'draft') or {}
        extraction = draft.get('extraction', {})
        first = store.load_extraction_attempt(identity, 0) or {}
        registry = store.load_clarification(identity, 'registry-lineage') or {}
        source = store.load_clarification(identity, 'source-lineage') or {}
        version = store.load_clarification(identity, 'source-version') or {}
        identity = _consistent_parent(extraction.get('parent_clarification_id'),
            first.get('parent_clarification_id'), registry.get('parent_clarification_id'),
            source.get('parent_clarification_id'), version.get('parent_clarification_id'),
            error_prefix='layer1.calls.binding')
    return list(reversed(lineage))


def provider_call_accounting(runtime, identity):
    """Count durable provider evidence for one candidate's ancestor path.

    Records from mocked calls or crashes before evidence persistence are not
    inferred as zero actual calls. The result is an observed lower bound.
    """
    from sylph_tr.runtime.providers.call_evidence import (
        MODEL_CALL_EVIDENCE_SCHEMA, verify_model_call_record,
    )

    lineage = _candidate_lineage(runtime, identity)
    workflows = set(); expected_workflows = set(); expected_request_stages = []
    for candidate_id in lineage:
        outline_workflow = 'outline-' + candidate_id
        workflows.add(outline_workflow)
        for request_stage, call_stage in (
                ('registry-proposal-request', 'object_registry'),
                ('extraction-request', 'extraction'),
                ('source-screen-request', 'source_screen')):
            if runtime._contract_store.load_clarification(candidate_id, request_stage) is not None:
                expected_request_stages.append({'candidate_id': candidate_id,
                    'workflow_id': outline_workflow, 'request_stage': request_stage,
                    'call_stage': call_stage})
        if (runtime._contract_store.load_extraction_attempt(candidate_id, 0) is not None
                or runtime._contract_store.load_clarification(candidate_id, 'extraction-raw') is not None
                or runtime._contract_store.load_clarification(candidate_id, 'object-registry') is not None
                or runtime._contract_store.load_clarification(
                    candidate_id, 'registry-proposal-request') is not None
                or runtime._contract_store.load_clarification(
                    candidate_id, 'extraction-request') is not None):
            expected_workflows.add(outline_workflow)
        folder = runtime._contract_store.root / 'clarifications' / candidate_id
        for path in folder.glob('semantic-experiment-*-prepared.json'):
            prepared = runtime._contract_store.load_clarification(candidate_id, path.stem)
            if (not isinstance(prepared, dict) or prepared.get('prepared_sha256') != canonical_sha256({
                    k:v for k,v in prepared.items() if k != 'prepared_sha256'})):
                raise ValueError('layer1.calls.binding: malformed isolated experiment task')
            op = prepared['operation_id']; workflow_id = 'layer1-experiment-' + op
            workflows.add(workflow_id)
            request_stage = _stage(op, 'generation-request')
            if runtime._contract_store.load_clarification(candidate_id, request_stage) is not None:
                expected_workflows.add(workflow_id)
                expected_request_stages.append({'candidate_id': candidate_id,
                    'workflow_id': workflow_id, 'request_stage': request_stage, 'call_stage': 'content_repair'})
        for path in folder.glob('repair-op-*-intent.json'):
            intent = runtime._contract_store.load_clarification(candidate_id, path.stem)
            operation_id = intent.get('operation_id') if isinstance(intent, dict) else None
            if not isinstance(operation_id, str) or not operation_id:
                raise ValueError('layer1.calls.binding: malformed operation identity')
            action = intent.get('action')
            if action in {'submit_source_revision', 'submit_registry_revision'}:
                child_id = intent.get('child_clarification_id')
                operation_workflow = 'outline-' + child_id if isinstance(child_id, str) else (
                    'layer1-revision-' + operation_id)
            elif action == 'retry_screen':
                operation_workflow = 'layer1-screen-recovery-' + operation_id
            elif action == 'repair_registry':
                operation_workflow = outline_workflow
            elif action == 'submit_revision' and intent.get('source_version_sha256'):
                operation_workflow = 'layer1-manual-' + operation_id
            else:
                operation_workflow = 'layer1-revision-' + operation_id
            workflows.add(operation_workflow)
            generation_stage = {
                'repair_registry': 'object_registry',
                'repair_source': 'content_repair',
                'automatic_multidocument_repair': 'content_repair',
            }.get(action)
            for phase in ('generation-request', 'screen-1-request', 'screen-2-request'):
                request_stage = _stage(operation_id, phase)
                direct_screen = action in {'retry_screen', 'repair_source',
                    'automatic_multidocument_repair', 'submit_revision'}
                if (runtime._contract_store.load_clarification(candidate_id,
                        request_stage) is not None
                        and (generation_stage is not None if phase == 'generation-request'
                             else direct_screen)):
                    expected_request_stages.append({'candidate_id': candidate_id,
                        'workflow_id': operation_workflow,
                        'request_stage': request_stage,
                        'call_stage': (generation_stage if phase == 'generation-request'
                                       else 'source_screen')})
            if any(runtime._contract_store.load_clarification(candidate_id, _stage(operation_id, phase)) is not None
                   for phase in ('generation-request', 'screen-1-request', 'screen-2-request')):
                expected_workflows.add(operation_workflow)
    root = runtime.artifacts_root.resolve()
    deepseek_root = root / 'model-calls'
    codex_root = root / 'generation-model-calls'
    rows = []; identities = set()
    for workflow_id in sorted(workflows):
        for path in (deepseek_root / workflow_id).glob('*/evidence.json'):
            if path.is_symlink() or deepseek_root.resolve() not in path.resolve().parents:
                raise ValueError('layer1.calls.evidence: unsafe provider record path')
            try:
                record = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, ValueError) as exc:
                raise ValueError('layer1.calls.evidence: unreadable provider record') from exc
            if (not isinstance(record, dict) or record.get('schema_version') != MODEL_CALL_EVIDENCE_SCHEMA
                    or record.get('workflow_id') != workflow_id
                    or record.get('model_call_id') != path.parent.name
                    or not verify_model_call_record(record)):
                raise ValueError('layer1.calls.evidence: altered DeepSeek record')
            rows.append(('deepseek', record))
        for path in (codex_root / workflow_id).glob('call-*/call-record.json'):
            if path.is_symlink() or codex_root.resolve() not in path.resolve().parents:
                raise ValueError('layer1.calls.evidence: unsafe provider record path')
            try:
                record = json.loads(path.read_text(encoding='utf-8'))
            except (OSError, ValueError) as exc:
                raise ValueError('layer1.calls.evidence: unreadable provider record') from exc
            if (not isinstance(record, dict) or record.get('schema_version') != 'sylph-tr.codex-cli-call/1.0'
                    or record.get('workflow_id') != workflow_id
                    or record.get('record_sha256') != canonical_sha256({
                        key: value for key, value in record.items() if key != 'record_sha256'})):
                raise ValueError('layer1.calls.evidence: altered Codex record')
            rows.append(('codex_app_cli', record))
    stages = {'extraction': 0, 'object_registry': 0, 'source_screen': 0,
              'content_repair': 0, 'other': 0}
    counted = []; transport_retries = format_retries = sampling_retries = 0
    elapsed = 0.0
    for provider, row in rows:
        call_id = row.get('model_call_id', row.get('call_id'))
        key = (row.get('workflow_id'), call_id)
        if not isinstance(call_id, str) or key in identities:
            raise ValueError('layer1.calls.evidence: duplicate provider attempt')
        identities.add(key)
        if row.get('provider_called') is False:
            continue
        node = row.get('langgraph_node', row.get('node'))
        stage = ('object_registry' if node in {'requirement_objects', 'requirement_object_repair'}
                 else 'source_screen' if node == 'requirement_source_agreement'
                 else 'content_repair' if node in {'requirement_source_repair', 'requirement_semantic_experiment'}
                 else 'extraction' if node == 'requirement_outline' else 'other')
        stages[stage] += 1
        transport_retries += int(provider == 'deepseek' and row.get('provider_attempt', 1) > 1)
        format_retries += int(provider == 'codex_app_cli' and bool(row.get('format_retry_of')))
        sampling_retries += max(0, int(row.get('observed_sampling_retries') or 0))
        duration = row.get('duration_seconds')
        if isinstance(duration, (int, float)) and not isinstance(duration, bool) and duration >= 0:
            elapsed += duration
        counted.append({'workflow_id': row['workflow_id'], 'call_id': call_id,
                        'provider': provider, 'stage': stage,
                        'record_sha256': canonical_sha256(row)})
    observed_workflows = {row['workflow_id'] for _, row in rows if row.get('provider_called') is not False}
    observed_request_stages = {(row['workflow_id'], row['stage']) for row in counted}
    unverified_request_stages = sorted((row for row in expected_request_stages
        if (row['workflow_id'], row['call_stage']) not in observed_request_stages),
        key=lambda row: (row['candidate_id'], row['request_stage'], row['workflow_id']))
    request_counts = Counter((row['workflow_id'], row['call_stage'])
        for row in expected_request_stages)
    attempt_counts = Counter((row['workflow_id'], row['stage']) for row in counted)
    stage_request_deficits = [{'workflow_id': workflow_id, 'call_stage': stage,
        'saved_request_count': requests,
        'observed_attempt_count': attempt_counts[(workflow_id, stage)],
        'minimum_unverified_requests': requests - attempt_counts[(workflow_id, stage)]}
        for (workflow_id, stage), requests in sorted(request_counts.items())
        if requests > attempt_counts[(workflow_id, stage)]]
    body = {'schema_version': 'sylph-tr.layer1-provider-call-accounting/1.1',
        'candidate_lineage': lineage, 'workflow_ids': sorted(workflows),
        'evidence_scope': 'persisted_provider_attempts_lower_bound_not_mock_or_unpersisted_calls',
        'unverified_workflow_ids': sorted(expected_workflows - observed_workflows),
        'unverified_request_stages': unverified_request_stages,
        'stage_request_deficits': stage_request_deficits,
        'observed_provider_attempts': len(counted), 'by_stage': stages,
        'transport_retry_attempts': transport_retries,
        'format_retry_attempts': format_retries,
        'sampling_retry_lower_bound': sampling_retries,
        'elapsed_seconds': round(elapsed, 6), 'records': counted}
    return {**body, 'accounting_sha256': canonical_sha256(body)}


def reserve_repair(runtime, identity, operation_id):
    root, legacy = _lineage(runtime, identity)
    store = runtime._contract_store
    for i in range(1, min(legacy, 2) + 1):
        if store.load_clarification(root, f'repair-budget-{i}') is None:
            try:
                store.save_clarification(root, f'repair-budget-{i}', {
                    'schema_version': 'sylph-tr.layer1-repair-budget/1.0',
                    'root_clarification_id': root, 'slot': i, 'operation_id': 'legacy-recorded-use'})
            except FileExistsError:
                pass
    for i in (1, 2):
        previous = store.load_clarification(root, f'repair-budget-{i}')
        if previous and previous['operation_id'] == operation_id:
            return i
        if previous is None:
            try:
                store.save_clarification(root, f'repair-budget-{i}', {
                    'schema_version': 'sylph-tr.layer1-repair-budget/1.0',
                    'root_clarification_id': root, 'candidate_id': identity,
                    'slot': i, 'operation_id': operation_id})
                return i
            except FileExistsError:
                continue
    raise ValueError('source_review.limit: the original extraction has used both automatic repair attempts')


def reserved_repair_slot(runtime, identity, operation_id):
    """Find a bound budget reservation even when its model request was not saved."""
    root, _ = _lineage(runtime, identity)
    store = runtime._contract_store
    for slot in (1, 2):
        row = store.load_clarification(root, f'repair-budget-{slot}')
        if not isinstance(row, dict) or row.get('operation_id') != operation_id:
            continue
        if (row.get('schema_version') != 'sylph-tr.layer1-repair-budget/1.0'
                or row.get('root_clarification_id') != root
                or row.get('candidate_id') != identity
                or row.get('slot') != slot):
            raise ValueError('layer1.budget.binding: saved reservation changed')
        return slot
    return None


def _stage(operation_id, phase):
    return f'repair-op-{operation_id}-{phase}'


def _checked_generation_call_diagnostic(request, result):
    """Keep a saved provider failure distinct from an unknown call result."""
    if result is None:
        return None
    request_hash = canonical_sha256(request) if request is not None else None
    if ('request_sha256' in result and result['request_sha256'] != request_hash):
        raise ValueError('layer1.operation.binding: saved generation request changed')
    raw = result.get('raw_response')
    raw_hash = canonical_sha256(raw) if raw is not None else None
    if ('raw_response_sha256' in result
            and result['raw_response_sha256'] != raw_hash):
        raise ValueError('layer1.operation.binding: saved generation response changed')
    diagnostic = None
    if raw is None and isinstance(result.get('error'), str):
        diagnostic = {
            'schema_version': 'sylph-tr.layer1-generation-call-diagnostic/1.0',
            'code': 'provider.failed', 'phase': 'repair_patch_generation',
            'request_sha256': request_hash, 'raw_response_sha256': None,
            'error': result['error'], 'retryable_model_call': False,
            'semantic_fidelity_passed': False}
    if ('generation_call_diagnostic' in result
            and result['generation_call_diagnostic'] != diagnostic):
        raise ValueError('layer1.operation.binding: saved generation diagnostic changed')
    return diagnostic


def _patch_call(runtime, identity, op, **kwargs):
    store = runtime._contract_store
    request = {'operation_id': op, 'arguments_sha256': canonical_sha256(kwargs)}
    recorded = store.load_clarification(identity, _stage(op, 'generation-request'))
    if recorded is not None and recorded != request:
        raise ValueError('layer1.operation.binding: generation request changed')
    response = store.load_clarification(identity, _stage(op, 'generation-result'))
    if response is not None:
        _checked_generation_call_diagnostic(recorded, response)
        if response.get('error'):
            raise ValueError(response['error'])
        return response['raw_response']
    if recorded is not None:
        raise ValueError('layer1.repair.uncertain: model call has no durable result; duplicate call suppressed')
    claim_model_request(store, identity, _stage(op, 'generation-request'), request,
        binding_error='layer1.operation.binding: concurrent generation request changed',
        uncertain_error='layer1.repair.uncertain: another call owns generation reservation')
    started = time.monotonic()
    try:
        output = runtime._call_generation_chat(**kwargs)
    except Exception as exc:
        result = {
            'operation_id': op, 'raw_response': None, 'error': str(exc),
            'request_sha256': canonical_sha256(request),
            'raw_response_sha256': None,
            'elapsed_seconds': time.monotonic() - started}
        result['generation_call_diagnostic'] = _checked_generation_call_diagnostic(
            request, result)
        save_once(store, identity, _stage(op, 'generation-result'), result)
        raise
    result = {
        'operation_id': op, 'raw_response': output, 'error': None,
        'request_sha256': canonical_sha256(request),
        'raw_response_sha256': canonical_sha256(output) if output is not None else None,
        'elapsed_seconds': time.monotonic() - started}
    result['generation_call_diagnostic'] = _checked_generation_call_diagnostic(
        request, result)
    save_once(store, identity, _stage(op, 'generation-result'), result)
    return output


def operation_summaries(runtime, identity):
    from sylph_tr.runtime.api import runtime_clarification as api

    store = runtime._contract_store
    folder = store.root / 'clarifications' / identity
    result = []
    for path in sorted(folder.glob('repair-op-*-intent.json')):
        intent = store.load_clarification(identity, path.stem)
        op = intent['operation_id']
        prepared = store.load_clarification(identity, _stage(op, 'prepared'))
        failed = store.load_clarification(identity, _stage(op, 'failed'))
        ready = store.load_clarification(identity, _stage(op, 'ready'))
        committed = store.load_clarification(identity, _stage(op, 'committed'))
        generation_request = store.load_clarification(identity, _stage(op, 'generation-request'))
        generation_result = store.load_clarification(identity, _stage(op, 'generation-result'))
        generation_diagnostic = _checked_generation_call_diagnostic(
            generation_request, generation_result)
        screens = [store.load_clarification(identity, _stage(op, f'screen-{i}-result')) for i in (1, 2)]
        if any(screen is not None and not isinstance(screen, dict) for screen in screens):
            raise ValueError('layer1.operation.binding: saved screening result malformed')
        for round_index, screen in enumerate(screens, start=1):
            if screen is None:
                continue
            request = store.load_clarification(identity, _stage(op, f'screen-{round_index}-request'))
            if screen.get('operation_id') != op:
                raise ValueError('layer1.operation.binding: saved screening result changed')
            if request is None:
                continue  # Older readable operations may not have a request checkpoint.
            # Auto-repair screen results bind request_sha256 to the full source
            # agreement query. Other operation results bind it to this smaller
            # call reservation. Keep both contracts explicit when reading history.
            auto_screen = screen.get('schema_version') == 'sylph-tr.layer1-auto-screen-result/1.0'
            embedded_query = screen.get('request') if auto_screen else None
            expected_request_hash = (canonical_sha256(embedded_query)
                if isinstance(embedded_query, dict) else None) if auto_screen else canonical_sha256(request)
            if (not isinstance(request, dict)
                    or auto_screen and not isinstance(embedded_query, dict)
                    or (screen.get('request_sha256') is not None
                        and screen['request_sha256'] != expected_request_hash)
                    or any(key in request and key in screen and request[key] != screen[key]
                               for key in ('candidate_sha256', 'source_sha256',
                                           'source_version_sha256', 'review_sha256'))
                    or auto_screen and any(key in request and request[key] != embedded_query.get(key)
                                           for key in ('candidate_sha256', 'source_sha256',
                                                       'source_version_sha256'))
                    or auto_screen and 'context_sha256' in request and (
                        not isinstance(intent.get('context'), dict)
                        or request['context_sha256'] != intent['context'].get('context_sha256'))):
                raise ValueError('layer1.operation.binding: saved screening result changed')
        unknown_screen_rounds = [i for i, screen in enumerate(screens, start=1)
            if screen is None and store.load_clarification(
                identity, _stage(op, f'screen-{i}-request')) is not None]
        latest_screen = next((r for r in reversed(screens) if r is not None), None)
        screen_only_failure = (failed is not None and screens[0] is not None
                               and failed.get('error') == screens[0].get('error'))
        screened = (prepared is not None and latest_screen is not None
                    and latest_screen.get('error') is None
                    and (failed is None or screen_only_failure))
        error = (None if committed or ready else
                 latest_screen.get('error') if screen_only_failure and latest_screen is not None else
                 (failed or {}).get('error') or (latest_screen or {}).get('error'))
        registry_child_id = None
        if intent.get('action') == 'submit_registry_revision':
            registry_sha = intent.get('registry_sha256')
            if registry_sha is not None:
                if (not isinstance(registry_sha, str) or len(registry_sha) != 64
                        or any(char not in '0123456789abcdef' for char in registry_sha)):
                    raise ValueError('layer1.operation.binding: invalid registry identity')
                registry_child_id = canonical_sha256([identity, op, registry_sha])[:24]
        child_references = [value for value in (
            intent.get('child_clarification_id'),
            registry_child_id,
            ready.get('child_id') if isinstance(ready, dict) else None,
            committed.get('child_clarification_id') if isinstance(committed, dict) else None,
            committed.get('candidate_id') if isinstance(committed, dict) else None,
        ) if value is not None]
        if (any(not isinstance(value, str) or not value for value in child_references)
                or len(set(child_references)) > 1):
            raise ValueError('layer1.operation.binding: child identity changed')
        child_id = child_references[0] if child_references else None
        screen_diagnostics = []
        screen_call_diagnostics = []
        for round_index, screen in enumerate(screens, start=1):
            diagnostic = api._checked_source_screen_response_diagnostic(
                runtime, screen, 'layer1.operation.binding')
            if diagnostic is not None:
                screen_diagnostics.append({'round_index': round_index,
                    'diagnostic': deepcopy(diagnostic)})
            call_diagnostic = api._source_screen_call_diagnostic(screen)
            if call_diagnostic is not None:
                screen_call_diagnostics.append({'round_index': round_index,
                    'diagnostic': deepcopy(call_diagnostic)})
        result.append({'operation_id': op, 'action': intent['action'],
            'payload_sha256': intent['payload_sha256'],
            'status': 'committed' if committed else 'prepared_commit' if ready else
                      'awaiting_commit' if screened else 'failed' if failed else
                      'awaiting_screen' if prepared else 'pending',
            'candidate_sha256': (prepared or intent).get('candidate_sha256'),
            'error': error,
            'diagnostic': deepcopy((failed or {}).get('diagnostic') or generation_diagnostic),
            'screen_response_diagnostics': screen_diagnostics,
            'screen_call_diagnostics': screen_call_diagnostics,
            'screen_result_uncertain': bool(unknown_screen_rounds),
            'screen_result_unknown_rounds': unknown_screen_rounds,
            'child_clarification_id': child_id})
    return result


def _commit(runtime, identity, op, ready):
    store = runtime._contract_store
    child_id = ready['child_id']; attempt = ready['attempt']
    old = store.load_extraction_attempt(child_id, 0)
    if old is None:
        try:
            store.save_extraction_attempt(child_id, 0, attempt)
        except FileExistsError:
            old = store.load_extraction_attempt(child_id, 0)
    if old is not None and old != attempt:
        raise ValueError('layer1.operation.binding: child attempt changed')
    save_once(store, child_id, 'draft', ready['draft'])
    save_once(store, identity, ready['link_stage'], ready['link'])
    save_once(store, identity, _stage(op, 'committed'), {
        'operation_id': op, 'ready_sha256': canonical_sha256(ready), 'child_clarification_id': child_id})
    return deepcopy(ready['draft'])


def _prepared_draft_from_attempt(runtime, child_id, request, parent_id):
    """Recheck saved extraction against current schema before restoring its draft."""
    from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
    from sylph_tr.runtime.api import runtime_clarification as api

    store = runtime._contract_store
    first = store.load_extraction_attempt(child_id, 0)
    latest_index = next((index for index in (2, 1, 0)
                         if store.load_extraction_attempt(child_id, index) is not None), None)
    latest = store.load_extraction_attempt(child_id, latest_index) if latest_index is not None else None
    if (not isinstance(first, dict) or not isinstance(latest, dict)
            or latest.get('draft_created') is not True
            or first.get('request') != request
            or first.get('source_sha256') != text_sha256(request['natural_language'])
            or first.get('original_response') is None
            or first.get('original_response_sha256') != canonical_sha256(first['original_response'])
            or latest.get('candidate_sha256') != canonical_sha256(latest.get('candidate'))):
        return None
    registry_lineage = store.load_clarification(child_id, 'registry-lineage')
    source_lineage = store.load_clarification(child_id, 'source-lineage')
    if (parent_id is None and (registry_lineage is not None or source_lineage is not None)) or (
            parent_id is not None and ((registry_lineage is None) == (source_lineage is None)
            or (registry_lineage or source_lineage).get('parent_clarification_id') != parent_id)):
        raise ValueError('layer1.prepared_draft.binding: child parent differs')
    agreement = latest.get('source_agreement') if request.get('source_agreement_gate') is True else None
    if request.get('source_agreement_gate') is True and agreement is None:
        return None
    inspected, _, transport, draft = api._accept_v23_candidate(request, latest['candidate'], agreement)
    if draft is None or not inspected['schema_passed']:
        raise ValueError('layer1.prepared_draft.binding: saved extraction no longer compiles')
    if inspected != latest.get('inspection'):
        raise ValueError('layer1.prepared_draft.binding: extraction diagnostics changed')
    registry = api._latest_accepted_registry(runtime, child_id, request['natural_language'])
    if request.get('object_registry_gate') is True and registry is None:
        raise ValueError('layer1.prepared_draft.binding: object registry is unavailable')
    provider = request['provider']
    model = request.get('model') or (runtime.codex_model if provider == 'codex_app_cli' else runtime.deepseek_model)
    draft = api._decorate_extraction_draft(runtime, child_id, request, draft,
        provider=provider, model=model, output=first['original_response'], transport=transport,
        repair_rounds=latest_index, registry=registry,
        registry_parent_id=parent_id if registry_lineage else None,
        source_parent_id=parent_id if source_lineage else None,
        extraction_revision='2.3', legacy=False)
    draft['clarification_id'] = child_id
    return {'schema_version': 'sylph-tr.layer1-prepared-draft/1.0',
        'request_sha256': canonical_sha256(request),
        'source_sha256': text_sha256(request['natural_language']),
        'extraction_schema_sha256': canonical_sha256(anchored_extraction_schema(
            request['natural_language'], revision='2.3')),
        'attempt_sha256': latest['attempt_sha256'],
        'candidate_sha256': latest['candidate_sha256'],
        'inspection_sha256': canonical_sha256(inspected),
        'draft_sha256': canonical_sha256(draft), 'draft': deepcopy(draft)}


def _recover_prepared_draft(runtime, child_id, request, parent_id):
    """Publish only a prepared draft identical to a fresh deterministic check."""
    store = runtime._contract_store
    fresh = _prepared_draft_from_attempt(runtime, child_id, request, parent_id)
    if fresh is None:
        return None
    previous = store.load_clarification(child_id, 'draft-prepared')
    if previous is not None and previous != fresh:
        raise ValueError('layer1.prepared_draft.binding: schema, diagnostics or draft changed')
    save_once(store, child_id, 'draft-prepared', fresh)
    save_once(store, child_id, 'draft', fresh['draft'])
    return deepcopy(fresh['draft'])


def retry_prepared_extraction(runtime, identity, payload):
    """Finish an original extraction from its saved, complete attempt only."""
    store = runtime._contract_store
    first = store.load_extraction_attempt(identity, 0)
    latest = next((row for index in (2, 1, 0)
                   if (row := store.load_extraction_attempt(identity, index)) is not None), None)
    if (not isinstance(payload, dict) or set(payload) != {'action', 'parent_candidate_sha256'}
            or payload['action'] != 'retry_finalize' or not isinstance(first, dict)
            or not isinstance(latest, dict) or latest.get('draft_created') is not True
            or payload['parent_candidate_sha256'] != latest.get('candidate_sha256')
            or store.load_clarification(identity, 'registry-lineage') is not None
            or store.load_clarification(identity, 'source-lineage') is not None):
        raise ValueError('layer1.finalize.binding: saved complete original extraction required')
    request = first.get('request')
    if not isinstance(request, dict) or first.get('source_sha256') != text_sha256(request.get('natural_language', '')):
        raise ValueError('layer1.finalize.binding: source or request changed')
    op = canonical_sha256([identity, 'retry_finalize', payload])[:24]
    save_once(store, identity, _stage(op, 'intent'), {
        'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
        'operation_id': op, 'action': 'retry_finalize',
        'payload_sha256': canonical_sha256(payload),
        'parent_candidate_sha256': latest['candidate_sha256'],
        'source_sha256': first['source_sha256'],
        'attempt_sha256': latest['attempt_sha256']})
    draft = _recover_prepared_draft(runtime, identity, request, None)
    if draft is None:
        raise ValueError('layer1.finalize.information_needed: saved extraction is not complete')
    save_once(store, identity, _stage(op, 'committed'), {
        'operation_id': op, 'draft_sha256': canonical_sha256(draft)})
    return deepcopy(draft)


def retry_failed_extraction_screen(runtime, identity, working, payload):
    """Recover a failed source screen from the saved content candidate only."""
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.requirements.layer1_extraction import (
        SECTION_CITATION_CONTRACT_V23, anchored_extraction_schema,
    )

    store = runtime._contract_store
    if (set(payload) != {'action', 'parent_candidate_sha256', 'confirm_model_calls'}
            or payload['action'] != 'retry_screen' or payload['confirm_model_calls'] is not True):
        raise ValueError('layer1.screen.binding: explicit candidate and call authorization required')
    if store.load_clarification(identity, 'draft') is not None:
        raise ValueError('layer1.screen.immutable: candidate already has a draft')
    first = store.load_extraction_attempt(identity, 0)
    last_index = working['extraction']['repair_rounds']
    latest = store.load_extraction_attempt(identity, last_index)
    if not first or not latest or latest.get('candidate') is None:
        raise ValueError('layer1.screen.binding: saved extraction candidate unavailable')
    candidate = latest['candidate']
    parent_hash = canonical_sha256(candidate)
    source = working['input']['natural_language']
    request = first.get('request') or working['input']
    if (payload['parent_candidate_sha256'] != parent_hash
            or first.get('source_sha256') != text_sha256(source)
            or not request.get('source_agreement_gate') is True
            or not (latest.get('source_agreement_error') or
                    str(latest.get('error', '')).startswith('layer1.agreement.failed'))):
        raise ValueError('layer1.screen.binding: stale candidate or no recorded screening failure')
    if candidate.get('schema_version') == 'sylph-tr.layer1-extraction/2.4':
        return _retry_multidocument_screen(runtime, identity, working, payload,
            first, latest, request)
    inspected, _, _, provisional = api._accept_v23_candidate(request, candidate)
    if provisional is None or not inspected['schema_passed']:
        raise ValueError('layer1.screen.transaction: content candidate is not structurally complete')
    payload_hash = canonical_sha256(payload)
    op = canonical_sha256([identity, 'retry_screen', payload_hash])[:24]
    intent = {'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
        'operation_id': op, 'action': 'retry_screen', 'payload_sha256': payload_hash,
        'source_sha256': text_sha256(source), 'parent_candidate_sha256': parent_hash,
        'candidate_sha256': parent_hash,
        'schema_sha256': canonical_sha256(anchored_extraction_schema(source, revision='2.3')),
        'failed_attempt_sha256': latest['attempt_sha256']}
    save_once(store, identity, _stage(op, 'intent'), intent)
    ready = store.load_clarification(identity, _stage(op, 'ready'))
    if ready:
        return _commit(runtime, identity, op, ready)
    failed = store.load_clarification(identity, _stage(op, 'failed'))
    if failed:
        raise ValueError('layer1.screen.failed: ' + failed['error'])
    screen_stage = _stage(op, 'screen-1-request')
    expected_screen_request = {'operation_id': op,
        'candidate_sha256': parent_hash, 'source_sha256': text_sha256(source)}
    recorded_request = store.load_clarification(identity, screen_stage)
    if recorded_request is not None and recorded_request != expected_screen_request:
        raise ValueError('layer1.screen.binding: screening request changed')
    screen = store.load_clarification(identity, _stage(op, 'screen-1-result'))
    model = working['extraction']['model']
    if screen is None:
        if recorded_request is not None:
            raise ValueError('layer1.screen.uncertain: recorded screening call has no durable result')
        claim_model_request(store, identity, screen_stage, expected_screen_request,
            binding_error='layer1.screen.binding: concurrent screening request changed',
            uncertain_error='layer1.screen.uncertain: another call owns screening reservation')
        previous = dict(vars(runtime._model_call_context))
        vars(runtime._model_call_context).clear()
        vars(runtime._model_call_context).update(workflow_id='layer1-screen-recovery-' + op,
            provider=request['provider'], model_call_budget=1,
            force_json_object=request['provider'] == 'deepseek',
            reasoning_effort=request.get('reasoning_effort', 'low'),
            source_text=source, retrieval_payload={})
        try:
            started = time.monotonic()
            query, raw, agreement, error = api._screen_source_agreement(runtime, request, model, candidate)
        finally:
            vars(runtime._model_call_context).clear()
            vars(runtime._model_call_context).update(previous)
        screen = {'operation_id': op,
            'request_sha256': canonical_sha256(expected_screen_request),
            'candidate_sha256': parent_hash,
            'request': query, 'raw_response': raw,
            'raw_response_sha256': canonical_sha256(raw) if raw is not None else None,
            'screen_response_diagnostic': api._source_screen_response_diagnostic(
                runtime, raw, error),
            'agreement': agreement, 'error': error, 'elapsed_seconds': time.monotonic() - started}
        screen['screen_call_diagnostic'] = api._source_screen_call_diagnostic(screen)
        save_once(store, identity, _stage(op, 'screen-1-result'), screen)
    elif screen.get('operation_id') != op:
        raise ValueError('layer1.screen.binding: screening result changed')
    api._checked_source_screen_response_diagnostic(
        runtime, screen, 'layer1.screen.binding')
    query, raw, agreement, error = (screen[key] for key in ('request', 'raw_response', 'agreement', 'error'))
    if error:
        save_once(store, identity, _stage(op, 'failed'), {'operation_id': op,
            'candidate_sha256': parent_hash, 'error': error,
            'semantic_fidelity_passed': False})
        raise ValueError('layer1.screen.failed: ' + error)
    checked, _, transport, child = api._accept_v23_candidate(request, candidate, agreement)
    if child is None:
        raise ValueError('layer1.screen.transaction: screened candidate failed complete validation')
    child_id = canonical_sha256([identity, op, parent_hash])[:24]
    child['extraction'] = {'provider': request['provider'], 'model': model,
        'authority': 'source_screen_recovery', 'repair_rounds': 0,
        'automatic_repair_count': budget_count(runtime, identity),
        'parent_clarification_id': identity, 'parent_candidate_sha256': parent_hash,
        'first_pass_is_repair_success': False,
        'section_citation_contract': SECTION_CITATION_CONTRACT_V23,
        'transport': transport,
        'source_agreement': {'initial_agreement_sha256': None,
            'latest_agreement_sha256': agreement['agreement_sha256'],
            'initial_findings': None, 'latest_findings': len(agreement['findings']),
            'screened_fact_count': len(agreement['reviewed_fact_ids']),
            'screened_entity_count': len(agreement.get('reviewed_entity_ids', [])),
            'authority': 'model_screen_not_semantic_approval'}}
    registry_record = store.load_clarification(identity, 'object-registry')
    if registry_record:
        registry = registry_record.get('registry')
        for n in (1, 2):
            repair = store.load_clarification(identity, f'object-registry-repair-{n}')
            if repair and repair.get('registry'):
                registry = repair['registry']
        if registry:
            from sylph_tr.requirements.object_registry import synchronize_registry
            handles = {}
            for n in range(1, last_index + 1):
                attempt = store.load_extraction_attempt(identity, n) or {}
                handles.update((attempt.get('receipt') or {}).get('registered_objects', {}))
            child['extraction']['initial_object_registry'] = deepcopy(registry)
            child['extraction']['object_registry'] = synchronize_registry(
                registry, candidate['structure']['objects'], source, registered_handles=handles)
    child['clarification_id'] = child_id
    attempt = {'schema_version': 'sylph-tr.layer1-extraction-attempt/1.0',
        'role': 'source_screen_recovery', 'request': deepcopy(request),
        'source_sha256': text_sha256(source),
        'original_response': first['original_response'],
        'original_response_sha256': first['original_response_sha256'],
        'parent_clarification_id': identity, 'parent_candidate_sha256': parent_hash,
        'candidate': deepcopy(candidate), 'candidate_sha256': parent_hash,
        'inspection': checked, 'source_agreement_request': query,
        'raw_source_agreement_response': raw, 'source_agreement': agreement,
        'draft_created': True, 'semantic_fidelity_passed': False}
    attempt['attempt_sha256'] = canonical_sha256(attempt)
    link = {'schema_version': 'sylph-tr.layer1-screen-recovery/1.0',
        'operation_id': op, 'source_sha256': text_sha256(source),
        'parent_clarification_id': identity, 'parent_candidate_sha256': parent_hash,
        'child_clarification_id': child_id, 'agreement_sha256': agreement['agreement_sha256'],
        'semantic_fidelity_passed': False}
    ready = {'operation_id': op, 'child_id': child_id, 'attempt': attempt,
        'draft': child, 'link_stage': 'screen-recovery-1', 'link': link}
    save_once(store, identity, _stage(op, 'ready'), ready)
    return _commit(runtime, identity, op, ready)


def _retry_multidocument_screen(runtime, identity, working, payload, first, latest, request):
    """Retry only a failed 4.0 screen, retaining the original extraction."""
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.requirements.layer1_multi_source_extraction import (
        compile_multidocument_extraction, multidocument_extraction_schema,
    )
    from sylph_tr.requirements.layer1_source_versions import validate_source_version
    from sylph_tr.requirements.requirement_outline import build_outline

    store = runtime._contract_store
    candidate = latest['candidate']
    parent_hash = canonical_sha256(candidate)
    version = validate_source_version(store.load_clarification(identity, 'source-manifest-2'))
    if (first.get('source_version_sha256') != version['source_version_sha256']
            or candidate.get('source_version_sha256') != version['source_version_sha256']
            or first.get('original_response_sha256') != canonical_sha256(first.get('original_response'))):
        raise ValueError('layer1.screen.binding: stale multidocument extraction or source version')
    compiled, transport = compile_multidocument_extraction(candidate, source_version=version)
    provisional = build_outline(request, compiled,
        section_source_spans=transport['section_source_spans'], source_version=version)
    if not provisional['consistency']['consistent']:
        raise ValueError('layer1.screen.transaction: candidate has structural conflicts')
    payload_hash = canonical_sha256(payload)
    op = canonical_sha256([identity, 'retry_screen', payload_hash])[:24]
    intent = {'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
        'operation_id': op, 'action': 'retry_screen', 'payload_sha256': payload_hash,
        'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'parent_candidate_sha256': parent_hash, 'candidate_sha256': parent_hash,
        'schema_sha256': canonical_sha256(multidocument_extraction_schema(version)),
        'failed_attempt_sha256': latest['attempt_sha256']}
    save_once(store, identity, _stage(op, 'intent'), intent)
    ready = store.load_clarification(identity, _stage(op, 'ready'))
    if ready:
        return _commit(runtime, identity, op, ready)
    failed = store.load_clarification(identity, _stage(op, 'failed'))
    if failed:
        raise ValueError('layer1.screen.failed: ' + failed['error'])
    screen_stage = _stage(op, 'screen-1-request')
    expected_request = {'operation_id': op, 'candidate_sha256': parent_hash,
        'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256']}
    recorded = store.load_clarification(identity, screen_stage)
    if recorded is not None and recorded != expected_request:
        raise ValueError('layer1.screen.binding: screening request changed')
    screen = store.load_clarification(identity, _stage(op, 'screen-1-result'))
    model = working['extraction']['model']
    if screen is None:
        if recorded is not None:
            raise ValueError('layer1.screen.uncertain: recorded screening call has no durable result')
        claim_model_request(store, identity, screen_stage, expected_request,
            binding_error='layer1.screen.binding: concurrent screening request changed',
            uncertain_error='layer1.screen.uncertain: another call owns screening reservation')
        previous = dict(vars(runtime._model_call_context))
        vars(runtime._model_call_context).clear()
        vars(runtime._model_call_context).update(workflow_id='layer1-screen-recovery-' + op,
            provider=request['provider'], model_call_budget=1,
            force_json_object=request['provider'] == 'deepseek',
            reasoning_effort=request.get('reasoning_effort', 'low'),
            source_text=request['natural_language'], retrieval_payload={})
        try:
            started = time.monotonic()
            query, raw, agreement, error = api._screen_source_agreement(runtime, request,
                model, candidate, source_version=version)
        finally:
            vars(runtime._model_call_context).clear()
            vars(runtime._model_call_context).update(previous)
        screen = {'operation_id': op,
            'request_sha256': canonical_sha256(expected_request),
            'candidate_sha256': parent_hash,
            'request': query, 'raw_response': raw,
            'raw_response_sha256': canonical_sha256(raw) if raw is not None else None,
            'screen_response_diagnostic': api._source_screen_response_diagnostic(
                runtime, raw, error),
            'agreement': agreement, 'error': error,
            'elapsed_seconds': time.monotonic() - started}
        screen['screen_call_diagnostic'] = api._source_screen_call_diagnostic(screen)
        save_once(store, identity, _stage(op, 'screen-1-result'), screen)
    elif screen.get('operation_id') != op:
        raise ValueError('layer1.screen.binding: screening result changed')
    api._checked_source_screen_response_diagnostic(
        runtime, screen, 'layer1.screen.binding')
    if screen['error']:
        save_once(store, identity, _stage(op, 'failed'), {
            'operation_id': op, 'candidate_sha256': parent_hash,
            'error': screen['error'], 'semantic_fidelity_passed': False})
        raise ValueError('layer1.screen.failed: ' + screen['error'])
    agreement = screen['agreement']
    child_id = canonical_sha256([identity, op, parent_hash])[:24]
    save_once(store, child_id, 'source-lineage', {
        'schema_version': 'sylph-tr.layer1-source-lineage/1.1',
        'parent_clarification_id': identity,
        'parent_candidate_sha256': parent_hash,
        'parent_source_sha256': version['original_source_sha256'],
        'parent_source_version_sha256': version['source_version_sha256'],
        'new_source_sha256': version['original_source_sha256'],
        'new_source_version_sha256': version['source_version_sha256'],
        'source_kind': 'screen_recovery', 'document_id': None,
        'operation_id': op})
    save_once(store, child_id, 'source-version', {
        'schema_version': 'sylph-tr.layer1-source-version/1.1',
        'parent_clarification_id': identity,
        'parent_source_sha256': version['original_source_sha256'],
        'new_source_sha256': version['original_source_sha256'],
        'documents': [{'id': row['id'], 'kind': row['source_kind'], 'text': row['text']}
                      for row in version['documents']],
        'request': deepcopy(request), 'source_kind': 'screen_recovery',
        'operation_id': op, 'semantic_fidelity_passed': False})
    save_once(store, child_id, 'source-manifest-2', version)
    child, _ = api._build_multidocument_draft(runtime, request, child_id, version, identity,
        candidate, first['structured_output_mode'], agreement,
        compiled=compiled, transport=transport)
    attempt = {'schema_version': 'sylph-tr.layer1-extraction-attempt/1.1',
        'role': 'source_screen_recovery', 'request': deepcopy(request),
        'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'original_response': first['original_response'],
        'original_response_sha256': first['original_response_sha256'],
        'parent_clarification_id': identity, 'parent_candidate_sha256': parent_hash,
        'candidate': deepcopy(candidate), 'candidate_sha256': parent_hash,
        'inspection': {'json_passed': True, 'schema_passed': True,
            'structural_conflicts': [], 'diagnostics': [],
            'semantic_fidelity_passed': False, 'security_verified': False},
        'source_agreement_request': screen['request'],
        'raw_source_agreement_response': screen['raw_response'],
        'source_agreement': agreement, 'draft_created': True,
        'semantic_fidelity_passed': False}
    attempt['attempt_sha256'] = canonical_sha256(attempt)
    link = {'schema_version': 'sylph-tr.layer1-screen-recovery/1.1',
        'operation_id': op, 'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'parent_clarification_id': identity, 'parent_candidate_sha256': parent_hash,
        'child_clarification_id': child_id,
        'agreement_sha256': agreement['agreement_sha256'],
        'semantic_fidelity_passed': False}
    ready = {'operation_id': op, 'child_id': child_id, 'attempt': attempt,
        'draft': child, 'link_stage': 'screen-recovery-1', 'link': link}
    save_once(store, identity, _stage(op, 'ready'), ready)
    return _commit(runtime, identity, op, ready)


def submit_registry_revision(runtime, identity, working, payload):
    """Continue from a manually cited registry correction without re-proposing objects."""
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.requirements.object_registry import (
        inspect_registry_proposal, validate_registry_manual_revision,
    )
    from sylph_tr.requirements.layer1_source_versions import validate_source_version

    store = runtime._contract_store
    required = {'action', 'parent_candidate_sha256', 'candidate',
                'change_evidence', 'confirm_model_calls'}
    if (set(payload) != required or payload['action'] != 'submit_registry_revision'
            or payload['confirm_model_calls'] is not True
            or working.get('failure_stage') != 'object_registry'):
        raise ValueError('object_registry.manual.binding: failed registry and explicit call authorization required')
    original = store.load_clarification(identity, 'object-registry')
    if original is None or original.get('request') != working['input']:
        raise ValueError('object_registry.manual.binding: original registry record unavailable')
    latest = original
    for n in (1, 2):
        attempt = store.load_clarification(identity, f'object-registry-repair-{n}')
        if attempt is not None:
            latest = attempt
    parent = latest.get('candidate')
    manifest = store.load_clarification(identity, 'source-manifest-2')
    source = (validate_source_version(manifest) if manifest is not None
              else working['input']['natural_language'])
    source_sha = (source['original_source_sha256'] if manifest is not None
                  else text_sha256(source))
    source_version_sha = source['source_version_sha256'] if manifest is not None else None
    if (payload['parent_candidate_sha256'] != canonical_sha256(parent)
            or original['source_sha256'] != source_sha
            or (manifest is not None and
                original.get('source_version_sha256') != source_version_sha)):
        raise ValueError('object_registry.manual.binding: source or parent candidate changed')
    registry, evidence = validate_registry_manual_revision(
        parent, payload['candidate'], payload['change_evidence'], source)
    payload_hash = canonical_sha256(payload)
    op = canonical_sha256([identity, 'submit_registry_revision', payload_hash])[:24]
    child_id = canonical_sha256([identity, op, registry['registry_sha256']])[:24]
    link = {'schema_version': ('sylph-tr.object-registry-manual-revision/1.1'
                               if manifest is not None else 'sylph-tr.object-registry-manual-revision/1.0'),
        'operation_id': op, 'payload_sha256': payload_hash,
        'parent_clarification_id': identity,
        'parent_candidate_sha256': canonical_sha256(parent),
        'source_sha256': source_sha,
        **({'source_version_sha256': source_version_sha} if manifest is not None else {}),
        'manual_candidate_sha256': canonical_sha256(payload['candidate']),
        'registry_sha256': registry['registry_sha256'],
        'child_clarification_id': child_id, 'evidence': evidence,
        'semantic_fidelity_passed': False}
    prior = store.load_clarification(identity, 'registry-manual-revision-1')
    if prior is not None and prior != link:
        raise ValueError('object_registry.manual.immutable: continue from the existing child')
    intent = {'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
        'operation_id': op, 'action': 'submit_registry_revision',
        'payload_sha256': payload_hash, 'source_sha256': source_sha,
        **({'source_version_sha256': source_version_sha} if manifest is not None else {}),
        'parent_candidate_sha256': canonical_sha256(parent),
        'candidate_sha256': canonical_sha256(payload['candidate']),
        'registry_sha256': registry['registry_sha256']}
    save_once(store, identity, _stage(op, 'intent'), intent)
    save_once(store, child_id, 'registry-lineage', {
        'schema_version': ('sylph-tr.object-registry-lineage/1.1'
                           if manifest is not None else 'sylph-tr.object-registry-lineage/1.0'),
        'parent_clarification_id': identity,
        'parent_candidate_sha256': canonical_sha256(parent),
        'source_sha256': source_sha,
        **({'source_version_sha256': source_version_sha} if manifest is not None else {}),
        'operation_id': op})
    if manifest is not None:
        save_once(store, child_id, 'source-manifest-2', source)
    save_once(store, child_id, 'object-registry', {
        'schema_version': ('sylph-tr.object-registry-attempt/1.1'
                           if manifest is not None else 'sylph-tr.object-registry-attempt/1.0'),
        'role': 'manual_registry_revision', 'source_sha256': source_sha,
        **({'source_version_sha256': source_version_sha} if manifest is not None else {}),
        'request_sha256': canonical_sha256(working['input']),
        'request': deepcopy(working['input']), 'candidate': deepcopy(payload['candidate']),
        'candidate_sha256': canonical_sha256(payload['candidate']),
        'inspection': inspect_registry_proposal(payload['candidate'], source),
        'raw_response': None, 'raw_response_sha256': None,
        'parent_raw_response_sha256': original.get('raw_response_sha256'),
        'registry': registry, 'error': None, 'evidence': evidence})
    save_once(store, identity, 'registry-manual-revision-1', link)
    child_draft = (api._recover_multidocument_draft(runtime, working['input'],
                   child_id, source, identity) if manifest is not None else
                   _recover_prepared_draft(runtime, child_id, working['input'], identity))
    if child_draft is not None:
        save_once(store, identity, _stage(op, 'committed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'registry_sha256': registry['registry_sha256']})
        return deepcopy(child_draft)
    child_raw = store.load_clarification(child_id, 'extraction-raw')
    child_attempt = store.load_extraction_attempt(child_id, 0)
    if manifest is not None and child_raw is not None and child_attempt is None:
        api._recover_multidocument_attempt_from_raw(runtime, working['input'],
            child_id, source, identity)
        child_draft = api._recover_multidocument_draft(runtime, working['input'],
            child_id, source, identity)
        if child_draft is not None:
            save_once(store, identity, _stage(op, 'committed'), {
                'operation_id': op, 'child_clarification_id': child_id,
                'registry_sha256': registry['registry_sha256']})
            return deepcopy(child_draft)
    request_stage = _stage(op, 'generation-request')
    expected_request = {'operation_id': op, 'source_sha256': source_sha,
        **({'source_version_sha256': source_version_sha} if manifest is not None else {}),
        'registry_sha256': registry['registry_sha256'], 'child_clarification_id': child_id}
    first_result = store.load_clarification(child_id, 'extraction-result')
    screen_request = store.load_clarification(child_id, 'source-screen-request')
    screen_result = store.load_clarification(child_id, 'source-screen-result')
    if (child_attempt is None and first_result is not None
            and (manifest is None or child_raw is None)
            and (screen_request is None or screen_result is not None)):
        if store.load_clarification(identity, request_stage) != expected_request:
            raise ValueError('object_registry.manual.binding: extraction request changed')
        try:
            draft = api._prepare_requirement_clarification(runtime, working['input'],
                child_id, registry_override=registry, registry_parent_id=identity,
                source_parent_id=identity if manifest is not None else None)
        except Exception as exc:
            raise api.Layer1CandidateError(child_id, exc) from exc
        save_once(store, identity, _stage(op, 'committed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'registry_sha256': registry['registry_sha256']})
        return draft
    if child_attempt is not None and manifest is None:
        child_current = api.get_requirement_clarification(runtime, child_id)
        recovery = child_current.get('content_repair_recovery')
        if (isinstance(recovery, dict)
                and recovery.get('next_action') == 'retry_content_repair'):
            try:
                draft = api._retry_initial_content_repair(runtime, child_id, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': canonical_sha256(child_attempt['candidate']),
                    'confirm_model_calls': True})
            except Exception as exc:
                raise api.Layer1CandidateError(child_id, exc) from exc
            save_once(store, identity, _stage(op, 'committed'), {
                'operation_id': op, 'child_clarification_id': child_id,
                'registry_sha256': registry['registry_sha256']})
            return draft
        return child_current
    if child_attempt is not None and manifest is not None:
        try:
            child_draft = api._resume_multidocument_first_repair(runtime,
                working['input'], child_id, source, identity)
        except Exception as exc:
            raise api.Layer1CandidateError(child_id, exc) from exc
        if child_draft is not None:
            save_once(store, identity, _stage(op, 'committed'), {
                'operation_id': op, 'child_clarification_id': child_id,
                'registry_sha256': registry['registry_sha256']})
            return child_draft
        return api.get_requirement_clarification(runtime, child_id)
    if (child_raw is not None or child_attempt is not None
            or store.load_clarification(identity, _stage(op, 'failed')) is not None):
        return api.get_requirement_clarification(runtime, child_id)
    existing_request = store.load_clarification(identity, request_stage)
    if existing_request is not None:
        if existing_request != expected_request:
            raise ValueError('object_registry.manual.binding: extraction request changed')
        raise ValueError('object_registry.manual.uncertain: model call has no durable result')
    claim_model_request(store, identity, request_stage, expected_request,
        binding_error='object_registry.manual.binding: concurrent extraction request changed',
        uncertain_error='object_registry.manual.uncertain: another call owns extraction reservation')
    try:
        draft = api._prepare_requirement_clarification(runtime, working['input'], child_id,
            registry_override=registry, registry_parent_id=identity,
            source_parent_id=identity if manifest is not None else None)
    except Exception as exc:
        save_once(store, identity, _stage(op, 'failed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'error': str(exc), 'semantic_fidelity_passed': False})
        raise api.Layer1CandidateError(child_id, exc) from exc
    save_once(store, identity, _stage(op, 'committed'), {
        'operation_id': op, 'child_clarification_id': child_id,
        'registry_sha256': registry['registry_sha256']})
    return draft


def submit_source_revision(runtime, identity, current, payload):
    """Re-extract against a declared complete replacement original version."""
    from sylph_tr.requirements.layer1_source_versions import ADDITIONAL_KINDS

    if payload.get('source_kind') in ADDITIONAL_KINDS:
        return _submit_source_document_revision(runtime, identity, current, payload)
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.requirements.layer1_extraction import source_catalog
    from sylph_tr.requirements.layer1_source_versions import (
        create_source_version, replace_original_source,
    )

    required = {'action', 'source_kind', 'parent_source_sha256',
                'parent_candidate_sha256', 'replacement_original_text',
                'reason', 'confirm_model_calls'}
    if (set(payload) != required or payload['action'] != 'submit_source_revision'
            or payload['confirm_model_calls'] is not True
            or not isinstance(payload['reason'], str) or not payload['reason'].strip()
            or current.get('status') != 'working_candidate'):
        raise ValueError('layer1.source_revision.binding: complete source version and call authorization required')
    if payload['source_kind'] != 'original_replacement':
        raise ValueError('layer1.source_revision.unsupported: user requirement and modeling choice need separate-document representation')
    store = runtime._contract_store
    source = current['input']['natural_language']
    current_candidate = current.get('revision_editor', {}).get('candidate')
    if (payload['parent_source_sha256'] != text_sha256(source)
            or payload['parent_candidate_sha256'] != canonical_sha256(current_candidate)
            or store.load_clarification(identity, 'resolution') is not None):
        raise ValueError('layer1.source_revision.binding: stale source, candidate or resolved parent')
    replacement = payload['replacement_original_text']
    source_catalog(replacement, granularity='sentence')
    if replacement == source:
        raise ValueError('layer1.source_revision.no_change: replacement source is identical')
    manifest = replace_original_source(create_source_version(source), replacement,
        parent_candidate_sha256=canonical_sha256(current_candidate))
    new_request = deepcopy(current['input'])
    new_request['natural_language'] = replacement
    payload_hash = canonical_sha256(payload)
    op = canonical_sha256([identity, 'submit_source_revision', payload_hash])[:24]
    child_id = canonical_sha256([identity, op, text_sha256(replacement)])[:24]
    link = {'schema_version': 'sylph-tr.layer1-source-revision/1.0',
        'operation_id': op, 'payload_sha256': payload_hash,
        'parent_clarification_id': identity, 'child_clarification_id': child_id,
        'source_kind': 'original_replacement', 'declared_full_replacement': True,
        'parent_source_sha256': text_sha256(source),
        'new_source_sha256': text_sha256(replacement),
        'parent_candidate_sha256': canonical_sha256(current_candidate),
        'reason': payload['reason'], 'automatic_repair_count_inherited': budget_count(runtime, identity),
        'semantic_fidelity_passed': False}
    prior = store.load_clarification(identity, 'source-revision-1')
    if prior is not None and prior.get('operation_id') == op:
        # This is the budget inherited when the child was created. A later
        # child repair may increase the live lineage count, but cannot rewrite
        # the immutable parent link during idempotent recovery.
        recorded_count = prior.get('automatic_repair_count_inherited')
        if (type(recorded_count) is not int or not 0 <= recorded_count <= 2
                or recorded_count > link['automatic_repair_count_inherited']):
            raise ValueError('layer1.source_revision.binding: invalid inherited repair count')
        link['automatic_repair_count_inherited'] = recorded_count
    if prior is not None and prior != link:
        raise ValueError('layer1.source_revision.immutable: continue from existing source child')
    intent = {'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
        'operation_id': op, 'action': 'submit_source_revision',
        'payload_sha256': payload_hash, 'source_sha256': text_sha256(replacement),
        'parent_candidate_sha256': canonical_sha256(current_candidate),
        'candidate_sha256': canonical_sha256(current_candidate),
        'parent_source_sha256': text_sha256(source), 'child_clarification_id': child_id}
    save_once(store, identity, _stage(op, 'intent'), intent)
    save_once(store, child_id, 'source-lineage', {
        'schema_version': 'sylph-tr.layer1-source-lineage/1.0',
        'parent_clarification_id': identity,
        'parent_candidate_sha256': canonical_sha256(current_candidate),
        'parent_source_sha256': text_sha256(source),
        'new_source_sha256': text_sha256(replacement),
        'source_kind': 'original_replacement', 'operation_id': op})
    save_once(store, child_id, 'source-version', {
        'schema_version': 'sylph-tr.layer1-source-version/1.0',
        'parent_clarification_id': identity, 'parent_source_sha256': text_sha256(source),
        'new_source_sha256': text_sha256(replacement),
        'documents': [{'id': 'original', 'kind': 'original', 'text': replacement}],
        'request': deepcopy(new_request), 'source_kind': 'original_replacement',
        'operation_id': op, 'semantic_fidelity_passed': False})
    save_once(store, child_id, 'source-manifest-2', manifest)
    save_once(store, identity, 'source-revision-1', link)
    child_draft = _recover_prepared_draft(runtime, child_id, new_request, identity)
    if child_draft is not None:
        save_once(store, identity, _stage(op, 'committed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'new_source_sha256': text_sha256(replacement)})
        return deepcopy(child_draft)
    request_stage = _stage(op, 'generation-request')
    expected_request = {'operation_id': op, 'child_clarification_id': child_id,
        'new_request_sha256': canonical_sha256(new_request),
        'new_source_sha256': text_sha256(replacement)}
    child_first_result = store.load_clarification(child_id, 'extraction-result')
    child_registry_result = store.load_clarification(child_id, 'registry-proposal-result')
    registry_attempt = store.load_clarification(child_id, 'object-registry')
    screen_request = store.load_clarification(child_id, 'source-screen-request')
    screen_result = store.load_clarification(child_id, 'source-screen-result')
    if (store.load_extraction_attempt(child_id, 0) is None
            and (child_first_result is not None and
                 (screen_request is None or screen_result is not None) or
                 child_registry_result is not None and registry_attempt is None and
                 store.load_clarification(child_id, 'extraction-raw') is None)):
        if store.load_clarification(identity, request_stage) != expected_request:
            raise ValueError('layer1.source_revision.binding: extraction request changed')
        try:
            draft = api._prepare_requirement_clarification(runtime, new_request, child_id,
                source_parent_id=identity)
        except Exception as exc:
            raise api.Layer1CandidateError(child_id, exc) from exc
        save_once(store, identity, _stage(op, 'committed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'new_source_sha256': text_sha256(replacement)})
        return draft
    if store.load_extraction_attempt(child_id, 0) is not None:
        child_current = api.get_requirement_clarification(runtime, child_id)
        recovery = child_current.get('content_repair_recovery')
        if (isinstance(recovery, dict)
                and recovery.get('next_action') == 'retry_content_repair'):
            try:
                draft = api._retry_initial_content_repair(runtime, child_id, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': canonical_sha256(
                        store.load_extraction_attempt(child_id, 0)['candidate']),
                    'confirm_model_calls': True})
            except Exception as exc:
                raise api.Layer1CandidateError(child_id, exc) from exc
            save_once(store, identity, _stage(op, 'committed'), {
                'operation_id': op, 'child_clarification_id': child_id,
                'new_source_sha256': text_sha256(replacement)})
            return draft
        return child_current
    if (store.load_clarification(child_id, 'extraction-raw') is not None
            or store.load_clarification(identity, _stage(op, 'failed')) is not None):
        return api.get_requirement_clarification(runtime, child_id)
    recorded_request = store.load_clarification(identity, request_stage)
    if recorded_request is not None:
        if recorded_request != expected_request:
            raise ValueError('layer1.source_revision.binding: extraction request changed')
        raise ValueError('layer1.source_revision.uncertain: model call has no durable result')
    claim_model_request(store, identity, request_stage, expected_request,
        binding_error='layer1.source_revision.binding: concurrent extraction request changed',
        uncertain_error='layer1.source_revision.uncertain: another call owns extraction reservation')
    try:
        draft = api._prepare_requirement_clarification(runtime, new_request, child_id,
            source_parent_id=identity)
    except Exception as exc:
        save_once(store, identity, _stage(op, 'failed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'error': str(exc), 'semantic_fidelity_passed': False})
        raise api.Layer1CandidateError(child_id, exc) from exc
    save_once(store, identity, _stage(op, 'committed'), {
        'operation_id': op, 'child_clarification_id': child_id,
        'new_source_sha256': text_sha256(replacement)})
    return draft


def _submit_source_document_revision(runtime, identity, current, payload):
    """Append a typed source document without reclassifying it as the original."""
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.requirements.layer1_source_versions import (
        append_source_document, create_source_version, validate_source_version,
    )

    required = {'action', 'source_kind', 'parent_source_sha256',
                'parent_source_version_sha256', 'parent_candidate_sha256',
                'document_id', 'text', 'reason', 'confirm_model_calls'}
    if set(payload) != required:
        raise ValueError('layer1.source_revision.unsupported: separate document payload required')
    if (payload['action'] != 'submit_source_revision'
            or payload['confirm_model_calls'] is not True
            or not isinstance(payload['reason'], str) or not payload['reason'].strip()
            or current.get('status') != 'working_candidate'):
        raise ValueError('layer1.source_revision.binding: failed parent and call authorization required')
    store = runtime._contract_store
    original = current['input']['natural_language']
    parent_candidate = current.get('revision_editor', {}).get('candidate')
    parent_hash = canonical_sha256(parent_candidate)
    parent_version = store.load_clarification(identity, 'source-manifest-2')
    parent_version = (validate_source_version(parent_version) if parent_version is not None
                      else create_source_version(original))
    if (payload['parent_source_sha256'] != text_sha256(original)
            or payload['parent_source_version_sha256'] != parent_version['source_version_sha256']
            or payload['parent_candidate_sha256'] != parent_hash
            or parent_version['original_source_sha256'] != text_sha256(original)
            or store.load_clarification(identity, 'resolution') is not None):
        raise ValueError('layer1.source_revision.binding: stale source version, candidate or resolved parent')
    manifest = append_source_document(parent_version, document_id=payload['document_id'],
        source_kind=payload['source_kind'], text=payload['text'],
        parent_candidate_sha256=parent_hash)
    new_request = deepcopy(current['input'])
    new_request['source_agreement_gate'] = True
    payload_hash = canonical_sha256(payload)
    op = canonical_sha256([identity, 'submit_source_revision', payload_hash])[:24]
    child_id = canonical_sha256([identity, op, manifest['source_version_sha256']])[:24]
    link = {'schema_version': 'sylph-tr.layer1-source-revision/1.1',
        'operation_id': op, 'payload_sha256': payload_hash,
        'parent_clarification_id': identity, 'child_clarification_id': child_id,
        'source_kind': payload['source_kind'], 'document_id': payload['document_id'],
        'declared_full_replacement': False,
        'parent_source_sha256': text_sha256(original),
        'new_source_sha256': text_sha256(original),
        'parent_source_version_sha256': parent_version['source_version_sha256'],
        'new_source_version_sha256': manifest['source_version_sha256'],
        'parent_candidate_sha256': parent_hash, 'reason': payload['reason'],
        'automatic_repair_count_inherited': budget_count(runtime, identity),
        'semantic_fidelity_passed': False}
    prior = store.load_clarification(identity, 'source-revision-1')
    if prior is not None and prior.get('operation_id') == op:
        recorded_count = prior.get('automatic_repair_count_inherited')
        if (type(recorded_count) is not int or not 0 <= recorded_count <= 2
                or recorded_count > link['automatic_repair_count_inherited']):
            raise ValueError('layer1.source_revision.binding: invalid inherited repair count')
        link['automatic_repair_count_inherited'] = recorded_count
    if prior is not None and prior != link:
        raise ValueError('layer1.source_revision.immutable: continue from existing source child')
    save_once(store, identity, _stage(op, 'intent'), {
        'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
        'operation_id': op, 'action': 'submit_source_revision',
        'payload_sha256': payload_hash, 'source_sha256': text_sha256(original),
        'source_version_sha256': manifest['source_version_sha256'],
        'parent_candidate_sha256': parent_hash, 'candidate_sha256': parent_hash,
        'parent_source_sha256': text_sha256(original),
        'child_clarification_id': child_id})
    save_once(store, child_id, 'source-lineage', {
        'schema_version': 'sylph-tr.layer1-source-lineage/1.1',
        'parent_clarification_id': identity, 'parent_candidate_sha256': parent_hash,
        'parent_source_sha256': text_sha256(original),
        'parent_source_version_sha256': parent_version['source_version_sha256'],
        'new_source_sha256': text_sha256(original),
        'new_source_version_sha256': manifest['source_version_sha256'],
        'source_kind': payload['source_kind'], 'document_id': payload['document_id'],
        'operation_id': op})
    save_once(store, child_id, 'source-version', {
        'schema_version': 'sylph-tr.layer1-source-version/1.1',
        'parent_clarification_id': identity,
        'parent_source_sha256': text_sha256(original),
        'new_source_sha256': text_sha256(original),
        'documents': [{'id': row['id'], 'kind': row['source_kind'], 'text': row['text']}
                      for row in manifest['documents']],
        'request': deepcopy(new_request), 'source_kind': payload['source_kind'],
        'operation_id': op, 'semantic_fidelity_passed': False})
    save_once(store, child_id, 'source-manifest-2', manifest)
    save_once(store, identity, 'source-revision-1', link)
    # Rebuild against the saved attempt even when a child draft already exists.
    # save_once then rejects a changed draft instead of returning it from the
    # parent retry as if it were a committed extraction result.
    child_draft = api._recover_multidocument_draft(runtime, new_request, child_id,
        manifest, identity)
    if child_draft is not None:
        save_once(store, identity, _stage(op, 'committed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'new_source_version_sha256': manifest['source_version_sha256']})
        return deepcopy(child_draft)
    request_stage = _stage(op, 'generation-request')
    expected_request = {'operation_id': op, 'child_clarification_id': child_id,
        'new_request_sha256': canonical_sha256(new_request),
        'source_version_sha256': manifest['source_version_sha256']}
    if (store.load_clarification(child_id, 'extraction-raw') is not None
            and store.load_extraction_attempt(child_id, 0) is None):
        if store.load_clarification(identity, request_stage) != expected_request:
            raise ValueError('layer1.source_revision.binding: extraction request changed')
        api._recover_multidocument_attempt_from_raw(runtime, new_request,
            child_id, manifest, identity)
        child_draft = api._recover_multidocument_draft(runtime, new_request,
            child_id, manifest, identity)
        if (child_draft is None
                and store.load_clarification(child_id, 'source-screen-request') is None):
            try:
                child_draft = api._resume_multidocument_first_repair(
                    runtime, new_request, child_id, manifest, identity)
            except Exception as exc:
                raise api.Layer1CandidateError(child_id, exc) from exc
        if child_draft is not None:
            save_once(store, identity, _stage(op, 'committed'), {
                'operation_id': op, 'child_clarification_id': child_id,
                'new_source_version_sha256': manifest['source_version_sha256']})
            return deepcopy(child_draft)
        # A screening reservation may have reached the provider. Only a
        # structural failure with no screen request can start repair here.
        return api.get_requirement_clarification(runtime, child_id)
    if store.load_extraction_attempt(child_id, 0) is not None:
        child_draft = api._resume_multidocument_first_repair(runtime, new_request,
            child_id, manifest, identity)
        if child_draft is not None:
            save_once(store, identity, _stage(op, 'committed'), {
                'operation_id': op, 'child_clarification_id': child_id,
                'new_source_version_sha256': manifest['source_version_sha256']})
            return deepcopy(child_draft)
    if (store.load_extraction_attempt(child_id, 0) is None
            and store.load_clarification(child_id, 'extraction-raw') is None
            and (store.load_clarification(child_id, 'extraction-result') is not None
                 or (store.load_clarification(child_id, 'registry-proposal-result') is not None
                     and store.load_clarification(child_id, 'object-registry') is None))):
        if store.load_clarification(identity, request_stage) != expected_request:
            raise ValueError('layer1.source_revision.binding: extraction request changed')
        try:
            draft = api._prepare_requirement_clarification(runtime, new_request,
                child_id, source_parent_id=identity)
        except Exception as exc:
            raise api.Layer1CandidateError(child_id, exc) from exc
        save_once(store, identity, _stage(op, 'committed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'new_source_version_sha256': manifest['source_version_sha256']})
        return draft
    child_registry = store.load_clarification(child_id, 'object-registry')
    registry_recovery = (api._registry_repair_recovery(runtime, child_id, child_registry)
        if isinstance(child_registry, dict) else None)
    if (store.load_extraction_attempt(child_id, 0) is None
            and store.load_clarification(child_id, 'extraction-raw') is None
            and isinstance(registry_recovery, dict)
            and registry_recovery['status'] == 'attempt_write_pending'):
        if store.load_clarification(identity, request_stage) != expected_request:
            raise ValueError('layer1.source_revision.binding: extraction request changed')
        retry = {'action': 'retry_registry_repair',
            'request_sha256': canonical_sha256(new_request),
            'parent_candidate_sha256': child_registry['candidate_sha256'],
            'confirm_model_calls': True}
        try:
            with api._working_candidate_guard(runtime, child_id):
                draft = api._retry_initial_registry_repair(runtime, child_id, retry)
        except Exception as exc:
            raise api.Layer1CandidateError(child_id, exc) from exc
        save_once(store, identity, _stage(op, 'committed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'new_source_version_sha256': manifest['source_version_sha256']})
        return draft
    if (store.load_extraction_attempt(child_id, 0) is None
            and store.load_clarification(child_id, 'extraction-raw') is None
            and store.load_clarification(child_id, 'extraction-request') is None
            and store.load_clarification(child_id, 'extraction-result') is None
            and isinstance(child_registry, dict)
            and child_registry.get('request') == new_request):
        accepted_registry = api._current_multidocument_registry(runtime, child_id, manifest)
        if accepted_registry is not None:
            from sylph_tr.requirements.object_registry import build_registry
            accepted_record = (child_registry if child_registry.get('registry') is not None
                else next((record for index in (2, 1)
                    if (record := store.load_clarification(
                        child_id, f'object-registry-repair-{index}')) is not None
                    and record.get('error') is None and record.get('registry') is not None), None))
            if (child_registry.get('request_sha256') != canonical_sha256(new_request)
                    or child_registry.get('candidate_sha256') != canonical_sha256(
                        child_registry.get('candidate'))
                    or child_registry.get('source_version_sha256') !=
                        manifest['source_version_sha256']
                    or not isinstance(accepted_record, dict)
                    or accepted_record.get('candidate_sha256') != canonical_sha256(
                        accepted_record.get('candidate'))
                    or accepted_record.get('registry') != accepted_registry
                    or (accepted_record is not child_registry and (
                        accepted_record.get('original_candidate_sha256') !=
                            child_registry.get('candidate_sha256')
                        or accepted_record.get('context', {}).get('source_version_sha256') !=
                            manifest['source_version_sha256']))):
                raise ValueError('object_registry.binding: accepted child registry changed')
            try:
                if build_registry(accepted_record['candidate'], manifest) != accepted_registry:
                    raise ValueError('object_registry.binding: accepted child registry changed')
            except ValueError as exc:
                raise ValueError('object_registry.binding: accepted child registry changed') from exc
            if store.load_clarification(identity, request_stage) != expected_request:
                raise ValueError('layer1.source_revision.binding: extraction request changed')
            try:
                with api._working_candidate_guard(runtime, child_id):
                    draft = api._prepare_requirement_clarification(runtime, new_request,
                        child_id, registry_override=accepted_registry,
                        source_parent_id=identity)
            except Exception as exc:
                raise api.Layer1CandidateError(child_id, exc) from exc
            save_once(store, identity, _stage(op, 'committed'), {
                'operation_id': op, 'child_clarification_id': child_id,
                'new_source_version_sha256': manifest['source_version_sha256']})
            return draft
    if (store.load_clarification(child_id, 'extraction-raw') is not None
            or store.load_extraction_attempt(child_id, 0) is not None
            or store.load_clarification(identity, _stage(op, 'failed')) is not None):
        return api.get_requirement_clarification(runtime, child_id)
    recorded = store.load_clarification(identity, request_stage)
    if recorded is not None:
        if recorded != expected_request:
            raise ValueError('layer1.source_revision.binding: extraction request changed')
        raise ValueError('layer1.source_revision.uncertain: model call has no durable result')
    claim_model_request(store, identity, request_stage, expected_request,
        binding_error='layer1.source_revision.binding: concurrent extraction request changed',
        uncertain_error='layer1.source_revision.uncertain: another call owns extraction reservation')
    try:
        draft = api._prepare_requirement_clarification(runtime, new_request, child_id,
            source_parent_id=identity)
    except Exception as exc:
        save_once(store, identity, _stage(op, 'failed'), {
            'operation_id': op, 'child_clarification_id': child_id,
            'error': str(exc), 'semantic_fidelity_passed': False})
        raise api.Layer1CandidateError(child_id, exc) from exc
    save_once(store, identity, _stage(op, 'committed'), {
        'operation_id': op, 'child_clarification_id': child_id,
        'new_source_version_sha256': manifest['source_version_sha256']})
    return draft


def _run_multidocument_manual_revision(runtime, identity, draft, review, payload, first, latest):
    """Accept a cited human correction, then rescreen the whole 2.4 candidate."""
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
    from sylph_tr.requirements.layer1_multi_source_extraction import (
        compile_multidocument_extraction, multidocument_extraction_schema,
    )
    from sylph_tr.requirements.layer1_source_versions import validate_source_version
    from sylph_tr.requirements.requirement_outline import build_outline

    store = runtime._contract_store
    working_review = (api.get_requirement_clarification(runtime, identity).get(
        'working_statement_review_current')
        if draft.get('status') == 'working_candidate' else None)
    working_review_hash = (working_review['review_sha256']
                           if working_review is not None else None)
    required = {'action', 'parent_draft_sha256', 'parent_candidate_sha256',
                'parent_review_sha256', 'candidate', 'change_evidence', 'confirm_model_calls'}
    if working_review_hash is not None:
        required.add('parent_working_review_sha256')
    if (set(payload) != required or payload['action'] != 'submit_revision'
            or payload['confirm_model_calls'] is not True
            or payload['parent_draft_sha256'] != draft['draft_sha256']
            or payload['parent_review_sha256'] != (review['review_sha256'] if review else None)
            or (working_review_hash is not None and
                payload['parent_working_review_sha256'] != working_review_hash)
            or store.load_clarification(identity, 'resolution') is not None):
        raise ValueError('layer1.working_review.binding: stale working review' if
            working_review_hash is not None else
            'layer1.manual.binding: stale multidocument draft or review')
    request = first['request']
    version = validate_source_version(store.load_clarification(identity, 'source-manifest-2'))
    parent = latest['candidate']
    candidate = payload['candidate']
    parent_hash = canonical_sha256(parent)
    candidate_hash = canonical_sha256(candidate)
    if (payload['parent_candidate_sha256'] != parent_hash
            or first.get('source_version_sha256') != version['source_version_sha256']
            or first.get('source_sha256') != version['original_source_sha256']
            or latest.get('source_version_sha256') != version['source_version_sha256']
            or latest.get('source_sha256') != version['original_source_sha256']
            or latest.get('candidate_sha256') != (
                None if parent is None and latest.get('original_response') is None
                else parent_hash)
            or latest.get('draft_created') is not (draft.get('status') != 'working_candidate')
            or latest.get('attempt_sha256') != canonical_sha256({
                key: value for key, value in latest.items() if key != 'attempt_sha256'})):
        raise ValueError('layer1.manual.binding: stale source version or parent candidate')
    payload_hash = canonical_sha256(payload)
    op = canonical_sha256([identity, 'multidocument_manual_revision', payload_hash])[:24]
    old_link = store.load_clarification(identity, 'manual-revision-1')
    if old_link is not None and old_link.get('operation_id') != op:
        raise ValueError('layer1.manual.immutable: continue from existing child')
    recorded_intent = store.load_clarification(identity, _stage(op, 'intent'))
    if recorded_intent is not None:
        submission_index = recorded_intent.get('submission_index')
    else:
        folder = store.root / 'clarifications' / identity
        manual_intents = [store.load_clarification(identity, path.stem)
                          for path in folder.glob('repair-op-*-intent.json')]
        submission_index = 1 + max((item.get('submission_index', 0)
            for item in manual_intents if isinstance(item, dict)
            and item.get('action') == 'submit_revision'
            and item.get('source_version_sha256')), default=0)
    intent = {'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
        'operation_id': op, 'action': 'submit_revision', 'payload_sha256': payload_hash,
        **({'parent_working_review_sha256': working_review_hash}
           if working_review_hash is not None else {}),
        **({'submission_index': submission_index} if submission_index is not None else {}),
        'parent_candidate_sha256': parent_hash, 'candidate_sha256': candidate_hash,
        'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'schema_sha256': canonical_sha256(multidocument_extraction_schema(version)),
        'parent_attempt_sha256': latest['attempt_sha256'],
        'change_evidence_sha256': canonical_sha256(payload['change_evidence'])}
    save_once(store, identity, _stage(op, 'intent'), intent)
    ready = store.load_clarification(identity, _stage(op, 'ready'))
    if ready is not None:
        return _commit(runtime, identity, op, ready)
    failed = store.load_clarification(identity, _stage(op, 'failed'))
    first_screen = store.load_clarification(identity, _stage(op, 'screen-1-result'))
    if failed and not (isinstance(first_screen, dict)
                       and first_screen.get('error')
                       and failed.get('error') == first_screen['error']
                       and failed.get('candidate_sha256') == candidate_hash
                       and failed.get('change_evidence') == payload['change_evidence']
                       and store.load_clarification(identity, _stage(op, 'prepared')) is not None):
        raise ValueError('layer1.manual.failed: ' + failed['error'])
    try:
        if (not isinstance(candidate, dict)
                or candidate.get('source_version_sha256') != version['source_version_sha256']):
            raise ValueError('layer1.manual.binding: revised candidate source version changed')
        evidence = validate_manual_revision(parent, candidate, payload['change_evidence'], version)
        compiled, transport = compile_multidocument_extraction(candidate, source_version=version)
        provisional = build_outline(request, compiled,
            section_source_spans=transport['section_source_spans'], source_version=version)
        if not provisional['consistency']['consistent']:
            raise ValueError('layer1.manual.transaction: revised candidate has structural conflicts')
    except Exception as exc:
        save_once(store, identity, _stage(op, 'failed'), {
            'operation_id': op, 'candidate': deepcopy(candidate),
            'candidate_sha256': candidate_hash,
            'change_evidence': deepcopy(payload['change_evidence']),
            'source_version_sha256': version['source_version_sha256'],
            'error': str(exc), 'diagnostic': deepcopy(getattr(exc, 'diagnostic', None)),
            'semantic_fidelity_passed': False})
        raise
    prepared = {'operation_id': op, 'candidate': deepcopy(candidate),
        'candidate_sha256': candidate_hash, 'parent_candidate_sha256': parent_hash,
        'source_version_sha256': version['source_version_sha256'],
        'evidence': evidence, 'change_evidence': deepcopy(payload['change_evidence'])}
    save_once(store, identity, _stage(op, 'prepared'), prepared)
    expected_screen = {'operation_id': op, 'candidate_sha256': candidate_hash,
        'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256']}
    first_screen = store.load_clarification(identity, _stage(op, 'screen-1-result'))
    if first_screen is not None:
        prior_request = store.load_clarification(identity, _stage(op, 'screen-1-request'))
        if (prior_request != expected_screen or not isinstance(first_screen, dict)
                or first_screen.get('operation_id') != op
                or first_screen.get('request_sha256') != canonical_sha256(expected_screen)
                or first_screen.get('candidate_sha256') != candidate_hash):
            raise ValueError('layer1.manual.binding: first screening result changed')
        api._checked_source_screen_response_diagnostic(
            runtime, first_screen, 'layer1.manual.binding')
    screen_round = 2 if first_screen is not None and first_screen.get('error') else 1
    screen_stage = _stage(op, f'screen-{screen_round}-request')
    recorded = store.load_clarification(identity, screen_stage)
    if recorded is not None and recorded != expected_screen:
        raise ValueError('layer1.manual.binding: screening request changed')
    screen = store.load_clarification(identity, _stage(op, f'screen-{screen_round}-result'))
    if screen_round == 2 and screen is not None and screen.get('error'):
        if (screen.get('operation_id') != op
                or screen.get('request_sha256') != canonical_sha256(expected_screen)
                or screen.get('candidate_sha256') != candidate_hash):
            raise ValueError('layer1.manual.binding: second screening result changed')
        api._checked_source_screen_response_diagnostic(
            runtime, screen, 'layer1.manual.binding')
        raise ValueError('layer1.manual.screen.limit: ' + screen['error'])
    if screen is None:
        if recorded is not None:
            raise ValueError('layer1.manual.uncertain: screening result not durable')
        claim_model_request(store, identity, screen_stage, expected_screen,
            binding_error='layer1.manual.binding: concurrent screening request changed',
            uncertain_error='layer1.manual.uncertain: another call owns screening reservation')
        previous = dict(vars(runtime._model_call_context))
        vars(runtime._model_call_context).clear()
        vars(runtime._model_call_context).update(workflow_id='layer1-manual-' + op,
            provider=request['provider'], model_call_budget=2,
            force_json_object=request['provider'] == 'deepseek',
            reasoning_effort=request.get('reasoning_effort', 'low'),
            source_text=request['natural_language'], retrieval_payload={})
        try:
            started = time.monotonic()
            query, raw, agreement, error = api._screen_source_agreement(runtime, request,
                request.get('model') or (runtime.codex_model if request['provider'] == 'codex_app_cli'
                                         else runtime.deepseek_model),
                candidate, source_version=version)
        finally:
            vars(runtime._model_call_context).clear()
            vars(runtime._model_call_context).update(previous)
        screen = {'operation_id': op,
            'request_sha256': canonical_sha256(expected_screen),
            'candidate_sha256': candidate_hash,
            'request': query, 'raw_response': raw,
            'raw_response_sha256': canonical_sha256(raw) if raw is not None else None,
            'screen_response_diagnostic': api._source_screen_response_diagnostic(
                runtime, raw, error), 'agreement': agreement, 'error': error,
            'elapsed_seconds': time.monotonic() - started}
        screen['screen_call_diagnostic'] = api._source_screen_call_diagnostic(screen)
        save_once(store, identity, _stage(op, f'screen-{screen_round}-result'), screen)
    elif (screen.get('operation_id') != op
          or screen.get('request_sha256') != canonical_sha256(expected_screen)
          or screen.get('candidate_sha256') != candidate_hash):
        raise ValueError('layer1.manual.binding: screening result changed')
    api._checked_source_screen_response_diagnostic(
        runtime, screen, 'layer1.manual.binding')
    if screen['error']:
        if screen_round == 1:
            save_once(store, identity, _stage(op, 'failed'), {
                'operation_id': op, 'candidate': deepcopy(candidate),
                'candidate_sha256': candidate_hash,
                'change_evidence': deepcopy(payload['change_evidence']),
                'error': screen['error'], 'semantic_fidelity_passed': False})
        raise ValueError('layer1.manual.screen: ' + screen['error'])
    child_id = canonical_sha256([identity, op, candidate_hash])[:24]
    save_once(store, child_id, 'source-lineage', {
        'schema_version': 'sylph-tr.layer1-source-lineage/1.1',
        'parent_clarification_id': identity,
        'parent_candidate_sha256': parent_hash,
        'parent_source_sha256': version['original_source_sha256'],
        'parent_source_version_sha256': version['source_version_sha256'],
        'new_source_sha256': version['original_source_sha256'],
        'new_source_version_sha256': version['source_version_sha256'],
        'source_kind': 'manual_revision', 'document_id': None,
        'operation_id': op})
    save_once(store, child_id, 'source-version', {
        'schema_version': 'sylph-tr.layer1-source-version/1.1',
        'parent_clarification_id': identity,
        'parent_source_sha256': version['original_source_sha256'],
        'new_source_sha256': version['original_source_sha256'],
        'documents': [{'id': row['id'], 'kind': row['source_kind'], 'text': row['text']}
                      for row in version['documents']],
        'request': deepcopy(request), 'source_kind': 'manual_revision',
        'operation_id': op, 'semantic_fidelity_passed': False})
    save_once(store, child_id, 'source-manifest-2', version)
    child, _ = api._build_multidocument_draft(runtime, request, child_id, version, identity,
        candidate, first['structured_output_mode'], screen['agreement'],
        compiled=compiled, transport=transport)
    child['extraction'].update(authority='manual_revision',
        parent_candidate_sha256=parent_hash,
        parent_review_sha256=review['review_sha256'] if review else None,
        **({'parent_working_review_sha256': working_review_hash}
           if working_review_hash is not None else {}))
    attempt = {'schema_version': 'sylph-tr.layer1-extraction-attempt/1.1',
        'role': 'manual_revision', 'request': deepcopy(request),
        **({'parent_working_review_sha256': working_review_hash}
           if working_review_hash is not None else {}),
        'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'original_response': first['original_response'],
        'original_response_sha256': first['original_response_sha256'],
        'parent_clarification_id': identity, 'parent_candidate_sha256': parent_hash,
        'candidate': deepcopy(candidate), 'candidate_sha256': candidate_hash,
        'inspection': {'json_passed': True, 'schema_passed': True,
            'structural_conflicts': [], 'diagnostics': [],
            'semantic_fidelity_passed': False, 'security_verified': False},
        'source_agreement_request': screen['request'],
        'raw_source_agreement_response': screen['raw_response'],
        'source_agreement': screen['agreement'], 'draft_created': True,
        'semantic_fidelity_passed': False}
    attempt['attempt_sha256'] = canonical_sha256(attempt)
    link = {'schema_version': 'sylph-tr.layer1-manual-revision/1.1',
        'operation_id': op, 'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'parent_clarification_id': identity,
        'parent_draft_sha256': draft['draft_sha256'],
        'parent_candidate_sha256': parent_hash,
        'parent_review_sha256': review['review_sha256'] if review else None,
        **({'parent_working_review_sha256': working_review_hash}
           if working_review_hash is not None else {}),
        'candidate_sha256': candidate_hash, 'child_clarification_id': child_id,
        'semantic_fidelity_passed': False, 'error': None,
        'change_evidence': deepcopy(payload['change_evidence']), **evidence}
    link['record_sha256'] = canonical_sha256(link)
    ready = {'operation_id': op, 'child_id': child_id, 'attempt': attempt,
        'draft': child, 'link_stage': 'manual-revision-1', 'link': link}
    save_once(store, identity, _stage(op, 'ready'), ready)
    return _commit(runtime, identity, op, ready)


def run_revision(runtime, identity, draft, review, payload, *, manual, language_authority=None):
    # Imported lazily to retain the public runtime entrypoints and avoid cycles.
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
    from sylph_tr.requirements.layer1_extraction import (
        SECTION_CITATION_CONTRACT_V23, anchored_extraction_schema,
    )
    from sylph_tr.requirements.layer1_source_repair import (
        inspect_candidate, build_repair_context, apply_repair_patch, repair_patch_schema)
    from sylph_tr.generation.json_schema import validate_json_schema
    from sylph_tr.requirements.layer1_language_repair import (
        build_language_repair_context, apply_language_repair_patch, language_repair_patch_schema,
    )

    store = runtime._contract_store
    first_multidoc = store.load_extraction_attempt(identity, 0)
    source_manifest = store.load_clarification(identity, 'source-manifest-2')
    documents = source_manifest.get('documents') if isinstance(source_manifest, dict) else None
    host_multidoc = isinstance(documents, list) and len(documents) > 1
    candidate_multidoc = (isinstance(first_multidoc, dict)
        and isinstance(first_multidoc.get('candidate'), dict)
        and first_multidoc['candidate'].get('schema_version') ==
            'sylph-tr.layer1-extraction/2.4')
    if first_multidoc is not None and (host_multidoc or candidate_multidoc):
        if not manual:
            from sylph_tr.runtime.api.layer1_multidocument_reviewed_repair import (
                run_multidocument_reviewed_repair,
            )
            latest_multidoc = store.load_extraction_attempt(
                identity, draft['extraction']['repair_rounds'])
            if not isinstance(latest_multidoc, dict):
                raise ValueError('layer1.repair.binding: current multidocument extraction unavailable')
            return run_multidocument_reviewed_repair(runtime, identity, draft, review,
                payload, first_multidoc, latest_multidoc, language_authority=language_authority)
        latest_multidoc = store.load_extraction_attempt(
            identity, draft['extraction']['repair_rounds'])
        if not isinstance(latest_multidoc, dict):
            raise ValueError('layer1.manual.binding: current multidocument extraction unavailable')
        return _run_multidocument_manual_revision(runtime, identity, draft, review,
            payload, first_multidoc, latest_multidoc)
    working_review = (api.get_requirement_clarification(runtime, identity).get(
        'working_statement_review_current')
        if manual and draft.get('status') == 'working_candidate' else None)
    working_review_hash = (working_review['review_sha256']
                           if working_review is not None else None)
    if manual:
        required = {'action', 'parent_draft_sha256', 'parent_candidate_sha256',
                    'parent_review_sha256', 'candidate', 'change_evidence', 'confirm_model_calls'}
        if working_review_hash is not None:
            required.add('parent_working_review_sha256')
        if (set(payload) != required or payload['confirm_model_calls'] is not True
                or payload['parent_draft_sha256'] != draft['draft_sha256']
                or payload['parent_review_sha256'] != (review['review_sha256'] if review else None)
                or (working_review_hash is not None and
                    payload['parent_working_review_sha256'] != working_review_hash)):
            raise ValueError('layer1.working_review.binding: stale working review' if
                working_review_hash is not None else
                'layer1.manual.binding: stale draft, review or model-call authorization')
    elif language_authority is not None:
        if (payload['parent_draft_sha256'] != draft['draft_sha256']
                or payload['parent_review_sha256'] != (review['review_sha256'] if review else None)
                or payload['confirm_model_calls'] is not True):
            raise ValueError('language_repair.binding: stale source review or draft')
    elif (set(payload) != {'action', 'review_sha256', 'confirm_model_calls'} or review is None
            or payload['review_sha256'] != review['review_sha256'] or payload['confirm_model_calls'] is not True):
        raise ValueError('source_review.binding: repair requires current review and model-call authorization')
    if store.load_clarification(identity, 'resolution') is not None:
        raise ValueError('source_review.immutable: resolved candidate cannot be revised in place')
    first = store.load_extraction_attempt(identity, 0)
    latest = store.load_extraction_attempt(identity, draft['extraction']['repair_rounds'])
    if not first or not latest:
        raise ValueError('layer1.manual.binding: extraction record unavailable')
    request = first.get('request') or draft['input']; source = request['natural_language']
    parent = latest['candidate']; original = first['original_response']
    shape_adoption = store.load_clarification(identity, 'shape-adoption') if manual else None
    if shape_adoption is not None:
        if (draft.get('status') != 'working_candidate'
                or draft.get('extraction', {}).get('repair_rounds') != 0):
            raise ValueError('layer1.shape_adoption.binding: adoption requires failed first pass')
        adopted = api.get_requirement_clarification(runtime, identity)
        if (adopted.get('working_candidate_origin') != 'host_shape_adoption'
                or adopted.get('shape_adoption') != shape_adoption):
            raise ValueError('layer1.shape_adoption.binding: adopted candidate changed')
        parent = adopted['revision_editor']['candidate']
    if (manual or language_authority is not None) and (payload['parent_candidate_sha256'] != canonical_sha256(parent)
                   or first['source_sha256'] != text_sha256(source)):
        raise ValueError('layer1.manual.binding: source or parent candidate changed')
    payload_hash = canonical_sha256(payload)
    existing = [r for r in operation_summaries(runtime, identity) if r['payload_sha256'] == payload_hash]
    reusable = next((r for r in existing if r['status'] != 'failed'), None)
    if reusable:
        op = reusable['operation_id']
        intent = store.load_clarification(identity, _stage(op, 'intent'))
        if (intent['source_sha256'] != text_sha256(source)
                or intent['parent_candidate_sha256'] != canonical_sha256(parent)
                or intent['schema_sha256'] != canonical_sha256(anchored_extraction_schema(source, revision='2.3'))):
            raise ValueError('layer1.operation.binding: source, parent or schema changed')
        ready = store.load_clarification(identity, _stage(op, 'ready'))
        if ready:
            return _commit(runtime, identity, op, ready)
    else:
        # Keep compatibility links immutable and reject a different revision
        # of a parent that already has a committed successor.
        if store.load_clarification(identity, 'manual-revision-1') is not None:
            raise ValueError('layer1.manual.immutable: continue from the existing child candidate')
        if any(r['status'] == 'committed' for r in operation_summaries(runtime, identity)):
            raise ValueError('source_review.immutable: continue from the existing child candidate')
        context = None
        if not manual:
            if language_authority is None and not any(r['state'] == 'confirmed_error' and 'path' in r['finding'] for r in review['findings']):
                raise ValueError('source_review.confirmed: no confirmed field error authorizes automatic repair')
            if budget_count(runtime, identity) >= 2:
                raise ValueError('source_review.limit: the original extraction has used both automatic repair attempts')
            if language_authority is not None:
                prior_failures = [store.load_clarification(identity, f'source-repair-{i}') for i in (1, 2)]
                prior = next((r.get('diagnostic') for r in reversed(prior_failures) if r and r.get('error')), None)
                context = build_language_repair_context(parent, language_authority['record'],
                    language_authority['report'], language_authority['review'], payload['relation_id'],
                    source=source, original_response=original, allowed_paths=payload['allowed_paths'],
                    round_index=budget_count(runtime, identity) + 1, previous_diagnostic=prior,
                    addition_permissions=payload.get('addition_permissions'))
            else:
                inspected = inspect_candidate(parent, source_text=source,
                    source_agreement=latest['source_agreement'], source_review=review)
                if not any(inspected['allowed'].get(k) for k in
                           ('cell_paths', 'remove_fact_ids', 'move_fact_ids', 'entity_paths')):
                    raise ValueError('layer1.repair.information_needed: confirmed findings have no authorized edit')
                context = build_repair_context(request, original, parent, inspected,
                    round_index=budget_count(runtime, identity) + 1, parent_attempt_sha256=latest['attempt_sha256'],
                    source_agreement=latest['source_agreement'], source_review=review)
        op = canonical_sha256([identity, payload_hash, len(existing)])[:24]
        intent = {'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
            'operation_id': op, 'action': payload['action'], 'payload_sha256': payload_hash,
            'payload': deepcopy(payload), 'parent_candidate_sha256': canonical_sha256(parent),
            'candidate_sha256': canonical_sha256(payload['candidate'] if manual else parent),
            'source_sha256': text_sha256(source),
            'schema_sha256': canonical_sha256(anchored_extraction_schema(source, revision='2.3')),
            **({'parent_working_review_sha256': working_review_hash}
               if working_review_hash is not None else {}),
            'context': context,
            'local_source_slot': 1 + sum(store.load_clarification(identity, f'source-repair-{i}') is not None for i in (1, 2))}
        save_once(store, identity, _stage(op, 'intent'), intent)
    prepared = store.load_clarification(identity, _stage(op, 'prepared'))
    previous = dict(vars(runtime._model_call_context))
    vars(runtime._model_call_context).clear()
    vars(runtime._model_call_context).update(workflow_id='layer1-revision-' + op,
        provider=draft['extraction']['provider'], model_call_budget=2,
        force_json_object=draft['extraction']['provider'] == 'deepseek',
        reasoning_effort=request.get('reasoning_effort', 'low'), source_text=source, retrieval_payload={})
    try:
        if prepared is None:
            candidate = parent; output = patch = receipt = evidence = None
            context = intent['context']
            try:
                if manual:
                    candidate = payload['candidate']
                    if not validate_json_schema(candidate, anchored_extraction_schema(source, revision='2.3'))['passed']:
                        raise ValueError('layer1.manual.schema: revised candidate violates extraction schema')
                    if (shape_adoption is not None and candidate == parent
                            and payload['change_evidence'] == []):
                        evidence = {'full_reconstruction': False, 'changed_entities': [],
                            'change_evidence_sha256': canonical_sha256([]),
                            'shape_adoption_sha256': shape_adoption['record_sha256']}
                    else:
                        evidence = validate_manual_revision(parent, candidate,
                            payload['change_evidence'], source)
                else:
                    slot = reserve_repair(runtime, identity, op)
                    if slot != context['round_index']:
                        raise ValueError('layer1.operation.binding: budget changed; derive a new repair context')
                    vars(runtime._model_call_context).update(node='requirement_source_repair',
                        purpose='repair_host_confirmed_source_error', round_index=slot)
                    output = _patch_call(runtime, identity, op, messages=[{'role': 'system', 'content':
                        'Repair only host-confirmed errors using source evidence and allowed paths. '
                        'Pending findings grant no authority. Use declared type-correct IDs. Preserve '
                        'specified content and behavior. Never invent storage, keys, trust or messages. '
                        'Return a versioned local patch with context_sha256, source_segment_ids and reasons; '
                        'return information_needed or unsupported when evidence is inadequate.'},
                        {'role': 'user', 'content': json.dumps({'natural_language_requirement': source,
                            'candidate': parent, 'repair_context': context}, ensure_ascii=False)}],
                        model=draft['extraction']['model'], temperature=0, max_tokens=4500, timeout_seconds=180,
                        response_schema=(language_repair_patch_schema() if language_authority is not None else repair_patch_schema()),
                        schema_name='layer1_language_repair' if language_authority is not None else 'layer1_local_repair')
                    patch = parse_durable_repair_response(runtime, output,
                        code_prefix='layer1.repair',
                        diagnostic_version='sylph-tr.layer1-source-repair-diagnostic/1.0',
                        mode_reader=api._structured_output_mode,
                        reject_mode=api._reject_silent_schema_downgrade)
                    if language_authority is not None:
                        candidate, receipt = apply_language_repair_patch(parent, patch, context,
                            language_authority['record'], language_authority['report'], language_authority['review'],
                            source=source, original_response=original)
                    else:
                        candidate, receipt = apply_repair_patch(parent, patch, context, source_text=source, original_response=original)
                    if patch['decision'] != 'patch':
                        raise ValueError('layer1.repair.' + patch['decision'] + ': ' + patch['reason'])
                    if canonical_sha256(candidate) == canonical_sha256(parent):
                        raise ValueError('layer1.repair.no_change: candidate was not modified')
                checked, _, _, provisional = api._accept_v23_candidate(request, candidate)
                if provisional is None:
                    raise ValueError('layer1.manual.transaction: candidate failed complete validation')
            except Exception as exc:
                # A transport call may have completed even when publishing its
                # result failed. Keep the intent and request checkpoint pending:
                # marking it as a normal failed repair would create a new op
                # and call the model again on retry.
                if (not manual
                        and store.load_clarification(identity, _stage(op, 'generation-request')) is not None
                        and store.load_clarification(identity, _stage(op, 'generation-result')) is None):
                    raise
                generation_diagnostic = _checked_generation_call_diagnostic(
                    store.load_clarification(identity, _stage(op, 'generation-request')),
                    store.load_clarification(identity, _stage(op, 'generation-result')))
                failure = {'operation_id': op, 'candidate': deepcopy(candidate),
                    'candidate_sha256': canonical_sha256(candidate), 'context': context,
                    'raw_patch_response': output, 'patch': patch, 'receipt': receipt,
                    'error': str(exc), 'diagnostic': getattr(exc, 'diagnostic', None) or generation_diagnostic,
                    'child_clarification_id': None, 'semantic_fidelity_passed': False}
                save_once(store, identity, _stage(op, 'failed'), failure)
                if not manual:
                    save_once(store, identity, 'source-repair-' + str(intent['local_source_slot']), failure)
                raise ValueError(str(exc)) from exc
            prepared = {'operation_id': op, 'candidate': deepcopy(candidate),
                'candidate_sha256': canonical_sha256(candidate), 'raw_patch_response': output,
                'patch': patch, 'receipt': receipt, 'evidence': evidence,
                'automatic_repair_count': budget_count(runtime, identity)}
            save_once(store, identity, _stage(op, 'prepared'), prepared)
        candidate = prepared['candidate']
        screens = [store.load_clarification(identity, _stage(op, f'screen-{i}-result')) for i in (1, 2)]
        screen = next((r for r in screens if r is not None and r['error'] is None), None)
        if screen is None:
            n = 1 + sum(r is not None for r in screens)
            if n > 2:
                raise ValueError('layer1.screen.limit: screening retry limit reached; candidate preserved')
            stage = _stage(op, f'screen-{n}-request')
            if store.load_clarification(identity, stage) is not None:
                raise ValueError('layer1.screen.uncertain: recorded call has no durable result; no automatic duplicate call')
            expected_screen_request = {'operation_id': op,
                'candidate_sha256': prepared['candidate_sha256'], 'source_sha256': text_sha256(source)}
            claim_model_request(store, identity, stage, expected_screen_request,
                binding_error='layer1.screen.binding: concurrent screening request changed',
                uncertain_error='layer1.screen.uncertain: another call owns screening reservation')
            started = time.monotonic()
            query, raw, agreement, error = api._screen_source_agreement(runtime, request, draft['extraction']['model'], candidate)
            screen = {'operation_id': op,
                'request_sha256': canonical_sha256(expected_screen_request),
                'candidate_sha256': prepared['candidate_sha256'],
                'request': query, 'raw_response': raw,
                'raw_response_sha256': canonical_sha256(raw) if raw is not None else None,
                'screen_response_diagnostic': api._source_screen_response_diagnostic(
                    runtime, raw, error), 'agreement': agreement, 'error': error,
                'elapsed_seconds': time.monotonic() - started}
            screen['screen_call_diagnostic'] = api._source_screen_call_diagnostic(screen)
            save_once(store, identity, _stage(op, f'screen-{n}-result'), screen)
            if error:
                raise ValueError(('layer1.manual.screen: ' if manual else 'layer1.agreement.failed: ') + error)
        checked, _, transport, child = api._accept_v23_candidate(request, candidate, screen['agreement'])
        if child is None:
            raise ValueError('layer1.repair.transaction: screened candidate failed complete validation')
        child_id = canonical_sha256([identity, op, prepared['candidate_sha256']])[:24]
        authority = ('host_shape_repair' if manual and shape_adoption is not None
                     and candidate == parent and payload['change_evidence'] == [] else
                     'manual_revision' if manual else
                     'automatic_language_repair' if language_authority is not None else 'automatic_source_repair')
        child['extraction'] = {'provider': draft['extraction']['provider'], 'model': draft['extraction']['model'],
            'authority': authority, 'repair_rounds': 0, 'automatic_repair_count': budget_count(runtime, identity),
            'parent_clarification_id': identity, 'parent_candidate_sha256': canonical_sha256(parent),
            'parent_review_sha256': review['review_sha256'] if review else None,
            **({'parent_working_review_sha256': working_review_hash}
               if working_review_hash is not None else {}),
            'first_pass_is_repair_success': False,
            'section_citation_contract': SECTION_CITATION_CONTRACT_V23, 'transport': transport}
        if draft['extraction'].get('object_registry'):
            from sylph_tr.requirements.object_registry import synchronize_registry
            registry = draft['extraction']['object_registry']
            child['extraction']['initial_object_registry'] = deepcopy(draft['extraction'].get('initial_object_registry', registry))
            child['extraction']['object_registry'] = synchronize_registry(registry,
                candidate['structure']['objects'], source,
                registered_handles=(prepared['receipt'] or {}).get('registered_objects', {}))
        child['clarification_id'] = child_id
        attempt = {'schema_version': 'sylph-tr.layer1-extraction-attempt/1.0', 'role': authority,
            'request': deepcopy(request), 'source_sha256': text_sha256(source),
            'original_response': original, 'original_response_sha256': canonical_sha256(original),
            'parent_clarification_id': identity, 'parent_candidate_sha256': canonical_sha256(parent),
            **({'parent_working_review_sha256': working_review_hash}
               if working_review_hash is not None else {}),
            'candidate': candidate, 'candidate_sha256': canonical_sha256(candidate), 'inspection': checked,
            'source_agreement_request': screen['request'], 'raw_source_agreement_response': screen['raw_response'],
            'source_agreement': screen['agreement'], 'draft_created': True, 'semantic_fidelity_passed': False}
        attempt['attempt_sha256'] = canonical_sha256(attempt)
        link = {'schema_version': 'sylph-tr.layer1-manual-revision/1.0' if manual else 'sylph-tr.reviewed-source-repair/1.0',
            'operation_id': op, 'source_sha256': text_sha256(source), 'parent_clarification_id': identity,
            'parent_draft_sha256': draft['draft_sha256'], 'parent_candidate_sha256': canonical_sha256(parent),
            'parent_review_sha256': review['review_sha256'] if review else None,
            **({'parent_working_review_sha256': working_review_hash}
               if working_review_hash is not None else {}),
            'candidate_sha256': canonical_sha256(candidate), 'child_clarification_id': child_id,
            'semantic_fidelity_passed': False, 'error': None, 'receipt': prepared['receipt']}
        if manual:
            link.update(change_evidence=deepcopy(payload['change_evidence']), **prepared['evidence'])
            link['record_sha256'] = canonical_sha256(link)
        ready = {'operation_id': op, 'child_id': child_id, 'attempt': attempt, 'draft': child,
            'link_stage': 'manual-revision-1' if manual else 'source-repair-' + str(intent['local_source_slot']), 'link': link}
        save_once(store, identity, _stage(op, 'ready'), ready)
        return _commit(runtime, identity, op, ready)
    finally:
        vars(runtime._model_call_context).clear(); vars(runtime._model_call_context).update(previous)
