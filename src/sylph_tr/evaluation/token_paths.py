"""Offline call accounting and repair-input replay. No inference or proof dispatch."""
from collections import Counter, defaultdict
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.repair_prompt import budget_repair_messages, MAX_INPUT_BYTES, PROMPT_POLICY_VERSION


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def byte_size(value):
    return len(json.dumps(value, ensure_ascii=False).encode('utf-8'))


def _parents(directory):
    """Offline snapshots only. This does NOT authenticate or import a live draft."""
    parents = {}
    for path in sorted(Path(directory).glob('*/draft.json')):
        data = read(path)
        row = data.get('record', data)
        identity = row.get('draft_sha256')
        if identity:
            if identity in parents and parents[identity] != row:
                raise ValueError('conflicting archived parent identity: ' + identity)
            parents[identity] = row
    return parents


def analyze_token_paths(call_root, *, parent_root=None, max_bytes=MAX_INPUT_BYTES):
    """Count unique calls; missing usage stays unknown, never a measured zero."""
    call_root = Path(call_root)
    parents = _parents(parent_root) if parent_root else {}
    seen, stages, repairs, errors = {}, defaultdict(Counter), [], []
    manifest = []
    duplicates = 0
    for path in sorted(call_root.rglob('evidence.json')):
        row = read(path)
        identity = row.get('model_call_id', row.get('call_id'))
        if not identity:
            errors.append(dict(path=str(path), reason='missing_call_identity'))
            continue
        # Export copies may have different artifact_directory values.
        content = {k: v for k, v in row.items() if k != 'artifact_directory'}
        digest = canonical_sha256(content)
        if identity in seen:
            if seen[identity] != digest:
                raise ValueError('conflicting call identity: ' + identity)
            duplicates += 1
            continue
        seen[identity] = digest
        stage = stages[(row.get('model', 'unknown'), row.get('purpose', 'unknown'))]
        if row.get('provider_called') is False:
            stage['denied_calls'] += 1
            continue
        stage['calls'] += 1
        request_path, response_path = path.with_name('request.json'), path.with_name('response.json')
        request = read(request_path) if request_path.exists() else None
        response = read(response_path) if response_path.exists() else None
        reported = response.get('usage') if isinstance(response, dict) else None
        complete_usage = isinstance(reported, dict) and all(type(reported.get(k)) is int and reported[k] >= 0
            for k in ('prompt_tokens', 'completion_tokens', 'total_tokens'))
        if not complete_usage:
            stage['usage_missing_calls'] += 1
        else:
            stage['usage_complete_calls'] += 1
        if isinstance(reported, dict):
            for key in ('prompt_tokens', 'completion_tokens', 'total_tokens'):
                value = reported.get(key)
                if type(value) is int and value >= 0:
                    stage['observed_' + key] += value
                    stage[key + '_known_calls'] += 1
                    if row.get(key) != value:
                        errors.append(dict(call_id=identity, reason='ledger_response_usage_mismatch', field=key))
            cached = reported.get('prompt_cache_hit_tokens', reported.get('cached_tokens'))
            if type(cached) is int and cached >= 0:
                stage['observed_cached_tokens'] += cached
        for field, payload in (('request_sha256', request), ('response_sha256', response)):
            if payload is not None and row.get(field) is not None and row[field] != canonical_sha256(payload):
                errors.append(dict(call_id=identity, reason='artifact_hash_mismatch', field=field))
        manifest.append(dict(call_id=identity, evidence_sha256=canonical_sha256(row),
            request_sha256=canonical_sha256(request) if request is not None else None,
            response_sha256=canonical_sha256(response) if response is not None else None))
        if row.get('purpose') != 'correct_requirement_extraction':
            continue
        record = dict(call_id=identity, workflow_id=row.get('workflow_id'), path=str(path),
            observed_original_prompt_tokens=reported.get('prompt_tokens') if isinstance(reported, dict) else None,
            proposed_prompt_tokens=None, model_quality_effect='not_measured')
        repairs.append(record)
        try:
            wire = request['messages']
            # The current HTTP adapter prepends a JSON output-contract message.
            contract = json.loads(wire[0]['content'])
            schema = contract['response_schema']
            messages = deepcopy(wire[1:])
            if len(messages) != 2 or messages[1].get('role') != 'user':
                raise ValueError('unsupported_prompt_envelope')
            payload = json.loads(messages[1]['content'])
            record['parent_draft_sha256'] = payload['parent_draft_sha256']
            record['prepared_bytes_before'] = byte_size(dict(messages=messages, response_schema=schema))
            parent = parents.get(payload['parent_draft_sha256'])
            if parent is None:
                record['status'] = 'missing_parent_snapshot'
                continue
            if parent.get('source_sha256') != text_sha256(payload['natural_language_requirement']):
                raise ValueError('parent_source_hash_mismatch')
            record['parent_snapshot_sha256'] = canonical_sha256(parent)
            proposed, audit = budget_repair_messages(messages, schema, parent=parent, max_bytes=max_bytes)
            sent = json.loads(proposed[1]['content'])
            # Assert the projection has not changed its source, supplement,
            # editable targets or values. Schema is the same object above.
            for key in ('natural_language_requirement', 'user_supplement_for_proposal', 'allowed_targets', 'parent_draft_sha256'):
                if sent.get(key) != payload.get(key):
                    raise ValueError('immutable_prompt_field_changed:' + key)
            expected_fields = [{k: v for k, v in r.items() if k != 'value_schema'} for r in payload.get('editable_fields', [])]
            if sent['editable_fields'] != expected_fields:
                raise ValueError('editable_fields_changed')
            record.update(status='prepared_offline', prepared_bytes_after=audit['input_measurements']['after'],
                selection_mode=audit['selection_audit']['mode'],
                fallback_reasons=audit['selection_audit'].get('fallback_reasons', []),
                selected_objects=audit['selection_audit'].get('selected_objects'),
                available_objects=audit['selection_audit'].get('available_objects'),
                diagnostics_before=len(payload.get('diagnostics', [])), diagnostics_after=len(sent['diagnostics']),
                projected_diagnostic_graphs=audit['diagnostic_graph_projections'],
                removed_records=audit['omitted_record_count'],
                input_measurements=audit['input_measurements'],
                selection_audit_sha256=canonical_sha256(audit['selection_audit']),
                proposed_messages_sha256=canonical_sha256(proposed))
        except (ValueError, KeyError, TypeError) as exc:
            record.update(status='budget_blocked' if str(exc).startswith('repair.context_budget_exceeded:') else 'replay_error',
                          reason=str(exc))
    paired = [r for r in repairs if r['status'] == 'prepared_offline']
    before = sum(r['prepared_bytes_before'] for r in paired)
    after = sum(r['prepared_bytes_after'] for r in paired)
    package = Path(__file__).resolve().parents[1]
    implementation = {name: hashlib.sha256((package/name).read_bytes()).hexdigest() for name in (
        'evaluation/token_paths.py', 'requirements/repair_prompt.py', 'requirements/repair_context_selection.py',
        'requirements/review_dependencies.py', 'compiler/semantic_analysis.py')}
    return dict(schema_version='sylph-tr.token-path-audit/1.0', prompt_policy_version=PROMPT_POLICY_VERSION,
        implementation_sha256=implementation,
        measurement='offline_utf8_bytes_and_original_provider_reported_usage',
        limits=['not_a_token_savings_measurement', 'not_a_generation_quality_experiment',
                'archived_parents_not_authenticated_for_live_execution',
                'stages_may_belong_to_different_experimental_arms_not_one_pipeline',
                'only_model_call_evidence_json_supported_not_codex_cli_call_records'],
        unique_calls=len(seen), duplicate_copies_ignored=duplicates, accounting_errors=errors,
        evidence_manifest_sha256=canonical_sha256(manifest), evidence_manifest=manifest,
        stages=[dict(model=model, purpose=purpose, **counts) for (model, purpose), counts in sorted(stages.items())],
        repair_replays=repairs, replay_summary=dict(attempted=len(repairs), paired=len(paired),
            statuses=dict(Counter(r['status'] for r in repairs)),
            paired_before_bytes=before, paired_after_bytes=after,
            paired_reduction_percent=round(100 * (before-after)/before, 2) if before else None,
            token_savings=None, generation_success_change=None))
