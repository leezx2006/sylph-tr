"""Resume a host-confirmed 2.4 source repair without rewriting its parent."""
from copy import deepcopy
import json
import time

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_multi_source_extraction import (
    compile_multidocument_extraction, multidocument_extraction_schema,
)
from sylph_tr.requirements.layer1_multidocument_source_repair import (
    DIAGNOSTIC_VERSION,
    apply_multidocument_source_repair_patch,
    build_multidocument_source_repair_context,
    multidocument_source_repair_patch_schema,
)
from sylph_tr.requirements.layer1_source_versions import validate_source_version
from sylph_tr.requirements.source_review import validate_review
from sylph_tr.runtime.api.layer1_repair_response import parse_durable_repair_response
from sylph_tr.requirements.layer1_language_repair import (
    build_language_repair_context, apply_language_repair_patch, language_repair_patch_schema,
)


def run_multidocument_reviewed_repair(runtime, identity, draft, review,
                                      payload, first, latest, *, language_authority=None):
    from sylph_tr.runtime.api import runtime_clarification as api
    from sylph_tr.runtime.api.layer1_workflow import (
        _commit, _patch_call, _stage, budget_count, operation_summaries,
        reserve_repair, save_once, claim_model_request,
    )

    store = runtime._contract_store
    review_hash = review['review_sha256'] if review is not None else None
    if language_authority is not None:
        required = {'action', 'relation_id', 'relation_review_sha256', 'parent_draft_sha256',
                    'parent_candidate_sha256', 'parent_review_sha256', 'allowed_paths', 'confirm_model_calls'}
        valid_permission = (set(payload) in (required, required | {'addition_permissions'})
            and payload['action'] == 'repair_language_relation'
            and payload['parent_draft_sha256'] == draft['draft_sha256']
            and payload['parent_review_sha256'] == review_hash
            and payload['parent_candidate_sha256'] == canonical_sha256(latest.get('candidate'))
            and payload['relation_review_sha256'] == language_authority['review']['review_sha256'])
    else:
        valid_permission = (set(payload) == {'action', 'review_sha256', 'confirm_model_calls'}
            and payload['action'] == 'repair_source' and review is not None
            and payload['review_sha256'] == review_hash)
    if (not valid_permission or payload['confirm_model_calls'] is not True
            or (draft.get('status') == 'working_candidate' and language_authority is None)
            or store.load_clarification(identity, 'resolution') is not None):
        raise ValueError('source_review.binding: current draft, review and call authorization required')
    version = validate_source_version(store.load_clarification(identity, 'source-manifest-2'))
    parent = latest.get('candidate')
    request = first['request']
    original = first['original_response']
    if (not isinstance(parent, dict)
            or latest.get('draft_created') is not (draft.get('status') != 'working_candidate')
            or latest.get('candidate_sha256') != canonical_sha256(parent)
            or latest.get('source_sha256') != version['original_source_sha256']
            or latest.get('source_version_sha256') != version['source_version_sha256']
            or latest.get('attempt_sha256') != canonical_sha256({
                key: value for key, value in latest.items() if key != 'attempt_sha256'})
            or first.get('source_version_sha256') != version['source_version_sha256']
            or first.get('original_response_sha256') != canonical_sha256(original)):
        raise ValueError('layer1.multidocument_source_repair.binding: extraction changed')
    agreement = latest.get('source_agreement')
    if review is not None:
        validate_review(review, parent, version, agreement)
    authority = 'automatic_language_repair' if language_authority is not None else 'automatic_source_repair'

    def make_context(round_index, previous_diagnostic=None):
        if language_authority is not None:
            return build_language_repair_context(parent, language_authority['record'],
                language_authority['report'], language_authority['review'], payload['relation_id'],
                source=version, original_response=original, allowed_paths=payload['allowed_paths'],
                addition_permissions=payload.get('addition_permissions'), round_index=round_index,
                previous_diagnostic=previous_diagnostic)
        return build_multidocument_source_repair_context(parent, version, original,
            review, agreement, round_index=round_index, parent_attempt_sha256=latest['attempt_sha256'])

    payload_hash = canonical_sha256(payload)
    existing = [row for row in operation_summaries(runtime, identity)
                if row['action'] == payload['action'] and row['payload_sha256'] == payload_hash]
    reusable = next((row for row in existing if row['status'] != 'failed'), None)
    if reusable is not None:
        op = reusable['operation_id']
        intent = store.load_clarification(identity, _stage(op, 'intent'))
        context = intent['context']
        expected = make_context(context['round_index'], context.get('previous_diagnostic'))
        if (context != expected or intent.get('payload_sha256') != payload_hash
                or intent.get('parent_candidate_sha256') != canonical_sha256(parent)
                or intent.get('schema_sha256') != context['schema_sha256']):
            raise ValueError('layer1.multidocument_source_repair.binding: saved operation changed')
        ready = store.load_clarification(identity, _stage(op, 'ready'))
        if ready is not None:
            return _commit(runtime, identity, op, ready)
    else:
        if any(row['status'] == 'committed' for row in operation_summaries(runtime, identity)):
            raise ValueError('source_review.immutable: continue from the existing child')
        if budget_count(runtime, identity) >= 2:
            raise ValueError('source_review.limit: the original extraction has used both automatic repair attempts')
        previous_failure = (store.load_clarification(identity,
            _stage(existing[-1]['operation_id'], 'failed')) if existing else None) or {}
        context = make_context(budget_count(runtime, identity) + 1, previous_failure.get('diagnostic'))
        op = canonical_sha256([identity, 'multidocument_reviewed_source_repair',
                               payload_hash, len(existing), context['context_sha256']])[:24]
        intent = {'schema_version': 'sylph-tr.layer1-repair-operation/1.0',
            'operation_id': op, 'action': payload['action'], 'payload_sha256': payload_hash,
            'parent_candidate_sha256': canonical_sha256(parent),
            'parent_attempt_sha256': latest['attempt_sha256'],
            'source_sha256': version['original_source_sha256'],
            'source_version_sha256': version['source_version_sha256'],
            'schema_sha256': context['schema_sha256'],
            'diagnostics_sha256': context.get('diagnostics_sha256', canonical_sha256(
                language_authority['report']['diagnostics']) if language_authority is not None else None),
            'allowed_scope_sha256': context['allowed_scope_sha256'],
            'review_sha256': review_hash, 'context': context,
            **({'relation_review_sha256': language_authority['review']['review_sha256']}
               if language_authority is not None else {})}
        save_once(store, identity, _stage(op, 'intent'), intent)
    prepared = store.load_clarification(identity, _stage(op, 'prepared'))
    previous = dict(vars(runtime._model_call_context))
    vars(runtime._model_call_context).clear()
    vars(runtime._model_call_context).update(workflow_id='layer1-revision-' + op,
        provider=request['provider'], model_call_budget=2,
        force_json_object=request['provider'] == 'deepseek',
        reasoning_effort=request.get('reasoning_effort', 'low'),
        source_text=request['natural_language'], retrieval_payload={})
    try:
        if prepared is None:
            slot = reserve_repair(runtime, identity, op)
            if slot != context['round_index']:
                raise ValueError('layer1.multidocument_source_repair.binding: budget changed')
            vars(runtime._model_call_context).update(node='requirement_source_repair',
                purpose='repair_host_confirmed_multidocument_source_error', round_index=slot)
            output = patch = receipt = None
            revised = parent
            try:
                output = _patch_call(runtime, identity, op, messages=[
                    {'role': 'system', 'content':
                        'Repair only the host-confirmed source contradictions at the allowed paths. '
                        'For relation repair, append only the explicitly permitted entity IDs and types. '
                        'Preserve all other facts, status, objects, relationships and document authority. '
                        'Each edit must cite the target entity\'s own source document and list affected '
                        'references. A citation gives location, not permission to invent meaning. '
                        'Return information_needed or unsupported when the cited text is inadequate.'},
                    {'role': 'user', 'content': json.dumps({
                        'source_documents': version['documents'], 'candidate': parent,
                        'repair_context': context,
                        'previous_repair': (store.load_clarification(identity,
                            _stage(existing[-1]['operation_id'], 'failed')) if existing else None)},
                        ensure_ascii=False)}],
                    model=draft['extraction']['model'], temperature=0,
                    max_tokens=4500, timeout_seconds=180,
                    response_schema=(language_repair_patch_schema() if language_authority is not None
                                     else multidocument_source_repair_patch_schema()),
                    schema_name=('layer1_language_repair' if language_authority is not None
                                 else 'layer1_multidocument_reviewed_source_repair'))
                patch = parse_durable_repair_response(runtime, output,
                    code_prefix='layer1.multidocument_source_repair',
                    diagnostic_version=DIAGNOSTIC_VERSION,
                    mode_reader=api._structured_output_mode,
                    reject_mode=api._reject_silent_schema_downgrade)
                if existing:
                    last = store.load_clarification(identity,
                        _stage(existing[-1]['operation_id'], 'failed')) or {}
                    if (last.get('patch') and last.get('error')
                            and api._same_repair_edits(patch.get('edits'), last['patch'].get('edits'))):
                        raise ValueError('layer1.multidocument_source_repair.no_progress: repeated failed edits')
                if language_authority is not None:
                    revised, receipt = apply_language_repair_patch(parent, patch, context,
                        language_authority['record'], language_authority['report'], language_authority['review'],
                        source=version, original_response=original)
                else:
                    revised, receipt = apply_multidocument_source_repair_patch(
                        parent, patch, context, version, original, review, agreement)
                if patch['decision'] != 'patch':
                    raise ValueError('layer1.multidocument_source_repair.' +
                                     patch['decision'] + ': ' + patch['reason'])
            except Exception as exc:
                if (store.load_clarification(identity, _stage(op, 'generation-request')) is not None
                        and store.load_clarification(identity, _stage(op, 'generation-result')) is None):
                    raise
                save_once(store, identity, _stage(op, 'failed'), {
                    'operation_id': op, 'candidate': deepcopy(revised),
                    'candidate_sha256': canonical_sha256(revised),
                    'raw_patch_response': output, 'patch': patch, 'receipt': receipt,
                    'error': str(exc), 'diagnostic': deepcopy(getattr(exc, 'diagnostic', None)),
                    'semantic_fidelity_passed': False})
                raise
            prepared = {'operation_id': op, 'candidate': deepcopy(revised),
                'candidate_sha256': canonical_sha256(revised),
                'raw_patch_response': output, 'patch': patch, 'receipt': receipt,
                'parent_candidate_sha256': canonical_sha256(parent),
                'review_sha256': review_hash}
            save_once(store, identity, _stage(op, 'prepared'), prepared)
        revised = prepared['candidate']
        if (prepared.get('candidate_sha256') != canonical_sha256(revised)
                or prepared.get('parent_candidate_sha256') != canonical_sha256(parent)
                or prepared.get('review_sha256') != review_hash):
            raise ValueError('layer1.multidocument_source_repair.binding: prepared candidate changed')
        screen = None
        for number in (1, 2):
            saved = store.load_clarification(identity, _stage(op, f'screen-{number}-result'))
            if saved is not None and saved.get('error') is None:
                screen = saved
                break
        if screen is None:
            number = 1 + sum(store.load_clarification(identity,
                _stage(op, f'screen-{i}-result')) is not None for i in (1, 2))
            if number > 2:
                raise ValueError('layer1.screen.limit: screening retry limit reached; candidate preserved')
            screen_stage = _stage(op, f'screen-{number}-request')
            expected_request = {'operation_id': op,
                'candidate_sha256': canonical_sha256(revised),
                'source_version_sha256': version['source_version_sha256'],
                'review_sha256': review_hash}
            recorded = store.load_clarification(identity, screen_stage)
            if recorded is not None:
                if recorded != expected_request:
                    raise ValueError('layer1.multidocument_source_repair.binding: screen request changed')
                raise ValueError('layer1.multidocument_source_repair.uncertain: screen result not durable')
            claim_model_request(store, identity, screen_stage, expected_request,
                binding_error='layer1.multidocument_source_repair.binding: concurrent screen request changed',
                uncertain_error='layer1.multidocument_source_repair.uncertain: another call owns screening reservation')
            started = time.monotonic()
            query, raw, agreement_after, error = api._screen_source_agreement(runtime,
                request, draft['extraction']['model'], revised, source_version=version)
            screen = {'operation_id': op, 'request': query, 'raw_response': raw,
                'raw_response_sha256': canonical_sha256(raw) if raw is not None else None,
                'screen_response_diagnostic': api._source_screen_response_diagnostic(
                    runtime, raw, error),
                'agreement': agreement_after, 'error': error,
                'elapsed_seconds': time.monotonic() - started,
                'candidate_sha256': canonical_sha256(revised),
                'source_version_sha256': version['source_version_sha256']}
            save_once(store, identity, _stage(op, f'screen-{number}-result'), screen)
            if error:
                raise ValueError('layer1.agreement.failed: ' + error)
        api._checked_source_screen_response_diagnostic(
            runtime, screen, 'layer1.multidocument_source_repair.binding')
        if (screen.get('candidate_sha256') != canonical_sha256(revised)
                or screen.get('source_version_sha256') != version['source_version_sha256']
                or screen.get('operation_id') != op or screen.get('error') is not None):
            raise ValueError('layer1.multidocument_source_repair.binding: screen result changed')
        from sylph_tr.requirements.source_agreement import (
            build_source_agreement_request, validate_source_agreement_response, source_agreement_revision,
        )
        expected_query = build_source_agreement_request(revised, version,
            revision=source_agreement_revision(screen['request']))
        if screen['request'] != expected_query:
            raise ValueError('layer1.multidocument_source_repair.binding: screen query changed')
        validated = validate_source_agreement_response(expected_query, screen['agreement'])
        if validated != screen['agreement']:
            raise ValueError('layer1.multidocument_source_repair.binding: screen agreement changed')
        child_id = canonical_sha256([identity, op, prepared['candidate_sha256']])[:24]
        save_once(store, child_id, 'source-lineage', {
            'schema_version': 'sylph-tr.layer1-source-lineage/1.1',
            'parent_clarification_id': identity,
            'parent_candidate_sha256': canonical_sha256(parent),
            'parent_source_sha256': version['original_source_sha256'],
            'parent_source_version_sha256': version['source_version_sha256'],
            'new_source_sha256': version['original_source_sha256'],
            'new_source_version_sha256': version['source_version_sha256'],
            'source_kind': authority, 'document_id': None,
            'operation_id': op})
        save_once(store, child_id, 'source-version', {
            'schema_version': 'sylph-tr.layer1-source-version/1.1',
            'parent_clarification_id': identity,
            'parent_source_sha256': version['original_source_sha256'],
            'new_source_sha256': version['original_source_sha256'],
            'documents': [{'id': row['id'], 'kind': row['source_kind'], 'text': row['text']}
                          for row in version['documents']],
            'request': deepcopy(request), 'source_kind': authority,
            'operation_id': op, 'semantic_fidelity_passed': False})
        save_once(store, child_id, 'source-manifest-2', version)
        compiled, transport = compile_multidocument_extraction(revised, source_version=version)
        child, _ = api._build_multidocument_draft(runtime, request, child_id, version,
            identity, revised, first['structured_output_mode'], screen['agreement'],
            compiled=compiled, transport=transport)
        child['extraction'].update(authority=authority,
            parent_candidate_sha256=canonical_sha256(parent),
            parent_review_sha256=review_hash,
            automatic_repair_count=budget_count(runtime, identity))
        attempt = {'schema_version': 'sylph-tr.layer1-extraction-attempt/1.1',
            'role': authority, 'request': deepcopy(request),
            'source_sha256': version['original_source_sha256'],
            'source_version_sha256': version['source_version_sha256'],
            'original_response': original,
            'original_response_sha256': first['original_response_sha256'],
            'parent_clarification_id': identity,
            'parent_candidate_sha256': canonical_sha256(parent),
            'parent_attempt_sha256': latest['attempt_sha256'],
            'candidate': deepcopy(revised),
            'candidate_sha256': canonical_sha256(revised),
            'repair_context': context, 'raw_patch_response': prepared['raw_patch_response'],
            'patch': prepared['patch'], 'receipt': prepared['receipt'],
            'inspection': {'json_passed': True, 'schema_passed': True,
                'structural_conflicts': [], 'diagnostics': [],
                'semantic_fidelity_passed': False, 'security_verified': False},
            'source_agreement_request': screen['request'],
            'raw_source_agreement_response': screen['raw_response'],
            'source_agreement': screen['agreement'], 'draft_created': True,
            'semantic_fidelity_passed': False}
        attempt['attempt_sha256'] = canonical_sha256(attempt)
        link = {'schema_version': 'sylph-tr.reviewed-source-repair/1.1',
            'operation_id': op, 'source_sha256': version['original_source_sha256'],
            'source_version_sha256': version['source_version_sha256'],
            'parent_clarification_id': identity,
            'parent_draft_sha256': draft['draft_sha256'],
            'parent_candidate_sha256': canonical_sha256(parent),
            'parent_review_sha256': review_hash,
            'candidate_sha256': canonical_sha256(revised),
            'child_clarification_id': child_id,
            'receipt_sha256': prepared['receipt']['receipt_sha256'],
            'semantic_fidelity_passed': False, 'error': None}
        link['record_sha256'] = canonical_sha256(link)
        ready = {'operation_id': op, 'child_id': child_id, 'attempt': attempt,
            'draft': child, 'link_stage': ('source-repair-' + str(context['round_index'])
                if language_authority is not None else 'source-repair-1'), 'link': link}
        save_once(store, identity, _stage(op, 'ready'), ready)
        return _commit(runtime, identity, op, ready)
    finally:
        vars(runtime._model_call_context).clear()
        vars(runtime._model_call_context).update(previous)
