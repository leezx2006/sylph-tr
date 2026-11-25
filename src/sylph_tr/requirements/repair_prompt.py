"""Dependency-aware repair prompts with measured bytes, never estimated tokens."""
from copy import deepcopy
import json

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.repair_context_selection import select_repair_context

PROMPT_POLICY_VERSION = 'sylph-tr.repair-prompt/2.0'
MAX_INPUT_BYTES = 100000


def budget_repair_messages(messages, schema, *, max_bytes=MAX_INPUT_BYTES, parent=None):
    result = deepcopy(messages)
    payload = json.loads(result[1]['content'])
    archived = deepcopy(payload)
    original_hash = canonical_sha256(payload)
    before_bytes = len(json.dumps(dict(messages=messages, response_schema=schema), ensure_ascii=False).encode('utf-8'))
    selection = select_repair_context(payload, parent)
    archived_omissions = deepcopy(selection['removed_records'])
    payload['editable_fields'] = [{k:v for k,v in row.items() if k != 'value_schema'}
                                  for row in payload.get('editable_fields', [])]
    # The exact schema is delivered via response_schema, not duplicated here.
    payload['field_schemas_delivery'] = 'response_schema'
    manifest = dict(policy_version=PROMPT_POLICY_VERSION, max_input_bytes=max_bytes,
        original_context_sha256=original_hash, omissions=[],
        source_delivery='complete_original_text', input_tokens='not_provider_measured',
        selection_version=selection['version'], selection_mode=selection['mode'],
        selection_audit_sha256=canonical_sha256(selection),
        diagnostic_graph_projections=len(selection['diagnostic_graph_projections']))
    payload['delivery_manifest'] = manifest
    payload['repair_context_sha256'] = '0' * 64

    def size():
        result[1]['content'] = json.dumps(payload, ensure_ascii=False)
        return len(json.dumps(dict(messages=result, response_schema=schema), ensure_ascii=False).encode('utf-8'))

    def seal_omissions():
        manifest['omitted_record_count'] = len(archived_omissions)
        manifest['omitted_records_sha256'] = canonical_sha256(archived_omissions)

    seal_omissions()
    # Required declarations, blocking/unknown diagnostics, source and quotes
    # must fit intact. Only the advisory retrieved case can be dropped here.
    # The former largest-row trimming could silently remove the actual failure.
    while size() > max_bytes - min(2048, max_bytes // 8):
        if payload.get('case_guidance', {}).get('retrieval', {}).get('selected'):
            case = payload['case_guidance']['retrieval']['selected']
            archived_omissions.append(dict(field='case_guidance.retrieval.selected',
                record_sha256=canonical_sha256(case), reason='optional_case_exceeds_budget'))
            payload['case_guidance']['retrieval']['selected'] = None
            payload['case_guidance']['retrieval']['selection_reason'] = 'whole_request_budget'
            seal_omissions()
        else:
            raise ValueError('repair.context_budget_exceeded: required source, dependencies, diagnostics and schema exceed input budget; no request sent')
    manifest['wire_bytes_upper_bound'] = max_bytes
    from sylph_tr.verification.model_call_evidence import repair_message_context
    payload['repair_context_sha256'] = canonical_sha256(repair_message_context(payload))
    after_bytes = size()
    measurements = dict(unit='utf8_bytes', scope='prepared_messages_and_response_schema_not_provider_wire',
        before=before_bytes, after=after_bytes, reduction=before_bytes-after_bytes,
        provider_tokens_before=None, provider_tokens_after=None)
    return result, {**deepcopy(manifest), 'archived_context': archived,
                    'archived_omissions': archived_omissions, 'selection_audit': selection,
                    'input_measurements': measurements,
                    'archive_authority': 'full_unsent_input_records_not_model_delivery'}


def enforce_repair_wire_budget(payload):
    size = len(json.dumps(payload, ensure_ascii=False).encode('utf-8'))
    if size > MAX_INPUT_BYTES:
        raise ValueError('repair.context_budget_exceeded: actual provider request exceeds input byte limit; no dispatch')
    return dict(policy_version=PROMPT_POLICY_VERSION, input_bytes=size, max_input_bytes=MAX_INPUT_BYTES,
                token_accounting='byte_bound_not_provider_token_or_cost_cap')
