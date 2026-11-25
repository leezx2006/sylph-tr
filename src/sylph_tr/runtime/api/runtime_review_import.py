"""Import an untrusted replacement proposal, never a confirmation receipt."""
from copy import deepcopy
import json
import re
import uuid

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.structured_requirement_review import (
    REVIEW_VERSION, HOST_QUESTION_LIMIT, build_review, decode_review_model_response, inherit_name_resolutions,
)
from sylph_tr.requirements.requirement_review_correction import correction_fields


def import_structured_review(runtime, payload):
    required = {'intent', 'clarification_id', 'draft_sha256', 'source_sha256', 'wire_proposal'}
    if set(payload) != required:
        raise ValueError('review.import.fields: exact import fields required; receipts are not proposals')
    if not isinstance(payload['clarification_id'], str) or not re.fullmatch(r'[0-9a-f]{24}', payload['clarification_id']):
        raise ValueError('review.import.parent: invalid parent ID')
    wire = payload['wire_proposal']
    try:
        size = len(json.dumps(wire, ensure_ascii=False, allow_nan=False).encode('utf-8'))
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError('review.import.format: finite bounded JSON required') from exc
    if size > 256000:
        raise ValueError('review.import.size: proposal exceeds 256000 bytes')
    # Use the same lock as confirmation. Import has no external calls and cannot
    # publish an editable child after its parent has become confirmed.
    with runtime._lock:
        from sylph_tr.runtime.api.runtime_requirement_repair import guard_manual_edit
        parent = guard_manual_edit(runtime, payload['clarification_id'])
        if parent is None:
            raise ValueError('review.import.parent: parent not found')
        if (parent.get('review_version') != REVIEW_VERSION
                or parent.get('status') not in ('extraction_invalid', 'provider_error', 'needs_outline_confirmation')
                or any(parent.get(k) for k in ('resolution_sha256', 'parent_resolution_sha256',
                    'correction_failed', 'inherited_user_targets', 'supplement_proposals', 'issue_decisions', 'source_gap_reviews'))
                or runtime._contract_store.load_clarification(payload['clarification_id'], 'resolution') is not None):
            raise ValueError('review.import.protected_parent: use targeted edits/revision for confirmed or supplemented requirements')
        body = {k: v for k, v in parent.items() if k not in ('clarification_id', 'draft_sha256', 'extraction')}
        source = parent['input']['natural_language']
        if (canonical_sha256(body) != parent.get('draft_sha256')
                or payload['draft_sha256'] != parent['draft_sha256']
                or payload['source_sha256'] != parent.get('source_sha256')
                or text_sha256(source) != payload['source_sha256']):
            raise ValueError('review.import.binding: stale parent or mismatched source')
        proposal = decode_review_model_response(wire, parent['input']['protocol_id'], source_text=source)
        # Untrusted imports cannot dismiss the questions raised against the old
        # draft. Changed/deleted addresses will be diagnosed by the same checker.
        issues = proposal['issues']
        seen = {canonical_sha256(row) for row in issues}
        for row in (parent.get('proposal') or {}).get('issues', []):
            if canonical_sha256(row) not in seen:
                issues.append(deepcopy(row))
                seen.add(canonical_sha256(row))
        if len(issues) > HOST_QUESTION_LIMIT:
            from sylph_tr.runtime.api.runtime_clarification import _review_failure
            draft = _review_failure(parent['input'], 'request_error',
                'Host question ledger capacity reached; return to the parent and explicitly resolve a batch before importing.',
                parent=parent, failed_patch=wire, reason_code='review.question_ledger_capacity')
        else:
            draft = build_review(parent['input'], proposal)
        if not draft.get('correction_failed'):
            inherit_name_resolutions(parent, draft)
        draft.update(parent_clarification_id=parent['clarification_id'], parent_draft_sha256=parent['draft_sha256'],
            import_audit={'schema_version': 'sylph-tr.review-import/1.0',
                'authority': 'untrusted_import_not_confirmation', 'wire_sha256': canonical_sha256(wire),
                'source_sha256': payload['source_sha256'], 'parent_draft_sha256': parent['draft_sha256'],
                'raw_wire_proposal': deepcopy(wire)})
        draft['correction_fields'] = correction_fields(draft)
        draft['draft_sha256'] = canonical_sha256({k:v for k,v in draft.items()
                                                if k not in ('clarification_id', 'draft_sha256', 'extraction')})
        identity = uuid.uuid4().hex[:24]
        draft['clarification_id'] = identity
        runtime._contract_store.save_clarification(identity, 'draft', draft)
        return deepcopy(draft)
