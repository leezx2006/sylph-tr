"""Six-section editable source review, not an IR or a fidelity certificate.

Uses the existing clarification store/receipt and canonical generation input.
Quotes establish provenance, not entailment. No implicit protocol completion.
"""
from copy import deepcopy
import json
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_clarification import VERSION
from sylph_tr.generation.planning.signature_source_admission import validate_task_mode

KIND = 'protocol_requirement_outline'
FROZEN_FIELDS = frozenset({'requirement_environment', 'fixed_semantic_action_plan', 'document_contract'})
SECTIONS = {
    'participants': 'Participants, roles and duties',
    'cryptography': 'Cryptographic operations and signed/MACed/transcript fields',
    'initial_trust': 'Initial knowledge, key ownership and trust sources',
    'interaction': 'Ordered messages, checks and accept/reject conditions',
    'state_and_threat': 'State lifecycle, freshness, attacker and compromise conditions',
    'goals': 'Functional requirements and requested security properties',
}


def validate_outline_request(payload):
    allowed = {'intent', 'natural_language', 'protocol_id', 'task_mode', 'provider',
               'model', 'reasoning_effort', 'confirm_model_calls', 'outline_format',
               'source_agreement_gate', 'object_registry_gate'} | FROZEN_FIELDS
    if set(payload) - allowed or payload.get('intent') != 'extract_protocol_requirements':
        raise ValueError('outline.input: unsupported or frozen-task fields')
    if payload.get('confirm_model_calls') is not True:
        raise ValueError('outline.confirmation: explicitly authorize the extraction call')
    source = payload.get('natural_language')
    if not isinstance(source, str) or not source.strip() or len(source) > 40000:
        raise ValueError('outline.source: require 1-40000 characters')
    if source != source.strip():
        raise ValueError('outline.source.whitespace: remove outer whitespace explicitly before extraction; source must not be silently rebound')
    from sylph_tr.requirements.layer1_source_language import validate_new_english_source
    validate_new_english_source(source)
    protocol = payload.get('protocol_id')
    if not isinstance(protocol, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,127}', protocol):
        raise ValueError('outline.protocol_id: ASCII identifier required')
    validate_task_mode(payload.get('task_mode'))
    if payload.get('outline_format', 'structured_v1') not in ('structured_v1', 'structured_v2_1', 'structured_v2_2', 'structured_v2_3', 'legacy_v1', 'semantic_plan_review'):
        raise ValueError('outline.format: unsupported outline format')
    if ('source_agreement_gate' in payload and
            (type(payload['source_agreement_gate']) is not bool
             or payload.get('outline_format') != 'structured_v2_3')):
        raise ValueError('outline.agreement: source agreement screening requires structured_v2_3')
    if ('object_registry_gate' in payload and (type(payload['object_registry_gate']) is not bool
            or payload.get('outline_format') != 'structured_v2_3')):
        raise ValueError('outline.registry: object registry requires structured_v2_3')
    if payload.get('provider') not in ('codex_app_cli', 'deepseek'):
        raise ValueError('outline.provider: unsupported')
    if payload.get('reasoning_effort', 'low') not in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh'):
        raise ValueError('outline.reasoning: unsupported')
    model = payload.get('model')
    if model is not None and (not isinstance(model, str) or not model.strip() or len(model) > 128):
        raise ValueError('outline.model: invalid')
    if FROZEN_FIELDS & payload.keys():
        if not FROZEN_FIELDS <= payload.keys() or payload['task_mode'] != 'model_existing':
            raise ValueError('outline.frozen: all three frozen artifacts and model_existing are required')
        from sylph_tr.requirements.protocol_document_contract import frozen_document_model_admission
        from sylph_tr.requirements.requirement_clarification import require_resolved_document
        from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
        require_resolved_document(payload['document_contract'], source_text=source)
        environment = validate_requirement_environment(payload['requirement_environment'])
        if environment.protocol_id != protocol:
            raise ValueError('outline.frozen: protocol_id differs from frozen environment')
        frozen_document_model_admission(source_text=source, task_mode=payload['task_mode'],
            document_contract=payload['document_contract'], requirement_environment=environment.normalized,
            semantic_action_plan=payload['fixed_semantic_action_plan'])


def outline_schema(*, legacy=False):
    row = {'type': 'object', 'additionalProperties': False, 'required': ['text', 'quotes', 'question'],
           'properties': {'text': {'type': 'string'}, 'quotes': {'type': 'array', 'items': {'type': 'string'}},
                          'question': {'type': 'string'}}}
    result = {'type': 'object', 'additionalProperties': False, 'required': ['sections'],
            'properties': {'sections': {'type': 'object', 'additionalProperties': False,
                'required': list(SECTIONS), 'properties': {key: deepcopy(row) for key in SECTIONS}}}}
    if not legacy:
        from sylph_tr.requirements.layer1_schema import STRUCTURE_VERSION_11, STRUCTURE_VERSION_12, structure_schema
        result['required'].append('structure')
        result['properties']['structure'] = {'anyOf': [
            structure_schema(), structure_schema(version=STRUCTURE_VERSION_11),
            structure_schema(version=STRUCTURE_VERSION_12)]}
    return result


def build_outline(payload, proposal, *, section_source_spans=None, source_version=None):
    validate_outline_request(payload)
    if isinstance(proposal, dict) and ('review_version' in proposal or 'semantic_plan' in proposal):
        from sylph_tr.requirements.structured_requirement_review import build_review
        return build_review(payload, proposal)
    if payload.get('outline_format') == 'semantic_plan_review':
        raise ValueError('outline.output: semantic_plan_review requires a versioned semantic proposal')
    structured = payload.get('outline_format', 'structured_v1') != 'legacy_v1'
    if not isinstance(proposal, dict) or set(proposal) != ({'sections', 'structure'} if structured else {'sections'}):
        raise ValueError('outline.output: only six public sections allowed')
    rows = proposal['sections']
    if not isinstance(rows, dict) or set(rows) != set(SECTIONS):
        raise ValueError('outline.sections: exactly six sections required')
    source = payload['natural_language']
    source_documents = [{'id': 'original', 'kind': 'original', 'text': source}]
    documents_by_id = {'original': source}
    if source_version is not None:
        from sylph_tr.requirements.layer1_multi_source_extraction import source_version_documents
        from sylph_tr.requirements.layer1_source_versions import validate_source_version

        source_version = validate_source_version(source_version)
        if (source_version['original_source_sha256'] != text_sha256(source)
                or payload.get('outline_format') != 'structured_v2_3'
                or section_source_spans is None):
            raise ValueError('outline.source_version: matching original and host section positions required')
        source_documents = source_version_documents(source_version)
        documents_by_id = {row['id']: row['text'] for row in source_documents}
    if section_source_spans is not None and (not isinstance(section_source_spans, dict) or set(section_source_spans) != set(SECTIONS)):
        raise ValueError('outline.source_spans: exactly six host section positions required')
    sections = {}
    for key in SECTIONS:
        row = rows[key]
        if not isinstance(row, dict) or set(row) != {'text', 'quotes', 'question'}:
            raise ValueError('outline.section: invalid fields')
        if any(not isinstance(row[field], str) or len(row[field]) > 3000 for field in ('text', 'question')):
            raise ValueError('outline.section: bounded text required')
        quotes = row['quotes']
        section_citation_limit = 64 if payload.get('outline_format') == 'structured_v2_3' else 12
        if not isinstance(quotes, list) or len(quotes) > section_citation_limit or any(
            not isinstance(q, str) or not q.strip() or
            not any(q in document for document in documents_by_id.values()) for q in quotes):
            raise ValueError('outline.quote: exact source quotation required')
        if row['text'].strip() and not quotes:
            raise ValueError('outline.quote: extracted statements require provenance')
        spans = ([] if source_version is not None else
                 [{'start': source.index(q), 'end': source.index(q) + len(q), 'quote': q}
                  for q in dict.fromkeys(quotes)])
        if section_source_spans is not None:
            spans = section_source_spans[key]
            if not isinstance(spans, list) or len(spans) != len(quotes):
                raise ValueError('outline.source_spans: host positions must match section quotes')
            for span, quote in zip(spans, quotes):
                expected_span_keys = ({'start', 'end', 'quote', 'document_id'} if source_version is not None
                                      else {'start', 'end', 'quote'})
                if (not isinstance(span, dict) or set(span) != expected_span_keys
                        or type(span['start']) is not int or type(span['end']) is not int
                        or (source_version is not None and span['document_id'] not in documents_by_id)
                        or not 0 <= span['start'] < span['end'] <= len(
                            documents_by_id[span['document_id']] if source_version is not None else source)
                        or span['quote'] != quote or (documents_by_id[span['document_id']]
                            if source_version is not None else source)[span['start']:span['end']] != quote):
                    raise ValueError('outline.source_spans: exact source position and quotation required')
        sections[key] = {**deepcopy(row), 'status': 'proposed' if row['text'].strip() else 'unknown', 'source_spans': deepcopy(spans)}
    body = {'schema_version': VERSION, 'review_kind': KIND, 'status': 'needs_outline_confirmation',
        'input': {key: deepcopy(payload[key]) for key in ('natural_language', 'protocol_id', 'task_mode', *sorted(FROZEN_FIELDS)) if key in payload},
        'source_sha256': text_sha256(source), 'sections': sections,
        'accepted': False, 'semantic_fidelity_passed': False,
        'coverage': 'model_proposal_requires_user_review_not_exhaustive_or_certified',
        'ready_to_resolve': True}
    if source_version is not None:
        body['source_manifest'] = deepcopy(source_version)
    if structured:
        from sylph_tr.requirements.layer1_bundle import validate_structure, check_structure
        from sylph_tr.requirements.layer1_schema import (
            FIELDS, STRUCTURE_VERSION_11, STRUCTURE_VERSION_12, STRUCTURE_VERSION_13)
        if (payload.get('outline_format') in ('structured_v2_1', 'structured_v2_2')
                and proposal['structure'].get('schema_version') != STRUCTURE_VERSION_11):
            raise ValueError('outline.structure_version: structured_v2_1/v2_2 requires structure 1.1')
        if (payload.get('outline_format') == 'structured_v2_3'
                and proposal['structure'].get('schema_version') != (
                    STRUCTURE_VERSION_13 if source_version is not None else STRUCTURE_VERSION_12)):
            raise ValueError('outline.structure_version: incompatible structured source version')
        body['structure'] = validate_structure(proposal['structure'], source_documents)
        body['structure_fields'] = deepcopy(FIELDS)
        body['consistency'] = check_structure(body['structure'])
    body['draft_sha256'] = canonical_sha256(body)
    return body


def _historical_key_report(fresh):
    """Replay the previous checker only for exact historical hash validation."""
    from sylph_tr.requirements.layer1_checks import check_structure
    legacy = deepcopy(fresh)
    legacy['consistency'] = check_structure(legacy['structure'], _legacy_key_semantics=True)
    legacy['draft_sha256'] = canonical_sha256({key: value for key, value in legacy.items()
                                            if key != 'draft_sha256'})
    return legacy


def _historical_module_report(fresh):
    """Replay the report before initial-trust network-key diagnostics existed.

    This variant is used only for exact source-bound legacy draft comparison.
    Current candidates still use the current structural checker unchanged.
    """
    legacy = deepcopy(fresh)
    report = legacy['consistency']
    previous = report['diagnostics']
    report['diagnostics'] = [diagnostic for diagnostic in previous
                             if diagnostic['code'] != 'module.network_key']
    if len(report['diagnostics']) == len(previous):
        return fresh
    report['consistent'] = not any(diagnostic['status'] == 'conflict'
                                   for diagnostic in report['diagnostics'])
    report['status'] = ('conflict' if not report['consistent'] else
                        'needs_review' if any(diagnostic['status'] == 'unknown'
                                              for diagnostic in report['diagnostics']) else
                        'consistent')
    legacy['draft_sha256'] = canonical_sha256({key: value for key, value in legacy.items()
                                            if key != 'draft_sha256'})
    return legacy


def _historical_relation_report(fresh):
    """Rebuild the pre-relation-contract report for exact legacy binding only."""
    from sylph_tr.requirements.layer1_schema import iter_facts

    legacy = deepcopy(fresh)
    report = legacy.get('consistency')
    if not isinstance(report, dict) or report.pop('relation_contract_version', None) != 'sylph-tr.layer1-relations/1.0':
        raise ValueError('outline.binding: unsupported relation contract revision')
    fact_paths = {fact['id']: path for _, path, fact in iter_facts(legacy['structure'])}
    relations = {row['id']: row for row in legacy['structure']['relations']}
    for diagnostic in report['diagnostics']:
        relation_id = diagnostic.pop('relation_id', None)
        if relation_id is None:
            continue
        relation = relations[relation_id]
        kind = relation['kind']
        code = diagnostic['code']
        if code == 'relation.requires_review' and kind in {'depends_on', 'same_as'}:
            left, right = relation['from_id'], relation['to_id']
            diagnostic.update(fact_ids=[left, right],
                              path=fact_paths.get(left, f'/objects/{left}'), detail=kind)
        elif code == 'relation.requires_review' and kind == 'verifies':
            diagnostic.update(path=f'/objects/{relation_id}', detail='source-level verification relation')
        elif code == 'relation.declared_conflict':
            left = relation['from_id']
            diagnostic.update(path=fact_paths.get(left, f'/objects/{left}'), detail='')
        elif code == 'reference.missing':
            diagnostic['path'] = f'/objects/{relation_id}'
        elif code == 'relation.endpoint_kind':
            pass
        else:
            raise ValueError('outline.binding: cannot reconstruct historical relation report')
    legacy['draft_sha256'] = canonical_sha256({key: value for key, value in legacy.items()
                                            if key != 'draft_sha256'})
    return legacy


def _historical_statement_locations(fresh):
    """Old checker releases reported statement diagnostics under an object ID.

    This only reconstructs the old locations for an exact historical comparison;
    it does not suppress a diagnostic or alter the source-bound structure.
    """
    legacy = deepcopy(fresh)
    statements = {row['id'] for row in legacy['structure']['statements']}
    for diagnostic in legacy['consistency']['diagnostics']:
        identity = next(iter(diagnostic.get('fact_ids', [])), None)
        if identity in statements and diagnostic['path'].startswith('/statements/'):
            diagnostic['path'] = '/objects/' + identity
    legacy['draft_sha256'] = canonical_sha256({key: value for key, value in legacy.items()
                                            if key != 'draft_sha256'})
    return legacy


def source_bound_draft(payload, proposal, draft, *, allow_legacy_consistency=False):
    """Rebuild a draft; accept only exact, source-bound historical snapshots."""
    fresh = build_outline(payload, proposal, source_version=draft.get('source_manifest'),
                          section_source_spans=({key: row['source_spans'] for key, row in draft['sections'].items()}
                                                if draft.get('source_manifest') is not None else None))
    if fresh == draft:
        return draft
    if allow_legacy_consistency and isinstance(draft, dict) and isinstance(draft.get('consistency'), dict):
        legacy = _historical_key_report(fresh)
        if legacy == draft:
            return draft
        for earlier in (legacy, _historical_module_report(legacy)):
            relation = _historical_relation_report(earlier)
            for candidate in (relation, _historical_statement_locations(relation)):
                if candidate == draft:
                    return draft
                if draft['consistency'].get('schema_version') == 'sylph-tr.layer1-consistency/1.0':
                    older = deepcopy(candidate)
                    older['consistency']['schema_version'] = 'sylph-tr.layer1-consistency/1.0'
                    older['draft_sha256'] = canonical_sha256({key: value for key, value in older.items()
                                                             if key != 'draft_sha256'})
                    if older == draft:
                        return draft
    raise ValueError('outline.binding: draft differs from the source-bound proposal')


def build_legacy_outline(payload, proposal):
    """Rebuild a frozen pre-1.1 draft without changing its source-bound hash."""
    current = _historical_statement_locations(_historical_relation_report(
        _historical_module_report(_historical_key_report(build_outline(payload, proposal)))))
    consistency = current.get('consistency')
    if not isinstance(consistency, dict):
        raise ValueError('outline.binding: legacy structured draft required')
    if consistency.get('schema_version') == 'sylph-tr.layer1-consistency/1.0':
        return current
    if consistency.get('schema_version') != 'sylph-tr.layer1-consistency/1.1':
        raise ValueError('outline.binding: unsupported consistency revision')
    legacy = deepcopy(current)
    legacy['consistency']['schema_version'] = 'sylph-tr.layer1-consistency/1.0'
    legacy['draft_sha256'] = canonical_sha256({
        key: value for key, value in legacy.items() if key != 'draft_sha256'})
    return legacy


def resolve_outline(draft, response, *, source_review=None):
    if 'review_version' in draft:
        from sylph_tr.requirements.structured_requirement_review import REVIEW_VERSION, resolve_review
        if draft['review_version'] != REVIEW_VERSION:
            raise ValueError('review.version: unknown structured review version')
        return resolve_review(draft, response)
    if 'source_review' in draft:
        initial = draft['source_review']
        if (source_review is None or source_review.get('handoff_ready') is not True
                or any(source_review.get(k) != initial[k] for k in
                       ('candidate_sha256','source_sha256','agreement_sha256'))
                or source_review.get('source_version_sha256') != initial.get('source_version_sha256')
                or source_review.get('review_sha256') != canonical_sha256({k:v for k,v in source_review.items() if k!='review_sha256'})):
            raise ValueError('source_review.required: source review is pending or errors remain')
    expected_fields = {'draft_sha256', 'confirmed', 'sections'} | ({'structure_review'} if 'structure' in draft else set())
    if not isinstance(response, dict) or set(response) not in (expected_fields, expected_fields | {'question_answers'}):
        raise ValueError('outline.confirmation: exact response fields required')
    # Host-authenticated record plus content identity; no client self-certification.
    body = {key: value for key, value in draft.items() if key not in ('clarification_id', 'draft_sha256', 'extraction')}
    if canonical_sha256(body) != draft['draft_sha256'] or response['draft_sha256'] != draft['draft_sha256']:
        raise ValueError('outline.binding: stale or modified draft')
    if response['confirmed'] is not True:
        raise ValueError('outline.confirmation: explicit confirmation required')
    rows = response['sections']
    if not isinstance(rows, dict) or set(rows) != set(SECTIONS):
        raise ValueError('outline.sections: confirm all six sections')
    separated = 'question_answers' in response
    answers = response.get('question_answers')
    if separated and (not isinstance(answers, dict) or set(answers) != set(SECTIONS)):
        raise ValueError('outline.answers: exactly six question answers required')
    reviewed = {}
    open_questions = []
    for key in SECTIONS:
        row = rows[key]
        if not isinstance(row, dict) or set(row) != {'text', 'retain_unknown'}:
            raise ValueError('outline.confirmation: invalid section')
        text = row['text']
        if not isinstance(text, str) or len(text) > 3000 or type(row['retain_unknown']) is not bool:
            raise ValueError('outline.confirmation: invalid text or unknown flag')
        question = draft['sections'][key]['question'].strip()
        if separated:
            answer = answers[key]
            if not isinstance(answer, str) or len(answer) > 3000:
                raise ValueError('outline.answers: bounded text answers required')
            pending = not answer.strip() and (bool(question) or not text.strip())
            if row['retain_unknown'] is not pending:
                raise ValueError('outline.unknown: question status differs from the supplied answer')
        else:
            # Preserve the old wire contract and immutable historical receipts.
            # New UI always sends separate answers; text edits are not answers.
            if not text.strip() and not row['retain_unknown']:
                raise ValueError('outline.unknown: supplement missing information or explicitly retain unknown')
            if question and text == draft['sections'][key]['text'] and not row['retain_unknown']:
                raise ValueError('outline.unknown: answer the clarification question or explicitly retain unknown')
        reviewed[key] = {**row, 'origin': 'confirmed_proposal' if text == draft['sections'][key]['text'] else 'user_supplement'}
        if separated:
            reviewed[key].update(question=question, clarification_answer=answer,
                answer_origin='user_supplement' if answer.strip() else None,
                question_status='pending' if pending else 'user_answered' if answer.strip() else 'not_raised')
            if pending:
                open_questions.append({'section': key, 'question': question or f'Please specify {SECTIONS[key]}.',
                                       'status': 'pending'})
        # Summary edits are never evidence that a particular question was answered.
        if not separated and draft['sections'][key]['question'].strip():
            reviewed[key]['retain_unknown'] = True
    frozen = 'fixed_semantic_action_plan' in draft['input']
    source = draft['input']['natural_language']
    if not frozen:
        source += '\n\nUser-confirmed requirement review (not a security or fidelity certificate):\n' + json.dumps(reviewed, ensure_ascii=False, sort_keys=True)
        source += '\nUnspecified information remains unknown, not a design permission. Preserve the original source; conflicts require clarification, not silent overrides. This review is not a complete machine-checkable contract.'
    if len(source) > 40000:
        raise ValueError('outline.source: confirmed source exceeds 40000 characters; shorten the draft explicitly')
    result = {'schema_version': VERSION, 'review_kind': KIND, 'status': 'resolved_requires_fidelity_review',
        'accepted': False, 'semantic_fidelity_passed': False, 'review_required': True,
        'draft_sha256': draft['draft_sha256'], 'answers_sha256': canonical_sha256(response),
        'parent_source_sha256': draft['source_sha256'], 'reviewed_sections': reviewed,
        'original_source': draft['input']['natural_language'],
        'generation_input': {**deepcopy(draft['input']), 'natural_language': source, 'document_contract': deepcopy(draft['input'].get('document_contract'))},
        'authority': 'user_confirmed_source_not_registered_task_or_structural_fidelity_contract'}
    if 'source_manifest' in draft:
        from sylph_tr.requirements.layer1_source_versions import validate_source_version
        version = validate_source_version(draft['source_manifest'])
        if version['original_source_sha256'] != draft['source_sha256']:
            raise ValueError('outline.source_version: original source changed')
        result['source_version_sha256'] = version['source_version_sha256']
    if 'structure' in draft:
        from sylph_tr.requirements.layer1_bundle import review_structure, build_handoff
        answer = response['structure_review']
        if not isinstance(answer, dict) or set(answer) != {'decisions', 'supplements'}:
            raise ValueError('outline.structure_review: exact field review required')
        documents = ([{'id': row['id'], 'kind': row['source_kind'], 'text': row['text']}
                      for row in draft['source_manifest']['documents']]
                     if 'source_manifest' in draft else
                     [{'id': 'original', 'kind': 'original', 'text': draft['input']['natural_language']}])
        review = review_structure(draft['structure'], documents,
                                 decisions=answer['decisions'], supplements=answer['supplements'])
        if 'source_review' in draft and review['structure'] != draft['structure']:
            raise ValueError('source_review.binding: changed structure requires a new candidate review')
        result['structure_review'] = review
        handoff = build_handoff(draft=draft, reviewed_sections=reviewed, review=review, answers_sha256=result['answers_sha256'])
        result['generation_input']['layer1_output'] = handoff
        # Legacy caches and checkpoints already bind the entire source string.
        # The digest makes structural-only edits invalidate those identities too.
        # Frozen contracts bind the unchanged original source and both full
        # artifacts. Their separate layer1 digest binds this additional review.
        if not frozen:
            result['generation_input']['natural_language'] += '\nStructured requirement revision: ' + handoff['content_sha256']
        if len(result['generation_input']['natural_language']) > 40000:
            raise ValueError('outline.source: structured review exceeds source limit')
    if source_review is not None:
        result['source_review_sha256'] = source_review['review_sha256']
    if separated:
        result['review_policy'] = 'known_facts_and_separate_answers/1.0'
        result['open_questions'] = open_questions
    result['resolution_sha256'] = canonical_sha256(result)
    return result
