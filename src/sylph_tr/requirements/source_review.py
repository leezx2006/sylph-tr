"""Source-suspicion state machine. Hashes bind decisions, not reviewer authority.

Only the authenticated host review path may supply a reviewed record to repairs.
Model responses are never interpreted as review decisions.
"""
from copy import deepcopy
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.source_agreement import (
    VERSION_2, VERSION_3, VERSION_4, build_source_agreement_request,
    validate_source_agreement_response,
    source_agreement_revision,
)
from sylph_tr.requirements.layer1_source_versions import validate_source_version

VERSION = 'sylph-tr.source-review/1.0'
REVIEW_VERSION_11 = 'sylph-tr.source-review/1.1'
REVIEW_VERSION_12 = 'sylph-tr.source-review/1.2'
STATES = {'pending_review', 'confirmed_error', 'dismissed', 'inconclusive'}
ADDITION_BUCKETS = {'fact': 'findings', 'coverage': 'coverage_findings',
                    'entity': 'entity_findings'}


def _seal(body):
    return {**body, 'review_sha256': canonical_sha256(body)}


def _source_hashes(source):
    if isinstance(source, dict):
        version = validate_source_version(source)
        return version['original_source_sha256'], version['source_version_sha256']
    return text_sha256(source), None


def create_review(candidate, source_text, agreement):
    revision = source_agreement_revision(agreement)
    request = build_source_agreement_request(candidate, source_text, revision=revision)
    validated = validate_source_agreement_response(request, agreement)
    original_hash, version_hash = _source_hashes(source_text)
    findings = [{'id': 'suspect_' + canonical_sha256(f)[:24], 'finding': deepcopy(f),
                 'state': 'pending_review'} for f in validated['findings']]
    findings.extend({'id': 'coverage_' + canonical_sha256(f)[:24], 'finding': deepcopy(f),
                     'state': 'pending_review'} for f in validated.get('coverage_findings', []))
    findings.extend({'id': 'entity_' + canonical_sha256(f)[:24], 'finding': deepcopy(f),
                     'state': 'pending_review'} for f in validated.get('entity_findings', []))
    return _seal({'schema_version': REVIEW_VERSION_12 if version_hash else VERSION,
                  'source_sha256': original_hash,
                  **({'source_version_sha256': version_hash} if version_hash else {}),
                  'candidate_sha256': canonical_sha256(candidate),
                  'agreement_sha256': validated['agreement_sha256'], 'revision': 0,
                  'parent_review_sha256': None, 'findings': findings, 'transitions': [], 'assessments': [],
                  'source_assessment': 'not_reviewed', 'handoff_ready': False,
                  'semantic_fidelity_passed': False,
                  **({'source_segments': {row['id']: (
                      {key: row[key] for key in ('text', 'document_id', 'source_kind')}
                      if revision in {'4.0', '6.0'} else row['text'])
                      for row in request['source_probes']}}
                     if revision != '1.0' else {})})


def validate_review(review, candidate, source_text, agreement=None):
    original_hash, version_hash = _source_hashes(source_text)
    if (not isinstance(review, dict) or review.get('schema_version') not in {VERSION, REVIEW_VERSION_11, REVIEW_VERSION_12}
            or review.get('review_sha256') != canonical_sha256({k:v for k,v in review.items() if k != 'review_sha256'})
            or review.get('source_sha256') != original_hash
            or review.get('source_version_sha256') != version_hash
            or (version_hash is not None and review.get('schema_version') != REVIEW_VERSION_12)
            or (version_hash is None and review.get('schema_version') == REVIEW_VERSION_12)
            or review.get('candidate_sha256') != canonical_sha256(candidate)
            or review.get('semantic_fidelity_passed') is not False):
        raise ValueError('source_review.binding: source, candidate or review changed')
    if agreement is not None:
        expected = create_review(candidate, source_text, agreement)
        if (review['agreement_sha256'] != expected['agreement_sha256'] or
                review.get('source_segments') != expected.get('source_segments') or
                [(r['id'], r['finding']) for r in review['findings'][:len(expected['findings'])]] !=
                [(r['id'], r['finding']) for r in expected['findings']]):
            raise ValueError('source_review.binding: findings changed')
        additions = review.get('additions', [])
        if review['schema_version'] == VERSION and additions:
            raise ValueError('source_review.binding: old contract cannot contain additions')
        if review['schema_version'] in {REVIEW_VERSION_11, REVIEW_VERSION_12}:
            if (not isinstance(additions, list) or
                    len(review['findings']) != len(expected['findings']) + len(additions)):
                raise ValueError('source_review.binding: added findings changed')
            augmented = {key: deepcopy(value) for key, value in agreement.items()
                         if key != 'agreement_sha256'}
            for index, addition in enumerate(additions):
                if (not isinstance(addition, dict) or set(addition) != {'category', 'finding', 'reviewer', 'revision'}
                        or addition['category'] not in ADDITION_BUCKETS
                        or not isinstance(addition['reviewer'], str) or not addition['reviewer'].strip()
                        or not isinstance(addition['revision'], int) or addition['revision'] < 1):
                    raise ValueError('source_review.binding: invalid human finding provenance')
                augmented[ADDITION_BUCKETS[addition['category']]].append(deepcopy(addition['finding']))
                row = review['findings'][len(expected['findings']) + index]
                if (row.get('id') != 'human_' + canonical_sha256(addition)[:24]
                        or row.get('finding') != addition['finding'] or row.get('origin') != 'human'):
                    raise ValueError('source_review.binding: added finding changed')
            validate_source_agreement_response(
                build_source_agreement_request(candidate, source_text,
                    revision=source_agreement_revision(agreement)),
                augmented)
    if any(r['state'] not in STATES for r in review['findings']):
        raise ValueError('source_review.state: invalid state')
    ready = review['source_assessment'] == 'reviewed' and all(r['state'] == 'dismissed' for r in review['findings'])
    if ready != review['handoff_ready']:
        raise ValueError('source_review.binding: invalid derived status')
    return review


def transition_review(review, response, candidate, source_text, *, reviewer='local_console', agreement=None):
    if (isinstance(review, dict)
            and review.get('schema_version') in {REVIEW_VERSION_11, REVIEW_VERSION_12}
            and agreement is None):
        raise ValueError('source_review.binding: source agreement required for human findings')
    validate_review(review, candidate, source_text, agreement)
    if (not isinstance(response, dict) or set(response) not in (
            {'review_sha256', 'decisions', 'source_assessment'},
            {'review_sha256', 'decisions', 'source_assessment', 'added_findings'})
            or response['review_sha256'] != review['review_sha256']):
        raise ValueError('source_review.binding: stale review decision')
    if (not isinstance(response['source_assessment'],str) or response['source_assessment'] not in {'not_reviewed', 'reviewed'}
            or not isinstance(response['decisions'], list)):
        raise ValueError('source_review.state: invalid assessment')
    body = deepcopy({k:v for k,v in review.items() if k != 'review_sha256'})
    reviewable_ids = {row['id'] for row in body['findings']}
    additions = response.get('added_findings', [])
    if not isinstance(additions, list):
        raise ValueError('source_review.state: added findings must be an array')
    if additions:
        if agreement is None or not isinstance(body.get('source_segments'), dict):
            raise ValueError('source_review.version: human additions require source agreement 2.0 or later')
        body['schema_version'] = REVIEW_VERSION_12 if body.get('source_version_sha256') else REVIEW_VERSION_11
        body.setdefault('additions', [])
        for addition in additions:
            if (not isinstance(addition, dict) or set(addition) != {'category', 'finding'}
                    or addition['category'] not in ADDITION_BUCKETS
                    or not isinstance(addition['finding'], dict)):
                raise ValueError('source_review.state: invalid added finding')
            recorded = {**deepcopy(addition), 'reviewer': reviewer, 'revision': review['revision'] + 1}
            body['additions'].append(recorded)
            body['findings'].append({'id': 'human_' + canonical_sha256(recorded)[:24],
                'finding': deepcopy(addition['finding']), 'origin': 'human', 'state': 'pending_review'})
    by_id = {r['id']:r for r in body['findings'] if r['id'] in reviewable_ids}
    seen = set()
    for decision in response['decisions']:
        if (not isinstance(decision, dict) or set(decision) != {'id','state','reason','source_segment_ids'}
                or not isinstance(decision['id'], str) or decision['id'] not in by_id or decision['id'] in seen
                or not isinstance(decision['state'],str) or decision['state'] not in STATES - {'pending_review'}
                or not isinstance(decision['reason'], str) or not decision['reason'].strip()):
            raise ValueError('source_review.state: invalid or duplicated decision')
        row = by_id[decision['id']]
        ids = decision['source_segment_ids']
        finding_source_ids = row['finding'].get('source_segment_ids')
        if finding_source_ids is None:
            finding_source_ids = [row['finding']['source_segment_id']]
        if (not isinstance(ids, list) or not ids or any(not isinstance(i,str) for i in ids)
                or not set(ids) <= set(finding_source_ids)):
            raise ValueError('source_review.source: decision must cite the finding source')
        body['transitions'].append({**deepcopy(decision), 'from_state':row['state'],
                                    'reviewer':reviewer, 'revision':review['revision'] + 1})
        row['state'] = decision['state']; seen.add(decision['id'])
    body['assessments'].append({'revision':review['revision'] + 1, 'reviewer':reviewer,
        'from_assessment':review['source_assessment'], 'to_assessment':response['source_assessment']})
    body.update(revision=review['revision'] + 1, parent_review_sha256=review['review_sha256'],
                source_assessment=response['source_assessment'])
    body['handoff_ready'] = body['source_assessment'] == 'reviewed' and all(r['state'] == 'dismissed' for r in body['findings'])
    updated = _seal(body)
    if additions:
        validate_review(updated, candidate, source_text, agreement)
    return updated
