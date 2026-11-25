"""Versioned source inventory for future multi-document Layer 1 extraction.

Document kinds are authority labels, not assertions that their prose is true.
The v2.3 extractor remains single-original; this module never downgrades a
supplement or design choice into that original input.
"""

from copy import deepcopy

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_schema import id_schema


SOURCE_VERSION = 'sylph-tr.layer1-source-version/2.0'
SOURCE_CATALOG = 'sylph-tr.layer1-multidocument-catalog/1.0'
ADDITIONAL_KINDS = frozenset({'original_addendum', 'user_requirement', 'modeling_choice'})
_KEYS = {'schema_version', 'documents', 'original_source_sha256',
         'parent_source_version_sha256', 'parent_candidate_sha256',
         'automatic_content_repair_budget_policy', 'authority', 'source_version_sha256'}


def _document(document_id, source_kind, content):
    if (not isinstance(document_id, str) or not validate_json_schema(document_id, id_schema())['passed']
            or not isinstance(content, str)):
        raise ValueError('layer1.source_version.document: valid ID and text required')
    source_catalog(content, granularity='sentence')
    return {'id': document_id, 'source_kind': source_kind,
            'text': content, 'text_sha256': text_sha256(content)}


def _seal(body):
    return {**body, 'source_version_sha256': canonical_sha256(body)}


def create_source_version(original_text):
    """Establish the immutable original source without a model or reviewer claim."""
    original = _document('original', 'original', original_text)
    return _seal({'schema_version': SOURCE_VERSION, 'documents': [original],
        'original_source_sha256': original['text_sha256'],
        'parent_source_version_sha256': None, 'parent_candidate_sha256': None,
        'automatic_content_repair_budget_policy': 'inherit_original_extraction',
        'authority': 'document_identity_and_exact_text_only_not_source_entailment'})


def validate_source_version(version):
    if (not isinstance(version, dict) or set(version) != _KEYS
            or version['schema_version'] != SOURCE_VERSION
            or version['automatic_content_repair_budget_policy'] != 'inherit_original_extraction'
            or version['authority'] != 'document_identity_and_exact_text_only_not_source_entailment'
            or version['source_version_sha256'] != canonical_sha256({
                key: value for key, value in version.items() if key != 'source_version_sha256'})):
        raise ValueError('layer1.source_version.binding: version changed or unsupported')
    docs = version['documents']
    if not isinstance(docs, list) or not 1 <= len(docs) <= 128:
        raise ValueError('layer1.source_version.binding: bounded documents required')
    ids = set(); hashes = set()
    for index, row in enumerate(docs):
        if (not isinstance(row, dict) or set(row) != {'id', 'source_kind', 'text', 'text_sha256'}
                or not isinstance(row['id'], str)
                or not isinstance(row['source_kind'], str)
                or not isinstance(row['text'], str)
                or not isinstance(row['text_sha256'], str)
                or row['source_kind'] not in (ADDITIONAL_KINDS | {'original'})
                or index == 0 and (row['id'] != 'original' or row['source_kind'] != 'original')
                or index > 0 and row['source_kind'] == 'original'
                or row['id'] in ids or row['text_sha256'] in hashes
                or row['text_sha256'] != text_sha256(row['text'])):
            raise ValueError('layer1.source_version.binding: document identity or content changed')
        _document(row['id'], row['source_kind'], row['text'])
        ids.add(row['id']); hashes.add(row['text_sha256'])
    if version['original_source_sha256'] != docs[0]['text_sha256']:
        raise ValueError('layer1.source_version.binding: original source changed')
    for field in ('parent_source_version_sha256', 'parent_candidate_sha256'):
        value = version[field]
        if value is not None and (not isinstance(value, str) or len(value) != 64
                                  or any(char not in '0123456789abcdef' for char in value)):
            raise ValueError('layer1.source_version.binding: invalid parent hash')
    return deepcopy(version)


def append_source_document(parent, *, document_id, source_kind, text, parent_candidate_sha256,
                           language_policy='english'):
    """Append a distinct authority category and bind it to the failed parent."""
    parent = validate_source_version(parent)
    if not isinstance(source_kind, str) or source_kind not in ADDITIONAL_KINDS:
        raise ValueError('layer1.source_version.kind: choose an additional source category')
    if (not isinstance(parent_candidate_sha256, str) or len(parent_candidate_sha256) != 64
            or any(char not in '0123456789abcdef' for char in parent_candidate_sha256)):
        raise ValueError('layer1.source_version.binding: parent candidate hash required')
    from sylph_tr.requirements.layer1_source_language import validate_new_english_source
    if language_policy not in {'english', 'unicode'}:
        raise ValueError('layer1.source_version.language_policy: unsupported policy')
    if language_policy == 'english':
        for row in parent['documents']:
            validate_new_english_source(row['text'])
        validate_new_english_source(text)
    document = _document(document_id, source_kind, text)
    if (document['id'] in {row['id'] for row in parent['documents']}
            or document['text_sha256'] in {row['text_sha256'] for row in parent['documents']}):
        raise ValueError('layer1.source_version.duplicate: source text or document ID already exists')
    if len(parent['documents']) >= 128:
        raise ValueError('layer1.source_version.capacity: document limit reached')
    body = {key: deepcopy(value) for key, value in parent.items() if key != 'source_version_sha256'}
    body['documents'].append(document)
    body['parent_source_version_sha256'] = parent['source_version_sha256']
    body['parent_candidate_sha256'] = parent_candidate_sha256
    return _seal(body)


def replace_original_source(parent, replacement_text, *, parent_candidate_sha256):
    """Record a full original replacement without silently dropping supplements."""
    parent = validate_source_version(parent)
    if len(parent['documents']) != 1:
        raise ValueError('layer1.source_version.unsupported: replace a multi-document version explicitly')
    if (not isinstance(parent_candidate_sha256, str) or len(parent_candidate_sha256) != 64
            or any(char not in '0123456789abcdef' for char in parent_candidate_sha256)):
        raise ValueError('layer1.source_version.binding: parent candidate hash required')
    from sylph_tr.requirements.layer1_source_language import validate_new_english_source
    validate_new_english_source(replacement_text)
    original = _document('original', 'original', replacement_text)
    if original['text_sha256'] == parent['original_source_sha256']:
        raise ValueError('layer1.source_version.no_change: original text is identical')
    body = {key: deepcopy(value) for key, value in parent.items() if key != 'source_version_sha256'}
    body['documents'] = [original]
    body['original_source_sha256'] = original['text_sha256']
    body['parent_source_version_sha256'] = parent['source_version_sha256']
    body['parent_candidate_sha256'] = parent_candidate_sha256
    return _seal(body)


def source_version_catalog(version):
    """Return document-scoped citation IDs; spans remain local to each text."""
    version = validate_source_version(version)
    segments = []
    for document in version['documents']:
        catalog = source_catalog(document['text'], granularity='sentence')
        segments.extend({**row, 'id': f"{document['id']}__{row['id']}",
                         'document_id': document['id'], 'source_kind': document['source_kind'],
                         'document_sha256': document['text_sha256']}
                        for row in catalog['segments'])
    body = {'schema_version': SOURCE_CATALOG,
            'source_version_sha256': version['source_version_sha256'], 'segments': segments,
            'authority': 'document_scoped_text_locations_not_semantic_approval'}
    return {**body, 'catalog_sha256': canonical_sha256(body)}
