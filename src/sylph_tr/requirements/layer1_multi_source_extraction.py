"""Versioned, document-scoped source anchors for Layer 1 extraction.

This is a transport/compiler contract. Exact citations and authority labels do
not establish that a model's interpretation follows from the cited document.
"""

from copy import deepcopy

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import validate_structure
from sylph_tr.requirements.layer1_extraction import (
    ExtractionSchemaError, anchored_extraction_schema,
)
from sylph_tr.requirements.layer1_schema import STRUCTURE_VERSION_13, STRUCTURE_VERSION_14, iter_facts
from sylph_tr.requirements.layer1_source_versions import (
    source_version_catalog, validate_source_version,
)


MULTIDOCUMENT_EXTRACTION_VERSION = 'sylph-tr.layer1-extraction/2.4'
MULTIDOCUMENT_EXTRACTION_VERSION_26 = 'sylph-tr.layer1-extraction/2.6'


class SourceCitationError(ValueError):
    """An exact, machine-addressable document citation mismatch."""

    def __init__(self, path, citation_id, expected_document, segment):
        super().__init__('extraction.citation.document: citation belongs to another document')
        self.diagnostic = {'code': 'extraction.citation.document', 'path': path,
            'actual': citation_id, 'expected_kind': 'citation from ' + expected_document,
            'document_id': expected_document,
            'source_segment_ids': [citation_id],
            'source_positions': [{key: segment[key] for key in
                                  ('id', 'document_id', 'start', 'end', 'text')}],
            'related_objects': [], 'stage': 'source_compile', 'repairable': False}


def source_version_documents(version):
    """Translate a sealed manifest into the canonical validator's documents."""
    version = validate_source_version(version)
    return [{'id': row['id'], 'kind': row['source_kind'], 'text': row['text']}
            for row in version['documents']]


def multidocument_extraction_revision(proposal):
    """Select the closed wire contract; unknown versions still fail validation."""
    return ('2.6' if isinstance(proposal, dict)
            and proposal.get('schema_version') == MULTIDOCUMENT_EXTRACTION_VERSION_26 else '2.4')


def multidocument_extraction_schema(source_version, *, revision='2.4'):
    if revision not in {'2.4', '2.6'}:
        raise ValueError('extraction.version: unsupported multidocument revision')
    version = validate_source_version(source_version)
    schema = anchored_extraction_schema(version['documents'][0]['text'],
        revision='2.5' if revision == '2.6' else '2.3')
    catalog = source_version_catalog(version)
    schema['properties']['schema_version'] = {'const': (
        MULTIDOCUMENT_EXTRACTION_VERSION_26 if revision == '2.6' else MULTIDOCUMENT_EXTRACTION_VERSION)}
    schema['properties']['source_version_sha256'] = {'const': version['source_version_sha256']}
    schema['required'].append('source_version_sha256')
    schema['properties']['structure']['properties']['schema_version'] = {'const': (
        STRUCTURE_VERSION_14 if revision == '2.6' else STRUCTURE_VERSION_13)}
    schema['$defs']['citation_id']['enum'] = [row['id'] for row in catalog['segments']]
    quoted = schema['$defs']['quoted_source']
    quoted['properties']['document_id'] = {'type': 'string',
        'enum': [row['id'] for row in version['documents']]}
    quoted['properties']['kind']['enum'] = [
        'original_explicit', 'user_supplement', 'modeling_choice', 'model_interpretation']
    quoted['required'].append('document_id')
    return schema


def compile_multidocument_extraction(proposal, *, source_version):
    """Resolve document-local citations and reject cross-document authority swaps."""
    version = validate_source_version(source_version)
    catalog = source_version_catalog(version)
    report = validate_json_schema(proposal, multidocument_extraction_schema(version,
        revision=multidocument_extraction_revision(proposal)), explain_any_of=True)
    if not report['passed']:
        raise ExtractionSchemaError(report['violations'], proposal, catalog['segments'])
    citations = {row['id']: row for row in catalog['segments']}
    used = set()

    def resolve(identities, *, document_id=None, path='$.citation_ids'):
        spans = []
        for index, identity in enumerate(identities):
            segment = citations[identity]
            if document_id is not None and segment['document_id'] != document_id:
                raise SourceCitationError(f'{path}/{index}', identity, document_id, segment)
            used.add(identity)
            spans.append({'start': segment['start'], 'end': segment['end'],
                          'quote': segment['text']})
        return spans

    canonical = {'sections': {}, 'structure': deepcopy(proposal['structure'])}
    section_spans = {}
    for module, section in proposal['sections'].items():
        section_spans[module] = [
            {'document_id': citations[identity]['document_id'], **span}
            for identity, span in zip(section['citation_ids'], resolve(section['citation_ids'],
                path=f'/sections/{module}/citation_ids'))]
        canonical['sections'][module] = {'text': section['text'], 'question': section['question'],
            'quotes': [row['quote'] for row in section_spans[module]]}
    structure = canonical['structure']
    rows = [*((row, f'/structure/objects/{index}')
              for index, row in enumerate(structure['objects'])),
            *((fact, path) for _, path, fact in iter_facts(structure)),
            *((row, f'/structure/relations/{index}')
              for index, row in enumerate(structure['relations'])),
            *((row, f'/structure/statements/{index}')
              for index, row in enumerate(structure['statements'])),
            *((row, f'/structure/logic_groups/{index}')
              for index, row in enumerate(structure.get('logic_groups', ())))]
    for row, path in rows:
        source = row['source']
        document_id = source['document_id']
        row['source'] = {'document_id': document_id, 'kind': source['kind'],
                         'spans': resolve(source['citation_ids'], document_id=document_id,
                                          path=path + '/source/citation_ids')}
    validate_structure(structure, source_version_documents(version))
    receipt = {'schema_version': proposal['schema_version'],
        'source_version_sha256': version['source_version_sha256'],
        'source_catalog_sha256': catalog['catalog_sha256'],
        'raw_proposal_sha256': canonical_sha256(proposal),
        'canonical_proposal_sha256': canonical_sha256(canonical),
        'resolved_citations': [{'id': identity,
            'document_id': segment['document_id'],
            'document_sha256': segment['document_sha256'],
            'start': segment['start'], 'end': segment['end']}
            for identity, segment in sorted(citations.items())],
        'unused_citation_ids': sorted(set(citations) - used),
        'section_source_spans': section_spans,
        'authority': 'exact_document_location_only_not_review_or_entailment',
        'semantic_fidelity_passed': False}
    return canonical, {**receipt, 'receipt_sha256': canonical_sha256(receipt)}
