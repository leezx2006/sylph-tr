"""Versioned source-anchor transport into the six-module canonical contracts.

Version 2 selects host-owned source segments. Version 1 remains an explicit
offline decoder for exact unique quotations from the earlier development
probe. Neither repairs object references or certifies a sourced inference.
"""
from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_schema import (
    MODULE_BUCKETS, MODULE_BUCKETS_11, MODULE_BUCKETS_14, STRUCTURE_VERSION, STRUCTURE_VERSION_11,
    STRUCTURE_VERSION_12, STRUCTURE_VERSION_14,
    array_schema, cell_schema, structure_fields,
    closed, id_schema, iter_facts, text_schema,
)

EXTRACTION_VERSION = 'sylph-tr.layer1-extraction/1.0'
ANCHORED_EXTRACTION_VERSION = 'sylph-tr.layer1-extraction/2.0'
ANCHORED_EXTRACTION_VERSION_21 = 'sylph-tr.layer1-extraction/2.1'
ANCHORED_EXTRACTION_VERSION_22 = 'sylph-tr.layer1-extraction/2.2'
ANCHORED_EXTRACTION_VERSION_23 = 'sylph-tr.layer1-extraction/2.3'
ANCHORED_EXTRACTION_VERSION_25 = 'sylph-tr.layer1-extraction/2.5'
MAX_SECTION_CITATIONS = 12
SECTION_CITATION_CONTRACT_V23 = 'sylph-tr.layer1-section-citations/2.0'
MAX_SECTION_CITATIONS_V23 = 64


class ExtractionSchemaError(ValueError):
    """A wire-schema failure with a stable candidate path and source location."""

    def __init__(self, violations, proposal, segments):
        super().__init__(f'extraction.schema: {violations[:3]}')
        row = next((item for item in violations
                    if item.get('code') != 'schema.any_of'), violations[0])
        wire_path = str(row.get('path', '$'))
        parts = (re.findall(r'[^.\[\]]+|\[\d+\]', wire_path[2:])
                 if wire_path.startswith('$.') else [])
        parts = [part[1:-1] if part.startswith('[') else part for part in parts]
        path = ('/' + '/'.join(part.replace('~', '~0').replace('/', '~1')
                             for part in parts)) if parts else '$'
        node = proposal
        source = None
        cited = []
        missing = object()
        for part in parts:
            if isinstance(node, dict):
                possible_source = node.get('source')
                if isinstance(possible_source, dict):
                    source = possible_source
                    if isinstance(source.get('citation_ids'), list):
                        cited = source['citation_ids']
                elif isinstance(node.get('citation_ids'), list):
                    cited = node['citation_ids']
                node = node.get(part, missing)
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                node = missing
            if node is missing:
                break
        catalog = {segment['id']: segment for segment in segments}
        valid_ids = [identity for identity in cited
                     if isinstance(identity, str) and identity in catalog]
        self.diagnostic = {
            'schema_version': 'sylph-tr.layer1-extraction-schema-diagnostic/1.0',
            'code': row.get('code', 'schema.invalid'), 'path': path,
            'original_path': wire_path,
            'actual': deepcopy(row.get('actual') if node is missing else node),
            'expected_kind': deepcopy(row.get('expected')),
            'document_id': source.get('document_id') if source else None,
            'source_segment_ids': valid_ids,
            'source_positions': [deepcopy(catalog[identity]) for identity in valid_ids],
            'related_objects': [], 'stage': 'schema', 'repairable': False}


def extraction_schema(*, structure_version=STRUCTURE_VERSION):
    """Share schema definitions so six modules need not repeat every cell type."""
    if structure_version not in {STRUCTURE_VERSION, STRUCTURE_VERSION_11, STRUCTURE_VERSION_12, STRUCTURE_VERSION_14}:
        raise ValueError('extraction.schema: unsupported structure version')
    buckets_by_module = (MODULE_BUCKETS_14 if structure_version == STRUCTURE_VERSION_14 else
                         MODULE_BUCKETS_11 if structure_version in {STRUCTURE_VERSION_11, STRUCTURE_VERSION_12} else MODULE_BUCKETS)
    version_fields = structure_fields(structure_version)
    def ref(name):
        return {'$ref': '#/$defs/' + name}

    definitions = {f'cell_{descriptor}': cell_schema(descriptor)
                   for descriptor in sorted({d for fields in version_fields.values() for d in fields.values()})}
    missing, classified = cell_schema('text')['anyOf'][1:]
    for definition in definitions.values():
        definition['anyOf'][1:] = [ref('missing_cell'), ref('classified_missing_cell')]
    definitions.update(missing_cell=missing, classified_missing_cell=classified)
    definitions['quoted_source'] = closed({
        'kind': {'enum': ['original_explicit', 'model_interpretation'] +
                 (['modeling_choice'] if structure_version == STRUCTURE_VERSION_14 else [])},
        'citation_ids': {**array_schema(id_schema(), 24), 'minItems': 1},
    })
    definitions['section'] = closed({'text': text_schema(), 'citation_ids': array_schema(id_schema(), MAX_SECTION_CITATIONS),
                                     'question': text_schema()})
    for kind, fields in version_fields.items():
        definitions['fact_' + kind] = closed({'id': id_schema(), 'kind': {'const': kind},
            'fields': closed({name: ref('cell_' + descriptor) for name, descriptor in fields.items()}),
            'source': ref('quoted_source')})
    structure_properties = {'schema_version': {'const': structure_version},
        'objects': array_schema(closed({'id': id_schema(),
            'kind': {'enum': ['role', 'key', 'data', 'message', 'session', 'state']},
            'name': text_schema(), 'aliases': array_schema(text_schema(), 24),
            'scope': ref('cell_scope'), 'source': ref('quoted_source')})),
        'modules': closed({module: closed({bucket: array_schema({'anyOf': [ref('fact_' + kind) for kind in kinds]})
                         for bucket, kinds in buckets.items()}) for module, buckets in buckets_by_module.items()}),
        'relations': array_schema(closed({'id': id_schema(),
            'kind': {'enum': ['before', 'verifies', 'depends_on', 'same_as', 'conflicts_with']},
            'from_id': id_schema(), 'to_id': id_schema(), 'source': ref('quoted_source')})),
        'statements': array_schema(closed({'id': id_schema(), 'source': ref('quoted_source'),
            'fact_ids': array_schema(id_schema()), 'status': {'enum': ['mapped', 'unmapped', 'omitted', 'unresolved', 'unsupported']},
            'note': text_schema()}))}
    if structure_version in {STRUCTURE_VERSION_12, STRUCTURE_VERSION_14}:
        alternative = closed({'id': id_schema(), 'text': {**text_schema(), 'minLength': 1},
                              'object_ids': {**array_schema(id_schema(), 24), 'minItems': 1}})
        structure_properties['logic_groups'] = array_schema(closed({
            'id': id_schema(), 'operator': {'enum': ['at_least_one', 'exactly_one']},
            'alternatives': {**array_schema(alternative, 8), 'minItems': 2},
            'statement_ids': {**array_schema(id_schema(), 24), 'minItems': 1},
            'source': ref('quoted_source'),
        }), 64)
    structure = closed(structure_properties)
    return {**closed({'schema_version': {'const': EXTRACTION_VERSION},
        'citations': array_schema(closed({'id': id_schema(), 'quote': {**text_schema(), 'minLength': 1}})),
        'sections': closed({module: ref('section') for module in MODULE_BUCKETS}), 'structure': structure}),
        '$defs': definitions}


def compile_extraction(proposal, *, source_text):
    """Return a canonical draft proposal and an audit-only normalization receipt."""
    if not isinstance(source_text, str) or not source_text.strip() or len(source_text) > 40000:
        raise ValueError('extraction.source: require the original bounded source')
    report = validate_json_schema(proposal, extraction_schema())
    if not report['passed']:
        raise ValueError(f"extraction.schema: {report['violations'][:3]}")
    citations = {}
    for row in proposal['citations']:
        identity, quote = row['id'], row['quote']
        if identity in citations:
            raise ValueError('extraction.citation.duplicate: ' + identity)
        if not quote.strip():
            raise ValueError('extraction.citation.empty: ' + identity)
        start = source_text.find(quote)
        if start < 0:
            raise ValueError('extraction.citation.missing: ' + identity)
        # Search after the first character, not after the first occurrence;
        # overlapping matches are also ambiguous (e.g. aa within aaaa).
        if source_text.find(quote, start + 1) >= 0:
            raise ValueError('extraction.citation.ambiguous: ' + identity + '; include enough exact surrounding text')
        citations[identity] = {'start': start, 'end': start + len(quote), 'quote': quote}

    return _compile_citations(proposal, source_text, citations)


def source_catalog(source_text, *, granularity='paragraph'):
    """Pure textual segments, not claims about statement meaning or completeness."""
    if not isinstance(source_text, str) or not source_text.strip() or len(source_text) > 40000:
        raise ValueError('extraction.source: require the original bounded source')
    if granularity not in ('paragraph', 'sentence'):
        raise ValueError('extraction.catalog: unsupported segment granularity')
    paragraph_ranges = [(match.start(), match.end()) for match in
        re.finditer(r'\S[\s\S]*?(?=\r?\n[ \t]*\r?\n|\Z)', source_text)]
    source_ranges = []
    for paragraph_start, paragraph_end in paragraph_ranges:
        if granularity == 'paragraph':
            source_ranges.append((paragraph_start, paragraph_end))
            continue
        start = paragraph_start
        paragraph = source_text[paragraph_start:paragraph_end]
        # RFC prose commonly uses two spaces or an indented newline between
        # sentences. These are textual slices, never a semantic claim parser.
        for boundary in re.finditer(r'(?<=[.!?])(?:[ \t]{2,}|\r?\n[ \t]*)(?=[A-Z])', paragraph):
            end = paragraph_start + boundary.end()
            if source_text[start:end].strip():
                source_ranges.append((start, end))
            start = end
        if source_text[start:paragraph_end].strip():
            source_ranges.append((start, paragraph_end))
    ranges = []
    for part_start, part_end in source_ranges:
        for start in range(part_start, part_end, 2000):
            end = min(start + 2000, part_end)
            if source_text[start:end].strip():
                ranges.append((start, end))
    # Adversarially many short paragraphs must not grow the source-ID schema
    # without bound. The fallback still retains every character verbatim.
    if len(ranges) > 256:
        ranges = [(start, min(start + 2000, len(source_text))) for start in range(0, len(source_text), 2000)
                  if source_text[start:start + 2000].strip()]
    rows = [{'id': f'source_{i:04d}', 'start': start, 'end': end, 'text': source_text[start:end]}
            for i, (start, end) in enumerate(ranges, 1)]
    body = {'schema_version': ('sylph-tr.layer1-source-catalog/1.1' if granularity == 'sentence'
                               else 'sylph-tr.layer1-source-catalog/1.0'),
            'source_sha256': text_sha256(source_text), 'segments': rows,
            'authority': 'text_locations_not_semantic_statements'}
    if granularity == 'sentence':
        body['granularity'] = 'sentence_bounded_text_slices'
    return {**body, 'catalog_sha256': canonical_sha256(body)}


def anchored_extraction_schema(source_text, *, revision='2.0'):
    if revision not in {'2.0', '2.1', '2.2', '2.3', '2.5'}:
        raise ValueError('extraction.version: unsupported anchored extraction revision')
    catalog = source_catalog(source_text, granularity='sentence' if revision in ('2.2', '2.3', '2.5') else 'paragraph')
    schema = extraction_schema(structure_version=(STRUCTURE_VERSION_14 if revision == '2.5' else
        STRUCTURE_VERSION_12 if revision == '2.3' else
        STRUCTURE_VERSION_11 if revision in ('2.1', '2.2') else STRUCTURE_VERSION))
    if revision in ('2.3', '2.5'):
        schema['$defs']['section']['properties']['citation_ids']['maxItems'] = MAX_SECTION_CITATIONS_V23
        schema['$defs']['section']['properties']['citation_ids']['uniqueItems'] = True
    schema['properties']['schema_version'] = {'const': {
        '2.0': ANCHORED_EXTRACTION_VERSION, '2.1': ANCHORED_EXTRACTION_VERSION_21,
        '2.2': ANCHORED_EXTRACTION_VERSION_22, '2.3': ANCHORED_EXTRACTION_VERSION_23,
        '2.5': ANCHORED_EXTRACTION_VERSION_25}[revision]}
    schema['properties'].pop('citations')
    schema['required'].remove('citations')
    schema['$defs']['citation_id'] = {'type': 'string', 'enum': [r['id'] for r in catalog['segments']]}
    for name in ('quoted_source', 'section'):
        schema['$defs'][name]['properties']['citation_ids']['items'] = {'$ref': '#/$defs/citation_id'}
    return schema


def compile_anchored_extraction(proposal, *, source_text):
    version = proposal.get('schema_version') if isinstance(proposal, dict) else None
    revision = ('2.5' if version == ANCHORED_EXTRACTION_VERSION_25 else
                '2.3' if version == ANCHORED_EXTRACTION_VERSION_23 else
                '2.2' if version == ANCHORED_EXTRACTION_VERSION_22 else
                '2.1' if version == ANCHORED_EXTRACTION_VERSION_21 else '2.0')
    catalog = source_catalog(source_text, granularity='sentence' if revision in ('2.2', '2.3', '2.5') else 'paragraph')
    report = validate_json_schema(proposal, anchored_extraction_schema(source_text, revision=revision),
                                  explain_any_of=True)
    if not report['passed']:
        raise ExtractionSchemaError(report['violations'], proposal, catalog['segments'])
    citations = {r['id']: {'start': r['start'], 'end': r['end'], 'quote': r['text']} for r in catalog['segments']}
    return _compile_citations(proposal, source_text, citations, catalog_sha256=catalog['catalog_sha256'])


def _compile_citations(proposal, source_text, citations, *, catalog_sha256=None):
    used, section_spans = set(), {}

    def spans(identities):
        rows = []
        for identity in identities:
            if identity not in citations:
                raise ValueError('extraction.citation.reference: ' + identity)
            used.add(identity)
            rows.append(deepcopy(citations[identity]))
        return rows

    canonical = {'sections': {}, 'structure': deepcopy(proposal['structure'])}
    for module, row in proposal['sections'].items():
        section_spans[module] = spans(row['citation_ids'])
        canonical['sections'][module] = {'text': row['text'], 'question': row['question'],
                                        'quotes': [span['quote'] for span in section_spans[module]]}
    structure = canonical['structure']
    for row in [*structure['objects'], *(f for _, _, f in iter_facts(structure)),
                *structure['relations'], *structure['statements'], *structure.get('logic_groups', ())]:
        source = row['source']
        row['source'] = {'document_id': 'original', 'kind': source['kind'], 'spans': spans(source['citation_ids'])}

    # Reuse the canonical source/identity gate; field references and other
    # semantic consistency findings remain visible in the resulting draft.
    from sylph_tr.requirements.layer1_bundle import validate_structure
    validate_structure(structure, [{'id': 'original', 'kind': 'original', 'text': source_text}])
    receipt = {'schema_version': proposal['schema_version'], 'source_sha256': text_sha256(source_text),
        'raw_proposal_sha256': canonical_sha256(proposal), 'canonical_proposal_sha256': canonical_sha256(canonical),
        'resolved_citations': [{'id': identity, 'start': span['start'], 'end': span['end'],
                               'quote_sha256': text_sha256(span['quote'])} for identity, span in citations.items()],
        'unused_citation_ids': sorted(set(citations) - used), 'reference_rewrites': [],
        'section_source_spans': section_spans,
        **({'source_catalog_sha256': catalog_sha256} if catalog_sha256 is not None else {}),
        'authority': 'exact_source_location_only_not_review_or_entailment', 'semantic_fidelity_passed': False}
    return canonical, {**receipt, 'receipt_sha256': canonical_sha256(receipt)}
