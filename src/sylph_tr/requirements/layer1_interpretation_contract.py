"""Lossless views of the existing interpretation, never a semantic approval.

This is an opt-in export/reconstruction contract. It does not replace the
candidate schema, source review, signed language handoff, or their hashes.
The language sidecar is mandatory: six module narratives alone lose relations.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_schema import MODULE_BUCKETS
from sylph_tr.requirements.layer1_language_relations import (
    build_language_relation_record, validate_language_relation_record,
)

VERSION = 'sylph-tr.layer1-interpretation-views/1.0'


def project_interpretation(candidate, *, source, relation_record=None):
    """Package all candidate data without resolving prose or unknown cells.

Only the view layout is checked here. Invalid semantic content is preserved
for review, not repaired or labelled well formed by this packaging operation.
"""
    if not isinstance(candidate, dict) or not isinstance(candidate.get('structure'), dict):
        raise ValueError('interpretation.shape: candidate structure required')
    structure = candidate['structure']
    modules = structure.get('modules')
    if not isinstance(modules, dict) or set(modules) != set(MODULE_BUCKETS):
        raise ValueError('interpretation.shape: all six modules required')
    for module, buckets in MODULE_BUCKETS.items():
        if (not isinstance(modules[module], dict) or set(modules[module]) != set(buckets)
                or any(not isinstance(rows, list) for rows in modules[module].values())):
            raise ValueError('interpretation.shape: invalid module buckets')
    has_sections = 'sections' in candidate
    if has_sections and (not isinstance(candidate['sections'], dict)
                         or set(candidate['sections']) != set(MODULE_BUCKETS)):
        raise ValueError('interpretation.shape: all six narrative sections required')
    record = (build_language_relation_record(source) if relation_record is None else
              validate_language_relation_record(relation_record, source))
    views = {module: {'facts': deepcopy(modules[module]),
                      **({'section': deepcopy(candidate['sections'][module])} if has_sections else {})}
             for module in MODULE_BUCKETS}
    body = {'schema_version': VERSION,
        'candidate_sha256': canonical_sha256(candidate),
        'source_sha256': record['source_sha256'],
        'source_version_sha256': record['source_version_sha256'],
        'shared_candidate': deepcopy({k: v for k, v in candidate.items() if k not in {'structure', 'sections'}}),
        'shared_structure': deepcopy({k: v for k, v in structure.items() if k != 'modules'}),
        'sections_present': has_sections, 'views': views, 'language_record': deepcopy(record),
        'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'authority': 'lossless_existing_candidate_and_unreviewed_source_sidecar_only'}
    return {**body, 'packet_sha256': canonical_sha256(body)}


def reconstruct_interpretation(packet, *, source, expected_candidate_sha256):
    """Recover a candidate against an externally supplied frozen identity.

SHA binding assumes collision resistance; it does not certify source meaning.
Changed source/extractor records are rejected rather than silently regenerated.
"""
    if not isinstance(packet, dict) or packet.get('schema_version') != VERSION:
        raise ValueError('interpretation.shape: unsupported view packet')
    if (not isinstance(expected_candidate_sha256, str)
            or packet.get('candidate_sha256') != expected_candidate_sha256):
        raise ValueError('interpretation.binding: candidate identity differs')
    body = {k: v for k, v in packet.items() if k != 'packet_sha256'}
    if canonical_sha256(body) != packet.get('packet_sha256'):
        raise ValueError('interpretation.binding: packet content changed')
    try:
        if (not isinstance(packet['views'], dict) or set(packet['views']) != set(MODULE_BUCKETS)
                or type(packet['sections_present']) is not bool
                or not isinstance(packet['shared_candidate'], dict)
                or not isinstance(packet['shared_structure'], dict)
                or {'structure', 'sections'} & packet['shared_candidate'].keys()
                or 'modules' in packet['shared_structure']):
            raise ValueError('interpretation.shape: invalid shared context or views')
        candidate = deepcopy(packet['shared_candidate'])
        candidate['structure'] = {**deepcopy(packet['shared_structure']), 'modules': {
            module: deepcopy(packet['views'][module]['facts']) for module in MODULE_BUCKETS}}
        if packet['sections_present']:
            candidate['sections'] = {module: deepcopy(packet['views'][module]['section'])
                                     for module in MODULE_BUCKETS}
        if canonical_sha256(candidate) != expected_candidate_sha256:
            raise ValueError('interpretation.binding: reconstructed candidate changed')
        expected = project_interpretation(candidate, source=source,
                                          relation_record=packet['language_record'])
        if packet != expected:
            raise ValueError('interpretation.binding: source sidecar, flags or view layout changed')
    except (KeyError, TypeError) as exc:
        raise ValueError('interpretation.shape: incomplete view packet') from exc
    return candidate
