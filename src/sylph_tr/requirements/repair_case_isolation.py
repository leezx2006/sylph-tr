"""Curated teaching-family separation, bound to actual source bytes.

Unknown texts and paraphrases are not independent evaluation samples merely
because a protocol_id is different. Generic operator patterns contain no full
protocol answer and remain available when a full example cannot be selected.
"""
from sylph_tr.hashing import canonical_sha256, text_sha256

MANIFEST_VERSION = 'sylph-tr.repair-case-family-manifest/1.0'
FAMILIES = frozenset(('signedchallenge', 'envelopedelivery', 'receiptrelay'))
INDEPENDENT_PAIRS = frozenset((
    frozenset(('signedchallenge', 'envelopedelivery')),
    frozenset(('signedchallenge', 'receiptrelay')),
    frozenset(('envelopedelivery', 'receiptrelay')),
))


def manifest(catalogue):
    entries = [dict(case_id=c['case_id'], source_sha256=c['source_sha256'],
        family=c['protocol_family'], split='case_library')
        for c in catalogue if c.get('quality') == 'authored_executable_example']
    body = dict(policy_version=MANIFEST_VERSION, sources=sorted(entries, key=lambda r: r['case_id']),
        independent_family_pairs=sorted(sorted(pair) for pair in INDEPENDENT_PAIRS),
        basis='authored_distinct_scenarios_not_empirical_generalization',
        development_scope='checks_on_authored_cases_and_negative_variants',
        evaluation_sources=[], evaluation_status='independent_annotation_and_registration_required')
    return {**body, 'manifest_sha256': canonical_sha256(body)}


def isolation(draft, case, catalogue):
    record = manifest(catalogue)
    source = draft.get('input', {}).get('natural_language', '')
    source_hash = text_sha256(source)
    known = record['sources']
    families = {r['family'] for r in known if r['source_sha256'] == source_hash}
    target_family = next(iter(families)) if len(families) == 1 and source_hash == draft.get('source_sha256') else None
    case_families = {r['family'] for r in known if r['source_sha256'] == case.get('source_sha256')}
    case_family = next(iter(case_families)) if len(case_families) == 1 else None
    status = 'unknown_family_relation'
    if (case_family in FAMILIES and case_family == case.get('protocol_family')
            and text_sha256(case.get('example', {}).get('source', '')) == case.get('source_sha256')):
        if target_family == case_family:
            status = 'same_family_or_source'
        elif frozenset((target_family, case_family)) in INDEPENDENT_PAIRS:
            status = 'registered_independent_scenarios'
    return dict(status=status, target_family=target_family, case_family=case_family,
        manifest_sha256=record['manifest_sha256'], policy_version=MANIFEST_VERSION,
        grants_source_fidelity=False, generalization_established=False)
