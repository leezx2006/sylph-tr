"""Bound compiler failure facts, distinct from display text and repair rights.

Only the actual elaborator supplies these records. Digests identify them; a
repair consumer must replay the actual parent rather than trust a digest.
"""
from copy import deepcopy
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256

VERSION = 'sylph-tr.semantic-failure-evidence/1.0'
CODES = frozenset({'scope.unbound_value', 'lifecycle.missing_continuation_state',
    'requirement.transcript_component_mismatch', 'requirement_plan.comparison_not_on_acceptance_path'})


def bind_failure_evidence(plan, environment, error):
    if error.code not in CODES:
        return error.evidence
    details = deepcopy(error.evidence or {})
    location = details.pop('location', None)
    if error.code == 'requirement_plan.comparison_not_on_acceptance_path':
        constraint_id = error.path.removeprefix('behavior_constraints/')
        rows = [row for row in environment.normalized.get('source_semantics', {}).get('behavior_constraints', [])
                if row.get('constraint_id') == constraint_id and row.get('kind') == 'compare']
        details = {'constraint_id': constraint_id, 'source_constraints': deepcopy(rows)}
    refs = set()
    for field in ('missing_value_refs', 'required_components', 'observed_components'):
        refs.update(ref for ref in details.get(field, []) if isinstance(ref, str))
    for row in details.get('requirements', []):
        refs.update(ref for ref in row.get('missing_value_refs', []) if isinstance(ref, str))
    for row in details.get('source_constraints', []):
        refs.update(row[key] for key in ('left_ref', 'right_ref') if isinstance(row.get(key), str))
    root = Path(__file__).resolve().parents[3]
    producers = ['src/sylph_tr/compiler/semantic_failure.py', 'src/sylph_tr/compiler/semantic_action_elaboration.py',
                 'src/sylph_tr/domain/semantic_types.py']
    body = {'schema_version': VERSION,
        'binding': {'parent_plan_sha256': canonical_sha256(plan),
                    'requirement_sha256': canonical_sha256(environment.normalized),
                    'producer_identity_sha256': canonical_sha256({name: text_sha256((root / name).read_text(encoding='utf-8'))
                                                               for name in producers})},
        'failure': {'code': error.code, 'path': error.path}, 'details': details,
        'location': location, 'read_value_refs': sorted(refs),
        'proposed_write_locations': [], 'proof_authority': 'none',
        'claim': 'actual elaboration failure and declared references; not a root-cause or repair authorization'}
    return {**body, 'evidence_sha256': canonical_sha256(body)}


def diagnostic_identity(diagnostic):
    """Presentation-independent identity; actual replay still required."""
    return {key: deepcopy(diagnostic[key]) for key in ('code', 'path', 'evidence') if key in diagnostic}
