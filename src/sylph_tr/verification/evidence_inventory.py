"""Host source identity for the explanatory candidate dependency inventory."""
import hashlib
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.checker_sources import source_manifest


def evidence_checker_identity():
    root = Path(__file__).resolve().parents[3]
    files = source_manifest(root)
    from sylph_tr.verification.source_stateful_v6 import checker_files
    files.update(checker_files())
    for rel in ('domain/candidate_evidence.py', 'verification/evidence_inventory.py',
                'verification/v6_evidence_inventory.py',
                'acceptance/strict_verdict.py', 'acceptance/semantic_fidelity.py'):
        name = 'src/sylph_tr/' + rel
        files[name] = hashlib.sha256((root / name).read_bytes()).hexdigest()
    return canonical_sha256(files)


def attach_candidate_evidence(result,*,source_text,actual_model=None):
    """Single composition entry; pure domain inventory retains no verifier imports."""
    from sylph_tr.domain.candidate_evidence import build_candidate_evidence_manifest
    from sylph_tr.verification.v6_evidence_inventory import build_v6_inventory
    material=dict(result);identity=evidence_checker_identity()
    material['source_stateful_v6_inventory']=build_v6_inventory(material,source_text=source_text,
        checker_identity=identity,actual_model=actual_model)
    material['candidate_evidence_manifest']=build_candidate_evidence_manifest(material,
        source_text=source_text,checker_identity=identity)
    return material


def validate_current_candidate_evidence(result,*,source_text,actual_model=None):
    """Recompute complete V6 dependencies and coverage; no old passed flag is read."""
    expected=attach_candidate_evidence(result,source_text=source_text,actual_model=actual_model)
    return (result.get('source_stateful_v6_inventory')==expected['source_stateful_v6_inventory'] and
        result.get('candidate_evidence_manifest')==expected['candidate_evidence_manifest'])
