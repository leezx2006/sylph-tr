"""Explicit compatibility boundary for pre-NativeFragment adequacy paths.

These APIs support existing DSL and source-certificate experiments.  They are
not the production Paper-A acceptance path and must not be imported by new
security-critical integrations.
"""

from .certificate import assess_semantic_adequacy
from .gate import build_semantic_adequacy_gate, build_tamarin_source_adequacy_gate, guarded_acceptance
from .native_observation import assess_native_tamarin_adequacy, observe_native_tamarin
from .source_certificate import assess_tamarin_source_adequacy
from .verified_bridge import assess_verified_tamarin_bridge, build_tamarin_proof_evidence

__all__ = [
    "assess_native_tamarin_adequacy",
    "assess_semantic_adequacy",
    "assess_tamarin_source_adequacy",
    "assess_verified_tamarin_bridge",
    "build_semantic_adequacy_gate",
    "build_tamarin_proof_evidence",
    "build_tamarin_source_adequacy_gate",
    "guarded_acceptance",
    "observe_native_tamarin",
]
