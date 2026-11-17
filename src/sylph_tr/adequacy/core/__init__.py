"""Security-critical core for Paper-A native certification.

The modules in this package define the canonical observation, verdict algebra,
and the single production pipeline.  Historical DSL/source adapters remain
outside this package and are not allowed to decide production acceptance.
"""

from .canonical_ir import (
    CANONICAL_OBSERVATION_SCHEMA_VERSION,
    build_canonical_observation,
    validate_canonical_observation,
)
from .status import CertificationVerdict, combine_verdicts, verdict_accepts

__all__ = [
    "CANONICAL_OBSERVATION_SCHEMA_VERSION",
    "CertificationVerdict",
    "build_canonical_observation",
    "combine_verdicts",
    "validate_canonical_observation",
    "verdict_accepts",
]
