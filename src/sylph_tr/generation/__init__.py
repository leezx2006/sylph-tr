"""Minimal Typed Protocol DSL surface required by Paper A."""

from .protocol_dsl import (
    canonical_hash as protocol_dsl_hash,
    compile_protocol_dsl,
    normalize_protocol_dsl_representation,
    protocol_dsl_contract,
    validate_protocol_dsl,
)

__all__ = [
    "compile_protocol_dsl",
    "normalize_protocol_dsl_representation",
    "protocol_dsl_contract",
    "protocol_dsl_hash",
    "validate_protocol_dsl",
]
