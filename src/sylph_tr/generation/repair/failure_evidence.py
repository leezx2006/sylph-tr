"""Replay current compiler failures before consuming structured repair facts."""
from collections.abc import Mapping

from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan
from sylph_tr.domain.semantic_types import SemanticActionError


def replay_failure(parent, environment, diagnostic):
    """Legacy code/path diagnostics are replayed; supplied evidence must match.

    Display text is deliberately ignored. No supplied hash, signature or
    `passed` field replaces independent current-parent elaboration.
    """
    try:
        elaborate_semantic_action_plan(parent, environment)
    except SemanticActionError as error:
        actual = error.to_data()
    else:
        raise SemanticActionError('repair.diagnostic_not_reproduced', 'diagnostic', 'actual parent has no elaboration failure')
    if not isinstance(diagnostic, Mapping) or any(diagnostic.get(key) != actual.get(key) for key in ('code', 'path')):
        raise SemanticActionError('repair.diagnostic_not_reproduced', 'diagnostic', 'actual failure code or location differs')
    if 'evidence' in diagnostic and diagnostic['evidence'] != actual.get('evidence'):
        raise SemanticActionError('repair.invalid_diagnostic_evidence', 'diagnostic.evidence', 'stale, altered or unsupported failure evidence')
    return actual


def source_operation_location(diagnostic):
    location = (diagnostic.get('evidence') or {}).get('location')
    if not isinstance(location, Mapping):
        raise SemanticActionError('repair.invalid_diagnostic_evidence', 'diagnostic.evidence.location', 'actual source operation mapping required')
    return location
