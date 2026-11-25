"""Dependency inventory for actual candidate evidence, never proof authority.

The strict verifier still authenticates every referenced artifact and tool
result. Rehashing this inventory cannot promote an unverified claim.
"""
from __future__ import annotations

from collections.abc import Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256

VERSION = 'sylph-tr.candidate-evidence-manifest/1.1'
_FIELDS = ('requirement_environment', 'semantic_action_plan', 'typed_action_ir')
_RECORDS = {
    'tamarin_surface_check': 'structural_check',
    'event_compilation_check': 'source_target_check',
    'canonical_kernel_check': 'kernel_execution_reference',
    'source_stateful_v6_inventory': 'rebuilt_binding_and_coverage_not_proof',
    'rule_seal': 'tool_result_reference',
    'static_check': 'tool_result_reference',
    'proof_queue': 'protocol_tool_result_reference',
    'semantic_fidelity': 'independent_review_reference',
    'strict_fidelity_review': 'review_content_reference',
    'strict_fidelity_evidence': 'signed_review_reference',
    'rule_seal_report': 'tool_result_reference',
}




def candidate_components(result: Mapping, *, source_text: str, checker_identity: str) -> dict:
    components = {'source': text_sha256(source_text), 'checker': checker_identity}
    for name in _FIELDS:
        value = result.get(name)
        components[name] = canonical_sha256(value) if isinstance(value, Mapping) else None
    env = result.get('requirement_environment')
    components['source_semantics'] = canonical_sha256(env.get('source_semantics')) if isinstance(env, Mapping) else None
    components['model'] = result.get('model_sha256')
    # Actual tool versions and invocation identity remain authenticated by the
    # queue. This digest only records their exact candidate-bound reference.
    queue = result.get('proof_queue')
    components['proof_queue_identity'] = canonical_sha256(queue) if isinstance(queue, Mapping) else None
    return components


def build_candidate_evidence_manifest(result: Mapping, *, source_text: str, checker_identity: str) -> dict:
    components = candidate_components(result, source_text=source_text, checker_identity=checker_identity)
    records = {}
    for name, kind in _RECORDS.items():
        value = result.get(name)
        if not isinstance(value, Mapping):
            continue
        # Conservative until individual reuse has a separately checked rule:
        # all references depend on the complete actual candidate identity.
        records[name] = {'evidence_class': kind, 'content_sha256': canonical_sha256(value),
            'depends_on': dict(components), 'authorizes_acceptance': False}
    body = {'schema_version': VERSION, 'components': components, 'records': records,
        'certification_blockers': result.get('certification_blockers', []),
        'proof_authority': 'none', 'reuse_policy': 'complete_revalidation_required'}
    return {**body, 'manifest_sha256': canonical_sha256(body)}


def validate_candidate_evidence_manifest(result: Mapping, *, source_text: str, checker_identity: str) -> bool:
    manifest = result.get('candidate_evidence_manifest')
    if not isinstance(manifest, Mapping):
        return False
    return manifest == build_candidate_evidence_manifest(result, source_text=source_text, checker_identity=checker_identity)


def invalidated_evidence(before: Mapping, after: Mapping) -> dict:
    """Describe dependency invalidation; this never authorizes reuse of a proof."""
    old, new = before['components'], after['components']
    changed = sorted(name for name in old.keys() | new.keys() if old.get(name) != new.get(name))
    affected = sorted(name for name, record in before['records'].items()
                      if any(key in record['depends_on'] for key in changed))
    return {'changed_components': changed, 'invalidated_records': affected,
            'proof_reuse_authorized': False}
