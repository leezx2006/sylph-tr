"""Three semantic training tasks over the existing native requirement review.

This adapter retains the native plan and its checks. It does not convert it to
an independently interpreted Layer1 DSL, nor promote human confirmation into
independent semantic gold. Existing V7 code-generation inference is untouched.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import (
    semantic_action_plan_contract, semantic_action_plan_patch_contract,
    elaborate_semantic_action_plan, apply_semantic_action_plan_patch, validate_requirement_environment,
)
from sylph_tr.requirements.layer2_input import assert_public_input
from sylph_tr.requirements.review_semantic_audit import semantic_audit_is_current
from sylph_tr.requirements.structured_requirement_review import nodes
from sylph_tr.requirements.source_interpretation import build_source_interpretation

INPUT_VERSION = 'sylph-tr.native-semantic-input/1.0'
INSTRUCTIONS = ('Use the native RequirementSemanticPlan and exact source references as supplied. '
    'Retrieved material is advisory only. Preserve unknowns, conditions and scope. '
    'Return only the requested action plan, authorized single-step patch, or located clarification. '
    'Do not change requirements, trust, attacker assumptions or security goals. '
    'Source quotations and review confirmation do not prove semantic fidelity.')


def build_native_semantic_input(review, *, task, retrieval_context, candidate=None, step_id=None):
    if task not in {'SemanticPlanGenerate', 'SemanticPlanRepair', 'SemanticPlanClarify'}:
        raise ValueError('native_training.unknown_task')
    if not semantic_audit_is_current(review):
        raise ValueError('native_training.stale_review')
    interpretation = build_source_interpretation(review)
    if 'source_version' not in interpretation:
        raise ValueError('native_training.source_required')
    public = None
    context = None
    if task == 'SemanticPlanClarify':
        addresses = sorted(nodes(review['semantic_plan']))
        schema = {'type': 'object', 'additionalProperties': False, 'required': ['status', 'items'],
            'properties': {'status': {'enum': ['needs_clarification', 'unsupported']},
                'items': {'type': 'array', 'minItems': 1, 'maxItems': 64, 'items': {
                    'type': 'object', 'additionalProperties': False, 'required': ['target', 'reason'],
                    'properties': {'target': {'enum': addresses},
                        'reason': {'type': 'string', 'minLength': 1, 'maxLength': 3000}}}}}}
        if candidate is not None or step_id is not None:
            raise ValueError('native_training.clarify_candidate_not_supported')
    else:
        if review.get('status') != 'resolved_requires_fidelity_review' or not review.get('generation_input'):
            raise ValueError('native_training.confirmed_native_requirements_required')
        environment = validate_requirement_environment(review['generation_input']['requirement_environment'])
        public = public_requirement_environment(environment)
        if task == 'SemanticPlanGenerate':
            if candidate is not None or step_id is not None:
                raise ValueError('native_training.generate_has_repair_context')
            schema = semantic_action_plan_contract(environment)
        else:
            if (not isinstance(candidate, dict) or not isinstance(step_id, str)
                    or sum(s.get('step_id') == step_id for s in candidate.get('steps', [])) != 1):
                raise ValueError('native_training.repair_step_required')
            schema = semantic_action_plan_patch_contract(environment, failed_step_id=step_id)
            context = {'candidate': deepcopy(candidate),
                'modification_scope': {'kind': 'replace_step_operations', 'step_id': step_id}}
    packet = {'schema_version': INPUT_VERSION, 'task': task,
        'requirement_context': {'protocol_id': review['input']['protocol_id'],
            'task_mode': review['input']['task_mode'], 'semantic_plan': deepcopy(review['semantic_plan'])},
        'source_context': {'documents': deepcopy(interpretation['source_version']['documents']),
            'field_locations': deepcopy(interpretation['mappings'])},
        'operation_contract': schema, 'retrieval_context': deepcopy(retrieval_context),
        'retrieval_context_sha256': canonical_sha256(retrieval_context), 'candidate_context': context}
    if public is not None:
        packet['environment_public'] = public
    assert_public_input(packet)
    return packet


def validate_native_semantic_sample(row):
    packet, audit = row.get('input'), row.get('audit', {})
    if not isinstance(packet, dict) or packet.get('task') != row.get('task'):
        raise ValueError('native_training.task_mismatch')
    kind, annotation = audit.get('layer1_input_kind'), audit.get('annotation_status')
    # The native review is a user interpretation, not independent gold. The
    # upstream reviewed_correct path remains available for its signed contracts.
    if (kind, annotation) not in {('observed_layer1', 'pending_review'), ('synthetic_fixture', 'test_fixture_only')}:
        raise ValueError('native_training.independent_gold_not_established')
    review = audit.get('native_review')
    if not isinstance(review, dict):
        raise ValueError('native_training.review_required')
    context = packet.get('candidate_context') or {}
    rebuilt = build_native_semantic_input(review, task=row['task'], retrieval_context=packet.get('retrieval_context'),
        candidate=context.get('candidate'), step_id=context.get('modification_scope', {}).get('step_id'))
    if rebuilt != packet:
        raise ValueError('native_training.packet_changed')
    if row.get('source', {}).get('sha256') != text_sha256(review['input']['natural_language']):
        raise ValueError('native_training.source_mismatch')
    from sylph_tr.training.layer2 import _check_retrieval_lineage
    _check_retrieval_lineage(row, packet)
    lineage = row.get('lineage')
    if (not isinstance(lineage, dict) or set(lineage) != {'source_group', 'structure_group', 'parent_ids'}
            or any(not isinstance(lineage[k], str) or not lineage[k].strip() for k in ('source_group', 'structure_group'))
            or not isinstance(lineage['parent_ids'], list)
            or any(not isinstance(p, str) or not p.strip() or p == row['id'] for p in lineage['parent_ids'])):
        raise ValueError('native_training.lineage_required')
    output = row.get('output')
    if not validate_json_schema(output, packet['operation_contract'])['passed']:
        raise ValueError('native_training.output_contract')
    if row['task'] != 'SemanticPlanClarify':
        environment = validate_requirement_environment(review['generation_input']['requirement_environment'])
        if row['task'] == 'SemanticPlanGenerate':
            elaborate_semantic_action_plan(output, environment)
        else:
            result = apply_semantic_action_plan_patch(context['candidate'], output, environment, validate_complete=True)
            if result == context['candidate']:
                raise ValueError('native_training.no_op_repair')
