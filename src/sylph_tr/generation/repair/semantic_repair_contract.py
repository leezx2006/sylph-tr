"""Host-owned, executable contracts for three bounded semantic corrections.

The independent checker compares actual deltas and elaborated operations. It
does not call the proposal constructor, trust witness booleans, prove every
trace of an erroneous parent, or authorize a different protocol contract.
"""
from copy import deepcopy
import json
from pathlib import Path
from time import monotonic
from typing import Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan
from sylph_tr.execution.budget import check_execution_deadline

VERSION = 'sylph-tr.semantic-repair-contract/1.3'
CHECKER = 'sylph-tr.semantic-repair-delta/1.3'
CARRY = 'continuation.restore_declared_flow.v1'
TRANSCRIPT = 'transcript.restore_requirement_components.v1'
COMPARE = 'comparison.restore_declared_acceptance.v1'
INVALIDATED = ('candidate_identity', 'kernel_witness', 'static_certificates', 'compiled_model',
               'executability_proof', 'security_proof', 'independent_fidelity_review', 'strict_execution_receipt')
TEMPLATES = {
    COMPARE: {'classification': 'modeling_correction',
        'parameters': ['constraint_id', 'step_id', 'operation_index'],
        'reads': ['frozen_comparison', 'frozen_acceptance', 'frozen_atomic_group', 'actual_operations'],
        'preconditions': ['one omitted source comparison', 'same actual input and acceptance rule',
                          'unique atomic group missing only that comparison'],
        'effect': 'Insert exactly the declared comparison immediately before its acceptance event.',
        'preserves': ['frozen_requirement', 'existing_operations', 'roles', 'messages', 'events', 'threat', 'keys', 'security_goals', 'restrictions'],
        'postconditions': ['exact declared ordered operands', 'complete binding and source checks rerun']},
    CARRY: {'classification': 'modeling_correction',
        'parameters': ['state_id', 'producer_step_id', 'consumer_step_id'],
        'reads': ['frozen_state_declaration', 'actual_steps', 'actual_elaborated_scopes'],
        'preconditions': ['existing noninitial linear owner-only state', 'entire flow omitted',
                          'actual parent has missing-value/state failure', 'exact diagnosed delta'],
        'effect': 'Restore exactly one create and consume of the declared ordered continuation payload.',
        'preserves': ['frozen_requirement', 'existing_operations', 'roles', 'message_flow', 'events', 'threat', 'keys', 'security_goals', 'restrictions'],
        'postconditions': ['one creation and consumption', 'same owner and ordered fields', 'all values derivable', 'linear lifecycle valid']},
    TRANSCRIPT: {'classification': 'modeling_correction',
        'parameters': ['step_id', 'operation_index'],
        'reads': ['frozen_transcript_relation', 'actual_build_transcript'],
        'preconditions': ['actual parent transcript mismatch', 'unique declared output relation'],
        'effect': 'Correct only the ordered component references of one transcript construction.',
        'preserves': ['frozen_requirement', 'all_other_operations', 'roles', 'message_flow', 'events', 'threat', 'keys', 'security_goals', 'restrictions'],
        'postconditions': ['components equal frozen relation', 'complete typed derivation valid']},
}


class SemanticRepairContractError(ValueError):
    def __init__(self, code, message):
        self.code = code
        super().__init__(f'{code}: {message}')

    def to_data(self):
        return {'code': self.code, 'path': 'semantic_repair_contract', 'message': str(self)}


def _require(condition, code, message):
    if not condition:
        raise SemanticRepairContractError(code, message)


def _control(cancel_event=None, deadline=None):
    _require(not (cancel_event is not None and cancel_event.is_set()), 'repair.cancelled', 'cancelled before correction')
    _require(deadline is None or monotonic() < deadline, 'repair.deadline', 'correction deadline exhausted')
    check_execution_deadline()


def _checker_sources():
    root = Path(__file__).resolve().parents[4]
    paths = [Path(__file__), root / 'src/sylph_tr/compiler/semantic_action_elaboration.py',
             root / 'src/sylph_tr/compiler/semantic_failure.py',
             root / 'src/sylph_tr/domain/semantic_types.py',
             root / 'src/sylph_tr/generation/repair/failure_evidence.py',
             root / 'src/sylph_tr/generation/repair/evidence_impact.py',
             root / 'src/sylph_tr/generation/repair/comparison_repair.py',
             root / 'src/sylph_tr/verification/comparison_repair_proof.py',
             root / 'formal/SylphTRFormal/RepairComparisonV1.lean',
             root / 'formal/SylphTRFormal/SourceComparisonV6.lean',
             root / 'src/sylph_tr/evaluation/local_repair.py',
             root / 'src/sylph_tr/requirements/semantic_action_environment.py',
             root / 'src/sylph_tr/requirements/source_semantics.py',
             root / 'src/sylph_tr/requirements/source_behavior.py',
             root / 'src/sylph_tr/requirements/atomic_behavior.py',
             root / 'src/sylph_tr/requirements/value_initialization.py',
             root / 'src/sylph_tr/compiler/symbols.py',
             root / 'src/sylph_tr/requirements/source_secrecy.py',
             root / 'formal/SylphTRFormal/RepairCarryV1.lean']
    from sylph_tr.verification.checker_sources import source_manifest
    return {**source_manifest(root),
        **{str(path.relative_to(root)).replace('\\', '/'): text_sha256(path.read_text(encoding='utf-8')) for path in paths}}


def registered_semantic_repair_templates():
    return {name: {**deepcopy(row), 'invalidates': list(INVALIDATED), 'proof_authority': 'none'} for name, row in TEMPLATES.items()}


def discover_declared_continuation_repair(parent, environment, diagnostic):
    """Select only one concrete owner-local frozen flow; ambiguity is a stop."""
    if diagnostic.get('code') not in {'scope.unbound_value', 'lifecycle.missing_continuation_state'}:
        return None
    from sylph_tr.generation.repair.failure_evidence import replay_failure, source_operation_location
    try:
        diagnostic = replay_failure(parent, environment, diagnostic)
    except SemanticActionError:
        return None
    evidence = diagnostic.get('evidence') or {}
    details = evidence.get('details', {})
    steps = parent.get('steps', [])
    if diagnostic.get('code') == 'lifecycle.missing_continuation_state':
        rows = details.get('requirements', [])
        if len(rows) != 1 or len(rows[0].get('missing_value_refs', [])) != 1:
            return None
        missing = rows[0]['missing_value_refs'][0]
        indices = [i for i, step in enumerate(steps) if step['step_id'] == rows[0].get('consumer_step_id')]
        if len(indices) != 1:
            return None
        consumer_index = indices[0]
    else:
        missing_refs = details.get('missing_value_refs', [])
        try:
            location = source_operation_location(diagnostic)
        except SemanticActionError:
            return None
        consumer_index = location['source_step_index']
        if len(missing_refs) != 1 or not 0 <= consumer_index < len(steps):
            return None
        missing = missing_refs[0]
    consumer = steps[consumer_index]
    choices = []
    for state_id, state in environment.states.items():
        if (missing not in state['fields'] or state['owner'] != consumer['role'] or state['persistent'] or state['initial']
                or state['access_roles'] != [state['owner']]
                or any(op.get('state_id') == state_id for step in steps for op in step['operations'])):
            continue
        producers = []
        for step in steps[:consumer_index]:
            if step['role'] != state['owner']:
                continue
            refs = set(environment.public_values) | set(environment.initial_values.get(step['role'], ()))
            for op in step['operations']:
                if op.get('kind') == 'fresh_value':
                    refs.add(op.get('value_ref'))
                elif op.get('output_ref'):
                    refs.add(op['output_ref'])
                elif op.get('kind') == 'receive_message':
                    message = environment.messages.get(op.get('message_id'), {})
                    refs.update(message.get('receive_fields', message.get('fields', [])))
            if set(state['fields']) <= refs:
                producers.append(step['step_id'])
        if len(producers) == 1:
            choices.append({'state_id': state_id, 'producer_step_id': producers[0], 'consumer_step_id': consumer['step_id']})
    return choices[0] if len(choices) == 1 else None


def _context(parent, environment, job, host_contract, template_id, parameters):
    _require(isinstance(template_id, str) and template_id in TEMPLATES, 'repair.template_unknown', str(template_id))
    _require(isinstance(parameters, Mapping) and set(parameters) == set(TEMPLATES[template_id]['parameters']),
             'repair.parameters', 'only registered host slots are allowed')
    _require(getattr(job, 'task_mode', None) in {'model_existing', 'synthesize_new'}, 'repair.task_mode', 'explicit mode required')
    _require(getattr(job, 'fixed_semantic_action_plan', None) is None, 'repair.authorized_revision_required', 'fixed model is analysis only')
    raw = environment.normalized if hasattr(environment, 'normalized') else environment
    env = validate_canonical_requirement_environment(raw, source_text=job.natural_language)
    _require(isinstance(host_contract, Mapping) and host_contract.get('requirement_environment') == env.normalized
             and host_contract.get('natural_language') == job.natural_language
             and host_contract.get('task_mode') == job.task_mode,
             'repair.host_contract', 'use the loaded host-frozen contract, not a candidate declaration')
    _require(host_contract.get('document_contract') == getattr(job, 'document_contract', None),
             'repair.host_contract', 'document contract drift')
    _require(isinstance(parent, Mapping) and isinstance(parent.get('steps'), list), 'repair.shape', 'actual plan required')
    return env, {'schema_version': VERSION, 'checker_version': CHECKER, 'template_id': template_id,
        'parameters': deepcopy(dict(parameters)), 'classification': TEMPLATES[template_id]['classification'],
        'source_sha256': text_sha256(job.natural_language), 'requirement_sha256': canonical_sha256(env.normalized),
        'host_contract_sha256': canonical_sha256(host_contract), 'parent_plan_sha256': canonical_sha256(parent),
        'task_id': host_contract.get('task_id'), 'workflow_id': getattr(job, 'workflow_id', None)}


def _parent_diagnostic(parent, env):
    try:
        elaborate_semantic_action_plan(parent, env)
    except SemanticActionError as error:
        return error.to_data()
    raise SemanticRepairContractError('repair.precondition', 'a well-formed model is not a correction target')


def _steps(plan):
    rows = plan.get('steps')
    _require(isinstance(rows, list) and all(isinstance(r, Mapping) and isinstance(r.get('operations'), list)
        and all(isinstance(op, Mapping) for op in r['operations']) for r in rows), 'repair.shape', 'step and operation objects required')
    ids = [r.get('step_id') for r in rows]
    _require(all(isinstance(i, str) for i in ids) and len(ids) == len(set(ids)), 'repair.shape', 'unique steps required')
    return {r['step_id']: r for r in rows}


def _carry_delta(parent, candidate, env, parameters, ir):
    sid, producer, consumer = (parameters[key] for key in ('state_id', 'producer_step_id', 'consumer_step_id'))
    _require(all(isinstance(v, str) for v in (sid, producer, consumer)), 'repair.parameters', 'identifier slots required')
    state = env.states.get(sid)
    _require(bool(state) and not state['persistent'] and not state['initial'] and bool(state['fields'])
             and state['access_roles'] == [state['owner']], 'repair.precondition', 'declared private linear continuation required')
    old, new = _steps(parent), _steps(candidate)
    _require(set(old) == set(new), 'repair.footprint', 'step identities are frozen')
    _require(producer != consumer and producer in old and consumer in old
             and all(old[key]['role'] == state['owner'] for key in (producer, consumer)), 'repair.precondition', 'owner-local endpoints required')
    _require(not any(op.get('state_id') == sid for step in old.values() for op in step['operations']), 'repair.precondition', 'existing state operations cannot be replaced')
    stripped = deepcopy(candidate)
    additions = []
    for step in stripped['steps']:
        kept = []
        for index, op in enumerate(step['operations']):
            if op.get('state_id') == sid:
                _require(set(op) == {'kind', 'state_id'} and (step['step_id'], op['kind']) in
                         {(producer, 'create_state'), (consumer, 'consume_state')}, 'repair.footprint', 'state alteration outside declared endpoints')
                additions.append((step['step_id'], op['kind']))
            else:
                kept.append(op)
        step['operations'] = kept
    _require(canonical_sha256(stripped) == canonical_sha256(parent)
             and sorted(additions) == sorted([(producer, 'create_state'), (consumer, 'consume_state')]),
             'repair.footprint', 'all original actions and headers must remain exact')
    witness = {'kind': 'declared_continuation', 'state_id': sid, 'owner': state['owner'], 'fields': list(state['fields']),
        'producer_step_id': producer, 'consumer_step_id': consumer}
    if ir is None:
        return {**witness, 'typed_postconditions': 'pending_complete_elaboration'}
    lifecycle = ir['state_lifecycle'].get(sid, {})
    _require(lifecycle.get('create_count') == lifecycle.get('consume_count') == 1 and lifecycle.get('persistent') is False,
             'repair.postcondition', 'complete elaboration did not establish declared linear flow')
    transitions = {row['step_id']: row for row in ir['transitions']}
    _require(all(ref in transitions[producer]['scope_out'] and ref in transitions[consumer]['scope_out'] for ref in state['fields']),
             'repair.postcondition', 'actual elaborated field scopes do not match declaration')
    return {**witness, 'typed_postconditions': 'checked',
        'actual_producer_scope': list(transitions[producer]['scope_out']), 'actual_consumer_scope': list(transitions[consumer]['scope_out']),
        'actual_lifecycle': deepcopy(lifecycle)}


def _transcript_delta(parent, candidate, env, parameters, ir):
    step_id, index = parameters['step_id'], parameters['operation_index']
    _require(isinstance(step_id, str) and type(index) is int and index >= 0, 'repair.parameters', 'step id and bounded integer index required')
    old, new = _steps(parent), _steps(candidate)
    _require(step_id in old and index < len(old[step_id]['operations']), 'repair.precondition', 'actual operation required')
    _require(step_id in new and index < len(new[step_id]['operations']), 'repair.footprint', 'actual corrected operation missing')
    before = old[step_id]['operations'][index]
    relation = (env.semantic_relations or {}).get('transcripts', {}).get(before.get('output_ref'))
    _require(before.get('kind') == 'build_transcript' and relation is not None and before.get('components') != relation,
             'repair.precondition', 'a mismatched declared transcript is required')
    stripped = deepcopy(candidate)
    _steps(stripped)[step_id]['operations'][index]['components'] = deepcopy(before['components'])
    _require(canonical_sha256(stripped) == canonical_sha256(parent)
             and new[step_id]['operations'][index].get('components') == list(relation),
             'repair.footprint', 'only exact frozen component references can change')
    return {'kind': 'transcript_reference_correction', 'step_id': step_id, 'operation_index': index,
            'output_ref': before['output_ref'], 'before_components': deepcopy(before['components']), 'required_components': list(relation)}


def _comparison_delta(parent, candidate, env, parameters, ir):
    old, new = _steps(parent), _steps(candidate)
    sid, index = parameters['step_id'], parameters['operation_index']
    _require(isinstance(sid, str) and type(index) is int and index >= 0 and sid in old and sid in new,
             'repair.parameters', 'actual comparison insertion location required')
    row = next((r for r in env.normalized['source_semantics']['behavior_constraints']
                if r['constraint_id'] == parameters['constraint_id'] and r['kind'] == 'compare'), None)
    _require(row is not None and index < len(new[sid]['operations']), 'repair.precondition', 'source-declared comparison required')
    actual = new[sid]['operations'][index]
    _require(actual == {'kind': 'compare_bound_field', 'left_ref': row['left_ref'], 'right_ref': row['right_ref']},
             'repair.footprint', 'only the exact frozen comparison operands may be restored')
    stripped = deepcopy(candidate)
    _steps(stripped)[sid]['operations'].pop(index)
    _require(stripped == parent, 'repair.footprint', 'all other operations and plan metadata must remain exact')
    return {'kind': 'declared_acceptance_comparison', 'constraint_id': row['constraint_id'],
        'step_id': sid, 'operation_index': index, 'role': row['role'],
        'left_ref': row['left_ref'], 'right_ref': row['right_ref'],
        'input_message_id': row['input_message_id'], 'acceptance_id': row['acceptance_id'],
        'typed_postconditions': 'checked' if ir is not None else 'pending_complete_elaboration'}


def continuation_numeric_witness(parent, candidate, env, witness):
    """Encode actual declarations/operations; opaque originals retain all bytes."""
    sid = witness['state_id']
    roles = {name: i + 1 for i, name in enumerate(env.roles)}
    states = {name: i + 1 for i, name in enumerate(sorted(env.states))}
    values = {name: i + 1 for i, name in enumerate(sorted(env.values))}
    steps = {row['step_id']: i + 1 for i, row in enumerate(parent['steps'])}
    declaration = env.states[sid]
    field_slots = [values[ref] for ref in declaration['fields']]
    def encode(plan):
        rows = []
        for step in plan['steps']:
            ops = []
            for op in step['operations']:
                if op.get('state_id') == sid:
                    ops.append([{'create_state': 1, 'consume_state': 2}.get(op.get('kind'), 3), states[sid], roles[step['role']], *field_slots])
                else:
                    ops.append([0, *json.dumps(op, ensure_ascii=True, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')])
            rows.append({'identifier': steps[step['step_id']], 'owner': roles[step['role']], 'operations': ops})
        return rows
    return {'state': states[sid], 'owner': roles[declaration['owner']], 'fields': field_slots,
        'producer': steps[witness['producer_step_id']], 'consumer': steps[witness['consumer_step_id']],
        'before': encode(parent), 'after': encode(candidate)}


def _check_carry_kernel(numeric, *, cancel_event=None, deadline=None):
    from dataclasses import replace
    from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError
    from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
    _control(cancel_event, deadline)
    root = Path(__file__).resolve().parents[4]
    module = root / 'formal/SylphTRFormal/RepairCarryV1.lean'
    source = module.read_text(encoding='utf-8')
    _require(source.startswith('import Std\n'), 'repair.kernel_source', 'fixed module import changed')
    # Trusted source is checked afresh in the same probe. No model text or
    # identifiers enter Lean syntax; only integer/list literals below.
    declarations = source.split('\n', 1)[1]
    def lean_steps(rows):
        return '[' + ','.join('{identifier := ' + str(row['identifier']) + ', owner := ' + str(row['owner'])
            + ', operations := ' + json.dumps(row['operations']) + '}' for row in rows) + ']'
    declarations += '\ndef repairBefore : List SylphTRFormal.RepairCarryV1.Step := ' + lean_steps(numeric['before'])
    declarations += '\ndef repairAfter : List SylphTRFormal.RepairCarryV1.Step := ' + lean_steps(numeric['after'])
    expression = 'SylphTRFormal.RepairCarryV1.check ' + ' '.join(str(numeric[key]) for key in ('state', 'owner', 'producer', 'consumer'))
    expression += ' ' + json.dumps(numeric['fields']) + ' repairBefore repairAfter'
    timeout = max(.001, deadline - monotonic()) if deadline is not None else 30.
    try:
        client = discover_canonical_kernel()
        if isinstance(client, LeanKernelClient):
            client = replace(client, timeout_seconds=min(client.timeout_seconds, timeout))
        result = client.evaluate_bool_checked(declarations, expression, cancelled=cancel_event.is_set if cancel_event is not None else None)
    except LeanKernelError as error:
        raise SemanticRepairContractError('repair.kernel_' + error.status, str(error)) from error
    _require(result.get('status') == 'checked' and result.get('value') is True, 'repair.kernel_rejected', 'actual numeric correction did not satisfy the kernel predicate')
    _require(module.read_text(encoding='utf-8') == source, 'repair.kernel_identity_changed', 'fixed formal module changed during execution')
    _control(cancel_event, deadline)
    return {**result, 'numeric_witness_sha256': canonical_sha256(numeric), 'claim': 'declared payload and original operation projection only; not full protocol trace equivalence'}


def check_semantic_repair(parent, candidate, environment, *, template_id, parameters, job, host_contract,
                          proposal=None, cancel_event=None, deadline=None):
    """Independently check actual artifacts; no call to the proposal constructor."""
    _control(cancel_event, deadline)
    checker_sources = _checker_sources()
    env, binding = _context(parent, environment, job, host_contract, template_id, parameters)
    old_diagnostic = _parent_diagnostic(parent, env)
    binding['diagnostic_sha256'] = canonical_sha256(old_diagnostic)
    binding['allowed_locations'] = deepcopy(dict(parameters))
    allowed = {CARRY: {'scope.unbound_value', 'lifecycle.state_unavailable', 'lifecycle.missing_continuation_state'},
               TRANSCRIPT: {'requirement.transcript_component_mismatch'},
               COMPARE: {'requirement_plan.comparison_not_on_acceptance_path'}}[template_id]
    _require(old_diagnostic['code'] in allowed, 'repair.precondition', 'actual failure does not authorize this template')
    _require(isinstance(candidate, Mapping) and canonical_sha256(candidate) != binding['parent_plan_sha256'], 'repair.no_change', 'new actual candidate required')
    binding['candidate_plan_sha256'] = canonical_sha256(candidate)
    if proposal is not None:
        _require(proposal == binding, 'repair.stale_or_forged_proposal', 'proposal must bind actual task, parent, child, template and parameters')
    _control(cancel_event, deadline)
    # Delta compliance is independent of whole-candidate typing. Retain a
    # rejected intermediate candidate for bounded, sequential correction; it
    # must still enter the full host pipeline before any proof is usable.
    delta_checker = {CARRY: _carry_delta, TRANSCRIPT: _transcript_delta, COMPARE: _comparison_delta}[template_id]
    witness = delta_checker(parent, candidate, env, parameters, None)
    if template_id == TRANSCRIPT:
        import re
        match = re.fullmatch(r'steps\[(\d+)\]\.operations\[(\d+)\]', old_diagnostic.get('path', ''))
        _require(match is not None and int(match[1]) < len(parent['steps'])
            and parent['steps'][int(match[1])]['step_id'] == parameters['step_id']
            and int(match[2]) == parameters['operation_index'],
            'repair.diagnostic_target', 'only the actual diagnosed transcript slot may change')
    elif template_id == CARRY:
        choice = discover_declared_continuation_repair(parent, env, old_diagnostic)
        _require(choice == parameters, 'repair.diagnostic_target', 'unique diagnosed continuation endpoints required')
    else:
        from sylph_tr.generation.repair.comparison_repair import discover_declared_comparison
        _require(discover_declared_comparison(parent, env, old_diagnostic) == parameters,
                 'repair.diagnostic_target', 'one missing declared comparison in its exact atomic acceptance scope required')
    ir, elaboration_diagnostic = None, None
    try:
        ir = elaborate_semantic_action_plan(candidate, env)
    except SemanticActionError as error:
        elaboration_diagnostic = error.to_data()
    _control(cancel_event, deadline)
    if ir is not None:
        witness = delta_checker(parent, candidate, env, parameters, ir)
    if template_id == CARRY:
        numeric = continuation_numeric_witness(parent, candidate, env, witness)
        kernel = _check_carry_kernel(numeric, cancel_event=cancel_event, deadline=deadline)
        witness['numeric'] = numeric
    elif template_id == COMPARE:
        from sylph_tr.verification.comparison_repair_proof import numeric_witness, check_comparison_footprint
        from sylph_tr.verification.lean_kernel_client import LeanKernelError
        numeric = numeric_witness(parent, candidate, env, parameters)
        try:
            kernel = check_comparison_footprint(numeric, cancel_event=cancel_event, deadline=deadline)
        except LeanKernelError as error:
            raise SemanticRepairContractError('repair.kernel_' + error.status, str(error)) from error
        witness['numeric'] = numeric
    else:
        kernel = {'status': 'not_claimed', 'claim': 'exact declared delta checked; typing reported separately; no Lean trace claim'}
    document = getattr(job, 'document_contract', None)
    if document:
        from sylph_tr.requirements.protocol_document_contract import check_document_obligations
        before = check_document_obligations(document, source_text=job.natural_language, artifacts={'requirement_environment': env.normalized, 'semantic_action_plan': parent})
        after = check_document_obligations(document, source_text=job.natural_language, artifacts={'requirement_environment': env.normalized, 'semantic_action_plan': candidate})
        _require(not document['ambiguities'] and not document['unsupported_requirements'], 'repair.clarification_required', 'unresolved source contract')
        _require(all(pre['status'] != 'matched' or post['status'] == 'matched' for pre, post in zip(before['obligations'], after['obligations'])),
                 'repair.document_regression', 'previously matched source obligations must remain matched')
    _control(cancel_event, deadline)
    _require(_checker_sources() == checker_sources, 'repair.checker_identity_changed', 'correction checker sources changed during verification')
    from sylph_tr.evaluation.local_repair import actual_repair_delta, repair_levels
    delta = actual_repair_delta(parent, candidate)
    from sylph_tr.generation.repair.evidence_impact import repair_evidence_impact
    impact = repair_evidence_impact(parent, candidate)
    edit_binding = {'schema_version': 'sylph-tr.repair-edit-dependencies/1.0',
        'parent_plan_sha256': canonical_sha256(parent), 'candidate_plan_sha256': canonical_sha256(candidate),
        'requirement_sha256': canonical_sha256(env.normalized),
        'failure_evidence_sha256': (old_diagnostic.get('evidence') or {}).get('evidence_sha256'),
        'actual_delta_sha256': canonical_sha256(delta), 'impact_sha256': canonical_sha256(impact),
        'read_contract_fields': deepcopy(TEMPLATES[template_id]['reads']),
        'actual_write_locations': deepcopy(impact['changed_operation_slots']),
        'proof_reuse_authorized': False}
    body = {'schema_version': VERSION, 'binding': binding, 'checker': CHECKER, 'classification': 'modeling_correction',
        'checker_sources': checker_sources,
        'checked': True, 'proof_authority': 'none', 'actual_parent_diagnostic': old_diagnostic, 'witness': witness, 'kernel_check': kernel,
        'repair_levels': repair_levels(template_applicable=True, delta_compliant=True, full_elaboration_succeeded=ir is not None),
        'actual_delta': delta, 'actual_delta_sha256': canonical_sha256(delta),
        'evidence_dependency_impact': impact, 'edit_dependency_binding': edit_binding,
        'elaboration_diagnostic': elaboration_diagnostic, 'accepted': False,
        'template_contract': deepcopy(TEMPLATES[template_id]), 'invalidated_evidence': list(INVALIDATED),
        'requires_complete_reverification': True, 'semantic_preservation_proved': False,
        'claim': 'actual delta satisfies frozen template footprint; typed obligations reported separately; not equivalence of erroneous parent traces',
        'remaining_obligations': ['independent_kernel_check', 'reachability', 'security_properties', 'independent_source_fidelity', 'concrete_refinement']}
    return {**body, 'report_sha256': canonical_sha256(body)}


def apply_semantic_repair_template(parent, environment, *, template_id, parameters, job, host_contract,
                                   cancel_event=None, deadline=None):
    """Host runtime entry: construct a proposal then independently check it."""
    from sylph_tr.generation.repair import semantic_action_repairs as operators
    _control(cancel_event, deadline)
    env, binding = _context(parent, environment, job, host_contract, template_id, parameters)
    diagnostic = _parent_diagnostic(parent, env)
    binding['diagnostic_sha256'] = canonical_sha256(diagnostic)
    binding['allowed_locations'] = deepcopy(dict(parameters))
    if template_id == CARRY:
        candidate = operators.restore_declared_continuation_repair(parent, env, **parameters)
    elif template_id == COMPARE:
        from sylph_tr.generation.repair.comparison_repair import discover_declared_comparison, propose_comparison
        _require(discover_declared_comparison(parent, env, diagnostic) == parameters,
                 'repair.precondition', 'no unique source-authorized missing comparison')
        candidate = propose_comparison(parent, env, parameters)
    else:
        candidate = operators.enforce_requirement_transcript_components_repair(parent, diagnostic, env)
    binding['candidate_plan_sha256'] = canonical_sha256(candidate)
    report = check_semantic_repair(parent, candidate, env, template_id=template_id, parameters=parameters,
        job=job, host_contract=host_contract, proposal=binding, cancel_event=cancel_event, deadline=deadline)
    return {'plan': candidate, 'proposal': binding, 'repair_contract_check': report}
