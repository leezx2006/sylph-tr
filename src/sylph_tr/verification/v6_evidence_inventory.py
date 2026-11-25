"""Rebuilt V6 binding/coverage inventory; never a proof receipt or exporter.

Consumes caller-verified model bytes. No file paths, generators, Lean process,
stored passed flags or model-provided coverage are used as evidence.
"""
from collections.abc import Mapping
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.source_stateful_v6 import prepare, REMAINING

VERSION='sylph-tr.v6-evidence-inventory/1.8'


def build_v6_inventory(result,*,source_text,checker_identity,actual_model=None):
    components={name:canonical_sha256(result[name]) if isinstance(result.get(name),Mapping) else None
        for name in ('requirement_environment','semantic_action_plan','typed_action_ir','protocol_dsl','property_ast')}
    components.update(source_sha256=text_sha256(source_text),checker_identity=checker_identity,
        declared_model_sha256=result.get('model_sha256'),actual_model_sha256=None)
    body=dict(schema_version=VERSION,components=components,status='not_available',reason='incomplete_candidate',
        coverage=None,required_certification_blockers=[],
        declared_certification_blockers=deepcopy(result.get('certification_blockers',[])),
        remaining_obligations=list(REMAINING),proof_authority='none',discharged_blockers=[],
        nonempty_execution='not_checked_by_inventory',protocol_security_proved=False,
        official_Tamarin_refinement_proved=False,lean_invocations=0,
        scope='Python reconstruction of actual candidate binding and finite coverage; no theorem qualification')
    def finish():return {**body,'record_sha256':canonical_sha256(body)}
    if actual_model is None:
        body['reason']='actual_model_bytes_missing';return finish()
    if not isinstance(actual_model,bytes) or len(actual_model)>512000:
        body.update(status='invalid_candidate',reason='actual_model_bytes_invalid');return finish()
    import hashlib
    components['actual_model_sha256']=hashlib.sha256(actual_model).hexdigest()
    if components['actual_model_sha256']!=result.get('model_sha256'):
        body.update(status='invalid_candidate',reason='actual_model_identity_mismatch');return finish()
    if any(components[name] is None for name in ('requirement_environment','semantic_action_plan','typed_action_ir','protocol_dsl','property_ast')):
        return finish()
    try:
        model=actual_model.decode('utf-8')
        from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
        from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers
        env=validate_requirement_environment(result['requirement_environment'])
        body['required_certification_blockers']=concrete_refinement_blockers(env,result['typed_action_ir'],result['semantic_action_plan'])
        projection=dict(schema_version='sylph-tr.semantic-action-dsl-projection/1.0',
            typed_action_ir=deepcopy(result['typed_action_ir']),protocol_dsl=deepcopy(result['protocol_dsl']),
            compiled_protocol=dict(model_spthy=model,model_sha256=result['model_sha256'],property_ast=deepcopy(result['property_ast'])))
        value=prepare(result['requirement_environment'],result['semantic_action_plan'],projection)
        steps=[dict(step_id=step['step_id'],operations_sha256=canonical_sha256(step['operations']),
            represented=any(p['source_kind']=='step' and p['source_id']==step['step_id'] and
                p['source_operations_sha256']==canonical_sha256(step['operations']) for p in value['programs']))
            for step in result['semantic_action_plan']['steps']]
        rules=[dict(rule_id=row['rule_id'],represented=any(p['base']['rule_id']==row['rule_id'] for p in value['programs']))
            for row in value['actual_target']['target_rules']]
        formulas=[dict(name=row['name'],kind=row['kind'],actual_formula_sha256=canonical_sha256(row),
            encoded=any(e['name']==row['name'] and e['status']=='encoded' and
                e['actual_formula_sha256']==canonical_sha256(row) for e in value['formula_encodings']))
            for row in value['actual_formulas']]
        body.update(status='binding_checked',reason=None,witness_sha256=canonical_sha256(value),
            actual_binding=deepcopy(value['binding']),remaining_obligations=list(value['remaining']),
            verification_origin_sites=deepcopy(value['verification_origin_sites']),
            authentication_profiles=deepcopy(value['authentication_profiles']),
            authentication_input_contract=deepcopy(value['authentication_input_contract']),
            source_contract_v7=deepcopy(value['source_contract_v7']),
            surface_contract=deepcopy(value['surface_contract']),
            surface_syntax=deepcopy(value['surface_syntax']),
            rule_core=deepcopy(value['rule_core']),
            full_theory=deepcopy(value['full_theory']),
            reference_connection=deepcopy(value['reference_connection']),
            intruder_connection=deepcopy(value['intruder_connection']),
            coverage=dict(source_steps=steps,actual_rules=rules,actual_formulas=formulas,
                boundaries=deepcopy(value['boundaries']),uncovered_candidate_rules=list(value['uncovered_candidate_rules']),
                all_source_steps=bool(steps) and all(r['represented'] for r in steps),
                all_actual_rules=bool(rules) and all(r['represented'] for r in rules) and not value['uncovered_candidate_rules'],
                all_actual_formulas=bool(formulas) and all(r['encoded'] for r in formulas)))
        if value['boundaries'] or not all(body['coverage'][name] for name in
                ('all_source_steps','all_actual_rules','all_actual_formulas')):
            body.update(status='coverage_incomplete',reason='explicit_v6_scope_boundary')
    except (ValueError,TypeError,KeyError,UnicodeError) as exc:
        body.update(status='unsupported' if getattr(exc,'unsupported',False) else 'invalid_candidate',
            reason=getattr(exc,'code','v6.candidate_shape_or_binding'))
    except OSError:
        body.update(status='checker_unavailable',reason='v6.checker_source_unavailable')
    return finish()
