"""Native review -> declared actions -> actual candidate source locations.

Port of the upstream compiler-lineage mechanism for RequirementSemanticPlan.
Only explicit typed references are joined. Unmapped requirements stay visible;
this report is navigation evidence, never a source-interpretation certificate.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.compiler.protocol_dsl import _tamarin_action_name
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.requirements.review_dependencies import IDS
from sylph_tr.requirements.review_semantic_audit import semantic_audit_is_current
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface


def trace_native_compilation(review, *, source_text, environment, plan, projection, surface_check):
    generation = review.get('generation_input') or {}
    if (generation.get('natural_language', review.get('input', {}).get('natural_language')) != source_text
            or not semantic_audit_is_current(review)):
        raise ValueError('native_lineage.stale_source_review')
    declared = generation.get('requirement_environment',
        (review.get('elaboration') or {}).get('requirement_environment'))
    if declared is None or canonical_sha256(declared) != canonical_sha256(environment):
        raise ValueError('native_lineage.requirement_environment_mismatch')
    compiled = projection['compiled_protocol']
    if compiled.get('model_sha256') != text_sha256(compiled['model_spthy']):
        raise ValueError('native_lineage.model_hash_mismatch')
    if crosscheck_codegen_surface(compiled) != surface_check:
        raise ValueError('native_lineage.surface_check_mismatch')
    typed = projection['typed_action_ir']
    if typed.get('model_semantic_action_plan_sha256') != canonical_sha256(plan):
        raise ValueError('native_lineage.action_plan_mismatch')
    split = {r['model_step_id']: r for r in typed['deterministic_schedule']['phase_expansion']['split_steps']}
    transitions = {r['step_id']: r for r in typed['transitions']}
    rules = {r['transition_id']: r for r in compiled['tamarin_plan']['rules'] if r['kind'] == 'transition'}
    actual_rules = {r['name']: r for r in surface_check['rules']}
    actions = []
    for si, step in enumerate(plan['steps']):
        for oi, operation in enumerate(step['operations']):
            phase = split.get(step['step_id'])
            transition_id = phase['generated_step_id'] if phase and oi < phase['leading_send_count'] else step['step_id']
            rule = rules.get(transition_id)
            transition = transitions.get(transition_id)
            if (not rule or not transition or rule['name'] not in actual_rules
                    or transition['role'] != step['role'] or operation not in transition['operations']):
                continue  # Never guess another rule from names or source order.
            actions.append({'pointer': f'/steps/{si}/operations/{oi}', 'role': step['role'],
                'operation': operation, 'rule_id': rule['name'],
                'source_span': deepcopy(actual_rules[rule['name']]['source_span'])})
    goals = {g['id']: g for g in environment['security_goals']}
    properties = {u['name']: u for u in compiled['codegen_units'] if u['kind'] == 'lemma'}
    model = compiled['model_spthy']
    rows = []
    for group, identity in IDS.items():
        for row in review.get('semantic_plan', {}).get(group, []):
            target = f'{group}/{row[identity]}'
            wanted = []
            if group == 'roles':
                wanted = [a for a in actions if a['role'] == row[identity]]
            elif group in {'messages', 'states'}:
                field = 'message_id' if group == 'messages' else 'state_id'
                wanted = [a for a in actions if a['operation'].get(field) == row[identity]]
            else:
                refs = {row[k] for k in ('value_id', 'transcript_id', 'evidence_ref', 'verified_ref',
                    'output_ref', 'session_key_ref', 'share_a_ref', 'share_b_ref') if isinstance(row.get(k), str)}
                # Only an operation's declared result identifies the corresponding
                # source object; arbitrary input/name overlaps are not joins.
                wanted = [a for a in actions if any(a['operation'].get(k) in refs for k in
                    ('value_ref', 'output_ref', 'transcript_ref', 'signature_ref', 'mac_ref', 'verified_ref',
                     'ciphertext_ref', 'share_ref', 'key_ref')) and a['operation']['kind'] in {
                    'fresh_value', 'build_transcript', 'sign_registered', 'compute_mac',
                    'verify_registered_signature', 'verify_mac', 'hash_value', 'build_pair', 'project_pair',
                    'encrypt_registered', 'decrypt_owned', 'derive_public_key', 'derive_session_key',
                    'contribute_dh_share', 'encrypt_shared', 'decrypt_shared', 'verify_shared_ciphertext'}]
            property_locations, event_locations = [], []
            if group == 'security_intents' and row[identity] in goals:
                goal = goals[row[identity]]
                events = {goal[k] for k in ('running_event', 'commit_event', 'secret_event') if goal.get(k)}
                wanted = [a for a in actions if a['operation'].get('event_id') in events]
                unit = properties.get(row[identity])
                rendered = render_tamarin_unit(unit) if unit else ''
                if rendered and model.count(rendered) == 1:
                    start = model.index(rendered)
                    property_locations.append({'property_id': row[identity], 'start_offset': start,
                        'end_offset': start+len(rendered), 'start_line': model[:start].count('\n')+1})
                for event in sorted(events):
                    for actual in actual_rules.values():
                        for action in actual['actions']:
                            if action['name'] == _tamarin_action_name(event):
                                event_locations.append({'event_id': event, 'rule_id': actual['name'],
                                                        'source_span': deepcopy(action['source_span'])})
            rows.append({'target': target,
                'source_spans': deepcopy(review.get('provenance', {}).get(target, {}).get('source_spans', [])),
                'action_locations': [{k: deepcopy(a[k]) for k in ('pointer', 'rule_id', 'source_span')} for a in wanted],
                'event_locations': event_locations, 'property_locations': property_locations,
                'status': 'explicit_reference_locations' if wanted or property_locations else 'unmapped_needs_review'})
    body = {'schema_version': 'sylph-tr.native-compiler-lineage/1.0', 'status': 'needs_review',
        'binding': {'source_sha256': text_sha256(source_text),
            'review_sha256': canonical_sha256(review), 'requirement_environment_sha256': canonical_sha256(environment),
            'semantic_action_plan_sha256': canonical_sha256(plan), 'model_sha256': text_sha256(model),
            'surface_check_sha256': canonical_sha256(surface_check)},
        'items': rows, 'unmapped_targets': [r['target'] for r in rows if r['status'] == 'unmapped_needs_review'],
        'semantic_fidelity_passed': False, 'security_verified': False,
        'authority': 'explicit_reference_navigation_not_semantic_entailment_or_trace_proof'}
    return {**body, 'lineage_sha256': canonical_sha256(body)}
