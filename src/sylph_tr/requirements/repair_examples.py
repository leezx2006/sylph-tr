"""Executable, same-IR teaching cases; never target-protocol evidence."""
from copy import deepcopy
from functools import lru_cache
import json

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.repair_example_data import SOURCE, PROPOSAL


def examples(policy):
    cases = []
    for name in ('typed_reference', 'ordered_hash', 'signature_input'):
        p = deepcopy(PROPOSAL)
        source = SOURCE
        if name == 'typed_reference':
            target = 'messages/ChallengeMessage/fields'
            p['semantic_plan']['messages'][0]['fields'] = ['UnknownValue']
            value, operator, errors = ['challenge'], 'replace_reference', ['reference']
        elif name == 'ordered_hash':
            source += '\nReceipt = H(alice_id, bob_id, challenge)\nAlice sends Receipt with the signed response.'
            p['semantic_plan']['hash_bindings'] = [
                dict(binding_id='Receipt', input_ref='alice_id', output_ref='Receipt')]
            p['semantic_plan']['messages'][1]['fields'].append('Receipt')
            for r in p['semantic_plan']['behavior_constraints']:
                if r.get('message_id') == 'AuthenticationMessage' and r.get('direction') == 'receive_message':
                    r['receive_fields'].append('Receipt')
            p['semantic_plan']['atomic_groups'][1]['operations'].insert(2, dict(kind='hash_value', ref='Receipt'))
            p['provenance'].append(dict(target='hash_bindings/Receipt', quotes=[source]))
            target, value, operator, errors = 'hash_bindings/Receipt/input_ref', 'auth_transcript', 'compose_inputs', ['signature_coverage']
        else:
            target = 'authentications/AliceAuthentication/message_ref'
            p['semantic_plan']['authentications'][0]['message_ref'] = 'alice_id'
            value, operator, errors = 'auth_transcript', 'connect_crypto', ['signature_coverage']
        transaction = dict(patches=[dict(target=target, value=value, source_quotes=[source], supplement_quotes=[])])
        cases.append(dict(case_id='executable-' + name, protocol_family='signedchallenge',
            source_sha256=text_sha256(source), format='requirement_semantic_plan',
            schema_version=p['semantic_plan']['schema_version'], case_policy_version=policy,
            quality='authored_executable_example', errors=errors, groups=[target.split('/')[0]],
            primitives=['signature', 'hash'] if name == 'ordered_hash' else ['signature'], roles=2,
            allowed_operators=[operator],
            guidance='Executable public teaching case; adapt identities and types only from the current source. '
                'The case supplies no source facts, keys, trust or approval for the target protocol.',
            example=dict(source=source, before_proposal=p, targets=[target], transaction=transaction,
                identity_mapping='Existing typed identity; no identity or instance merge.',
                scope='Complete source-bound draft check; no natural-language entailment or security proof.')))
    from sylph_tr.requirements.repair_scenario_examples import independent_examples
    return [*cases, *independent_examples(policy)]


@lru_cache(maxsize=16)
def check_example(serialized):
    """Run the same patch, full candidate and preservation gates, not a field schema."""
    from sylph_tr.requirements.requirement_review_correction import apply_repair_correction
    from sylph_tr.requirements.structured_requirement_review import build_review
    from sylph_tr.requirements.review_auto_repair import validate_transition
    case = json.loads(serialized)
    example = case['example']
    try:
        request = dict(intent='extract_protocol_requirements', natural_language=example['source'],
            protocol_id=example['before_proposal']['semantic_plan']['protocol_id'],
            task_mode='model_existing', provider='offline_case_fixture',
            confirm_model_calls=False)
        parent = build_review(request, example['before_proposal'])
        from sylph_tr.requirements.repair_operators import prepare_operator_patch, work_plan
        scope = work_plan(parent, example['targets'])
        if scope['blocked_targets']:
            return dict(passed=False, reason='incomplete_case_scope', work_plan=scope, source_entailment_proved=False)
        transaction, preparation = prepare_operator_patch(parent, example['transaction'], example['targets'])
        proposal, audit, pending, rejected = apply_repair_correction(parent, transaction, example['targets'])
        child = build_review(request, proposal, supplement_proposals=pending)
        child['correction_audit'] = audit
        checks = validate_transition(parent, child, example['targets'], strategy='case_guided')
        passed = not rejected and not checks['content_checks']['incomplete_obligations'] and not any(
            i.get('blocking', True) for i in child['issues'])
        return dict(passed=passed, before_issues=[{k: i.get(k) for k in ('code', 'target', 'blocking')}
                    for i in parent['issues']], after_issues=[{k: i.get(k) for k in ('code', 'target', 'blocking')}
                    for i in child['issues']], content_checks=checks['content_checks'],
                    transaction_sha256=canonical_sha256(example['transaction']), operator_preparation=preparation,
                    work_plan=scope,
                    source_entailment_proved=False, grants_fidelity=False)
    except (ValueError, TypeError, KeyError) as exc:
        return dict(passed=False, reason=str(exc), source_entailment_proved=False)
