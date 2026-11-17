"""Save host-workflow fixtures; all provider responses are hand-authored doubles.

This exercises public runtime actions and durable reservations, not LLM quality.
No real provider or network call is permitted by this runner.
"""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'src'), str(ROOT), str(ROOT/'tests')]
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.layer1_workflow import budget_count, reserve_repair, provider_call_accounting
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from tests.layer1_constraint_cases import wire_case
from tests.unit.test_layer1_semantic_experiment import case, patch as fixture_patch, PATH
from tests.unit.test_layer1_statement_generation import response
from tools.evaluation.export_layer1_statement_review import write


def differences(left, right, path=''):
    if left == right:
        return []
    if isinstance(left, dict) and isinstance(right, dict) and set(left) == set(right):
        return [row for key in sorted(left) for row in differences(left[key], right[key], path+'/'+key)]
    if isinstance(left, list) and isinstance(right, list) and len(left) == len(right):
        return [row for i, (a, b) in enumerate(zip(left, right)) for row in differences(a, b, path+'/'+str(i))]
    return [{'path': path or '/', 'before': left, 'after': right}]


def export_host_records(store, identity, output):
    for path in sorted((store.root/'clarifications'/identity).glob('*.json')):
        if path.stem in {'extraction-0', 'extraction-1', 'extraction-2'}:
            record = store.load_extraction_attempt(identity, int(path.stem[-1]))
        else:
            record = store.load_clarification(identity, path.stem)
        write(output/path.name, record)


def demonstrate(output, name):
    target = output/name; target.mkdir()
    source, parent = case(); request, _ = wire_case()
    request.update(natural_language=source, intent='extract_protocol_requirements', task_mode='model_existing',
                   provider='deepseek', model='deepseek-chat', confirm_model_calls=True)
    observed = []
    with tempfile.TemporaryDirectory(prefix='sylph-layer1-fixture-') as temp:
        runtime = _runtime(Path(temp)); runtime.deepseek_api_key = 'test-only'
        def initial(**kwargs):
            observed.append({'stage': 'initial_provider_double', 'request': kwargs})
            plan = json.loads(kwargs['messages'][1]['content'])['statement_generation_plan']
            return _completion(response(plan, parent))
        try:
            with patch.object(runtime, '_call_generation_chat', side_effect=initial):
                draft = runtime.prepare_requirement_clarification(request)
            identity = draft['clarification_id']
            before = runtime.resolve_requirement_clarification(identity, {'action': 'preview_semantic_experiment'})
            item = next(i for i in before['review_items']['items']
                if i['code'] == 'language_relation.field_binding_missing'
                and any('functional_facts/0' in p for p in i['candidate_paths']))
            selected = {'action': 'prepare_semantic_experiment', 'item_id': item['item_id'],
                'review_items_sha256': before['review_items']['report_sha256'],
                'parent_candidate_sha256': before['candidate_sha256'], 'allowed_paths': [PATH]}
            if name == 'shared_budget_blocks_third':
                reserve_repair(runtime, identity, 'e'*24)
            prepared = runtime.resolve_requirement_clarification(identity, selected)
            proposal = fixture_patch(source, prepared['context'])
            if name == 'operation_scope_rejected':
                proposal['edits'][0]['path'] = '/structure/modules/goals/functional_facts/0'
            elif name == 'false_evidence_rejected':
                proposal['edits'][0]['evidence'][0]['quote'] = 'Invented supporting evidence'
            elif name == 'information_needed':
                proposal.update(decision='information_needed', edits=[], affected_entities=[],
                    reason='This fixture explicitly stops without proposing an interpretation.')
            if name == 'condition_applied':
                def repair(**kwargs):
                    observed.append({'stage': 'patch_provider_double', 'request': kwargs})
                    return _completion(proposal)
                with patch.object(runtime, '_call_generation_chat', side_effect=repair):
                    result = runtime.resolve_requirement_clarification(identity, {
                        'action': 'execute_semantic_experiment', 'operation_id': prepared['operation_id'],
                        'confirm_model_calls': True})
                    repeated = runtime.resolve_requirement_clarification(identity, {
                        'action': 'execute_semantic_experiment', 'operation_id': prepared['operation_id'],
                        'confirm_model_calls': True})
                assert repeated == result and len(observed) == 2
            else:
                result = runtime.resolve_requirement_clarification(identity, {
                    'action': 'submit_semantic_experiment', 'operation_id': prepared['operation_id'], 'patch': proposal})
            current = runtime.get_requirement_clarification(identity)
            assert current['revision_editor']['candidate'] == parent
            assert result['handoff_authorized'] is False and result['semantic_fidelity_passed'] is False
            expected = ('rejected' if name.endswith('_rejected') else
                        'information_needed' if name == 'information_needed' else 'applied_isolated')
            assert result['status'] == expected
            budget_error = None
            if name == 'shared_budget_blocks_third':
                assert prepared['global_budget_slot'] == 2
                try:
                    reserve_repair(runtime, identity, 'f'*24)
                except ValueError as exc:
                    budget_error = str(exc)
                assert budget_error and 'limit' in budget_error
            for filename, value in [('request.json', request), ('parent.json', parent), ('selected-item.json', selected),
                    ('preview.json', before), ('prepared.json', prepared), ('patch.json', proposal), ('result.json', result),
                    ('provider-doubles.json', observed), ('diff.json', differences(parent, result.get('candidate', parent))),
                    ('provider-accounting.json', provider_call_accounting(runtime, identity))]:
                write(target/filename, value)
            # Export authenticated public record bodies, never the private store key.
            store = runtime._contract_store
            export_host_records(store, identity, target/'records')
            summary = {'name': name, 'status': result['status'], 'clarification_id': identity,
                'origin': 'hand_authored_development_fixture', 'external_provider_calls': 0,
                'provider_double_invocations': len(observed), 'automatic_reservations_used': budget_count(runtime, identity),
                'parent_candidate_sha256': canonical_sha256(parent), 'production_candidate_unchanged': True,
                'budget_error': budget_error, 'independent_semantic_review': None,
                'automatic_semantic_gain': 'not_measured', 'handoff_authorized': False}
            write(target/'provenance.json', summary)
            return summary
        finally:
            runtime.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    output = parser.parse_args().output; output.mkdir(parents=True, exist_ok=False)
    with patch.dict('os.environ', {'SYLPH_TR_LAYER1_STATEMENT_GENERATION_MODE': 'on',
                                  'SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE': 'off'}):
        rows = [demonstrate(output, name) for name in ['condition_applied', 'operation_scope_rejected',
            'false_evidence_rejected', 'information_needed', 'shared_budget_blocks_third']]
    index = {'origin': 'hand_authored_development_fixtures', 'external_provider_calls': 0,
        'semantic_gain': 'not_measured', 'human_decision': None, 'demonstrations': rows}
    write(output/'index.json', index)
    print(json.dumps(index, ensure_ascii=False))


if __name__ == '__main__':
    main()
