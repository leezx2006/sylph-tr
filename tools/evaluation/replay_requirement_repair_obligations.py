"""Counterfactual replay of saved patch bytes; never resamples a model.

Uses historical parents for transition comparisons AND runs the current host
controller from all 54 prepared drafts with saved responses as transport doubles.
Historical statuses, budgets, usage, source and reviewer records remain untouched.
"""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original', type=Path, required=True)
    parser.add_argument('--merged', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    from sylph_tr.requirements.review_auto_repair import validate_transition
    from sylph_tr.requirements.structured_requirement_review import build_review
    from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification
    from sylph_tr.execution.budget import reserve_execution_call, observe_execution_tokens
    from unit.test_review_correction_flow import runtime_with_parent
    from unit.test_requirement_auto_repair import request
    rows, tasks, inputs = [], [], {}
    for selected in read(args.merged / 'merged-results.json'):
        trial, arm = selected['trial_id'], selected['arm']
        saved = read(args.original / 'inputs' / trial / 'prepared-draft.json')
        source = (args.original / 'inputs' / trial / 'source.txt').read_bytes().decode('utf-8-sig')
        assert source == saved['input']['natural_language']
        prep = args.original / 'inputs' / trial / 'preparation.json'
        inputs[trial] = dict(source_sha256=hashlib.sha256(source.encode()).hexdigest(), historical_status=saved['status'],
                            historical_preparation=read(prep) if prep.is_file() else None)
        base = Path(selected['data_root'])
        job = read(base / 'trials' / trial / arm / 'repair-result.json')
        parent, responses = saved, []
        for attempt in job['rounds']:
            child = attempt.get('attempted_candidate')
            if not child:
                continue
            # Load the actually saved normal response, not a reconstructed answer.
            records = child.get('extraction', {}).get('model_call_records', [])
            if records:
                last = records[-1]
                directory = base / 'trials' / trial / 'backend' / 'model-calls' / last['workflow_id'] / last['call_id']
                response = directory / 'response.json'
                if response.is_file():
                    responses.append(read(response))
            if attempt['outcome'] == 'proposed':
                if parent['semantic_plan'] != child['semantic_plan']:
                    entry = dict(trial_id=trial, arm=arm, round=attempt['round_index'], historical_outcome='proposed',
                        parent_draft_sha256=parent['draft_sha256'], child_draft_sha256=child['draft_sha256'])
                    try:
                        checks = validate_transition(parent, child, attempt['targets'], strategy=arm)
                        entry.update(current_outcome='proposal_retained', checks=checks)
                    except (ValueError, TypeError, KeyError) as exc:
                        entry.update(current_outcome='rejected', reason_code=str(exc).split(':')[0],
                            violations=getattr(exc, 'diagnostics', []), checks=getattr(exc, 'checks', None))
                    rows.append(entry)
                parent = child
        runtime, _ = runtime_with_parent()
        current = build_review(saved['input'], saved['proposal'],
            user_targets=saved.get('inherited_user_targets', []), issue_decisions=saved.get('issue_decisions', []),
            supplement_proposals=saved.get('supplement_proposals', []))
        current['clarification_id'] = '77' * 12
        runtime._contract_store.save_clarification(current['clarification_id'], 'draft', current)
        seen = []
        def transport(**kwargs):
            reserve_execution_call('model', kwargs['timeout_seconds'])
            observe_execution_tokens(None)  # replay has NO new model token usage
            if len(seen) >= len(responses):
                raise RuntimeError('offline_saved_responses_exhausted')
            seen.append(deepcopy(kwargs))
            return deepcopy(responses[len(seen)-1])
        runtime._call_generation_chat = transport
        try:
            result = prepare_requirement_clarification(runtime, request(current, strategy=arm,
                allowed_targets=job['authorized_targets'], max_rounds=min(5, job['max_rounds']),
                max_model_calls=min(10, job['budget']['max_host_model_calls']), max_wall_seconds=600))
            (args.output / f'{trial}-{arm}.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
            tasks.append(dict(trial_id=trial, arm=arm, saved_responses=len(responses), replay_dispatches=len(seen),
                stop_reason=result['stop_reason'], proposed_rounds=sum(r['outcome'] == 'proposed' for r in result['rounds']),
                quality=[r.get('checks', {}).get('quality') for r in result['rounds'] if isinstance(r.get('checks'), dict)],
                current_input_status=current['status'], accepted=result['accepted'], semantic_fidelity_passed=result['semantic_fidelity_passed']))
        except (ValueError, KeyError, TypeError) as exc:
            tasks.append(dict(trial_id=trial, arm=arm, current_input_status=current['status'],
                stop_reason='host_input_rejected', reason=str(exc), replay_dispatches=len(seen)))
        finally:
            runtime._task_executor.close()
    summary = dict(policy='saved_response_counterfactual_not_new_model_evaluation',
        real_model_calls=0, new_model_tokens=0, inputs=inputs, transitions=rows, tasks=tasks,
        historical_success_reclassified=False, independent_semantic_accuracy=None)
    # Positive controls use actual saved Finished payload corrections, first as
    # an independent local transaction, then with every typed proof consumer.
    # These are constructed offline transactions, explicitly NOT model outputs.
    controls = []
    selected = next(r for r in read(args.merged / 'merged-results.json') if r['trial_id'] == 'kemtls-r02-S' and r['arm'] == 'case_guided')
    saved = read(args.original / 'inputs' / selected['trial_id'] / 'prepared-draft.json')
    old_job = read(Path(selected['data_root']) / 'trials' / selected['trial_id'] / 'case_guided' / 'repair-result.json')
    original_changes = old_job['rounds'][0]['attempted_candidate']['correction_audit'][len(saved.get('correction_audit', [])):]
    payload_changes = [r for r in original_changes if r['target'].startswith('messages/') and r['before_value'] != r['value']]
    proof_changes = [r for r in original_changes if r['target'].endswith('/verified_refs') and r['before_value'] != r['value']]
    for mode in ('saved_payload_subtransaction', 'typed_all_consumers_completion'):
        runtime, _ = runtime_with_parent()
        current = build_review(saved['input'], saved['proposal']); current['clarification_id'] = '66' * 12
        runtime._contract_store.save_clarification(current['clarification_id'], 'draft', current)
        changes = deepcopy(payload_changes + (proof_changes if mode == 'typed_all_consumers_completion' else []))
        if mode == 'typed_all_consumers_completion':
            for change in proof_changes:
                old_ref, new_ref = change['before_value'][0], change['value'][0]
                for goal in current['semantic_plan'].get('security_intents', []):
                    if goal.get('verified_ref') == old_ref:
                        changes.append(dict(target='security_intents/' + goal['goal_id'] + '/verified_ref', value=new_ref,
                            source_quotes=deepcopy(change['source_quotes']), supplement_quotes=[]))
        patches = [{k:r.get(k) for k in ('target', 'value', 'source_quotes', 'supplement_quotes')} for r in changes]
        def positive(**kwargs):
            reserve_execution_call('model', kwargs['timeout_seconds']); observe_execution_tokens(None)
            return dict(choices=[dict(finish_reason='stop', message=dict(content=json.dumps(dict(patches=patches))))])
        runtime._call_generation_chat = positive
        try:
            result = prepare_requirement_clarification(runtime, request(current, strategy='case_guided',
                allowed_targets=[r['target'] for r in patches], max_rounds=1, max_model_calls=1, max_wall_seconds=600))
            (args.output / (mode + '.json')).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
            controls.append(dict(control=mode, origin='constructed_from_saved_patches_not_new_model_response',
                outcomes=[r['outcome'] for r in result['rounds']], stop_reason=result['stop_reason'],
                grants_confirmation=False, grants_fidelity=False))
        finally:
            runtime._task_executor.close()
    summary['positive_controls'] = controls
    from collections import Counter
    summary['metrics'] = dict(task_statuses=dict(Counter(r['stop_reason'] for r in tasks)),
        proposal_quality=dict(Counter(q for r in tasks for q in r.get('quality', []) if q)),
        replayed_transport_dispatches=sum(r.get('replay_dispatches', 0) for r in tasks),
        independent_or_human_decisions=0, full_model_correctness_established=False,
        historical_token_or_cost_rewritten=False)
    (args.output / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(dict(inputs=len(inputs), tasks=len(tasks), transitions=len(rows),
        transition_outcomes=dict(Counter(r['current_outcome'] for r in rows)),
        stop_reasons=dict(Counter(r['stop_reason'] for r in tasks)), real_model_calls=0)))


if __name__ == '__main__':
    main()
