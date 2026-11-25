"""Offline replay of sealed repair responses. Never constructs a model client.

Each response is checked against its recorded parent, rebuilt under the selected
source tree. This is not a new sequential model experiment or an authorization
migration. Historical requests/responses and host records remain read-only.
"""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--pilot', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-tree', type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    sys.path.insert(0, str(args.source_tree.resolve() / 'src'))
    from sylph_tr.requirements.structured_requirement_review import build_review
    from sylph_tr.requirements.requirement_review_correction import apply_repair_correction
    from sylph_tr.requirements.repair_cases import clean_patch
    from sylph_tr.requirements.review_auto_repair import validate_transition
    from sylph_tr.requirements.repair_obligations import repair_work_plan
    try:
        from sylph_tr.requirements.repair_operators import prepare_operator_patch
    except ImportError:
        prepare_operator_patch = lambda parent, patch, targets: (patch, [])
    args.output.mkdir(parents=True, exist_ok=False)
    outcomes, tasks, manifests = [], [], []
    for task in sorted((args.pilot / 'tasks').iterdir()):
        if not task.is_dir():
            continue
        parents = {}
        initial = read(task / 'draft-initial.json')
        parents[initial['draft_sha256']] = initial
        for path in task.glob('backend/host-trust-v1/clarifications/*/draft.json'):
            row = read(path)['record']
            parents[row['draft_sha256']] = row
        job = read(task / 'repair-result.json')
        for attempt in job['rounds']:
            row = attempt.get('attempted_candidate', {})
            if row.get('draft_sha256'):
                parents[row['draft_sha256']] = row
        responses = sorted(task.glob('wire/*-response.json'))
        task_results = []
        for response_path in responses:
            request_path = response_path.with_name(response_path.name.replace('-response.json', '-request.json'))
            for path in (request_path, response_path):
                manifests.append(dict(path=str(path.resolve()),
                    sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
            request, response = read(request_path), read(response_path)
            prompts = []
            for message in request.get('messages', []):
                try:
                    payload = json.loads(message.get('content', ''))
                except (ValueError, TypeError):
                    continue
                if isinstance(payload, dict) and 'allowed_targets' in payload:
                    prompts.append(payload)
            result = dict(task=task.name, response_file=str(response_path.resolve()),
                          real_model_call_this_run=False)
            evidence = dict(response_sha256=manifests[-1]['sha256'])
            try:
                if len(prompts) != 1:
                    raise ValueError('replay.context: unique recorded correction prompt required')
                prompt = prompts[0]
                raw_parent = parents[prompt['parent_draft_sha256']]
                if raw_parent.get('resolution_sha256') or raw_parent.get('inherited_user_targets'):
                    raise ValueError('replay.authority: confirmed historical inputs require separate review')
                parent = build_review(raw_parent['input'], raw_parent['proposal'])
                parent['correction_audit'] = deepcopy(raw_parent.get('correction_audit', []))
                targets = prompt['allowed_targets']
                evidence['parent_recorded_sha256'] = prompt['parent_draft_sha256']
                evidence['parent_rebuilt_sha256'] = parent['draft_sha256']
                evidence['work_plan'] = repair_work_plan(parent, targets)
                output = json.loads(response['choices'][0]['message']['content'])
                output, cleanup = clean_patch(output, parent)
                output, operators = prepare_operator_patch(parent, output, targets)
                evidence.update(cleanup=cleanup, operators=operators, patch=output)
                proposal, audit, pending, rejected = apply_repair_correction(
                    parent, output, targets, prompt.get('user_supplement_for_proposal'))
                child = build_review(parent['input'], proposal, supplement_proposals=pending)
                child['correction_audit'] = [*parent['correction_audit'], *audit]
                evidence.update(candidate=child, rejected_metadata=rejected)
                checks = validate_transition(parent, child, targets, strategy='case_guided')
                evidence['checks'] = checks
                semantic = parent['semantic_plan'] != child['semantic_plan']
                result.update(status='incomplete_transaction' if checks['content_checks']['incomplete_obligations']
                              else 'content_proposal' if semantic else 'metadata_progress',
                    semantic_plan_changed=semantic, blocking_remaining=sum(
                        i.get('blocking', True) for i in child['issues']),
                    source_entailment_proved=False, independent_fidelity=False)
            except (ValueError, TypeError, KeyError, IndexError) as exc:
                result.update(status='rejected', reason_code=str(exc).split(':', 1)[0],
                              reason=str(exc)[:2000])
                evidence['violations'] = getattr(exc, 'diagnostics', [])
                evidence['checks'] = getattr(exc, 'checks', None)
            identity = task.name + '-' + response_path.stem.removesuffix('-response')
            result['evidence'] = identity + '.json'
            (args.output / result['evidence']).write_text(json.dumps(
                dict(result=result, evidence=evidence), ensure_ascii=False, indent=2), encoding='utf-8')
            outcomes.append(result); task_results.append(result)
        tasks.append(dict(task=task.name, actual_saved_responses=len(responses),
            historical_stop_reason=job.get('stop_reason'),
            replay_status_counts=dict(Counter(r['status'] for r in task_results)),
            actual_call_count_is_not_host_reservation_count=True))
    summary = dict(mode='independent_saved_response_replay_against_recorded_parent',
        registered_tasks=len(tasks), tasks_with_saved_responses=sum(t['actual_saved_responses'] > 0 for t in tasks),
        saved_responses=len(outcomes), current_model_calls=0, source_tree=str(args.source_tree.resolve()),
        counts=dict(Counter(r['status'] for r in outcomes)),
        rejection_codes=dict(Counter(r.get('reason_code') for r in outcomes if r['status'] == 'rejected')),
        tasks=tasks, outcomes=outcomes, wire_manifest=manifests,
        measures_new_model_generation=False, end_to_end_security_completed=False)
    (args.output / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({k: v for k, v in summary.items() if k not in ('tasks', 'outcomes', 'wire_manifest')},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
