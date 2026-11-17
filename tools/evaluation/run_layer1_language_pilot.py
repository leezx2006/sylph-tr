"""Freeze and run a small, append-only off/shadow/assist Layer 1 pilot.

Uses the production entry and replaces only its HTTP port with a persistent
budget recorder. No review, handoff, RAG, Layer 2 generation or prover call.
"""
import argparse
from copy import deepcopy
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import random
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
from sylph_tr.requirements.requirement_outline import validate_outline_request
from sylph_tr.runtime.api.layer1_language_runtime import MODE_ENV, validate_saved_language_alignment
from tools.evaluation.layer1_language_pilot_transport import RecordedPilotTransport, _load, _save_new
from tools.evaluation.run_rfc_v21_observed_extraction import structure_observation_metrics


def code_snapshot():
    # Include callers/compiler/checkers, not just this experiment's wrapper.
    paths = [*ROOT.glob('src/**/*.py'), *ROOT.glob('docs/contracts/*.json'),
             ROOT / 'pyproject.toml', Path(__file__).resolve(),
             ROOT / 'tools/evaluation/layer1_language_pilot_transport.py',
             ROOT / 'tools/evaluation/run_rfc_v21_observed_extraction.py']
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(set(paths)) if p.is_file()}


def _write_json(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(body, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


def freeze_pilot(experiment_root, output, *, case_ids, http_limit=28, per_trial_limit=4,
                 budget_root=None, prior_http_roots=None):
    if (type(http_limit) is not int or not 1 <= http_limit <= 28
            or type(per_trial_limit) is not int or not 1 <= per_trial_limit <= 7):
        raise ValueError('pilot budget: total <=28 and per-trial <=7 required')
    if not case_ids or len(set(case_ids)) != len(case_ids):
        raise ValueError('pilot cases: nonempty unique selection required')
    experiment_root, output = Path(experiment_root).resolve(), Path(output).resolve()
    manifest_path = experiment_root / 'dataset-manifest.json'
    manifest = json.loads(manifest_path.read_text(encoding='utf-8-sig'))
    if manifest.get('manifest_sha256') != canonical_sha256({
            k: v for k, v in manifest.items() if k != 'manifest_sha256'}):
        raise ValueError('pilot source manifest changed')
    cases_by_id = {c['case_id']: c for c in manifest['cases']}
    cases, trials = [], []
    requests = {}
    for case_id in case_ids:
        case = cases_by_id[case_id]
        path = (experiment_root / case['request_file']).resolve()
        if experiment_root not in path.parents:
            raise ValueError('pilot source path escapes experiment')
        original = json.loads(path.read_text(encoding='utf-8-sig'))
        if (canonical_sha256(original) != case['request_sha256']
                or text_sha256(original['natural_language']) != case['source_sha256']):
            raise ValueError('pilot frozen request differs from source manifest')
        request = {**original, 'outline_format': 'structured_v2_3',
                   'source_agreement_gate': True, 'object_registry_gate': False,
                   'confirm_model_calls': True}
        validate_outline_request(request)
        if request['provider'] != 'deepseek' or request['task_mode'] != 'model_existing':
            raise ValueError('pilot requires existing English DeepSeek source')
        anchored_extraction_schema(request['natural_language'], revision='2.3')
        # Case identifiers are used as paths; never accept separators/traversal.
        if not case_id.replace('_', '').replace('-', '').isalnum():
            raise ValueError('pilot case ID is not a safe component')
        requests[case_id] = request
        cases.append({'case_id': case_id, 'protocol': case['protocol'],
            'request_file': f'cases/{case_id}/request.json',
            'original_request_sha256': case['request_sha256'],
            'request_sha256': canonical_sha256(request), 'source_sha256': case['source_sha256'],
            'source_url': case.get('source_url'), 'cohort': 'development_not_blind'})
        for mode in ('off', 'shadow', 'assist'):
            trials.append({'trial_id': f'{case_id}-{mode}', 'case_id': case_id, 'mode': mode})
    random.Random(20261001).shuffle(trials)
    snapshot = code_snapshot()
    plan = {'schema_version': 'sylph-tr.layer1-language-pilot-plan/1.0',
        'frozen_at': datetime.now(timezone.utc).isoformat(), 'cases': cases, 'trials': trials,
        'source_manifest_file_sha256': hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
        'source_manifest_sha256': manifest['manifest_sha256'], 'code_files': snapshot,
        'code_snapshot_sha256': canonical_sha256(snapshot),
        'http_limit': http_limit, 'per_trial_limit': per_trial_limit, 'concurrency': 1,
        'automatic_repair_limit': 2, 'source_agreement_gate': True, 'object_registry_gate': False,
        'budget_note': 'Per-trial and total HTTP caps include screening/retries and can censor repair.',
        'independent_source_review_completed': False, 'semantic_gold_sha256': None,
        'authority': 'bounded_development_comparison_not_independent_semantic_acceptance'}
    plan['plan_sha256'] = canonical_sha256(plan)
    output.mkdir(parents=True, exist_ok=False)
    budget = RecordedPilotTransport(None, root=output / 'http', limit=http_limit,
        budget_root=budget_root, prior_roots=prior_http_roots)
    if budget.shared is not None:
        plan['schema_version'] = 'sylph-tr.layer1-language-pilot-plan/1.1'
        plan['shared_budget'] = {'budget_root': str(budget.shared.root),
            'policy_sha256': budget.shared.policy['record_sha256'],
            'prior_http_roots': [row['root'] for row in budget.shared.prior],
            'imported_http_requests': budget.shared.imported}
        plan['plan_sha256'] = canonical_sha256({k: v for k, v in plan.items() if k != 'plan_sha256'})
    for case in cases:
        _write_json(output / case['request_file'], requests[case['case_id']])
    _write_json(output / 'plan.json', plan)
    return plan


def validate_plan(output):
    output = Path(output)
    plan = json.loads((output / 'plan.json').read_text(encoding='utf-8'))
    if (plan.get('plan_sha256') != canonical_sha256({k: v for k, v in plan.items() if k != 'plan_sha256'})
            or plan.get('code_snapshot_sha256') != canonical_sha256(plan.get('code_files'))
            or plan.get('code_files') != code_snapshot()):
        raise ValueError('pilot frozen code or plan changed; no HTTP permitted')
    for case in plan['cases']:
        request = json.loads((output / case['request_file']).read_text(encoding='utf-8'))
        if (canonical_sha256(request) != case['request_sha256']
                or text_sha256(request['natural_language']) != case['source_sha256']):
            raise ValueError('pilot frozen request changed; no HTTP permitted')
    if 'shared_budget' in plan:
        budget = plan['shared_budget']
        policy = _load(Path(budget['budget_root']) / 'policy.json')
        if (policy['record_sha256'] != budget['policy_sha256']
                or policy['limit'] != plan['http_limit']
                or policy['imported_http_requests'] != budget['imported_http_requests']
                or [row['root'] for row in policy['prior_ledgers']] != budget['prior_http_roots']):
            raise ValueError('pilot shared budget binding changed; no HTTP permitted')
    return plan


def _requests(root, trial_id=None):
    return [row for p in sorted(root.glob('http-*-request.json'))
            if (row := _load(p)) and (trial_id is None or row.get('trial_id') == trial_id)]


@contextmanager
def execution_guard(output):
    """OS-held ownership; file presence alone says nothing about liveness."""
    with (Path(output) / '.execution.lock').open('a+b') as stream:
        if stream.tell() == 0:
            stream.write(b'\0')
            stream.flush()
        stream.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError('active pilot process owns execution lock; no result or request changed') from exc
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == 'nt':
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


class _TrialTransport:
    def __init__(self, total, limit):
        self.total, self.limit = total, limit
        self.blocked = False

    def __call__(self, request, *, timeout):
        if (len(_requests(self.total.root, self.total.trial_id)) >= self.limit
                or self.total.used_http_requests() >= self.total.limit):
            self.blocked = True
            raise RuntimeError('pilot per-trial HTTP request limit exhausted; no transport invocation')
        try:
            return self.total(request, timeout=timeout)
        except RuntimeError as exc:
            if 'limit exhausted' in str(exc):
                self.blocked = True
            raise


def _observations(runtime):
    observations, sidecars = [], []
    store = runtime._contract_store
    for folder in sorted((store.root / 'clarifications').glob('*')):
        for index in (0, 1, 2):
            attempt = store.load_extraction_attempt(folder.name, index)
            if attempt is None:
                continue
            check = attempt['inspection']
            row = {'clarification_id': folder.name, 'round_index': index, 'role': attempt['role'],
                'attempt_sha256': attempt['attempt_sha256'], 'candidate_sha256': attempt.get('candidate_sha256'),
                'original_response_sha256': attempt.get('original_response_sha256'),
                'raw_patch_response_sha256': (canonical_sha256(attempt['raw_patch_response'])
                                             if attempt.get('raw_patch_response') is not None else None),
                'decision': attempt.get('decision'), 'error': attempt.get('error'),
                'schema_passed': check['schema_passed'], 'json_passed': check.get('json_passed'),
                'structural_conflicts': len(check['structural_conflicts']),
                'source_or_outline_error': check.get('source_or_outline_error'),
                'unmapped_statements': check.get('unmapped_statements'),
                'unclassified_source_segment_ids': check.get('unclassified_source_segment_ids'),
                'source_agreement_sha256': (attempt.get('source_agreement') or {}).get('agreement_sha256'),
                'source_agreement_error': attempt.get('source_agreement_error'),
                'source_agreement_findings': len((attempt.get('source_agreement') or {}).get('findings', [])),
                'draft_created': attempt['draft_created'], 'structured_output_mode': attempt.get('structured_output_mode')}
            observations.append(row)
            language = store.load_clarification(folder.name, f'language-alignment-{index}')
            if language:
                if language['report'] is not None:
                    request = (attempt.get('request') or
                               (store.load_clarification(folder.name, 'extraction-raw') or {}).get('request'))
                    if not isinstance(request, dict):
                        raise ValueError('pilot sidecar source request missing')
                    source = request['natural_language']
                    validate_saved_language_alignment(store, folder.name, index, attempt['candidate'], source)
                sidecars.append({'clarification_id': folder.name, 'round_index': index,
                    'status': language['status'], 'sidecar_sha256': language['sidecar_sha256'],
                    'report_sha256': language['report_sha256'],
                    'unmapped_source_statements': (len(language['report']['coverage']['unmapped_source_statement_ids'])
                                                   if language['report'] else None)})
    return observations, sidecars


def _trial_result(output, plan, trial, request, total):
    from sylph_tr.benchmark.server import BenchmarkApiRuntime
    from sylph_tr.runtime.api import server as api_server
    folder = output / 'trials' / trial['trial_id']
    result = {'trial_id': trial['trial_id'], 'case_id': trial['case_id'], 'mode': trial['mode'],
        'plan_sha256': plan['plan_sha256'], 'source_sha256': text_sha256(request['natural_language']),
        'request_sha256': canonical_sha256(request), 'status': 'extraction_rejected',
        'budget_censored': False, 'http_attempts': 0, 'attempts': [], 'sidecars': [],
        'semantic_fidelity_passed': False, 'handoff_authorized': False, 'security_verified': False}
    total.trial_id = trial['trial_id']
    if (folder / 'intent.json').exists():
        intent = _load(folder / 'intent.json')
        if intent.get('trial') != trial or intent.get('plan_sha256') != plan['plan_sha256']:
            raise ValueError('pilot interrupted trial binding changed')
        result.update(status='interrupted_not_reissued', http_attempts=len(_requests(total.root, trial['trial_id'])))
        return result
    if total.used_http_requests() >= plan['http_limit']:
        result.update(status='not_run_budget', budget_censored=True)
        return result
    folder.mkdir(parents=True, exist_ok=True)
    _save_new(folder / 'intent.json', {'plan_sha256': plan['plan_sha256'], 'trial': trial})
    runtime, started = None, time.perf_counter()
    bounded = _TrialTransport(total, plan['per_trial_limit'])
    try:
        runtime = BenchmarkApiRuntime(repository_root=ROOT,
            cases_path=ROOT / 'benchmarks/sylph_tr_legacy/cases/smoke_executable',
            artifacts_root=folder / 'runtime', max_model_calls_per_workflow=plan['per_trial_limit'],
            host_task_registry={'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}},
            benchmark_rag_manifest={}, public_rag_manifest={}, trusted_public_rag_catalog=[])
        if not runtime.deepseek_api_key:
            raise RuntimeError('DEEPSEEK_API_KEY is unavailable; no request sent')
        with patch.dict(os.environ, {MODE_ENV: trial['mode']}), patch.object(api_server, 'urlopen', bounded):
            draft = runtime.prepare_requirement_clarification(deepcopy(request))
        _write_json(folder / 'observed-draft.json', draft)
        result.update(status='draft_created_unconfirmed', draft_sha256=draft['draft_sha256'])
    except Exception as exc:
        result.update(error_type=type(exc).__name__, diagnostic=str(exc))
    finally:
        result.update(elapsed_seconds=time.perf_counter() - started,
            finished_at=datetime.now(timezone.utc).isoformat(), budget_censored=bounded.blocked,
            http_attempts=len(_requests(total.root, trial['trial_id'])))
        if runtime is not None:
            try:
                result['attempts'], result['sidecars'] = _observations(runtime)
                _write_json(folder / 'call-ledger.json', runtime._model_call_ledgers)
            finally:
                runtime.close()
        result.update(structure_observation_metrics(result['attempts']))
        result['over_scope_patches'] = sum('.scope' in (r.get('error') or '') for r in result['attempts'][1:])
    return result


def run_pilot(output, *, transport=None):
    with execution_guard(output):
        return _run_pilot_locked(output, transport=transport)


def _run_pilot_locked(output, *, transport=None):
    from sylph_tr.runtime.api import server as api_server
    output = Path(output).resolve()
    plan = validate_plan(output)
    shared = plan.get('shared_budget', {})
    total = RecordedPilotTransport(transport or api_server.urlopen, root=output / 'http', limit=plan['http_limit'],
        budget_root=shared.get('budget_root'), prior_roots=shared.get('prior_http_roots'))
    cases = {case['case_id']: case for case in plan['cases']}
    results = []
    for trial in plan['trials']:
        validate_plan(output)
        path = output / 'trials' / trial['trial_id'] / 'result.json'
        if path.exists():
            result = _load(path)
            if (result.get('plan_sha256') != plan['plan_sha256'] or result.get('trial_id') != trial['trial_id']
                    or result.get('http_attempts') != len(_requests(total.root, trial['trial_id']))):
                raise ValueError('pilot completed trial binding changed')
        else:
            request = json.loads((output / cases[trial['case_id']]['request_file']).read_text(encoding='utf-8'))
            result = _trial_result(output, plan, trial, request, total)
            path.parent.mkdir(parents=True, exist_ok=True)
            result = _save_new(path, result)
        results.append(result)
        print(json.dumps({'trial': trial['trial_id'], 'status': result['status'],
            'http_attempts': result['http_attempts'], 'budget_censored': result['budget_censored']}, ensure_ascii=False), flush=True)
    observed = [r for r in results if r.get('first_pass_observed')]
    repaired = [r for r in results if r.get('repair_response_observed')]
    passed = sum(r.get('first_pass_structure_passed') is True for r in observed)
    final_passed = sum(r.get('first_pass_structure_passed') is True or r.get('repair_after_structure_passed') is True for r in results)
    budget_observation = None
    if total.shared is not None:
        observation_path = output / 'budget-observation.json'
        if observation_path.exists():
            saved = _load(observation_path)
            budget_observation = {k: v for k, v in saved.items() if k != 'record_sha256'}
            total.shared.validate_snapshot(budget_observation)
        else:
            budget_observation = total.shared.snapshot()
            _save_new(observation_path, budget_observation)
    summary = {'schema_version': 'sylph-tr.layer1-language-pilot/1.0', 'plan_sha256': plan['plan_sha256'],
        'planned_trials': len(results), 'http_attempts': len(_requests(total.root)), 'http_limit': plan['http_limit'],
        'budget_censored_trials': sum(r['budget_censored'] for r in results),
        'first_observed_count': len(observed), 'first_mechanical_passed': passed,
        'first_mechanical_pass_rate_observed': passed / len(observed) if observed else None,
        'first_mechanical_pass_rate_planned': passed / len(results),
        'repair_observed_count': len(repaired),
        'repair_mechanical_passed': sum(r.get('repair_after_structure_passed') is True for r in repaired),
        'final_mechanical_passed': final_passed, 'over_scope_patches': sum(r.get('over_scope_patches', 0) for r in results),
        'semantic_metrics': None, 'important_statement_omissions': None,
        'independent_source_review_completed': False, 'semantic_fidelity_passed': False,
        'security_verified': False, 'trials': results,
        'limitation': 'One run per arm/source; lexical mapping counts are not important semantic omissions.',
        **({'shared_budget': budget_observation} if budget_observation is not None else {})}
    path = output / 'summary.json'
    if path.exists():
        if _load(path) != {**summary, 'record_sha256': canonical_sha256(summary)}:
            raise ValueError('pilot completed summary differs from immutable trials')
        return _load(path)
    return _save_new(path, summary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--experiment-root', type=Path)
    parser.add_argument('--case-id', action='append')
    parser.add_argument('--http-limit', type=int, default=28)
    parser.add_argument('--per-trial-limit', type=int, default=4)
    parser.add_argument('--execute', action='store_true')
    args = parser.parse_args(argv)
    try:
        if not (args.output_dir / 'plan.json').exists():
            if not args.experiment_root or not args.case_id:
                raise ValueError('new pilot requires experiment-root and case-id')
            freeze_pilot(args.experiment_root, args.output_dir, case_ids=args.case_id,
                http_limit=args.http_limit, per_trial_limit=args.per_trial_limit,
                budget_root=ROOT / 'artifacts/layer1-language-http-budget-20261001',
                prior_http_roots=([ROOT / 'artifacts/layer1-language-live-pilot-20261001/http']
                    if (ROOT / 'artifacts/layer1-language-live-pilot-20261001/http/policy.json').exists() else []))
        if args.execute:
            summary = run_pilot(args.output_dir)
            print(json.dumps({'status': 'pilot_recorded', 'http_attempts': summary['http_attempts'],
                'summary': str(args.output_dir / 'summary.json')}, ensure_ascii=False))
        else:
            plan = validate_plan(args.output_dir)
            print(json.dumps({'status': 'frozen_no_calls', 'plan_sha256': plan['plan_sha256'],
                'planned_trials': len(plan['trials']), 'http_limit': plan['http_limit']}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(json.dumps({'status': 'input_or_evidence_error', 'error': str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
