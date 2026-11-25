"""Replay public historical drafts through authenticated local review HTTP.

Only source.txt and interpretation/review-proposal.json are input data. No
hidden answers, model dispatch, proof, user confirmation, or generation is used.
The seeded draft is explicitly unconfirmed: the measured route revalidates it
through the existing host store/build_review and tests the workflow admission
boundary. This is a historical-output replay, not current extraction accuracy.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import contextmanager, ExitStack
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
PUBLIC_CASE_IDS = ('denning_sacco', 'edhoc', 'example', 'kao_chow', 'kemtls', 'lake',
    'naxos', 'nspk', 'nssk', 'otway_rees', 'sigfox', 'splice_as', 'ssh',
    'stubblebine', 'toy', 'woo_lam', 'x509_1', 'yahalom')
PUBLIC_CASE_ROOT = Path('artifacts/autosm18-interpretation-gated-20261022-115309/AutoSM18-交付包/cases')
VERSION = 'sylph-tr.public-review-replay/1.1'


def _save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')


def _digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_identity(root):
    paths = list((root / 'src/sylph_tr').rglob('*.py'))
    paths += [root / 'tools/evaluation/replay_public_requirement_reviews.py']
    return {str(path.relative_to(root)).replace('\\', '/'): _digest(path) for path in sorted(paths) if path.is_file()}


class OfflineDispatchError(RuntimeError):
    pass


@contextmanager
def _offline_runtime(root, local_root, denied):
    """Real host services, isolated configuration, deny-only external boundaries.

    No replacement responses or verification receipts are supplied. Temporary
    trust-store keys stay outside the delivered evidence directory and expire
    when the isolated runtime closes.
    """
    safe_env = {key: value for key, value in os.environ.items()
                if key.upper() in {'PATH', 'SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP', 'PYTHONPATH'}}
    def forbid(kind):
        def denied_call(*args, **kwargs):
            denied.append({'kind': kind})
            raise OfflineDispatchError('offline review forbids ' + kind)
        return denied_call
    with ExitStack() as guards:
        guards.enter_context(patch.dict(os.environ, safe_env, clear=True))
        guards.enter_context(patch.object(subprocess, 'Popen', forbid('subprocess')))
        from sylph_tr.runtime.api.server import BenchmarkApiRuntime, BenchmarkApiServer
        from sylph_tr.runtime.api.security import ApiSecurityPolicy
        guards.enter_context(patch.object(BenchmarkApiRuntime, '_call_generation_chat', forbid('model')))
        repository = local_root / 'public-host'
        repository.mkdir()
        cases = repository / 'empty-cases'
        cases.mkdir()
        token = secrets.token_urlsafe(24)
        # The shared security schema requires a positive configured allowance;
        # this replay's separate deny-only model/task guards enforce zero calls.
        policy = ApiSecurityPolicy(console_token=token, rate_limit_per_minute=10000,
            heavy_rate_limit_per_minute=10000, max_model_calls_per_workflow=1)
        runtime = BenchmarkApiRuntime(repository_root=repository, cases_path=cases,
            artifacts_root=local_root / 'runtime', console_token=token,
            host_task_registry={'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}},
            benchmark_rag_manifest={}, public_rag_manifest={}, trusted_public_rag_catalog=[],
            executable_operator_mode_default=False, task_queue_capacity=0)
        runtime._security = policy
        guards.enter_context(patch.object(runtime._task_executor, 'submit', forbid('task_dispatch')))
        server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield runtime, server.server_port, token
        finally:
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()


def _http(port, token, method, path, body=None):
    connection = HTTPConnection('127.0.0.1', port, timeout=30)
    try:
        connection.request(method, path, None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8'),
            {'Content-Type': 'application/json', 'X-Sylph-TR-Client': 'benchmark-console',
             'Authorization': 'Bearer ' + token})
        response = connection.getresponse()
        return {'method': method, 'path': path, 'request': body, 'status': response.status,
                'response': json.loads(response.read())}
    finally:
        connection.close()


def review_metrics(draft):
    issues = draft.get('issues', [])
    scopes = [i['question_scope'] for i in issues if isinstance(i.get('question_scope'), dict)]
    gaps = draft.get('source_gaps', {})
    return {'raw_diagnostics': len(issues), 'blocking_diagnostics': sum(i.get('blocking', True) for i in issues),
        'diagnostic_codes': dict(Counter(i.get('code', 'unknown') for i in issues)),
        'diagnostic_groups': len(draft.get('diagnostic_groups', [])), 'review_items': len(draft.get('review_items', [])),
        'field_or_relation_work_items': len(gaps.get('items', [])),
        'work_item_statistics': deepcopy(gaps.get('statistics', {})),
        'root_question_items': sum(s.get('mode') == 'explicit_fields' and s.get('parent_issue_id') is None for s in scopes),
        'dependent_question_items': sum(s.get('parent_issue_id') is not None for s in scopes),
        'legacy_untyped_question_items': sum(s.get('mode') != 'explicit_fields' for s in scopes),
        'dependency_blocking_diagnostics': sum(i.get('blocking', True) and bool(i.get('dependent_stage')) for i in issues),
        'dependent_stages': dict(Counter(i['dependent_stage'] for i in issues if i.get('blocking', True) and i.get('dependent_stage'))),
        'aggregation_authority': 'field_or_relation_work_and_declared_question_dependencies_not_proved_root_causes',
        'manual_interventions': None, 'manual_seconds': None, 'clarification_rounds': None,
        'manual_measurement_status': 'not_measured'}


def readback_contract(created, shown):
    """Permit only the API's documented, authority-reducing read projection.

    Full-object equality below preserves every input, issue, binding and hash;
    this is not a list of fields to ignore during comparison.
    """
    if shown == created:
        return 'unchanged'
    from sylph_tr.requirements.structured_requirement_review import REVIEW_VERSION, DIAGNOSTIC_POLICY_VERSION
    from sylph_tr.requirements.requirement_relation_analysis import review_projection_is_current
    from sylph_tr.requirements.review_semantic_audit import semantic_audit_is_current
    revalidation_due = created.get('review_version') == REVIEW_VERSION and (
        created.get('diagnostic_policy_version') != DIAGNOSTIC_POLICY_VERSION
        or (created.get('relation_analysis') is not None or created.get('ready_to_resolve')
            or created.get('status') == 'resolved_requires_fidelity_review')
            and (not review_projection_is_current(created) or not semantic_audit_is_current(created)))
    expected = {**deepcopy(created), 'historical_status': created.get('status'),
        'status': 'needs_revalidation', 'ready_to_resolve': False,
        'generation_input': None, 'accepted': False, 'semantic_fidelity_passed': False}
    if revalidation_due and shown == expected:
        return 'conservative_revalidation_projection'
    raise ValueError('HTTP readback changed fields outside the exact conservative projection contract')


def run_replay(root, output, *, cases_root=None, case_ids=PUBLIC_CASE_IDS, dry_run=True):
    root, output = Path(root).resolve(), Path(output).resolve()
    if not case_ids or len(case_ids) != len(set(case_ids)) or any(cid not in PUBLIC_CASE_IDS for cid in case_ids):
        raise ValueError('choose distinct explicitly registered public case IDs')
    cases_root = Path(cases_root).resolve() if cases_root else root / PUBLIC_CASE_ROOT
    output.mkdir(parents=True, exist_ok=False)
    identity = source_identity(root)
    inputs, rows = {}, []
    for cid in case_ids:
        row = {'case_id': cid, 'status': 'not_executed', 'input_bindings': [],
               'manual_interventions': None, 'manual_seconds': None, 'strict_accepted': False}
        try:
            data = {}
            for name, relative in (('source.txt', 'source.txt'), ('proposal.json', 'interpretation/review-proposal.json')):
                origin = (cases_root / cid / relative).resolve()
                if not origin.is_relative_to(cases_root): raise ValueError('public input path escapes its registered root')
                raw = origin.read_bytes()
                if len(raw) > 1024 * 1024: raise ValueError('public input exceeds 1 MiB')
                destination = output / 'inputs' / cid / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                with destination.open('xb') as stream: stream.write(raw)
                row['input_bindings'].append({'path': str(origin), 'copy': str(destination.relative_to(output)),
                    'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
                data[name] = raw.decode('utf-8-sig')
            inputs[cid] = (data['source.txt'], json.loads(data['proposal.json']))
            row['status'] = 'prepared'
        except (OSError, ValueError, UnicodeError) as exc:
            row.update(status='input_unavailable', error={'type': type(exc).__name__, 'message': str(exc)})
        rows.append(row)
    registration = {'schema_version': VERSION, 'created_utc': datetime.now(timezone.utc).isoformat(),
        'case_ids': list(case_ids), 'registered_cases': len(case_ids), 'source_identity': identity,
        'source_origin': 'public historical development drafts; no hidden answers read',
        'independent_protocol_families': None, 'family_independence_status': 'not_established',
        'entrypoints': ['build_review for unconfirmed host seed',
            'POST /api/requirement-clarifications intent=revalidate_structured_review',
            'GET /api/requirement-clarifications/{id}', 'POST /api/generation-workflows (must remain blocked)'],
        'exclusions': 'none; missing inputs and harness failures remain in registered denominator',
        'scope': 'current review of saved outputs, not current model extraction accuracy or user productivity',
        'human_metric_policy': 'null/not_measured; no automatic confirmation or manual-time fabrication',
        'historical_comparison': '591 low-level analyze vs 584 prior full-review diagnostics are different entrypoints, not a measured repair effect',
        'model_calls': 0, 'tamarin_calls': 0, 'lean_calls': 0, 'user_confirmation_performed': False}
    _save(output / 'registration.json', registration)
    denied = []
    if not dry_run:
        from sylph_tr.requirements.structured_requirement_review import analyze, build_review
        scratch_parent = root / '.local'
        scratch_parent.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='review-replay-', dir=scratch_parent) as scratch:
            if not Path(scratch).resolve().is_relative_to(scratch_parent.resolve()):
                raise ValueError('isolated runtime directory escaped local workspace')
            with _offline_runtime(root, Path(scratch), denied) as (runtime, port, token):
                for row in rows:
                    if row['case_id'] not in inputs: continue
                    source, proposal = inputs[row['case_id']]
                    directory = output / 'cases' / row['case_id']
                    started = time.perf_counter()
                    phase = 'low_level_analyze'
                    exchanges = []
                    try:
                        protocol_id = proposal['semantic_plan']['protocol_id']
                        raw, provenance, elaboration = analyze(proposal, source, protocol_id)
                        _save(directory / 'low-level-analyze.json', {'issues': raw, 'provenance': provenance, 'elaboration': elaboration})
                        row['low_level_analyze'] = {'raw_diagnostics': len(raw),
                            'blocking_diagnostics': sum(i.get('blocking', True) for i in raw)}
                        phase = 'unconfirmed_host_seed'
                        seed = build_review({'natural_language': source, 'protocol_id': protocol_id, 'task_mode': 'model_existing'}, proposal)
                        seed['clarification_id'] = uuid.uuid4().hex[:24]
                        _save(directory / 'unconfirmed-host-seed.json', seed)
                        runtime._contract_store.save_clarification(seed['clarification_id'], 'draft', seed)
                        row['seed_preparation_seconds'] = time.perf_counter() - started
                        phase = 'http_review'
                        stage_start = time.perf_counter()
                        review = _http(port, token, 'POST', '/api/requirement-clarifications',
                                       {'intent': 'revalidate_structured_review', 'clarification_id': seed['clarification_id']})
                        exchanges.append(review)
                        if review['status'] != 200: raise ValueError('HTTP revalidation did not complete')
                        draft = review['response']
                        stored = _http(port, token, 'GET', '/api/requirement-clarifications/' + draft['clarification_id'])
                        exchanges.append(stored)
                        if stored['status'] != 200:
                            raise ValueError('HTTP readback did not complete')
                        readback_mode = readback_contract(draft, stored['response'])
                        _save(directory / 'http-created-review.json', draft)
                        row['created_review_status'] = draft['status']
                        draft = stored['response']
                        row['http_review_seconds'] = time.perf_counter() - stage_start
                        _save(directory / 'http-review.json', draft)
                        row.update(http_review='completed', review_status=draft['status'], readback_mode=readback_mode,
                                   review_metrics=review_metrics(draft), elaboration_available=draft.get('elaboration') is not None,
                                   ready_for_user_confirmation=draft.get('ready_to_resolve', False))
                        phase = 'workflow_admission'
                        admission = _http(port, token, 'POST', '/api/generation-workflows',
                            {'workflow_kind': 'semantic_action', 'clarification_id': draft['clarification_id'],
                             'natural_language': source, 'task_mode': 'model_existing'})
                        exchanges.append(admission)
                        revalidation = draft['status'] == 'needs_revalidation'
                        expected_prefix = ('needs_revalidation:' if revalidation else
                                           draft['status'] + ': clarification.required;')
                        response = admission['response']
                        blocked = (admission['status'] == 400 and response.get('error') == 'invalid_request'
                                   and response.get('message', '').startswith(expected_prefix))
                        if not blocked: raise ValueError('unconfirmed replay did not reach the expected workflow admission blocker')
                        if (draft.get('accepted') or draft.get('resolution_sha256') or draft.get('generation_input')
                                or runtime.history_payload()['items'] or denied):
                            raise ValueError('offline replay acquired authority or dispatched forbidden work')
                        row.update(status='completed',
                            workflow_admission='blocked_revalidation' if revalidation else 'blocked_unconfirmed',
                            workflow_http_error=response['error'],
                            workflow_diagnostic_code='needs_revalidation' if revalidation else 'clarification.required',
                            planning='not_executed', compilation='not_executed', independent_check='not_executed',
                            lean='not_executed', tamarin='not_executed', user_confirmed=False)
                    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
                        row.update(status='harness_error', failed_stage=phase,
                                   error={'type': type(exc).__name__, 'message': str(exc)[:4000]})
                    row['seconds'] = time.perf_counter() - started
                    _save(directory / 'http-exchanges.json', exchanges)
                    _save(directory / 'result.json', row)
    unchanged = identity == source_identity(root)
    input_unchanged = all(Path(b['path']).is_file() and _digest(Path(b['path'])) == b['sha256']
                          for row in rows for b in row['input_bindings'])
    counts = Counter(row['status'] for row in rows)
    metrics = [row['review_metrics'] for row in rows if 'review_metrics' in row]
    totals = {key: sum(row[key] for row in metrics) for key in ('raw_diagnostics', 'blocking_diagnostics',
        'diagnostic_groups', 'review_items', 'field_or_relation_work_items', 'root_question_items',
        'dependent_question_items', 'legacy_untyped_question_items', 'dependency_blocking_diagnostics')}
    totals['low_level_diagnostics'] = sum(row.get('low_level_analyze', {}).get('raw_diagnostics', 0) for row in rows)
    totals['manual_interventions'] = totals['manual_seconds'] = None
    report = {'schema_version': VERSION, 'dry_run': dry_run, 'registered': len(rows), 'rows': rows,
        'status_counts': dict(counts), 'totals': totals, 'source_identity_unchanged': unchanged,
        'input_identity_unchanged': input_unchanged, 'denied_dispatch_attempts': denied,
        'model_calls': 0, 'tamarin_calls': 0, 'lean_calls': 0, 'user_confirmations': 0, 'strict_accepted': 0,
        'valid_snapshot': unchanged and input_unchanged,
        'claim': 'review/admission observations only; no NLP accuracy, security or human-efficiency conclusion'}
    _save(output / 'results.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['dry-run', 'run'])
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--case', dest='case_ids', choices=PUBLIC_CASE_IDS, action='append')
    args = parser.parse_args()
    report = run_replay(ROOT, args.output, case_ids=args.case_ids or PUBLIC_CASE_IDS, dry_run=args.mode == 'dry-run')
    print(json.dumps({k: v for k, v in report.items() if k != 'rows'}, ensure_ascii=False, indent=2))
    return int(not report['valid_snapshot'] or bool(report['denied_dispatch_attempts']) or
               bool(set(report['status_counts']) - {'prepared', 'completed'}))


if __name__ == '__main__':
    raise SystemExit(main())
