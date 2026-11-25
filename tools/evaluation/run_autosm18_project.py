"""Run source-frozen AutoSM trials through the current production review runtime.

Never fabricates review confirmation, source entailment, or prover results.
Provider requests/responses use the production evidence persistence mechanism.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from copy import deepcopy
import csv
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import random
import shutil
import sys
import threading
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
VERSION = 'sylph-tr.autosm18-project-experiment/1.1'
REVISION = 'c0fd24320cbadea32e97012436395921a67f0516'


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def call_census(output):
    """Count actual persisted provider attempts, including production worker threads."""
    files = sorted((output / 'backend/model-calls').glob('*/*/evidence.json'))
    tokens = 0
    missing = 0
    for path in files:
        response = json.loads((path.parent / 'response.json').read_text(encoding='utf-8'))
        usage = response.get('usage') if isinstance(response, dict) else None
        value = usage.get('total_tokens') if isinstance(usage, dict) else None
        if isinstance(value, int):
            tokens += value
        else:
            missing += 1
    return dict(provider_attempts=len(files), observed_total_tokens=tokens,
                attempts_missing_usage=missing, exact_usage_available=missing == 0)


def save(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding='utf-8')
    temp.replace(path)


def freeze(output):
    if output.exists():
        raise FileExistsError('Choose a new experiment directory; prior evidence is never overwritten')
    inputs = ROOT / 'artifacts/autosm18-20261018-inputs'
    provenance = json.loads((inputs / 'provenance.json').read_text(encoding='utf-8'))
    assert provenance['revision'] == REVISION and len(provenance['case_mapping']) == 18
    for row in provenance['files']:
        assert sha(inputs / row['path']) == row['sha256'], row['path']
    output.mkdir(parents=True)
    shutil.copytree(inputs, output / 'inputs')
    shutil.copy2(ROOT / 'artifacts/autosm18-project-plan-20261019/plan.html', output / 'original-plan.html')
    paths = [*ROOT.glob('src/**/*.py'), *ROOT.glob('formal/**/*.lean'),
             *ROOT.glob('benchmarks/sylph_tr_legacy/cases/**/*'),
             ROOT / 'pyproject.toml', ROOT / 'README.md', Path(__file__)]
    paths = [p for p in paths if p.is_file() and '.lake' not in p.parts and '__pycache__' not in p.parts]
    manifest = {}
    for path in sorted(set(paths)):
        relative = path.relative_to(ROOT).as_posix()
        before = sha(path)
        target = output / 'source-snapshot' / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
        assert before == sha(target) == sha(path), 'Source changed while being copied: ' + relative
        manifest[relative] = before
    assert all(sha(ROOT / relative) == digest for relative, digest in manifest.items()), 'Live source changed during freeze'
    cases = []
    for cid, value in provenance['case_mapping'].items():
        filename = value[0]
        raw = (output / 'inputs/benchmark' / filename).read_bytes()
        source = raw.decode('utf-8-sig')
        normalized = source.strip()
        prepared = output / 'prepared-inputs' / (cid + '.txt')
        prepared.parent.mkdir(parents=True, exist_ok=True)
        prepared.write_bytes(normalized.encode('utf-8'))
        cases.append(dict(case_id=cid, protocol_id='AutoSM_' + cid, filename=filename,
                          file_sha256=hashlib.sha256(raw).hexdigest(),
                          text_sha256=hashlib.sha256(source.encode()).hexdigest(),
                          effective_text_sha256=hashlib.sha256(normalized.encode()).hexdigest(),
                          normalization='UTF-8 BOM decode, then explicitly strip outer whitespace for ALL conditions',
                          leading_chars_removed=len(source)-len(source.lstrip()),
                          trailing_chars_removed=len(source)-len(source.rstrip())))
    trials = [dict(trial_id=f'{c["case_id"]}-r{repeat:02}-{arm}', case_id=c['case_id'],
                   repeat=repeat, arm=arm, status='registered_not_started', accepted=False,
                   fidelity='not_independently_reviewed', security='not_run')
              for c in cases for repeat in range(1, 4) for arm in ('S', 'S0', 'D')]
    plan = dict(schema_version=VERSION, created_utc=now(), source_manifest=manifest, cases=cases,
                upstream_revision=REVISION, repeats=3, model='configured_deepseek_model',
                arm_order_seed=419, workers=2, requested_model_seed=None,
                human_confirmation='real human review required; no generated confirmation',
                source_exposure='public and previously used for development',
                budgets=dict(total_host_model_calls_max=2322, per_trial_model_calls_max=10,
                             repair_rounds_max=2, repair_host_calls_max=4,
                             repair_wall_seconds_max=600, per_trial_wall_seconds_max=1800),
                execution_amendments=[
                    'Production outline timeout and token limits are preserved, not overridden to match suggested limits.',
                    'S and S0 share one initial production draft; all shared call IDs and hashes remain explicit.',
                    'Human-dependent stages remain awaiting_review; no automatic confirmation or mock fidelity.',
                    'D uses the production DeepSeek transport; it is a local baseline, not AutoSM reproduction.',
                    'E3/E5 require independently audited valid inputs; E4 requires confirmed workflow and corpus isolation.',
                    'Model-call ceiling is a stop boundary; observed tokens are not an exact billing cap.'
                ])
    save(output / 'registration.json', plan)
    save(output / 'results.json', trials)
    save(output / 'module-experiments.json', [
        dict(experiment='E2', status='collecting_review_diagnostics', independent_scoring='awaiting_reviewers'),
        dict(experiment='E3', status='awaiting_independently_audited_environment_and_action_plans', registered_tasks=18),
        dict(experiment='E4', status='awaiting_confirmed_workflows_and_corpus_isolation', registered_trials=54),
        dict(experiment='E5', status='awaiting_independently_audited_valid_models', registered_tasks=18),
        dict(experiment='E6', status='collecting_repair_traces', repair_success='not_established')])
    return plan


def report(output, rows, state):
    save(output / 'results.json', rows)
    simple = [{k: v for k, v in row.items() if not isinstance(v, (dict, list))} for row in rows]
    keys = sorted({k for row in simple for k in row})
    with (output / 'measurements.csv').open('w', newline='', encoding='utf-8-sig') as stream:
        writer = csv.DictWriter(stream, fieldnames=keys)
        writer.writeheader()
        writer.writerows(simple)
    save(output / 'status.json', state)
    esc = lambda x: html.escape(str(x))
    body = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8">',
            '<meta http-equiv="refresh" content="30"><title>AutoSM × DeepSeek 实验实时记录</title>',
            '<style>body{max-width:1300px;margin:32px auto;font:15px/1.7 system-ui;padding:16px;color:#203047}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccd5df;padding:8px;text-align:left}th{background:#eaf0f8}pre{white-space:pre-wrap}</style>',
            '<h1>AutoSM 18 × 当前项目 × DeepSeek</h1>',
            '<p>真实生产六类解译入口；S/S0 共享首次草稿。所有请求、原始响应、候选和修复诊断独立保存。待确认不等于失败或通过。</p>',
            '<p><a href="registration.json">注册与源码哈希</a> · <a href="results.json">全部结果</a> · <a href="measurements.csv">CSV</a> · <a href="module-experiments.json">模块实验状态</a> · <a href="backend/model-calls/">原始调用证据目录</a></p>',
            '<pre>' + esc(json.dumps(state, ensure_ascii=False, indent=2)) + '</pre>',
            '<table><tr><th>协议 / 重复</th><th>组</th><th>阶段状态</th><th>问题数</th><th>输入输出与诊断</th></tr>']
    for row in sorted(rows, key=lambda x: x['trial_id']):
        directory = 'trials/' + row['trial_id']
        link = f'<a href="{directory}/result.json">结果</a>' if (output / directory / 'result.json').exists() else ''
        if (output / directory / 'model.spthy').exists():
            link += f' · <a href="{directory}/model.spthy">Tamarin</a>'
        if (output / directory / 'draft-initial.json').exists():
            link += f' · <a href="{directory}/draft-initial.json">初始六类解译</a>'
        body.append('<tr>' + ''.join('<td>' + x + '</td>' for x in [esc(row['case_id'] + ' / ' + str(row['repeat'])),
                    esc(row['arm']), esc(row['status']), esc(row.get('issue_count', '')), link]) + '</tr>')
    body.append('</table><p>审阅确认、独立忠实性评价、原生编译及官方验证按实际到达阶段报告。阶段未执行不计为编译错误。</p></html>')
    target = output / 'report.html'
    temp = output / 'report.html.tmp'
    temp.write_text('\n'.join(body), encoding='utf-8')
    temp.replace(target)


def execute(output, phase='main', keep_serving=False, port=8788):
    registration = json.loads((output / 'registration.json').read_text(encoding='utf-8'))
    snapshot = output / 'source-snapshot'
    for relative, digest in registration['source_manifest'].items():
        assert sha(snapshot / relative) == digest, relative
    assert not any(k.startswith('sylph_tr') for k in sys.modules), 'Load frozen source before project imports'
    sys.path.insert(0, str(snapshot / 'src'))
    from sylph_tr.runtime.api.server import BenchmarkApiRuntime, BenchmarkApiServer, _load_env_file
    from sylph_tr.requirements.review_auto_repair import repair_assessment
    from sylph_tr.requirements.requirement_review_correction import correction_fields
    from sylph_tr.execution.budget import ExecutionBudget, execution_budget_scope
    from sylph_tr.evaluation.autosm18_generation import messages as direct_messages, DIRECT_SCHEMA
    for name in ('.env', '.env.local'):
        _load_env_file(ROOT / name)
    assert os.environ.get('DEEPSEEK_API_KEY'), 'DeepSeek key is missing'
    # Closed-book conditions must not load the live repository's RAG release.
    # An explicit empty value is the production loader's supported disable switch.
    os.environ['SYLPH_TR_RAG_RELEASE'] = ''
    token_file = ROOT / '.local/console-auth/backend-token.txt'
    token = os.environ.get('SYLPH_TR_CONSOLE_TOKEN') or (
        token_file.read_text(encoding='utf-8').strip() if token_file.exists()
        else uuid.uuid4().hex + uuid.uuid4().hex)
    runtime = BenchmarkApiRuntime(repository_root=snapshot,
        cases_path=snapshot / 'benchmarks/sylph_tr_legacy/cases', artifacts_root=output / 'backend',
        console_token=token, max_model_calls_per_workflow=10, rate_limit_per_minute=600,
        heavy_rate_limit_per_minute=60, public_rag_manifest={}, benchmark_rag_manifest={},
        trusted_public_rag_catalog=[])
    server = BenchmarkApiServer(('127.0.0.1', port), runtime)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    save(output / 'backend-identity.json', dict(pid=os.getpid(), port=port, started_utc=now(),
        model=runtime.deepseek_model, base_url=runtime.deepseek_base_url,
        key_configured=bool(runtime.deepseek_api_key), source_root=str(snapshot),
        strict_json_schema=runtime.strict_json_schema_decoding,
        authentication='loopback bearer token; credential excluded from artifacts'))
    try:
        from sylph_tr.verification.bounded_process import execution_runtime_identity
        adapter = ROOT / 'tools/environment/tamarin-wsl.cmd'
        save(output / 'proof-runtime-preflight.json', execution_runtime_identity(str(adapter)))
    except Exception as exc:
        save(output / 'proof-runtime-preflight.json', dict(status='blocked', error_type=type(exc).__name__, message=str(exc)[:1800]))
    selected = {'example', 'nspk'} if phase == 'smoke' else {c['case_id'] for c in registration['cases']}
    repeat_count = 1 if phase == 'smoke' else 3
    rows = [r for r in json.loads((output / 'results.json').read_text(encoding='utf-8'))
            if r['case_id'] in selected and r['repeat'] <= repeat_count]
    assert all(r['status'] == 'registered_not_started' for r in rows), 'Use a fresh registration; do not resample completed trials'
    state = dict(status='running', phase=phase, started_utc=now(), registered_trials=len(rows),
                 finished_trials=0, official_tamarin_calls=0, accepted=0)
    lock = threading.Lock()
    total_budget = ExecutionBudget('autosm18-deepseek-' + phase, 86400, 2322, 0)
    def publish(result):
        directory = output / 'trials' / result['trial_id']
        save(directory / 'result.json', result)
        with lock:
            for i, row in enumerate(rows):
                if row['trial_id'] == result['trial_id']:
                    rows[i] = deepcopy(result)
                    break
            state.update(finished_trials=sum(r['status'] != 'registered_not_started' for r in rows),
                         updated_utc=now(), caller_context_budget=total_budget.report(), actual_provider_usage=call_census(output))
            report(output, rows, state)
        print(json.dumps(dict(event='trial_complete', trial_id=result['trial_id'], status=result['status'],
                              issues=result.get('issue_count')), ensure_ascii=False), flush=True)

    def run_pair(case, repeat):
        source = (output / 'prepared-inputs' / (case['case_id'] + '.txt')).read_bytes().decode('utf-8')
        assert hashlib.sha256(source.encode()).hexdigest() == case['effective_text_sha256']
        trial_ids = {arm: f'{case["case_id"]}-r{repeat:02}-{arm}' for arm in ('S', 'S0', 'D')}
        order = ['structured', 'direct'] if (sum(case['case_id'].encode()) + repeat) % 2 else ['direct', 'structured']
        for arm in order:
            if (output / 'STOP').exists():
                return
            started = time.monotonic()
            if arm == 'structured':
                payload = dict(intent='extract_protocol_requirements', natural_language=source,
                    protocol_id=case['protocol_id'], task_mode='model_existing', provider='deepseek',
                    model=runtime.deepseek_model, reasoning_effort='low', confirm_model_calls=True)
                for condition in ('S', 'S0'):
                    save(output / 'trials' / trial_ids[condition] / 'input.json', payload)
                try:
                    with execution_budget_scope(total_budget):
                        draft = runtime.prepare_requirement_clarification(payload)
                    for condition in ('S0', 'S'):
                        directory = output / 'trials' / trial_ids[condition]
                        save(directory / 'draft-initial.json', draft)
                    original = deepcopy(draft)
                    for condition in ('S0', 'S'):
                        draft = deepcopy(original)
                        directory = output / 'trials' / trial_ids[condition]
                        assessment = repair_assessment(draft)
                        save(directory / 'repair-assessment-initial.json', assessment)
                        repair_result = None
                        if condition == 'S' and assessment['eligible_targets']:
                            req = dict(intent='start_requirement_auto_repair', request_id=uuid.uuid4().hex[:24],
                                clarification_id=draft['clarification_id'], draft_sha256=draft['draft_sha256'],
                                source_sha256=draft['source_sha256'], allowed_targets=assessment['eligible_targets'][:16],
                                provider='deepseek', model=runtime.deepseek_model, reasoning_effort='low',
                                confirm_model_calls=True, max_rounds=2, max_model_calls=4, max_wall_seconds=600)
                            save(directory / 'repair-request.json', req)
                            with execution_budget_scope(total_budget):
                                repair_result = runtime.prepare_requirement_clarification(req)
                            save(directory / 'repair-result.json', repair_result)
                            current_id = repair_result.get('current_clarification_id')
                            if current_id:
                                draft = runtime.get_requirement_clarification(current_id)
                        save(directory / 'draft-final.json', draft)
                        result = dict(trial_id=trial_ids[condition], case_id=case['case_id'], repeat=repeat,
                            arm=condition, status=('draft_requires_correction' if draft.get('status') == 'extraction_invalid'
                                else 'awaiting_review') if draft.get('semantic_plan') else 'extraction_failed',
                            production_draft_status=draft.get('status'), clarification_id=draft.get('clarification_id'),
                            initial_clarification_id=original.get('clarification_id'),
                            shared_initial_draft=True, shared_initial_draft_sha256=original.get('draft_sha256'),
                            issue_count=len(draft.get('issues', [])),
                            blocking_issue_count=sum(i.get('blocking', True) for i in draft.get('issues', [])),
                            issue_codes=dict(Counter(str(i.get('code')) for i in draft.get('issues', []))),
                            repair_eligible_count=len(assessment['eligible_targets']), repair_started=repair_result is not None,
                            downstream='not_run_without_real_requirement_confirmation', accepted=False,
                            fidelity='not_independently_reviewed', security='not_run', seconds=time.monotonic()-started)
                        publish(result)
                except Exception as exc:
                    for condition in ('S', 'S0'):
                        if not (output / 'trials' / trial_ids[condition] / 'result.json').exists():
                            publish(dict(trial_id=trial_ids[condition], case_id=case['case_id'], repeat=repeat,
                                arm=condition, status='execution_error', error_type=type(exc).__name__,
                                message=str(exc)[:1600], accepted=False, security='not_run'))
            else:
                directory = output / 'trials' / trial_ids['D']
                prompt, schema = direct_messages(source, case['protocol_id'], 'direct')
                save(directory / 'input.json', dict(messages=prompt, response_schema=schema,
                    model=runtime.deepseek_model, temperature=0.2, max_tokens=16000, timeout_seconds=180))
                context = runtime._model_call_context
                previous = dict(vars(context))
                vars(context).clear()
                vars(context).update(workflow_id=trial_ids['D'], provider='deepseek', model_call_budget=10,
                    node='experiment_direct_baseline', purpose='existing_protocol_model', source_text=source,
                    retrieval_payload={}, round_index=0)
                try:
                    with execution_budget_scope(total_budget):
                        response = runtime._call_generation_chat(messages=prompt, model=runtime.deepseek_model,
                            temperature=0.2, max_tokens=16000, timeout_seconds=180,
                            response_schema=DIRECT_SCHEMA, schema_name='autosm18_direct')
                    save(directory / 'response.json', response)
                    result_json = runtime._extract_deepseek_result(response)
                    save(directory / 'candidate.json', result_json)
                    model = result_json.get('model_spthy')
                    if not isinstance(model, str) or not model.strip():
                        raise ValueError('No nonempty model_spthy')
                    (directory / 'model.spthy').write_text(model, encoding='utf-8')
                    publish(dict(trial_id=trial_ids['D'], case_id=case['case_id'], repeat=repeat, arm='D',
                        status='generated_unverified', model_bytes=len(model.encode()), model_sha256=sha(directory/'model.spthy'),
                        finish_reason=response.get('choices', [{}])[0].get('finish_reason'),
                        accepted=False, fidelity='not_independently_reviewed', security='not_run',
                        repair='no_common_official_diagnostics_available', seconds=time.monotonic()-started))
                except Exception as exc:
                    publish(dict(trial_id=trial_ids['D'], case_id=case['case_id'], repeat=repeat, arm='D',
                        status='generation_failed', error_type=type(exc).__name__, message=str(exc)[:1600],
                        accepted=False, fidelity='not_independently_reviewed', security='not_run', seconds=time.monotonic()-started))
                finally:
                    vars(context).clear()
                    vars(context).update(previous)
    report(output, rows, state)
    pairs = [(case, repeat) for case in registration['cases'] if case['case_id'] in selected
             for repeat in range(1, repeat_count+1)]
    random.Random(419).shuffle(pairs)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(run_pair, case, repeat) for case, repeat in pairs]
        for future in as_completed(futures):
            future.result()
    imports = {name: str(module.__file__) for name, module in sys.modules.items()
               if name.startswith('sylph_tr') and getattr(module, '__file__', None)}
    assert all(Path(value).resolve().is_relative_to(snapshot.resolve()) for value in imports.values())
    save(output / 'loaded-module-paths.json', imports)
    unchanged = all(sha(snapshot / path) == digest for path, digest in registration['source_manifest'].items())
    state.update(status=('stopped_by_control_file' if (output / 'STOP').exists()
                         else 'generation_phase_finished_review_pending'), finished_utc=now(),
                 frozen_source_unchanged=unchanged, caller_context_budget=total_budget.report(),
                 actual_provider_usage=call_census(output),
                 outcome_counts=dict(Counter(r['status'] for r in rows)))
    report(output, rows, state)
    print(json.dumps(state, ensure_ascii=False), flush=True)
    if keep_serving:
        print('Backend remains available on loopback; experiment generation phase has finished.', flush=True)
        while True:
            time.sleep(1)
    server.shutdown()
    server.server_close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['freeze', 'run'])
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--phase', choices=['smoke', 'main'], default='main')
    parser.add_argument('--port', type=int, default=8788)
    parser.add_argument('--keep-serving', action='store_true')
    args = parser.parse_args()
    output = args.output.resolve()
    if args.command == 'freeze':
        plan = freeze(output)
        print(json.dumps(dict(output=str(output), cases=len(plan['cases']), source_files=len(plan['source_manifest']))))
    else:
        execute(output, args.phase, args.keep_serving, args.port)


if __name__ == '__main__':
    main()
