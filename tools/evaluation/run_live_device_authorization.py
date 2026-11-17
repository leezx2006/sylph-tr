"""One real ChatGPT-login protocol exploration through the production HTTP workflow.

Not a paired benchmark. Public requirements are researcher-authored, not an LLM
reference plan. No review identity or strict certificate is created. All output
is new; the normal runtime owns generation, diagnosis, repair and verification.
"""
from copy import deepcopy
from datetime import datetime, timezone
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
import traceback
from urllib.request import Request, urlopen
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT)]
sys.dont_write_bytecode = True
from tools.evaluation.run_sketch_guidance_checks import forbid_oracle


def public_task():
    source = (
        'Design the symbolic protocol for a registered Device requesting a one-use telemetry upload authorization from a Gateway. '
        'Model one fixed deployment: device_id, gateway_id, resource (the telemetry endpoint) and operation (upload) are public constants. '
        'The Gateway issues a fresh challenge and remembers it in a linear PendingUpload state. '
        'The Device signs a transcript binding its identity, the intended Gateway identity, resource, operation and challenge, in that order. '
        'The Gateway checks the registered Device signature for its outstanding challenge and consumes the state when accepting. '
        'Record DeviceAuthorized for the device authorization and GatewayAccepted only with successful signature-verification evidence. '
        'Require an executable honest exchange and injective agreement on the complete authorization, so replay cannot authorize a second acceptance. '
        'The network is controlled by a Dolev-Yao attacker and signing keys are uncompromised. '
        'This is an authorization handshake abstraction, not TLS, firmware, payload confidentiality, key revocation, or a multi-device deployment. '
        'Choose the complete steps and atomic operations yourself using the public declarations; no correct plan is supplied.'
    )
    atom = lambda kind: {'kind': kind}
    def value(name, kind, *, public=False, creator=None):
        return {'id': name, 'type': atom(kind), 'creator': creator, 'public': public}
    values = [value('device_id', 'Agent', public=True), value('gateway_id', 'Agent', public=True),
        value('resource', 'Payload', public=True), value('operation', 'Request', public=True),
        value('challenge', 'Challenge', creator='Gateway'), value('authorization', 'Transcript'),
        {'id': 'device_signature', 'type': {'kind': 'Signature', 'signer': 'Device', 'message_type': atom('Transcript'), 'key_ref': 'device_sk'}, 'creator': None, 'public': False},
        {'id': 'verified_authorization', 'type': {'kind': 'Verified', 'message_type': atom('Transcript')}, 'creator': None, 'public': False}]
    args = ['device_id', 'gateway_id', 'resource', 'operation', 'challenge', 'authorization']
    return source, {'schema_version': 'sylph-tr.requirement-environment/1.0', 'protocol_id': 'DeviceUploadAuthorization',
        'roles': [{'id': name, 'initial_values': []} for name in ('Device', 'Gateway')], 'values': values,
        'keys': [{'id': 'device_sk', 'kind': 'signing_private', 'owner': 'Device', 'owners': [], 'trust_source': 'initial', 'initialization': 'at_most_once'},
                 {'id': 'device_pk', 'kind': 'verification_public', 'owner': 'Device', 'owners': [], 'trust_source': 'registered', 'paired_with': 'device_sk'}],
        'messages': [{'id': 'UploadChallenge', 'sender': 'Gateway', 'receiver': 'Device', 'fields': ['challenge']},
                     {'id': 'UploadAuthorization', 'sender': 'Device', 'receiver': 'Gateway', 'fields': ['device_signature']}],
        'states': [{'id': 'PendingUpload', 'owner': 'Gateway', 'access_roles': ['Gateway'], 'persistent': False, 'initial': False, 'fields': ['challenge']}],
        'events': [{'id': 'DeviceAuthorized', 'kind': 'running', 'arguments': args, 'guard_verified': [], 'emitter_roles': ['Device']},
                   {'id': 'GatewayAccepted', 'kind': 'commit', 'arguments': args, 'guard_verified': ['verified_authorization'], 'emitter_roles': ['Gateway']}],
        'security_goals': [{'id': 'OneUseUploadAgreement', 'kind': 'injective_agreement', 'running_event': 'DeviceAuthorized', 'commit_event': 'GatewayAccepted', 'secret_ref': None}],
        'semantic_relations': {'transcripts': {'authorization': ['device_id', 'gateway_id', 'resource', 'operation', 'challenge']},
            'hash_bindings': {}, 'authentications': {'verified_authorization': {'kind': 'signature', 'producer_role': 'Device', 'verifier_role': 'Gateway',
                'message_ref': 'authorization', 'evidence_ref': 'device_signature'}}, 'dh_exchanges': {}}}


def main():
    # Audit restrictions belong to this CLI run, not modules importing public_task.
    sys.addaudithook(forbid_oracle)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--codex-cli', type=Path, required=True)
    parser.add_argument('--execute', action='store_true')
    parser.add_argument('--confirm-model-calls', action='store_true')
    parser.add_argument('--retry-from', type=Path, help='Resume the rejected candidate via the production retry endpoint; do not resample it.')
    args = parser.parse_args()
    if args.execute and not args.confirm_model_calls:
        parser.error('real execution requires --confirm-model-calls')
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    def save(name, data):
        (out / name).write_text(json.dumps(data, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    from sylph_tr.generation.semantic_action_plan import validate_requirement_environment
    from sylph_tr.hashing import canonical_sha256
    source, environment = public_task()
    environment = dict(validate_requirement_environment(environment).normalized)
    previous = None
    prior_calls = 0
    runtime_root = out / 'runtime'
    if args.retry_from:
        prior_root = args.retry_from.resolve()
        previous = json.loads((prior_root / 'report.json').read_text(encoding='utf-8'))
        prior_submission = json.loads((prior_root / 'submission.json').read_text(encoding='utf-8'))
        if previous.get('status') not in {'rejected', 'failed'} or not previous.get('workflow_id'):
            raise ValueError('only an existing rejected/failed exploration may be retried')
        if prior_submission['requirement_environment'] != environment or prior_submission['natural_language'] != source:
            raise ValueError('retry cannot change original public requirements')
        prior_calls = previous.get('total_model_calls_in_task', previous.get('model_calls', {}).get('model_calls', 0))
        if not 0 <= prior_calls < 3:
            raise ValueError('original three-call exploration budget exhausted')
        runtime_root = Path(previous.get('runtime_root', str(prior_root / 'runtime')))
    save('public-requirement.json', environment)
    (out / 'requirement.txt').write_text(source, encoding='utf-8')
    request_body = {'workflow_kind': 'semantic_action', 'natural_language': source,
        'requirement_environment': environment, 'provider': 'codex_app_cli', 'model': 'gpt-5.6-sol', 'reasoning_effort': 'low',
        'executable_operator_mode': False, 'operator_cegis_enabled': False, 'text_rag_enabled': True,
        'task_mode': 'synthesize_new', 'model_timeout_seconds': 180, 'rule_seal_timeout_seconds': 60,
        'static_timeout_seconds': 60, 'proof_timeout_seconds': 60, 'benchmark_mode': False}
    save('submission.json', request_body)
    def sources():
        paths = [Path(__file__), *sorted((ROOT / 'src/sylph_tr').rglob('*.py'))]
        return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    report = {'started_at': datetime.now(timezone.utc).isoformat(), 'scope': 'single_real_generation_exploration_not_paired_benchmark',
        'public_requirement_sha256': canonical_sha256(environment), 'source_before': sources(),
        'git_head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'git_status': subprocess.check_output(['git', 'status', '--short'], cwd=ROOT, text=True),
        'host_model_call_limit': 3, 'remaining_model_calls': 3 - prior_calls, 'model_seconds_per_call': 180, 'tamarin_seconds_per_obligation': 60,
        'hard_token_budget_available': False, 'reference_plan_supplied': False, 'reviewer_created': False,
        'strict_contract_registered': False, 'status': 'prepared', 'api_key_calls': 0,
        'runtime_root': str(runtime_root), 'retry_of': previous.get('workflow_id') if previous else None}
    save('report.json', report)
    if not args.execute:
        print(json.dumps({'status': 'prepared', 'output': str(out)}), flush=True)
        return 0
    login = subprocess.run([str(args.codex_cli), 'login', 'status'], capture_output=True, text=True, timeout=15)
    login_text = login.stdout + login.stderr
    if login.returncode or 'Logged in using ChatGPT' not in login_text:
        raise RuntimeError('existing ChatGPT login required; no API fallback permitted')
    from sylph_tr.benchmark.server import BenchmarkApiRuntime, BenchmarkApiServer
    from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
    from sylph_tr.benchmark.paired_generation_entry import formal_readiness
    from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
    from tools.evaluation.verify_bounded_signature_profile import _locked_toolchain, _save_tool_records
    launcher = str(ROOT / 'tools/environment/tamarin-wsl.cmd')
    identity = collect_proof_toolchain_fingerprint(launcher)
    _locked_toolchain(identity)
    save('toolchain-before.json', identity)
    gate = formal_readiness(CodexCliProvider(args.codex_cli, out / 'unused-capability-probe', isolated_generation=True))
    report['formal_experiment_readiness'] = gate
    token = secrets.token_hex(32)
    runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=ROOT / 'benchmarks/sylph_tr_legacy/cases/smoke_executable',
        artifacts_root=runtime_root, tamarin=launcher, console_token=token,
        codex_cli_path=str(args.codex_cli), codex_model='gpt-5.6-sol', codex_reasoning_effort='low', codex_isolated_generation=True,
        max_model_calls_per_workflow=3 - prior_calls, executable_operator_mode_default=False,
        host_task_registry={'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}},
        benchmark_rag_manifest={}, trusted_public_rag_catalog=[])
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = 'http://127.0.0.1:' + str(server.server_address[1])
    report['backend'] = base
    def request(path, body=None):
        req = Request(base + path, data=json.dumps(body).encode() if body is not None else None,
            headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
                'X-Sylph-TR-Client': 'benchmark-console'})
        try:
            with urlopen(req, timeout=120) as response:
                return response.status, json.load(response)
        except HTTPError as exc:
            raise RuntimeError(f'HTTP {exc.code}: {exc.read().decode("utf-8", "replace")}') from exc
    try:
        code, started = request('/api/generation-workflows/' + previous['workflow_id'] + '/retry', {}) if previous else request('/api/generation-workflows', request_body)
        if code != 202:
            raise RuntimeError('production submission was not accepted for execution')
        workflow_id = started['workflow_id']
        report.update(status='running', workflow_id=workflow_id)
        save('report.json', report)
        print(json.dumps({'status': 'submitted', 'workflow_id': workflow_id, 'backend': base}), flush=True)
        deadline, last = time.monotonic() + 1500, None
        while True:
            _, view = request('/api/generation-workflows/' + workflow_id)
            job = runtime.get_generation_workflow(workflow_id)
            progress = (view['state'], (job.result or {}).get('current_node'), len(runtime._model_call_ledgers.get(workflow_id, [])))
            if progress != last:
                print(json.dumps({'state': progress[0], 'node': progress[1], 'completed_model_calls': progress[2]}, ensure_ascii=False), flush=True)
                last = progress
            if view['state'] not in {'queued', 'running', 'pausing', 'cancelling'}:
                break
            if time.monotonic() > deadline:
                request('/api/generation-workflows/' + workflow_id + '/cancel', {})
                raise TimeoutError('single-task wall budget exceeded; cancellation requested')
            time.sleep(1)
        save('public-result.json', view)
        save('result.json', job.result or {})
        result = job.result or {}
        save('model-ledger.json', runtime._model_ledger_snapshot(workflow_id))
        _save_tool_records(out / 'tool-evidence', result)
        if isinstance(result.get('semantic_action_plan'), dict):
            save('generated-plan.json', result['semantic_action_plan'])
        report.update(status=view['state'], error=job.error,
            model_calls=runtime._model_ledger_snapshot(workflow_id),
            executability_proved=result.get('executability_proved', False), security_goal_proved=result.get('security_goal_proved', False),
            semantic_fidelity_passed=result.get('semantic_fidelity_passed', False), accepted=view.get('accepted', False),
            model_sha256=result.get('model_sha256'), model_path=result.get('model_path'),
            proof_execution_counts=result.get('proof_execution_counts'),
            proofs=[{k: p.get(k) for k in ('lemma', 'status', 'trace_quantifier', 'return_code')} for p in result.get('proofs', [])],
            diagnostic=result.get('diagnostic'), repairs=result.get('semantic_action_repairs', []))
        report['machine_chain_passed'] = bool(report['executability_proved'] and report['security_goal_proved'])
        report['total_model_calls_in_task'] = prior_calls + report['model_calls']['model_calls']
        return 0 if report['machine_chain_passed'] else 1
    except Exception:
        report.update(status='runner_error', error=traceback.format_exc())
        print(report['error'], flush=True)
        return 1
    finally:
        server.shutdown()
        server.server_close()
        runtime.close()
        report.update(finished_at=datetime.now(timezone.utc).isoformat(), source_after=sources(), services_stopped=True)
        report['source_stable'] = report['source_before'] == report['source_after']
        save('report.json', report)
        print(json.dumps({k: report.get(k) for k in ('status', 'machine_chain_passed', 'executability_proved', 'security_goal_proved', 'accepted', 'source_stable')}, ensure_ascii=False), flush=True)


if __name__ == '__main__':
    raise SystemExit(main())
