"""Independent real-Tamarin check of modeling acceptance and local correction.

No LLM, repository catalog, benchmark oracle or production service is used.
The fixtures and reference lemmas below are hand-written. Test review keys are
ephemeral and confined to this run; their signatures test the review interface,
not expert source fidelity. An existing output directory is never overwritten.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'src'))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.requirements.protocol_document_contract import DOCUMENT_CONTRACT_VERSION


def public_fixture(leak=False):
    atom = lambda kind: {'kind': kind}
    transcript = atom('Transcript')
    env = {
        'schema_version': 'sylph-tr.requirement-environment/1.0', 'protocol_id': 'SignedChallenge',
        'roles': [{'id': role, 'initial_values': []} for role in ('Alice', 'Bob')],
        'values': [
            {'id': name, 'type': typ, 'creator': creator, 'public': public}
            for name, typ, creator, public in [
                ('alice_id', atom('Agent'), None, True), ('bob_id', atom('Agent'), None, True),
                ('challenge', atom('Challenge'), 'Bob', False), ('private_secret', atom('Challenge'), 'Alice', False),
                ('auth_transcript', transcript, None, False),
                ('alice_signature', {'kind': 'Signature', 'signer': 'Alice', 'message_type': transcript}, None, False),
                ('verified_auth', {'kind': 'Verified', 'message_type': transcript}, None, False),
            ]],
        'keys': [
            {'id': 'alice_sk', 'kind': 'signing_private', 'owner': 'Alice', 'owners': [], 'trust_source': 'initial', 'initialization': 'repeatable'},
            {'id': 'alice_pk', 'kind': 'verification_public', 'owner': 'Alice', 'owners': [], 'trust_source': 'registered'},
        ],
        'messages': [
            {'id': 'ChallengeMessage', 'sender': 'Bob', 'receiver': 'Alice', 'fields': ['challenge']},
            {'id': 'AuthenticationMessage', 'sender': 'Alice', 'receiver': 'Bob',
             'fields': ['alice_signature', 'private_secret'] if leak else ['alice_signature']},
        ],
        'states': [{'id': 'PendingChallenge', 'owner': 'Bob', 'access_roles': ['Bob'],
                    'persistent': False, 'initial': False, 'fields': ['challenge']}],
        'events': [
            {'id': 'AliceRunning', 'kind': 'running', 'arguments': ['alice_id', 'bob_id', 'challenge', 'auth_transcript'], 'guard_verified': []},
            {'id': 'BobCommit', 'kind': 'commit', 'arguments': ['alice_id', 'bob_id', 'challenge', 'auth_transcript'], 'guard_verified': ['verified_auth']},
            {'id': 'LocalSecret', 'kind': 'secret', 'arguments': ['private_secret'], 'guard_verified': [], 'emitter_roles': ['Alice']},
        ],
        'security_goals': [
            {'id': 'InjectiveAgreement', 'kind': 'injective_agreement', 'running_event': 'AliceRunning', 'commit_event': 'BobCommit', 'secret_ref': None},
            {'id': 'PrivateSecrecy', 'kind': 'secrecy', 'running_event': None, 'commit_event': None, 'secret_ref': 'private_secret'},
        ],
    }
    plan = {'schema_version': 'sylph-tr.semantic-action-plan/1.0', 'protocol_id': 'SignedChallenge', 'steps': [
        {'step_id': 'BobChallenge', 'role': 'Bob', 'operations': [
            {'kind': 'fresh_value', 'value_ref': 'challenge'}, {'kind': 'create_state', 'state_id': 'PendingChallenge'},
            {'kind': 'send_message', 'message_id': 'ChallengeMessage'}]},
        {'step_id': 'AliceResponse', 'role': 'Alice', 'operations': [
            {'kind': 'receive_message', 'message_id': 'ChallengeMessage'},
            {'kind': 'fresh_value', 'value_ref': 'private_secret'}, {'kind': 'emit_secret', 'event_id': 'LocalSecret'},
            {'kind': 'build_transcript', 'output_ref': 'auth_transcript', 'components': ['alice_id', 'bob_id', 'challenge']},
            {'kind': 'sign_registered', 'key_ref': 'alice_sk', 'message_ref': 'auth_transcript', 'output_ref': 'alice_signature'},
            {'kind': 'emit_running', 'event_id': 'AliceRunning'}, {'kind': 'send_message', 'message_id': 'AuthenticationMessage'}]},
        {'step_id': 'BobAccept', 'role': 'Bob', 'operations': [
            {'kind': 'consume_state', 'state_id': 'PendingChallenge'}, {'kind': 'receive_message', 'message_id': 'AuthenticationMessage'},
            {'kind': 'build_transcript', 'output_ref': 'auth_transcript', 'components': ['alice_id', 'bob_id', 'challenge']},
            {'kind': 'verify_registered_signature', 'key_ref': 'alice_pk', 'message_ref': 'auth_transcript', 'signature_ref': 'alice_signature', 'output_ref': 'verified_auth'},
            {'kind': 'emit_commit', 'event_id': 'BobCommit'}, {'kind': 'terminate'}]},
    ]}
    source = (
        'Bob creates a fresh challenge, stores it in a linear pending session, and sends it to Alice. '
        'Alice freshly creates a private local nonce. Alice signs the identities Alice and Bob and the challenge '
        'using her long-term signing key and returns the signature. Bob has an initially registered trusted '
        'verification key for Alice. Bob consumes the pending session, verifies the signature over both '
        'identities and this challenge, and commits only after successful verification. '
        'Signing keys are repeatably registered, never revealed, and symbolic signatures do not reveal messages. '
        'Analyze executable completion, injective agreement and secrecy of the private local nonce. '
        + ('The response also explicitly sends the private local nonce in plaintext; preserve this unsafe behavior.'
           if leak else 'The private local nonce is never transmitted.')
    )
    # This is an authored development fixture, not a legacy-data upgrader.
    from current_requirements import current_import_fixture, source_atomic_groups
    env['security_goals'][-1]['secret_event'] = 'LocalSecret'
    env = current_import_fixture(env, source)
    env['source_semantics'].update(task_mode='model_existing',
        secrecy_contexts=[dict(goal_id='PrivateSecrecy', observer_role='Alice', scope='global',
            session_ref=None, trigger_kind='fresh_value', trigger_ref='private_secret',
            data_refs=['private_secret'], compromise_exceptions=[])],
        atomic_groups=source_atomic_groups(plan))
    return dict(validate_requirement_environment(env).normalized), plan, source


def document_for(env, plan, source):
    return {'schema_version': DOCUMENT_CONTRACT_VERSION, 'protocol_id': env['protocol_id'], 'task_mode': 'model_existing',
        'source': {'id': 'public-handwritten-semantic-chain', 'revision': '1', 'sha256': text_sha256(source)},
        'obligations': [
            {'id': name, 'category': 'cryptographic_structure',
             'source_spans': [{'start': 0, 'end': len(source), 'quote': source}],
             'target': {'artifact': name, 'pointer': ''}, 'expected': deepcopy(value)}
            for name, value in [('requirement_environment', env), ('semantic_action_plan', plan)]],
        'holes': [], 'ambiguities': [], 'unsupported_requirements': [], 'assumptions': []}


def authorized_repair_fixture():
    from sylph_tr.generation.repair.semantic_repair_authority import build_repair_authority, validate_repair_candidate
    from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError
    env, good, source = public_fixture(False)
    parent = deepcopy(good)
    operations = parent['steps'][2]['operations']
    operations[3], operations[4] = operations[4], operations[3]
    try:
        compile_semantic_action_plan(parent, env)
    except SemanticActionError as exc:
        diagnostic = exc.to_data()
    else:
        raise AssertionError('early Commit mutation unexpectedly compiled')
    job = SimpleNamespace(workflow_id='repair-fixture', natural_language=source, task_mode='model_existing',
        document_contract=document_for(env, good, source), clarification_id='test-confirmed', fixed_semantic_action_plan=None)
    environment = validate_requirement_environment(env)
    authority = build_repair_authority(parent, environment, diagnostic, job=job, candidate_id='incorrect-model')
    checked = validate_repair_candidate(authority, parent, good, environment, diagnostic, job=job, candidate_id='incorrect-model')
    return {'environment': env, 'source': source, 'parent_plan': parent, 'corrected_plan': good,
            'diagnostic': diagnostic, 'authority': authority, 'validation': checked}


REFERENCE_LEMMAS = '''
lemma IndependentExecutability:
  exists-trace
  "Ex c t #i #j. Event_AliceRunning('alice_id','bob_id',c,t) @ #i & Event_BobCommit('alice_id','bob_id',c,t) @ #j & #i < #j"

lemma IndependentSecrecy:
  "All x #i. Event_LocalSecret(x) @ #i ==> not (Ex #j. K(x) @ #j)"

lemma IndependentInjectivity:
  "All c t #j. Event_BobCommit('alice_id','bob_id',c,t) @ #j ==> (Ex #i. Event_AliceRunning('alice_id','bob_id',c,t) @ #i & #i < #j & not (Ex #k. Event_BobCommit('alice_id','bob_id',c,t) @ #k & not (#k = #j)))"
'''


def _write(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(body, handle, ensure_ascii=False, indent=2)
        handle.write('\n')


def snapshot_sources(paths, output):
    """Snapshot only explicitly selected Python sources, never a directory walk."""
    rows = []
    for source in sorted({Path(path).resolve() for path in paths}):
        if source.suffix != '.py' or not source.is_relative_to(ROOT):
            raise ValueError('source snapshots accept only explicit project Python files')
        raw = source.read_bytes()
        destination = output / 'source-snapshot' / source.relative_to(ROOT)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as handle:
            handle.write(raw)
        rows.append({'path': str(source), 'sha256': hashlib.sha256(raw).hexdigest(), 'snapshot_path': str(destination)})
    return rows


def source_drift(rows):
    return [row['path'] for row in rows if not Path(row['path']).is_file()
            or hashlib.sha256(Path(row['path']).read_bytes()).hexdigest() != row['sha256']]


def run_case(output, name, env, plan, source, *, tamarin, source_fingerprint):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
    from sylph_tr.acceptance.strict_verdict import HostAcceptanceContext, strict_review_binding, finalize_result_acceptance
    from sylph_tr.runtime.workflow.semantic_action_pipeline import (
        SemanticActionPipelineConfig, run_semantic_action_pipeline, make_semantic_action_fidelity_evidence,
        REQUIRED_SEMANTIC_FIDELITY_CHECKS)
    from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue
    from sylph_tr.verification.proofs import ProofConfig, run_proof
    directory = output / name
    directory.mkdir()
    projection = compile_semantic_action_plan(plan, env)
    document = document_for(env, plan, source)
    task = {'natural_language': source, 'requirement_environment': env, 'document_contract': document,
        'task_mode': 'model_existing', 'requirement_version': '1',
        'threat_model': {'network': 'Dolev-Yao', 'compromise': 'none', 'scope': 'handwritten symbolic fixture'},
        'property_ast': projection['compiled_protocol']['property_ast'], 'review_scope': ['source', 'threat_model', 'fixed_goals'],
        'interpretation_status': 'needs_review'}
    store = HostContractStore(directory / 'host', {'schema_version': REGISTRY_SCHEMA, 'tasks': {name: task}}, source_fingerprint=source_fingerprint)
    contract = store.freeze(name, name, task)
    _write(directory / 'inputs.json', {'task': task, 'semantic_action_plan': plan})
    config = SemanticActionPipelineConfig(tamarin=tamarin, artifact_dir=directory / 'models', proof_store_dir=directory / 'proofs',
        rule_seal_timeout_seconds=90, static_timeout_seconds=90, proof_timeout_seconds=180,
        derivation_check_timeout_seconds=60, max_attempts_per_lemma=1)
    result = run_semantic_action_pipeline(run_id=name, requirement_environment=env, semantic_action_plan=plan,
        document_contract=document, source_text=source, config=config, frozen_properties=task['property_ast']['properties'])
    if result.get('task_mode') != 'model_existing':
        _write(directory / 'failed-mode-continuity.json', result)
        raise RuntimeError('canonical pipeline lost the source-bound task mode')
    if 'proof_queue' not in result:
        _write(directory / 'failed-pipeline.json', result)
        raise RuntimeError(f'{name}: no proof queue: {result.get("status")} {result.get("diagnostic")}')
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=tamarin, store_dir=directory / 'proofs',
        timeout_seconds=180, extra_args=('--derivcheck-timeout=60',), max_attempts_per_lemma=1))
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    trust = {'independent-test-reviewer': public}
    review = strict_review_binding(contract, result)
    ir = result['typed_action_ir']
    binding = {k: ir[k] for k in ('requirement_sha256', 'semantic_action_plan_sha256', 'typed_action_ir_sha256')}
    binding.update(model_sha256=result['model_sha256'])
    binding.update({k: result['document_contract_check'][k] for k in ('document_contract_sha256', 'source_sha256')})
    result['strict_fidelity_review'] = review
    result['strict_fidelity_evidence'] = make_semantic_action_fidelity_evidence(binding,
        checks={key: True for key in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator='independent-test-reviewer',
        signing_private_key=private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        evaluation_report_sha256=canonical_sha256(review))
    result['result_sha256'] = canonical_sha256({k: v for k, v in result.items() if k != 'result_sha256'})
    context = HostAcceptanceContext(store, name, queue, directory / 'models', trust)
    accepted = finalize_result_acceptance(result, host_context=context)
    _write(directory / 'reviewed-result.json', accepted)
    _write(directory / 'test-reviewer.json', {'public_key_pem': public.decode(),
        'scope': 'ephemeral test interface reviewer; not independent expert semantic assessment; not production trust'})
    # Reference formulas are literal, independently written above; generated
    # formula ASTs are not used to derive their expected results.
    model = Path(result['model_path']).read_text(encoding='utf-8')
    head, ending = model.rsplit('\nend', 1)
    if ending.strip():
        raise ValueError('unexpected generated model ending')
    reference = directory / 'independent-reference.spthy'
    reference.write_text(head + '\n' + REFERENCE_LEMMAS + '\nend\n', encoding='utf-8', newline='\n')
    references = []
    for lemma, quantifier in [('IndependentExecutability', 'exists-trace'), ('IndependentSecrecy', 'all-traces'), ('IndependentInjectivity', 'all-traces')]:
        proof = asdict(run_proof(reference, lemma, quantifier, ProofConfig(tamarin=tamarin, timeout_seconds=180, extra_args=('--derivcheck-timeout=60',))))
        proof.update(input_sha256=hashlib.sha256(reference.read_bytes()).hexdigest(),
            stdout_sha256=text_sha256(proof['stdout']), stderr_sha256=text_sha256(proof['stderr']))
        _write(directory / f'{lemma}.json', proof)
        references.append(proof)
    rows = []
    for row in accepted['proof_queue']['lemmas']:
        proof = row.get('result') or {}
        rows.append({'lemma': row['lemma'], 'state': row['state'], 'quantifier': row['trace_quantifier'],
            'return_code': proof.get('return_code'), 'command': proof.get('command'),
            'input_sha256': proof.get('model_sha256'), 'stdout_sha256': text_sha256(proof.get('stdout', '')),
            'stderr_sha256': text_sha256(proof.get('stderr', ''))})
    summary = {'case': name, 'model_sha256': result['model_sha256'], 'verdict': accepted['unified_verdict'],
        'proofs': rows, 'reference_proofs': [{k: p[k] for k in ('lemma', 'status', 'return_code', 'input_sha256', 'stdout_sha256', 'stderr_sha256')} for p in references],
        'pipeline_execution_counts': accepted['proof_execution_counts'], 'new_reference_proof_calls': len(references),
        'cache_reuses': 0, 'old_output_reparses': 0, 'toolchain': queue.toolchain,
        'review_boundary': 'test signature validates interface binding, not expert natural-language fidelity'}
    _write(directory / 'summary.json', summary)
    return summary, accepted, context


def run(output: Path, tamarin: str):
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    temporary = output / 'temp'
    temporary.mkdir()
    os.environ['TEMP'] = os.environ['TMP'] = str(temporary)
    tempfile.tempdir = str(temporary)
    # Load the direct evidence/verification adapters before the snapshot so their
    # Python source is included. This inspects module paths, not catalog files.
    from sylph_tr.acceptance import strict_verdict, host_contracts
    from sylph_tr.runtime.workflow import semantic_action_pipeline
    from sylph_tr.verification import resumable_proofs, tamarin_surface_parser, event_compilation
    repair = authorized_repair_fixture()
    paths = {Path(__file__).resolve()}
    for module in tuple(sys.modules.values()):
        path = getattr(module, '__file__', None)
        if path:
            path = Path(path).resolve()
            if path.suffix == '.py' and path.is_relative_to(ROOT / 'src'):
                paths.add(path)
    manifest = snapshot_sources(paths, output)
    _write(output / 'source-manifest.json', manifest)
    fingerprint = canonical_sha256(manifest)
    _write(output / 'authorized-repair.json', repair)
    summaries, cases = [], {}
    for name, values in [('secure', public_fixture(False)), ('vulnerable', public_fixture(True)),
        ('corrected', (repair['environment'], repair['corrected_plan'], repair['source']))]:
        print(f'Running real canonical verification: {name}', flush=True)
        try:
            summary, result, context = run_case(output, name, *values, tamarin=tamarin, source_fingerprint=fingerprint)
            summaries.append(summary)
            cases[name] = (result, context)
        except Exception as exc:
            summaries.append({'case': name, 'error': f'{type(exc).__name__}: {exc}', 'passed': False})
            _write(output / f'{name}-error.json', summaries[-1])
        print(json.dumps(summaries[-1].get('verdict', summaries[-1]), ensure_ascii=False), flush=True)
    cross = {'tested': False, 'accepted': False}
    if 'secure' in cases and 'vulnerable' in cases:
        current, context = cases['vulnerable']
        mixed = deepcopy(current)
        mixed['proof_queue'] = deepcopy(cases['secure'][0]['proof_queue'])
        mixed['result_sha256'] = canonical_sha256({k: v for k, v in mixed.items() if k != 'result_sha256'})
        verdict = context.evaluate(mixed)
        cross = {'tested': True, 'accepted': verdict['accepted'], 'modeling_accepted': verdict['modeling_accepted'], 'verdict': verdict}
    passed = len(cases) == 3 and all(s.get('verdict', {}).get('modeling_accepted') is True for s in summaries)
    for item in summaries:
        if 'verdict' not in item:
            continue
        vulnerable = item['case'] == 'vulnerable'
        passed = passed and item['verdict']['accepted'] is (not vulnerable)
        passed = passed and item['verdict']['attack_found'] is vulnerable
        expected = {'IndependentExecutability': 'verified', 'IndependentSecrecy': 'falsified' if vulnerable else 'verified', 'IndependentInjectivity': 'verified'}
        passed = passed and all(row['return_code'] == 0 and row['status'] == expected[row['lemma']] for row in item['reference_proofs'])
    passed = passed and cross['tested'] and cross['accepted'] is False and cross.get('modeling_accepted') is False
    changed = source_drift(manifest)
    report = {'passed': bool(passed) and not changed, 'cases': summaries, 'cross_candidate_evidence': cross,
        'source_integrity': {'stable': not changed, 'changed_paths': changed, 'snapshot_count': len(manifest),
            'scope': 'project Python modules loaded before verification plus runner; tool binaries separately fingerprinted'},
        'llm_calls': 0, 'new_pipeline_cases': len(cases), 'scope': 'fixed public models and test review interface, not LLM or general refinement'}
    _write(output / 'summary.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--tamarin', default=str(ROOT / 'tools/environment/tamarin-wsl.cmd'))
    args = parser.parse_args()
    report = run(args.output, args.tamarin)
    print(json.dumps({'passed': report['passed'], 'summary': str(args.output / 'summary.json')}, ensure_ascii=False))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
