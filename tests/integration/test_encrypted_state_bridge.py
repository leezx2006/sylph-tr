"""Stateful encryption development fixtures, not blind generation tasks."""
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from copy import deepcopy

import pytest
from sylph_tr.verification.lean_kernel_client import LeanKernelClient
from sylph_tr.verification.lean_development import run_development_lean

from unit.test_semantic_asymmetric_encryption import encrypted_signature_fixture
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.lean_block_export import export_lean_blocks
from sylph_tr.verification.surface_state_bridge_export import render_state_consumers


def stateful_encryption_fixture(order):
    env, plan = encrypted_signature_fixture(order)
    fields = ['alice_id', 'bob_id', 'challenge', 'auth_transcript', 'encrypted',
              'alice_signature', 'verified_auth']
    if order == 'encrypt_then_sign':
        fields.append('decrypted')
    env['states'].append({'id': 'VerifiedEncrypted', 'owner': 'Bob', 'access_roles': ['Bob'],
                          'persistent': False, 'initial': False, 'fields': fields})
    operations = plan['steps'][2]['operations']
    commit = next(i for i, op in enumerate(operations) if op['kind'] == 'emit_commit')
    plan['steps'][2]['step_id'] = 'BobVerify'
    plan['steps'][2]['operations'] = operations[:commit] + [
        {'kind': 'create_state', 'state_id': 'VerifiedEncrypted'}]
    plan['steps'].append({'step_id': 'BobCommitLater', 'role': 'Bob', 'operations': [
        {'kind': 'consume_state', 'state_id': 'VerifiedEncrypted'},
        {'kind': 'emit_commit', 'event_id': 'BobCommit'}, {'kind': 'terminate'}]})
    return env, plan


@pytest.mark.parametrize('order', ['sign_then_encrypt', 'encrypt_then_sign'])
@pytest.mark.real_lean
def test_encrypted_state_bridge_is_required_and_checks_real_saved_evidence(tmp_path, order):
    LeanKernelClient.discover()
    env, plan = stateful_encryption_fixture(order)
    compiled = compile_semantic_action_plan(plan, env)['compiled_protocol']
    exported = export_lean_blocks(env, plan, compiled)
    assert exported['surface_state_bridge']['status'] == 'exported_unchecked'
    assert exported['surface_state_bridge']['guard_bridge'] == 'raw_surface_crypto_guard_bridge'
    verified = exported['surface_state_bridge']['schemas'][1]
    expected_ref = 'auth_transcript' if order == 'sign_then_encrypt' else 'encrypted'
    assert verified['layout'][verified['verified_links'][0]['message_index']] == {
        'kind': 'message', 'slot': exported['value_slots'][expected_ref]}
    root = Path(__file__).resolve().parents[2]
    evidence = tmp_path / 'input.json'
    evidence.write_text(json.dumps({'requirement_environment': env, 'semantic_action_plan': plan,
                                   'compiled_protocol': compiled}), encoding='utf-8')
    run = subprocess.run([sys.executable, str(root / 'tools/evaluation/run_lean_block_bridge.py'),
                          '--evidence', str(evidence)], cwd=root, timeout=90,
                         env={**os.environ, 'PYTHONPATH': str(root / 'src'), 'PYTHONIOENCODING': 'utf-8'},
                         capture_output=True, text=True, encoding='utf-8')
    assert run.returncode == 0, run.stdout + run.stderr
    output = Path(run.stdout.strip().splitlines()[-1])
    result = json.loads((output / 'summary.json').read_text(encoding='utf-8'))
    case = result['cases'][0]
    assert case['surface_state_bridge_required']
    assert case['candidate_surface_state_bridge_checked']
    assert case['surface_state_bridge_schema_count'] == 2
    assert case['candidate_surface_crypto_guard_bridge_checked']
    assert not result['certification_unlocked'] and not result['full_refinement_proved']
    export = json.loads((output / '0/export.json').read_text(encoding='utf-8'))
    schemas = export['surface_state_bridge']['schemas']
    state_index, state = next((i, row) for i, row in enumerate(schemas) if row['verified_links'])
    marker = next(i for i, item in enumerate(state['layout']) if item['kind'] == 'verified') + 1
    consumer = next(i for i, rule in enumerate(export['surface_rule_execution_rules'])
                    if rule['name'] == 'Step_BobCommitLater')
    segment = next(i for i, row in enumerate(export['machine_segments'])
                   if row['step_id'] == 'BobCommitLater')
    slots = export['value_slots']
    # Hand-derived fixture semantics: Bob alone resumes, and Commit binds
    # Alice, Bob, this challenge and the complete three-field transcript.
    assert env['states'][-1]['access_roles'] == ['Bob']
    bob = export['owner_slots']['Bob']
    alice_atom = export['public_atom_slots']['alice_id']
    bob_atom = export['public_atom_slots']['bob_id']
    fresh = export['fresh_declarations'][0]['finite_witness_atom']
    suffix = f'''
def forgedStateFrame : Option (Frame Target) := do
  let fact ← raw_state_fact_{state_index}
  projectStateFact raw_surface_crypto_guard_bridge raw_state_schema_{state_index}
    {{fact with arguments := fact.arguments.set {marker} (.atom {export['surface_shared_trace']['policy']['true_atom']})}}
example : raw_state_frame_{state_index}.isSome = true := by decide
example : forgedStateFrame = none := by decide
example : raw_surface_crypto_trace_result.map (fun final =>
    final.pool.any (fun fact => fact.symbol == {state['symbol']})) = some false := by decide
example : runProjectedTrace raw_surface_crypto_guard_bridge raw_surface_shared_trace_rules
    (raw_surface_shared_trace_ops ++ [.applyRule {consumer}]) raw_surface_shared_trace_initial = none := by decide

example : raw_state_source_{state_index}.isSome = true := by decide
def resumedSourceFrame : Frame Message :=
  raw_state_source_{state_index}.getD ⟨⟨0, 0, false⟩, [], []⟩
def resumedTargetFrame : Frame Target :=
  raw_state_frame_{state_index}.getD ⟨⟨0, 0, false⟩, [], []⟩
example : raw_state_frame_{state_index} = some resumedTargetFrame := by decide
example : raw_state_source_{state_index} = some resumedSourceFrame := by decide
def resumePolicy : AccessPolicy := fun id => if id = {state['header']['state_id']} then [{bob}] else []
def resumeContexts : Nat → KeyContext := fun _ => ⟨[], []⟩
def resumeEmpty : State Message := ⟨fun _ => none, [], fun _ => false⟩
def resumeFrames : Nat → Nat := fun _ => 0
def resumeInput : Nat → Option Message := fun _ => none
def resumedSource := runSourceMachine resumePolicy resumeContexts
  (source_machine_{segment} resumeFrames resumeInput) ⟨resumeEmpty, [resumedSourceFrame], {bob}⟩
def resumedTarget := runTargetMachine resumePolicy resumeContexts
  (target_machine_{segment} resumeFrames resumeInput) ⟨encodeState resumeEmpty, [resumedTargetFrame], {bob}⟩
theorem actual_checkpoint_resume_correspondence :
    resumedTarget = resumedSource.map encodeMachine := by
  unfold resumedTarget resumedSource
  rw [machine_translation_{segment}]
  exact resume_checked_pool_compilation resumePolicy resumeContexts
    (source_machine_{segment} resumeFrames resumeInput) resumeEmpty {bob}
    [resumedTargetFrame] [resumedSourceFrame] (by decide)
#print axioms actual_checkpoint_resume_correspondence
def expectedResumeTranscript : Message :=
  .pair (.atom {alice_atom}) (.pair (.atom {bob_atom}) (.atom {fresh}))
def expectedResumeCommit : Message := .pair (.atom {alice_atom})
  (.pair (.atom {bob_atom}) (.pair (.atom {fresh}) expectedResumeTranscript))
example : resumedSource.map (fun final =>
    (final.runtime.events, final.runtime.verified {slots['verified_auth']}, final.pool.length)) =
  some ([({export['event_slots']['BobCommit']}, expectedResumeCommit)], true, 0) := by decide
example : resumedTarget.map (fun final =>
    (final.runtime.events, final.runtime.verified {slots['verified_auth']}, final.pool.length)) =
  some ([({export['event_slots']['BobCommit']}, encode expectedResumeCommit)], true, 0) := by decide
-- Tagged verification evidence is not interchangeable with an ordinary message.
example : checkedDecodeFrame {{resumedTargetFrame with
    cells := resumedTargetFrame.cells.set {marker - 1} (.message (.atom 0))}} = none := by decide
example : (runTargetMachine resumePolicy resumeContexts
    (target_machine_{segment} resumeFrames resumeInput)
    ⟨encodeState resumeEmpty, [resumedTargetFrame], {export['owner_slots']['Alice']}⟩).isNone = true := by decide
example : (runTargetMachine resumePolicy resumeContexts
    (target_machine_{segment} resumeFrames resumeInput)
    ⟨⟨fun slot => if slot = {slots['challenge']} then some (.atom 999999) else none,
      [], fun _ => false⟩, [resumedTargetFrame], {bob}⟩).isNone = true := by decide
example : (resumedTarget.bind (runTargetMachine resumePolicy resumeContexts
    (target_machine_{segment} resumeFrames resumeInput))).isNone = true := by decide
'''
    probe = output / '0/EncryptedStateNegatives.lean'
    probe.write_text(export['lean_source'] + suffix, encoding='utf-8')
    lean = Path(LeanKernelClient.discover().lake_path)
    checked = run_development_lean([str(lean), str(probe)], cwd=root, timeout=30,
                             env={**os.environ, 'LEAN_PATH': str(output / 'build')},
                             capture_output=True, text=True, encoding='utf-8')
    (output / '0/state-negatives.json').write_text(json.dumps({
        'development_only': True, 'order': order, 'model_sha256': export['model_sha256'],
        'source_sha256': hashlib.sha256(probe.read_bytes()).hexdigest(),
        'lean_sha256': hashlib.sha256(lean.read_bytes()).hexdigest(),
        'command': checked.args, 'return_code': checked.returncode,
        'stdout': checked.stdout, 'stderr': checked.stderr,
        'full_refinement_proved': False, 'certification_unlocked': False,
    }, indent=2), encoding='utf-8')
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert case['candidate_surface_state_source_checked']
    assert case['candidate_state_consumers_checked']
    assert case['state_consumer_count'] == 1
    # A corrupt observation mapping must break the automatic equality check,
    # even when all frame, source/target and nonempty checks still succeed.
    corrupt = deepcopy(export['state_consumer_bridge'])
    corrupt['consumers'][0]['events'][0]['label'] = 999999
    corrupt_source = '\n'.join(render_state_consumers(
        corrupt, export['surface_state_bridge']['guard_bridge'])).replace(
            'state_consumer_', 'corrupt_consumer_')
    mutation_probe = output / '0/CorruptConsumerEvent.lean'
    mutation_probe.write_text(export['lean_source'] + '\n' + corrupt_source, encoding='utf-8')
    mutation = run_development_lean([str(lean), str(mutation_probe)], cwd=root, timeout=30,
                              env={**os.environ, 'LEAN_PATH': str(output / 'build')},
                              capture_output=True, text=True, encoding='utf-8')
    (output / '0/consumer-event-negative.json').write_text(json.dumps({
        'development_only': True, 'model_sha256': export['model_sha256'],
        'source_sha256': hashlib.sha256(mutation_probe.read_bytes()).hexdigest(),
        'lean_sha256': hashlib.sha256(lean.read_bytes()).hexdigest(),
        'command': mutation.args, 'return_code': mutation.returncode,
        'stdout': mutation.stdout, 'stderr': mutation.stderr,
        'certification_unlocked': False, 'full_refinement_proved': False,
    }, indent=2), encoding='utf-8')
    assert mutation.returncode != 0
    assert 'Tactic `decide` proved that the proposition' in mutation.stdout
    assert 'corrupt_consumer_0_raw_events' in mutation.stdout
