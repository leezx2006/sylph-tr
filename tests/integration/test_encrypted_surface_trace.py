import pytest
from sylph_tr.verification.lean_kernel_client import LeanKernelClient
from sylph_tr.verification.lean_development import run_development_lean
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys

from unit.test_semantic_asymmetric_encryption import encrypted_signature_fixture
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.lean_block_export import export_lean_blocks


@pytest.mark.parametrize('order', ['sign_then_encrypt', 'encrypt_then_sign'])
def test_actual_encrypted_trace_grounds_registered_public_key_and_preserves_nesting(order):
    env, plan = encrypted_signature_fixture(order)
    compiled = compile_semantic_action_plan(plan, env)['compiled_protocol']
    report = export_lean_blocks(env, plan, compiled)
    trace = report['surface_shared_trace']
    assert trace['status'] == 'exported_unchecked', trace['diagnostics']
    terms = report['surface_term_symbol_slots']
    output = [op['message'] for op in trace['operations'] if op['kind'] == 'enqueue_output'][1]
    ciphertext = output if order == 'sign_then_encrypt' else output['arguments'][0]
    assert ciphertext['slot'] == terms['function:aenc']
    assert ciphertext['arguments'][1] == {
        'kind': 'application', 'slot': terms['function:pk'],
        'arguments': [{'kind': 'atom', 'slot': 1000000 + report['surface_variable_slots']['ltk_bob_dec']}],
    }
    if order == 'sign_then_encrypt':
        assert ciphertext['arguments'][0]['slot'] == terms['function:sign']
    else:
        assert output['slot'] == terms['function:pair']
        assert output['arguments'][1]['slot'] == terms['function:sign']
        assert output['arguments'][1]['arguments'][0] == ciphertext
    assert trace['policy']['encryption_symbol'] == terms['function:aenc']
    assert trace['policy']['decryption_symbol'] == terms['function:adec']
    assert report['full_refinement_proved'] is False
    bridge = report['surface_crypto_guard_bridge']
    assert bridge['status'] == 'exported_unchecked'
    assert sorted(row['key'] for row in bridge['key_projection']) == [[0, 0], [1, 2]]


@pytest.mark.parametrize('order', ['sign_then_encrypt', 'encrypt_then_sign'])
@pytest.mark.real_lean
def test_real_lean_checks_encrypted_shared_trace_and_rejects_wrong_decryption_key(tmp_path, order):
    lean = Path(LeanKernelClient.discover().lake_path)
    root = Path(__file__).resolve().parents[2]
    env, plan = encrypted_signature_fixture(order)
    compiled = compile_semantic_action_plan(plan, env)['compiled_protocol']
    evidence = tmp_path / 'input.json'
    evidence.write_text(json.dumps({'requirement_environment': env, 'semantic_action_plan': plan,
                                   'compiled_protocol': compiled}), encoding='utf-8')
    result = subprocess.run([sys.executable, str(root / 'tools/evaluation/run_lean_block_bridge.py'),
                             '--evidence', str(evidence)], cwd=root, timeout=90,
                            env={**os.environ, 'PYTHONPATH': str(root / 'src'),
                                 'PYTHONIOENCODING': 'utf-8'},
                            capture_output=True, text=True, encoding='utf-8')
    assert result.returncode == 0, result.stdout + result.stderr
    output = Path(result.stdout.strip().splitlines()[-1])
    summary = json.loads((output / 'summary.json').read_text(encoding='utf-8'))
    assert summary['cases'][0]['candidate_surface_shared_trace_checked']
    assert summary['cases'][0]['candidate_surface_crypto_guard_bridge_checked']
    assert summary['cases'][0]['lean']['return_code'] == 0
    assert not summary['full_refinement_proved'] and not summary['certification_unlocked']
    exported = json.loads((output / '0/export.json').read_text(encoding='utf-8'))
    receiver, rule = next((i, r) for i, r in enumerate(exported['surface_rule_execution_rules'])
                          if r['name'] == 'Step_BobAccept')
    adec = exported['surface_term_symbol_slots']['function:adec']
    binding_index, binding = next((i, b) for i, b in enumerate(rule['bindings'])
                                  if b['term'].get('slot') == adec and b['term']['kind'] == 'application')
    ciphertext_slot = binding['term']['arguments'][0]['slot']
    suffix = f'''
def wrongDecryptRule : SurfaceRule := {{ raw_surface_execution_rule_{receiver} with
  bindings := raw_surface_execution_rule_{receiver}.bindings.set {binding_index}
    ⟨{binding['name_slot']}, .app2 {adec} (.variable {ciphertext_slot}) (.atom 999999)⟩
}}
example : runTrace raw_surface_shared_trace_policy
  (raw_surface_shared_trace_rules.set {receiver} wrongDecryptRule)
  raw_surface_shared_trace_ops raw_surface_shared_trace_initial = none := by decide
example : runProjectedTrace raw_surface_crypto_guard_bridge
  (raw_surface_shared_trace_rules.set {receiver} wrongDecryptRule)
  raw_surface_shared_trace_ops raw_surface_shared_trace_initial = none := by decide
'''
    probe = output / '0/WrongDecryptionKey.lean'
    probe.write_text(exported['lean_source'] + suffix, encoding='utf-8')
    checked = run_development_lean([str(lean), str(probe)], cwd=root, timeout=30,
                             env={**os.environ, 'LEAN_PATH': str(output / 'build')},
                             capture_output=True, text=True, encoding='utf-8')
    assert checked.returncode == 0, checked.stdout + checked.stderr

    # Independent expected constructor tree for this hand-written fixture; the
    # raw side comes from actual Out syntax, the typed side executes target blocks.
    terms = exported['surface_term_symbol_slots']
    slots = exported['value_slots']
    keys = exported['key_slots']
    fresh = next(row for row in exported['fresh_declarations'] if row['value_ref'] == 'challenge')
    raw_atoms = [(terms["atom:'alice_id'"], exported['public_atom_slots']['alice_id']),
                 (terms["atom:'bob_id'"], exported['public_atom_slots']['bob_id']),
                 (1000000 + exported['surface_variable_slots']['challenge'], fresh['finite_witness_atom'])]
    raw_keys = [(1000000 + exported['surface_variable_slots']['ltk_' + name], key)
                for name, key in keys.items()]

    def ground(term):
        if term['kind'] == 'atom':
            return f".atom {term['slot']}"
        args = term['arguments']
        return f".app{len(args)} {term['slot']} " + ' '.join(f'({ground(arg)})' for arg in args)

    def key_term(key):
        return f'⟨{key[0]}, {key[1]}⟩'

    def mapping(rows, variable, fallback):
        return f'fun {variable} => ' + ''.join(f'if {variable} = {a} then {b} else ' for a, b in rows) + fallback

    packet = [op['message'] for op in exported['surface_shared_trace']['operations']
              if op['kind'] == 'enqueue_output'][1]
    ciphertext = packet if order == 'sign_then_encrypt' else packet['arguments'][0]
    sig_key, dec_key = key_term(keys['alice_sk']), key_term(keys['bob_dec'])
    raw_dec_key = 1000000 + exported['surface_variable_slots']['ltk_bob_dec']
    sender = next(i for i, b in enumerate(exported['blocks']) if b['step_id'] == 'AliceResponse')
    receiver_block = next(i for i, b in enumerate(exported['blocks']) if b['step_id'] == 'BobAccept')
    payload = 'expectedSignature' if order == 'sign_then_encrypt' else 'expectedTranscript'
    signed_payload = 'expectedTranscript' if order == 'sign_then_encrypt' else 'expectedCipher'
    expected_packet = 'expectedCipher' if order == 'sign_then_encrypt' else '.binary .pair expectedCipher expectedSignature'
    decrypted_slot = slots['alice_signature'] if order == 'sign_then_encrypt' else slots['decrypted']
    # In STE the signature is available only after checked decryption, not as an input.
    received_signature = '' if order == 'sign_then_encrypt' else f"if slot = {slots['alice_signature']} then some expectedSignature else "
    expectations = (
        'def expectedSignature : Target := .binary .sign expectedTranscript (.privateKey ' + sig_key + ')\n'
        'def expectedCipher : Target := .binary .aenc expectedSignature (.publicKey (.privateKey ' + dec_key + '))'
        if order == 'sign_then_encrypt' else
        'def expectedCipher : Target := .binary .aenc expectedTranscript (.publicKey (.privateKey ' + dec_key + '))\n'
        'def expectedSignature : Target := .binary .sign expectedCipher (.privateKey ' + sig_key + ')'
    )
    crypto_suffix = f'''
open SylphTRFormal.TamarinSurfaceSignatureBridge
def encryptedBridge : SignatureBridge := {{
  policy := raw_surface_shared_trace_policy
  pairSymbol := {terms['function:pair']}
  keyOfAtom := {mapping([(str(a), 'some ' + key_term(k)) for a, k in raw_keys], 'atom', 'none')}
  surfaceKey := {mapping([(key_term(k), 'some ' + str(a)) for a, k in raw_keys], 'key', 'none')}
  messageAtom := {mapping([(str(a), str(b)) for a, b in raw_atoms], 'atom', 'atom')}
  surfaceAtom := {mapping([(str(b), 'some ' + str(a)) for a, b in raw_atoms], 'atom', 'none')}
}}
def expectedTranscript : Target := .binary .pair (.atom {exported['public_atom_slots']['alice_id']})
  (.binary .pair (.atom {exported['public_atom_slots']['bob_id']}) (.atom {fresh['finite_witness_atom']}))
{expectations}
def actualCipher : GroundTerm := {ground(ciphertext)}
def actualPacket : GroundTerm := {ground(packet)}
example : checkedProjectGround encryptedBridge actualCipher = some expectedCipher := by decide
example : checkedProjectGround encryptedBridge actualPacket = some ({expected_packet}) := by decide
example : reifyGround encryptedBridge expectedCipher = some actualCipher := by decide
example : decryptTarget expectedCipher {dec_key} = some {payload} := by decide
example : decryptTarget expectedCipher {sig_key} = none := by decide
theorem actual_decryption_correspondence : ∃ plaintext,
    reifyGround encryptedBridge {payload} = some plaintext ∧
    normalizeTerm encryptedBridge.policy (.app2 {adec} actualCipher (.atom {raw_dec_key})) =
      normalizeTerm encryptedBridge.policy plaintext :=
  checked_decryption_correspondence encryptedBridge {terms['function:aenc']} {adec}
    actualCipher (.atom {raw_dec_key}) expectedCipher {payload} {dec_key}
    (by decide) (by decide) (by decide) (by decide) (by decide) (by decide) (by decide)
#print axioms actual_decryption_correspondence
def senderContext : KeyContext := ⟨[{sig_key}], [{dec_key}]⟩
def senderInitial : State Target :=
  ⟨fun slot => if slot = {slots['challenge']} then some (.atom {fresh['finite_witness_atom']}) else none,
   [], fun _ => false⟩
example : (runTarget senderContext target_{sender} senderInitial).map (fun final =>
    (final.locals {slots['encrypted']}, final.locals {slots['alice_signature']})) =
    some (some expectedCipher, some expectedSignature) := by decide
def receiverContext : KeyContext := ⟨[{dec_key}], [{sig_key}]⟩
def receiverInitial : State Target :=
  ⟨fun slot => if slot = {slots['challenge']} then some (.atom {fresh['finite_witness_atom']}) else
    if slot = {slots['encrypted']} then some expectedCipher else {received_signature}none,
   [], fun _ => false⟩
example : (runTarget receiverContext target_{receiver_block} receiverInitial).map
    (fun final => (final.verified {slots['verified_auth']}, final.locals {decrypted_slot})) =
    some (true, some {payload}) := by decide
example : verifyTarget {signed_payload} expectedSignature (.publicKey (.privateKey {sig_key})) = true := by decide
'''
    crypto_probe = output / '0/EncryptedTypedCorrespondence.lean'
    crypto_probe.write_text('import TamarinSurfaceSignatureBridge\n' + exported['lean_source'] + crypto_suffix,
                            encoding='utf-8')
    crypto_run = run_development_lean([str(lean), str(crypto_probe)], cwd=root, timeout=30,
                               env={**os.environ, 'LEAN_PATH': str(output / 'build')},
                               capture_output=True, text=True, encoding='utf-8')
    (output / '0/encrypted-typed-check.json').write_text(json.dumps({
        'development_only': True, 'full_refinement_proved': False, 'certification_unlocked': False,
        'model_sha256': exported['model_sha256'], 'order': order,
        'lean_sha256': hashlib.sha256(lean.read_bytes()).hexdigest(),
        'source_sha256': hashlib.sha256(crypto_probe.read_bytes()).hexdigest(),
        'command': crypto_run.args, 'return_code': crypto_run.returncode,
        'stdout': crypto_run.stdout, 'stderr': crypto_run.stderr,
    }, indent=2), encoding='utf-8')
    assert crypto_run.returncode == 0, crypto_run.stdout + crypto_run.stderr
