"""Source operations lower inside Lean; the actual target is an independent input."""
from copy import deepcopy
import json
from pathlib import Path
import re

import pytest

from current_requirements import current_import_fixture
from unit.test_canonical_kernel_bridge import fixture
from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.source_atomic_instance import (
    prepare_source_atomic_instance, render_source_atomic_instance,
    export_source_atomic_instance, verify_source_atomic_binding, ROOT)
from sylph_tr.verification.source_atomic_instance import render_source_atomic_rejection


def stateless_fixture():
    env, plan = base_environment(), base_plan()
    env['states'] = []
    env['messages'][1]['fields'] = ['challenge', 'alice_signature']
    plan['steps'][0]['operations'] = [op for op in plan['steps'][0]['operations'] if op['kind'] != 'create_state']
    plan['steps'][2]['operations'] = [op for op in plan['steps'][2]['operations'] if op['kind'] != 'consume_state']
    env = current_import_fixture(env, 'Stateless signature source-operation bridge fixture; security is not asserted.')
    return env, plan, compile_semantic_action_plan(plan, env)


def test_whole_original_block_and_precise_source_references_are_encoded():
    env, plan, projection = fixture()
    value = prepare_source_atomic_instance(env, plan, projection)
    assert [program['step_id'] for program in value['programs']] == ['AliceResponse']
    program = value['programs'][0]
    assert program['source_operation_count'] == len(program['operations']) == 5
    assert [op['kind'] for op in program['operations']] == ['receive', 'build', 'sign', 'emit', 'send']
    sign = next(op for op in program['operations'] if op['kind'] == 'sign')
    assert sign['key_ref'] == value['key_references']['alice_sk']
    assert program['source_operations_sha256'] == canonical_sha256(plan['steps'][1]['operations'])
    assert {row['step_id'] for row in value['boundaries']} == {'BobChallenge', 'BobAccept'}
    assert value['discharged_blockers'] == [] and value['proof_authority'] == 'none'
    source = render_source_atomic_instance(value)
    assert 'theorem checked_execution_simulates_encoded' in source
    assert 'SourceAtomicV5.checked_execution_in_candidate actualSourceCheck0' in source
    assert 'namespace SylphTRFormal.SourceAtomicV5' in source
    assert 'namespace SylphTRFormal.MessageTheoryV4' in source
    assert 'import SylphTRFormal.SourceAtomicV5' not in source
    assert 'by decide' in source and 'probeV4Source' not in source
    assert 'targetSafety' not in source and 'protocol_security_proved' not in source
    assert verify_source_atomic_binding(value, env, plan, projection)


def test_frozen_stateful_acceptance_cannot_be_weakened_into_stateless_coverage():
    with pytest.raises(ValueError, match='acceptance must preserve'):
        stateless_fixture()


@pytest.mark.parametrize('shared', [False, True])
def test_same_owner_source_keys_preserve_selected_identity_and_persistent_reuse(shared):
    from unit.test_semantic_signature_key_identity import two_signatures_fixture
    env, plan = two_signatures_fixture(shared=shared)
    projection = compile_semantic_action_plan(plan, env)
    value = prepare_source_atomic_instance(env, plan, projection)
    program = value['programs'][0]
    selected = [op['key_ref'] for op in program['operations'] if op['kind'] == 'sign']
    source = [op['key_ref'] for op in plan['steps'][1]['operations'] if op['kind'] == 'sign_registered']
    assert selected == [value['key_references'][ref] for ref in source]
    assert (len(set(selected)) == 1) is shared
    keys = [row for row in program['keys'] if not row['public_key']]
    assert len({row['owner'] for row in keys}) == 1
    assert len({row['signature']['fact_id'] for row in keys}) == len(keys)


@pytest.mark.parametrize('mutation', ['operation', 'key_ref', 'owner', 'signature', 'drop_block', 'scope', 'target'])
def test_rehashing_source_or_target_mutations_cannot_rebind(mutation):
    env, plan, projection = fixture()
    value = prepare_source_atomic_instance(env, plan, projection)
    program = value['programs'][0]
    if mutation == 'operation':
        program['operations'][1]['fields'].reverse()
    elif mutation == 'key_ref':
        program['operations'][2]['key_ref'] = value['key_references']['alice_pk']
    elif mutation == 'owner':
        program['actor'] += 17
    elif mutation == 'signature':
        program['keys'][0]['signature']['fact_id'] += 17
    elif mutation == 'drop_block':
        value['programs'].clear()
    elif mutation == 'scope':
        value['full_source_DSL_refinement_proved'] = True
    else:
        value['actual_target']['target_rules'].clear()
    rehashed = canonical_sha256(value)
    assert len(rehashed) == 64
    with pytest.raises(ValueError) as rejected:
        verify_source_atomic_binding(value, env, plan, projection)
    assert rejected.value.code == 'source_atomic.binding'


@pytest.mark.parametrize('invalid', [True, -1, '0)\naxiom forged : False'])
def test_numeric_serializer_rejects_untrusted_lean_text(invalid):
    env, plan, projection = fixture()
    value = prepare_source_atomic_instance(env, plan, projection)
    value['programs'][0]['operations'][2]['key_ref'] = invalid
    with pytest.raises(ValueError, match='nonnegative integer'):
        render_source_atomic_instance(value)


def test_closed_export_preserves_inputs_and_never_promotes_request_to_receipt(tmp_path):
    env, plan, projection = fixture()
    exported = export_source_atomic_instance(tmp_path, env, plan, projection)
    assert exported['proof_status'] == 'not_compiled' and exported['proof_authority'] == 'none'
    assert exported['discharged_blockers'] == []
    record = json.loads(Path(exported['request_path']).read_text(encoding='utf-8'))
    assert record['witness_sha256'] == canonical_sha256(record['witness'])
    assert (tmp_path / record['model_file']).read_bytes() == projection['compiled_protocol']['model_spthy'].encode('utf-8')
    with pytest.raises(ValueError, match='preserve existing'):
        export_source_atomic_instance(tmp_path, env, plan, projection)


def test_changed_or_deleted_checker_identity_cannot_render_a_fresh_proof():
    env, plan, projection = fixture()
    value = prepare_source_atomic_instance(env, plan, projection)
    value['binding']['checker_files'].pop('formal/SylphTRFormal/SourceAtomicV5.lean')
    with pytest.raises(ValueError) as rejected:
        render_source_atomic_instance(value)
    assert rejected.value.code == 'source_atomic.source_changed'


def test_all_named_source_theorems_are_audited_without_placeholders():
    source = (ROOT / 'formal/SylphTRFormal/SourceAtomicV5.lean').read_text(encoding='utf-8')
    audit = (ROOT / 'formal/SourceAtomicV5Audit.lean').read_text(encoding='utf-8')
    expected = {'SylphTRFormal.SourceAtomicV5.' + name
                for name in re.findall(r'^theorem\s+([\w.]+)', source, re.M)}
    actual = re.findall(r'^#print axioms\s+(\S+)', audit, re.M)
    assert set(actual) == expected and len(actual) == len(expected)
    assert not re.search(r'\b(sorry|admit)\b|^\s*axiom\s+', source, re.M)


@pytest.mark.real_lean
def test_real_source_lowering_and_actual_signing_block_with_negative_controls(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    env, plan, projection = fixture()
    exported = export_source_atomic_instance(tmp_path / 'positive', env, plan, projection)
    tool = LeanDevelopmentTool()

    def observed(path, label):
        completed = tool.run([str(path)], timeout=60)
        payload = {'argv': completed.args, 'returncode': completed.returncode,
            'stdout': completed.stdout, 'stderr': completed.stderr,
            'execution': completed.execution,
            'input_sha256': __import__('hashlib').sha256(Path(path).read_bytes()).hexdigest()}
        (tmp_path / (label + '.stdout.log')).write_text(completed.stdout, encoding='utf-8', newline='\n')
        (tmp_path / (label + '.stderr.log')).write_text(completed.stderr, encoding='utf-8', newline='\n')
        (tmp_path / (label + '.receipt.json')).write_text(json.dumps(payload, indent=2), encoding='utf-8')
        return completed

    (tmp_path / 'toolchain-receipt.json').write_text(json.dumps({
        'argv': tool.version_result.args, 'stdout': tool.version_result.stdout,
        'stderr': tool.version_result.stderr, 'execution': tool.version_execution}, indent=2), encoding='utf-8')
    positive = observed(exported['lean_path'], 'positive')
    assert positive.returncode == 0, positive.stdout + positive.stderr
    assert 'sorryAx' not in positive.stdout and 'actualSourceSimulation0' in positive.stdout
    controls = []
    original = exported['witness']
    for mutation in ('wrong_key_kind', 'wrong_actor', 'wrong_receiver', 'wrong_sender', 'field_order', 'event_argument_order', 'unbound_reference', 'missing_verification', 'after_terminate'):
        value = deepcopy(original)
        program = value['programs'][0]
        if mutation == 'wrong_key_kind':
            program['operations'][2]['key_ref'] = value['key_references']['alice_pk']
        elif mutation == 'wrong_actor':
            program['actor'] += 19
        elif mutation == 'wrong_receiver':
            program['operations'][0]['receiver'] += 19
        elif mutation == 'wrong_sender':
            program['operations'][4]['sender'] += 19
        elif mutation == 'field_order':
            program['operations'][1]['fields'].reverse()
        elif mutation == 'event_argument_order':
            program['operations'][3]['fields'].reverse()
        elif mutation == 'unbound_reference':
            program['operations'][1]['fields'][0] = 999999
        elif mutation == 'missing_verification':
            program['operations'][3]['verified'] = [program['operations'][2]['output']]
        else:
            program['operations'].extend([{'kind': 'terminate'}, {'kind': 'send', 'sender': program['actor'], 'fields': [0]}])
        path = tmp_path / (mutation + '.lean')
        path.write_text(render_source_atomic_instance(value), encoding='utf-8', newline='\n')
        rejected = observed(path, mutation)
        assert rejected.returncode == 1 and 'Tactic `decide` proved that the proposition' in rejected.stdout, rejected.stdout + rejected.stderr
        assert 'is false' in rejected.stdout
        # Lean prints recovery placeholders after a rejected FALSE theorem.
        # That failed diagnostic is never an accepted proof. Independently
        # compile a closed theorem certifying that the check itself is false.
        rejection_path = tmp_path / (mutation + '-rejection.lean')
        rejection_path.write_text(render_source_atomic_rejection(value), encoding='utf-8', newline='\n')
        certified = observed(rejection_path, mutation + '-rejection')
        assert certified.returncode == 0 and 'sorryAx' not in certified.stdout, certified.stdout + certified.stderr
        assert 'actualSourceRejection0' in certified.stdout
        controls.append({'mutation': mutation, 'stdout': rejected.stdout, 'stderr': rejected.stderr,
            'failed_diagnostic_recovery_sorryAx': 'sorryAx' in rejected.stdout,
            'accepted_false_positive': False, 'closed_rejection_stdout': certified.stdout})
    from unit.test_semantic_signature_key_identity import two_signatures_fixture
    env, plan = two_signatures_fixture(shared=False)
    two_keys = export_source_atomic_instance(tmp_path / 'two-keys', env, plan, compile_semantic_action_plan(plan, env))
    compiled = observed(two_keys['lean_path'], 'two-keys')
    assert compiled.returncode == 0, compiled.stdout + compiled.stderr
    changed = deepcopy(two_keys['witness'])
    signing = [op for op in changed['programs'][0]['operations'] if op['kind'] == 'sign']
    assert signing[0]['key_ref'] != signing[1]['key_ref']
    signing[0]['key_ref'] = signing[1]['key_ref']
    path = tmp_path / 'same-owner-wrong-key.lean'
    path.write_text(render_source_atomic_instance(changed), encoding='utf-8', newline='\n')
    rejected = observed(path, 'same-owner-wrong-key')
    assert rejected.returncode == 1 and 'Tactic `decide` proved that the proposition' in rejected.stdout
    rejection_path = tmp_path / 'same-owner-rejection.lean'
    rejection_path.write_text(render_source_atomic_rejection(changed), encoding='utf-8', newline='\n')
    certified = observed(rejection_path, 'same-owner-rejection')
    assert certified.returncode == 0 and 'sorryAx' not in certified.stdout
    controls.append({'mutation': 'same_owner_wrong_key', 'stdout': rejected.stdout, 'stderr': rejected.stderr,
        'failed_diagnostic_recovery_sorryAx': 'sorryAx' in rejected.stdout,
        'accepted_false_positive': False, 'closed_rejection_stdout': certified.stdout})
    env, plan = two_signatures_fixture(shared=True)
    shared_key = export_source_atomic_instance(tmp_path / 'shared-key', env, plan, compile_semantic_action_plan(plan, env))
    compiled_shared = observed(shared_key['lean_path'], 'shared-key')
    assert compiled_shared.returncode == 0, compiled_shared.stdout + compiled_shared.stderr
    (tmp_path / 'source-atomic-execution.json').write_text(json.dumps({
        'positive': {'stdout': positive.stdout, 'stderr': positive.stderr}, 'negative': controls}, indent=2), encoding='utf-8')
