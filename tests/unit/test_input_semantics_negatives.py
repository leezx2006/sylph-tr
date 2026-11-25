"""Actual public input and export negatives; no model or protocol prover calls.

These finite checks identify mismatches and stale evidence. They do not claim
official trace semantics, an attack, or an accepted protocol proof.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.verification.source_proof_bundle import NAMES, check_bundle, reconstruct_bundle
from sylph_tr.verification.source_stateful_v6 import export


def public_input(*, http_text=False):
    request = json.loads((Path(__file__).resolve().parents[2] /
        'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    source = request['source_text'].strip() if http_text else request['source_text']
    environment = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
        source_text=source)['requirement_environment']
    return source, environment, request['semantic_action_plan']


TARGET_MUTATIONS = ('remove_challenge_producer', 'remove_response', 'extra_rule',
    'unreachable_restriction', 'remove_equality', 'weaken_authentication', 'weaken_executability')


def mutated_projection(environment, plan, mutation):
    """Change actual bytes AND cached units, bypassing a trivial cache mismatch.

    The source, frozen goal and property AST stay exactly the same. This models
    a faulty compiler or attacker-controlled target, never a protocol redesign.
    """
    assert mutation in TARGET_MUTATIONS
    projection = compile_semantic_action_plan(plan, environment)
    compiled = projection['compiled_protocol']
    units = compiled['codegen_units']
    remove = {'remove_challenge_producer': 'Step_BobChallenge',
              'remove_response': 'Step_AliceResponse', 'remove_equality': 'Equality'}
    if mutation in remove:
        unit = next(u for u in units if u['name'] == remove[mutation])
        old = render_tamarin_unit(unit)
        assert compiled['model_spthy'].count(old) == 1
        compiled['model_spthy'] = compiled['model_spthy'].replace(old + '\n\n', '', 1)
        units.remove(unit)
    elif mutation in {'extra_rule', 'unreachable_restriction'}:
        unit = (dict(kind='rule', name='UnrequestedPublicOutput', let_bindings=[],
            premises=[], actions=[], conclusions=[dict(name='Out', arguments=["'extra'"], persistent=False)])
            if mutation == 'extra_rule' else
            dict(kind='restriction', name='NoExecution', formula=dict(kind='boolean', value=False)))
        # A false restriction is deliberately unreachable, and must not be
        # mistaken for a security success. No Tamarin result is simulated.
        assert compiled['model_spthy'].rstrip().endswith('end')
        compiled['model_spthy'] = compiled['model_spthy'].rstrip()[:-3] + render_tamarin_unit(unit) + '\n\nend\n'
        units.append(unit)
    else:
        name = 'InjectiveAgreement' if mutation == 'weaken_authentication' else 'HostDerivedExecutability'
        unit = next(u for u in units if u['name'] == name)
        old = render_tamarin_unit(unit)
        unit['formula'] = dict(kind='boolean', value=True)
        compiled['model_spthy'] = compiled['model_spthy'].replace(old, render_tamarin_unit(unit), 1)
    compiled['model_sha256'] = text_sha256(compiled['model_spthy'])
    return projection


@pytest.fixture
def actual_bundle(tmp_path):
    _, environment, plan = public_input()
    projection = compile_semantic_action_plan(plan, environment)
    directory = tmp_path / 'public-bundle'
    export(directory, environment, plan, projection)
    return directory, environment, plan, projection


def test_public_bundle_reconstructs_without_stored_authority(actual_bundle):
    directory, environment, plan, projection = actual_bundle
    result = reconstruct_bundle(directory, environment, plan, projection)
    assert result['binding']['model_sha256'] == projection['compiled_protocol']['model_sha256']
    assert result['witness']['proof_authority'] == 'none'
    assert result['witness']['discharged_blockers'] == []
    assert result['witness']['source_contract_v7']['complete'] is True
    assert result['witness']['surface_contract']['official_parser_equivalence_proved'] is False


@pytest.mark.parametrize('mutation', ['wrong_input', 'old_checker', 'rehashed_operation', 'unknown_input'])
def test_actual_input_and_old_evidence_rejected_before_lean(actual_bundle, tmp_path, monkeypatch, mutation):
    directory, environment, plan, projection = actual_bundle
    path = directory / NAMES[1]
    request = json.loads(path.read_text(encoding='utf-8'))
    if mutation == 'wrong_input':
        plan = deepcopy(plan)
        plan['steps'][0]['role'] = 'Alice'
    elif mutation == 'unknown_input':
        inputs = json.loads((directory/NAMES[0]).read_text(encoding='utf-8'))
        inputs['environment']['unrepresented_semantics'] = 'ignore validation'
        (directory/NAMES[0]).write_text(json.dumps(inputs), encoding='utf-8')
    elif mutation == 'old_checker':
        files = request['witness']['binding']['checker_files']
        files[next(iter(files))] = '0' * 64
    else:
        request['witness']['programs'][0]['operations'] = []
    request['witness_sha256'] = canonical_sha256(request['witness'])
    path.write_text(json.dumps(request), encoding='utf-8')

    def forbidden(*args, **kwargs):
        pytest.fail('invalid public bundle reached Lean discovery')
    monkeypatch.setattr('sylph_tr.verification.lean_development.LeanDevelopmentTool', forbidden)
    result = check_bundle(directory, environment, plan, projection, output=tmp_path/'checked',
        require_authentication=True, require_input_contract=True)
    assert result['status'] == 'invalid_or_stale_bundle', result
    expected = 'v6.bundle_inputs' if mutation in {'wrong_input', 'unknown_input'} else 'v6.bundle_request'
    assert result['code'] == expected
    assert result['kernel_checked'] is result['accepted'] is False
    assert result['proof_authority'] == 'none' and result['discharged_blockers'] == []
    assert result['model_calls'] == result['tamarin_calls'] == 0


@pytest.mark.real_lean
def test_real_whole_operation_contract_rejects_semantic_mutations(tmp_path):
    """False executable-operation premises fail the real kernel, not a mock.

    The proposed named operations are independently extracted from the original
    public JSON. Numeric programs are the actual export from compiler/lowering.
    Python parsing/extraction/rendering remain TCB; this is not a JSON theorem.
    """
    from sylph_tr.verification.source_contract_v7 import prepare_source_contract, lean_contract_declarations
    from sylph_tr.verification.source_stateful_v6 import prepare, _transaction
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    _, environment, plan = public_input()
    projection = compile_semantic_action_plan(plan, environment)
    witness = prepare(environment, plan, projection)
    contract = prepare_source_contract(environment, plan, witness)
    assert contract['complete'] and contract['status'] == 'closed_check_required'
    assert contract['proof_authority'] == 'none' and not contract['raw_json_soundness_proved']
    prefix = 'import SylphTRFormal.SourceContractV7\nopen SylphTRFormal\n'
    prefix += '\n'.join('def sourceTransaction'+str(i)+' : SourceStatefulV6.Program := '+_transaction(p)
        for i, p in enumerate(witness['programs'])) + '\n'
    prefix += 'def sourceTransactions : List SourceStatefulV6.Program := [' + ', '.join(
        'sourceTransaction'+str(i) for i in range(len(witness['programs']))) + ']\n'
    tool = LeanDevelopmentTool()
    for mutation in ('unchanged', 'send_field_order', 'persistent_read', 'verification_message'):
        candidate = deepcopy(contract)
        by_id = {p['source_id']: p['named'] for p in candidate['programs']}
        if mutation == 'send_field_order':
            op = next(o for o in by_id['AliceResponse']['operations'] if o['kind'] == 'send')
            op['fields'].reverse()
        elif mutation == 'persistent_read':
            op = next(o for o in by_id['BobAccept']['operations'] if o['kind'] == 'read')
            assert op['consume'] is True
            op['consume'] = False
        elif mutation == 'verification_message':
            op = next(o for o in by_id['BobAccept']['operations'] if o['kind'] == 'verify')
            op['message'] = 'challenge'
        source = prefix + lean_contract_declarations(candidate)
        path = tmp_path / (mutation + '.lean')
        path.write_text(source, encoding='utf-8', newline='\n')
        result = tool.run([str(path)], timeout=120)
        log = result.stdout + result.stderr
        (tmp_path / (mutation + '.log')).write_text(log, encoding='utf-8')
        print('WHOLE_OPERATION_KERNEL', mutation, 'returncode', result.returncode, log, sep='\n')
        if mutation == 'unchanged':
            assert result.returncode == 0, log
            assert all('actualNamedContractCheck'+str(i) in result.stdout for i in range(len(witness['programs'])))
            assert 'sorryAx' not in log
        else:
            assert result.returncode != 0, mutation
            assert 'Tactic `decide` proved that the proposition' in log
            assert 'unknown module' not in log and 'unknown identifier' not in log
