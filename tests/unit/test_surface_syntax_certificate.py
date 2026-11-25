"""Raw text proofs are scoped evidence, never whole-protocol qualification."""
from copy import deepcopy
import json
import pytest

from unit.test_actual_authentication import current
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.actual_surface_contract import prepare_surface
from sylph_tr.verification.surface_syntax_certificate import (
    Reader, SyntaxScopeError, prepare_syntax, required_syntax_declarations)
from sylph_tr.verification.source_stateful_v6 import prepare, export, render
from sylph_tr.verification.source_proof_bundle import check_bundle, reconstruct_bundle


def test_actual_raw_rules_terms_and_required_statements():
    env, plan, projection = current()
    value = prepare(env, plan, projection)
    proposal = value['surface_syntax']
    assert proposal['complete_rule_subset'] and len(proposal['rules']) == 4
    assert sum(len(r['terms']) for r in proposal['rules']) > 40
    for rule in proposal['rules']:
        assert proposal['model'][rule['start']:rule['end']] == rule['raw']
        assert ''.join(p['whitespace'] + p['token'] for p in rule['pieces']) + rule['tail'] == rule['raw']
        for term in rule['terms']:
            assert rule['raw'][term['start']:term['end']] == term['raw']
    source = render(value)
    for name in required_syntax_declarations(proposal):
        assert 'theorem ' + name in source and '#print axioms ' + name in source
    assert not proposal['full_theory_proved'] and not proposal['official_parser_equivalence_proved']
    assert proposal['proof_authority'] == 'none' and not proposal['discharged_blockers']


@pytest.mark.parametrize('text', [
    'ruleR: [] --[]-> []', 'rule R: letx = x in [] --[]-> []',
    'rule R: [] -- [] -> []', 'rule R [no_derivcheck]: [] --[]-> []',
    'rule R: [] --[]-> [] rule S: [] --[]-> []', 'rule R: [] --[]-> [] #include "x"',
    'rule R: [In(x y)] --[]-> []', 'rule R: [In(verify(x,y))] --[]-> []',
    'rule R: [In(<a,b,c,d>)] --[]-> []', 'rule R: [In(\'a\\\'b\')] --[]-> []',
    'rule R: [In(x/* erased */)] --[]-> []', 'rule R: [In(x)] --[]-> [] // tail',
    'rule R: let x=x x=y in [] --[]-> []', 'rule R: let in [] --[]-> []',
    'rule R: [In(x),] --[]-> []', 'rule R: [In(x)] --[Eq(x,x),]-> []',
])
def test_scope_rejects_unconsumed_or_ambiguous_syntax(text):
    with pytest.raises(SyntaxScopeError):
        Reader(text).rule()


def test_syntax_preserves_order_multiplicity_and_persistence():
    original = Reader('rule R: [State(x), State(x)] --[Event(<x,y>)]-> [!Keep(x)]').rule()
    assert len(original['premises']) == 2
    assert original['conclusions'][0]['persistent'] is True
    swapped = Reader('rule R: [State(x), State(x)] --[Event(<y,x>)]-> [!Keep(x)]').rule()
    assert swapped != original


def test_second_reader_detects_corrupted_first_reader(monkeypatch):
    import sylph_tr.verification.surface_syntax_certificate as module
    _, _, projection = current()
    model = projection['compiled_protocol']['model_spthy']
    consumption = prepare_surface(model)
    actual = module.parse_tamarin_surface(model)
    actual['rules'][0]['conclusions'][0]['persistent'] = False
    monkeypatch.setattr(module, 'parse_tamarin_surface', lambda _text: actual)
    proposal = prepare_syntax(model, consumption)
    assert not proposal['complete_rule_subset']
    assert proposal['unsupported'][0]['reason'] == 'independent raw reader disagrees with finite parser'
    assert required_syntax_declarations(proposal) == []


@pytest.mark.parametrize('change', ['rehashed_tree', 'missing_theorem', 'changed_model'])
def test_actual_bundle_cannot_rehash_or_omit_syntax(tmp_path, change):
    env, plan, projection = current()
    bundle = tmp_path / 'bundle'
    export(bundle, env, plan, projection)
    if change == 'rehashed_tree':
        path = bundle / 'source-stateful-v6-request.json'
        value = json.loads(path.read_text(encoding='utf-8'))
        value['witness']['surface_syntax']['rules'][0]['tree']['conclusions'][0]['persistent'] = False
        value['witness_sha256'] = canonical_sha256(value['witness'])
        path.write_text(json.dumps(value), encoding='utf-8')
    elif change == 'missing_theorem':
        path = bundle / 'ActualSourceStatefulV6.lean'
        text = path.read_text(encoding='utf-8').replace('#print axioms actualSurfaceSyntax0', '')
        path.write_text(text, encoding='utf-8')
    else:
        path = bundle / 'actual-model.spthy'
        path.write_bytes(path.read_bytes() + b'\nrule Evil: [] --[]-> []')
    with pytest.raises(ValueError) as failure:
        reconstruct_bundle(bundle, env, plan, projection)
    assert failure.value.code == {'rehashed_tree': 'v6.bundle_request', 'missing_theorem': 'v6.bundle_source', 'changed_model': 'v6.bundle_model'}[change]


@pytest.mark.real_lean
def test_actual_raw_rule_proofs_compile_without_acquiring_full_refinement(tmp_path):
    env, plan, projection = current()
    bundle = tmp_path / 'bundle'
    export(bundle, env, plan, projection)
    result = check_bundle(bundle, env, plan, projection, output=tmp_path/'check',
        require_authentication=True, require_input_contract=True, require_surface_syntax=True)
    assert result['kernel_checked'], result
    assert result['restricted_rule_syntax_proved']
    assert result['named_contract_executability_proved'] and result['custom_core_authentication_proved']
    assert not result['accepted'] and not result['raw_json_correctness_proved']
    assert not result['official_tamarin_refinement_proved'] and not result['discharged_blockers']


def test_required_surface_flag_is_strict_boolean(tmp_path):
    with pytest.raises(ValueError, match='require_surface_syntax must be Boolean'):
        check_bundle(tmp_path, {}, {}, {}, output=tmp_path/'out', require_surface_syntax='true')


@pytest.mark.real_lean
def test_kernel_rejects_wrong_persistence_even_if_proposer_is_faulty(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    env, plan, projection = current()
    value = prepare(env, plan, projection)
    forged = deepcopy(value)
    # Actual raw text still says !Ltk(...). Corrupt only the proposed tree.
    forged['surface_syntax']['rules'][0]['tree']['conclusions'][0]['persistent'] = False
    source = tmp_path / 'FaultySyntaxProposal.lean'
    source.write_text(render(forged), encoding='utf-8')
    result = LeanDevelopmentTool().run([str(source)], timeout=60)
    assert result.returncode == 1
    # The unchanged ruleCertificateB is now proved via its explicit character,
    # lexical and token obligations. Require failure of the token obligation,
    # not merely another later compiler error or a transport failure.
    assert 'error:' in result.stdout and 'SurfaceSyntaxV8.ruleTokens actualSurfaceTree0' in result.stdout, result.stdout
    assert 'Tactic `decide` proved that the proposition' in result.stdout and 'is false' in result.stdout
    assert 'actualSurfaceCheck0' in result.stdout, result.stdout
    if result.execution.get('process_lifetime_guard', '').startswith('wsl_'):
        assert result.execution['supervisor_receipt']['reason'] == 'exited'
        assert result.execution['supervisor_receipt']['cleanup']['live_members_after'] == 0
