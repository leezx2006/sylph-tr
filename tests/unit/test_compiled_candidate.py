from copy import deepcopy
import json
from types import SimpleNamespace
import pytest

from unit.test_v7_release import public_request
from sylph_tr.generation.planning.compiled_candidate import CompiledCandidate
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.generation.search import certificate_search


def materialized():
    request = public_request()
    env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=request['source_text'])['requirement_environment']
    plan = request['semantic_action_plan']
    return {'augmented_requirement_environment': env, 'semantic_action_plan': plan}, compile_semantic_action_plan(plan, env)


def checker():
    # A search-control port, no stable pruning or kernel authority.
    return certificate_search.CanonicalCertificateSearch(
        SimpleNamespace(check_candidate_states=lambda *args, **kwargs:
                        {'disposition': 'continue', 'branch_prunable': False, 'proof_authority': 'none'}),
        'a' * 64, 'fixture')


def test_actual_proposal_avoids_second_compile_but_retains_independent_lowering():
    values, projection = materialized()
    candidate = CompiledCandidate(values, projection)
    result = checker()(candidate, 'actual')
    assert result['disposition'] == 'continue', result
    assert result['independent_lowerings'] == 1 and result['compiler_proposal_reused']
    assert result['compiler_proposer_invocations'] == 0
    assert not result['cached_proof_reused'] and not result['branch_prunable']
    # No private projection/cached authority leaks into the candidate artifact.
    assert json.loads(json.dumps(candidate)) == values


def test_explicit_host_compiler_override_still_executes(monkeypatch):
    values, projection = materialized()
    calls = []
    def host_compiler(*args):
        calls.append(args)
        return deepcopy(projection)
    monkeypatch.setattr(certificate_search, 'compile_semantic_action_plan', host_compiler)
    report = checker()(CompiledCandidate(values, projection), 'actual')
    assert len(calls) == report['compiler_proposer_invocations'] == 1
    assert not report['compiler_proposal_reused']


@pytest.mark.parametrize('mutation', ['environment', 'plan', 'target'])
def test_stale_inputs_or_wrong_actual_model_still_stop(mutation):
    values, projection = materialized()
    if mutation == 'target':
        projection['compiled_protocol']['model_spthy'] = 'theory Wrong\nbegin\nend\n'
    candidate = CompiledCandidate(values, projection)
    if mutation == 'environment': candidate['augmented_requirement_environment']['protocol_id'] = 'Foreign'
    if mutation == 'plan': candidate['semantic_action_plan']['protocol_id'] = 'Foreign'
    result = checker()(candidate, 'actual')
    assert result['disposition'] == 'stop' and not result['branch_prunable'], result


def test_copy_on_read_prevents_mutating_a_later_proposal():
    values, projection = materialized()
    candidate = CompiledCandidate(values, projection)
    read = candidate.actual_compiler_proposal()
    read['compiled_protocol']['model_spthy'] = 'tampered'
    assert candidate.actual_compiler_proposal() == projection
