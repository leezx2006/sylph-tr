from copy import deepcopy
from pathlib import Path
import pytest
from unit.test_v7_release import public_request
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_trace_instance import (
    construct_execution, export_trace_instance, render_trace_instance, TraceInstanceRejected,
)


def actual():
    request = public_request()
    env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=request['source_text'])['requirement_environment']
    projection = compile_semantic_action_plan(request['semantic_action_plan'], env)
    return lower_candidate(env, request['semantic_action_plan'], projection=projection)['witness']


def test_actual_authentication_observations_bind_both_ordered_event_occurrences(tmp_path):
    witness = actual()
    result = export_trace_instance(tmp_path, witness)
    names = [row['event_name'] for row in result['event_observations']]
    assert names == ['Event_InjectiveAgreementRunning', 'Event_InjectiveAgreementCommit']
    assert result['event_observations'][0]['batch'] < result['event_observations'][1]['batch']
    source = Path(result['lean_path']).read_text(encoding='utf-8')
    assert source.count('theorem actualTargetObservation') == 2
    assert source.count('eventAt_corresponds actualTrace') == 2
    assert not result['protocol_security_proved'] and result['discharged_blockers'] == []
    assert result['proof_status'] == 'not_compiled'


@pytest.mark.parametrize('mutation', ['order', 'role', 'delete'])
def test_replay_rejects_changed_observation_before_export(mutation):
    witness = actual()
    execution = construct_execution(witness)
    commit = next(row for row in execution['steps'][-1]['events'] if row['signature']['name'].endswith('Commit'))
    if mutation == 'order': commit['arguments'][0], commit['arguments'][1] = commit['arguments'][1], commit['arguments'][0]
    elif mutation == 'role': commit['arguments'][0] = {'kind': 'atom', 'slot': 999}
    else: execution['steps'][-1]['events'].remove(commit)
    with pytest.raises(TraceInstanceRejected, match='execution record changed'):
        render_trace_instance(witness, execution)
