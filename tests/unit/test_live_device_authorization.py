from sylph_tr.generation.semantic_action_plan import validate_requirement_environment


def test_public_device_task_freezes_authorization_goal_without_supplying_a_plan():
    from tools.evaluation.run_live_device_authorization import public_task
    source, raw = public_task()
    env = validate_requirement_environment(raw)
    assert env.protocol_id == 'DeviceUploadAuthorization'
    assert env.security_goals[0]['kind'] == 'injective_agreement'
    assert env.states['PendingUpload']['persistent'] is False
    assert env.states['PendingUpload']['owner'] == 'Gateway'
    assert env.semantic_relations['transcripts']['authorization'] == ['device_id', 'gateway_id', 'resource', 'operation', 'challenge']
    assert 'steps' not in raw and 'semantic_action_plan' not in raw
    assert 'telemetry' in source and 'uncompromised' in source
