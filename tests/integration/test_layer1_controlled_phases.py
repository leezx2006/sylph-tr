"""Actual phased entry and provider adapter; only HTTPS transport is a fixture."""
import hashlib
import io
import json
from pathlib import Path
from integration.test_layer1_controlled_execution import setup_plan, assessment, selected_patch, _completion


def test_saved_first_assessment_then_bounded_repair_survives_phase_restart(tmp_path,monkeypatch):
    import run_layer1_controlled_comparison as entry
    from layer1_controlled_execution import read
    from layer1_controlled_evaluation import freeze_plan
    from sylph_tr.benchmark import server
    plan,candidate=setup_plan();control=tmp_path/'control.py';control.write_text('fixture\n')
    plan=freeze_plan(plan['cases'],code_versions={'control.py':hashlib.sha256(control.read_bytes()).hexdigest()})
    actual=server.BenchmarkApiRuntime;root=Path(__file__).resolve().parents[2]
    def runtime(**kwargs):
        kwargs.update(repository_root=root,cases_path=root/'benchmarks/sylph_tr_legacy/cases/smoke_executable')
        return actual(**kwargs)
    monkeypatch.setattr(server,'BenchmarkApiRuntime',runtime)
    monkeypatch.setenv('DEEPSEEK_API_KEY','offline-transport-fixture')
    wire=[]
    def transport(request,*,timeout):
        body=json.loads(request.data);wire.append(body)
        if len(wire)<=2:response=_completion(candidate)
        else:
            query=json.loads(body['messages'][-1]['content'])
            ctx=query['repair_context']
            response=_completion(selected_patch(plan['cases'][0]['request']['natural_language'],ctx))
        return io.BytesIO(json.dumps(response).encode('utf-8'))
    monkeypatch.setattr(entry,'urlopen',transport)
    auth={'authorization':'operator_asserts_user_approval','approval_reference':'TEST FIXTURE ONLY',
        'plan_sha256':plan['plan_sha256'],'max_attempts':6,'max_fee_cny':'3.00',
        'reserved_fee_per_attempt_cny':'0.50','endpoint':'https://provider.example.test/chat/completions'}
    first_summary=entry.run_phase(plan,'first',tmp_path/'first-export',repository_root=tmp_path,authorization=auth)
    assert first_summary['executed_first_outputs']==2
    assert len(wire)==2 and all(b['response_format']['type']=='json_object' for b in wire)
    runs=read(tmp_path/'first-export/runs.json')
    audits=[{'sample_id':r['sample_id'],'stage_id':'extraction-0','rows':assessment(plan,r)} for r in runs]
    entry.run_phase(plan,'repair',tmp_path/'repair-export',repository_root=tmp_path,authorization=auth,assessments=audits)
    repaired=read(tmp_path/'repair-export/runs.json')
    assert any(r['repairs'][0]['status']=='applied_isolated' for r in repaired)
    assert all(r['automatic_reservations_used']<=2 for r in repaired)
    assert repaired[0]['first_record']==runs[0]['first_record']
    called=len(wire)
    entry.run_phase(plan,'repair',tmp_path/'resume-export',repository_root=tmp_path,authorization=auth,assessments=audits)
    assert len(wire)==called  # Saved phases never launch duplicate HTTPS attempts.
    budget=tmp_path/'artifacts/l1c'/plan['plan_sha256'][:16]/'provider-budget'
    assert len(list(budget.glob('attempt-*.reserve.json')))<=6
