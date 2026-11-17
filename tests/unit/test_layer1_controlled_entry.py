"""Execution entry must stop before transport when controls/approval are missing."""
import importlib
from pathlib import Path
import sys
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools/evaluation'))
from test_layer1_controlled_evaluation import case
from layer1_controlled_evaluation import freeze_plan


def controlled_plan(root):
    import hashlib
    path=root/'control.py';path.write_text('frozen control\n',encoding='utf-8')
    return freeze_plan([case()],code_versions={'control.py':hashlib.sha256(path.read_bytes()).hexdigest()})


def test_preparation_preserves_two_unexecuted_trials_without_credentials(tmp_path):
    api=importlib.import_module('run_layer1_controlled_comparison');p=controlled_plan(tmp_path)
    summary=api.run_phase(p,'prepare',tmp_path/'export',repository_root=tmp_path)
    assert summary['planned_first_outputs']==2 and summary['executed_first_outputs']==0
    assert summary['generation_gain'] is None
    assert (tmp_path/'export'/'review.html').exists()


def test_missing_approval_rejects_execution_before_runtime_or_provider(tmp_path):
    api=importlib.import_module('run_layer1_controlled_comparison');p=controlled_plan(tmp_path)
    with pytest.raises(ValueError,match='authorization'):
        api.run_phase(p,'first',tmp_path/'export',repository_root=tmp_path)
    assert not list(tmp_path.rglob('attempt-*.reserve.json'))


def test_changed_code_refuses_stale_plan_before_any_execution(tmp_path):
    api=importlib.import_module('run_layer1_controlled_comparison');p=controlled_plan(tmp_path)
    (tmp_path/'control.py').write_text('changed\n',encoding='utf-8')
    with pytest.raises(ValueError,match='version'):
        api.run_phase(p,'prepare',tmp_path/'export',repository_root=tmp_path)


def test_export_directory_cannot_change_root_budget_or_host_identity(tmp_path):
    api=importlib.import_module('run_layer1_controlled_comparison');p=controlled_plan(tmp_path)
    api.run_phase(p,'prepare',tmp_path/'export-a',repository_root=tmp_path)
    api.run_phase(p,'prepare',tmp_path/'export-b',repository_root=tmp_path)
    workspaces=list((tmp_path/'artifacts/l1c').iterdir())
    assert len(workspaces)==1
    import json
    assert json.loads((workspaces[0]/'plan.json').read_text(encoding='utf-8'))['plan_sha256']==p['plan_sha256']


def test_invalid_first_assessment_is_not_sealed_as_an_immutable_authorization(tmp_path):
    api=importlib.import_module('run_layer1_controlled_comparison');p=controlled_plan(tmp_path)
    from layer1_controlled_evaluation import blank_runs
    run=blank_runs(p)[0];run.update(status='executed_no_candidate',candidate_sha256=__import__('sylph_tr.hashing',fromlist=['canonical_sha256']).canonical_sha256(None))
    destination=tmp_path/'first-assessment.json'
    with pytest.raises(ValueError,match='coverage'):
        api.persist_first_assessment(p,run,{'sample_id':run['sample_id'],'rows':[]},destination)
    assert not destination.exists()
