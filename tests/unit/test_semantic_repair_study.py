from pathlib import Path
import json
import pytest

from sylph_tr.evaluation.semantic_repair_study import prepare, run_offline, ARMS, VARIANTS

ROOT = Path(__file__).resolve().parents[2]


def test_preparation_and_offline_observation_never_dispatch_models_or_provers(tmp_path, monkeypatch):
    from sylph_tr.runtime.providers.codex_cli_provider import CodexCliProvider
    from sylph_tr.verification import canonical_kernel_bridge, comparison_repair_proof
    import subprocess
    def forbidden(*args, **kwargs):
        pytest.fail('zero-call preparation/offline branch dispatched an external tool')
    monkeypatch.setattr(subprocess,'Popen',forbidden)
    monkeypatch.setattr(canonical_kernel_bridge,'discover_canonical_kernel',forbidden)
    monkeypatch.setattr(comparison_repair_proof,'check_comparison_footprint',forbidden)
    registered=prepare(ROOT,tmp_path/'prepared')
    result=run_offline(ROOT,tmp_path/'prepared',tmp_path/'observed')
    assert len(result['study_B'])==len(ARMS)*len(VARIANTS)
    assert registered['authorization'] is None
    assert all(row['status']=='not_executed' for row in result['study_A'])
    assert result['real_model_calls']==result['real_tamarin_calls']==0 and not result['accepted']
    semantic=next(row for row in result['counts'] if row['arm']=='independent_source')
    assert semantic['false_allow']==semantic['false_reject']==0
    assert semantic['valid_retained']==semantic['valid_controls']==4
    assert semantic['unsupported']==1
    assert semantic['semantic_rejections']==6 and semantic['parse_rejections']==0
    parser=next(row for row in result['counts'] if row['arm']=='finite_surface_parser')
    assert parser['rejected']==parser['parse_rejections']==1 and parser['semantic_rejections']==0
    structure=next(row for row in result['counts'] if row['arm']=='metadata_structure')
    assert structure['rejected']==structure['structural_rejections']==1 and structure['semantic_rejections']==0
    prompts=json.loads((tmp_path/'prepared/prompts.json').read_text(encoding='utf-8'))
    assert prompts['direct_spthy']['user']==prompts['action_plan']['user']
    assert 'model_spthy' not in prompts['direct_spthy']['user']
    repair_prompts=json.loads((tmp_path/'prepared/generic-repair-prompts.json').read_text(encoding='utf-8'))
    assert len(repair_prompts)==5
    assert repair_prompts[2]['user']['first_diagnostic']['code']=='requirement_plan.comparison_not_on_acceptance_path'
    assert not any(o['kind']=='compare_bound_field' for s in repair_prompts[2]['user']['parent_plan']['steps'] for o in s['operations'])
    assert not any(row['status']=='passed' for row in result['study_B'] if row['arm']=='canonical_kernel')
    combined=next(r for r in result['study_C'] if r['variant']=='missing_transcript_and_comparison' and r['arm']=='contract_repair')
    assert combined['status']=='partially_corrected_requires_lean' and combined['would_allow'] is None
    assert combined['remaining_diagnostic']['code']=='requirement_plan.comparison_not_on_acceptance_path'
    unsafe=json.loads((tmp_path/'observed/source-unsafe-control.json').read_text(encoding='utf-8'))
    assert not unsafe['original_english_applicable'] and not unsafe['accepted']
    assert unsafe['contract_repair']=='refused_well_formed_source'


def test_prepared_manifest_and_source_drift_fail_before_dispatch(tmp_path):
    prepare(ROOT,tmp_path/'prepared')
    p=tmp_path/'prepared/manifest.json'
    data=json.loads(p.read_text());data['resources']['max_model_calls']=999
    p.write_text(json.dumps(data),encoding='utf-8')
    with pytest.raises(ValueError,match='manifest_identity'):
        run_offline(ROOT,tmp_path/'prepared',tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()


@pytest.mark.parametrize('name',['input.json','prompts.json','generic-repair-prompt-template.json'])
def test_recomputed_input_fields_cannot_rebind_prepared_files(tmp_path,name):
    prepare(ROOT,tmp_path/'prepared')
    path=tmp_path/'prepared'/name
    path.write_text(path.read_text(encoding='utf-8')+' ',encoding='utf-8')
    with pytest.raises(ValueError,match='prepared_file_changed'):
        run_offline(ROOT,tmp_path/'prepared',tmp_path/'not-created')
    assert not (tmp_path/'not-created').exists()


def test_cli_rejects_existing_output_without_adding_failure_record(tmp_path):
    import subprocess,sys
    prepare(ROOT,tmp_path/'prepared')
    output=tmp_path/'old-run'; output.mkdir()
    (output/'sentinel.txt').write_bytes(b'prior evidence')
    result=subprocess.run([sys.executable,str(ROOT/'tools/evaluation/run_semantic_repair_study.py'),
        'offline','--prepared',str(tmp_path/'prepared'),'--output',str(output)],
        cwd=ROOT,capture_output=True,text=True,timeout=20)
    assert result.returncode!=0
    assert 'FileExistsError' in result.stderr
    assert list(output.iterdir())==[output/'sentinel.txt']
    assert (output/'sentinel.txt').read_bytes()==b'prior evidence'
