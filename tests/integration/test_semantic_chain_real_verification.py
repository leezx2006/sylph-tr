"""Public test inputs for the opt-in, isolated real-verifier evidence runner."""
from pathlib import Path
import importlib.util
import sys

ROOT = Path(__file__).resolve().parents[2]


def runner():
    path = ROOT / 'tools/evaluation/verify_semantic_chain.py'
    assert path.is_file(), 'independent semantic-chain verifier runner is missing'
    spec = importlib.util.spec_from_file_location('semantic_chain_verifier_test', path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_public_safe_and_leak_fixtures_compile_to_distinct_bound_models():
    from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
    module = runner()
    safe, safe_plan, safe_source = module.public_fixture(False)
    leak, leak_plan, leak_source = module.public_fixture(True)
    safe_projection = compile_semantic_action_plan(safe_plan, safe)
    leak_projection = compile_semantic_action_plan(leak_plan, leak)
    assert safe_projection['compiled_protocol']['model_sha256'] != leak_projection['compiled_protocol']['model_sha256']
    assert safe['security_goals'] == leak['security_goals']
    assert safe_plan != leak_plan or safe != leak
    assert safe_source != leak_source
    assert 'private_secret' in leak['messages'][1]['fields']
    assert 'private_secret' not in safe['messages'][1]['fields']


def test_local_model_correction_is_checked_under_unchanged_source_contract():
    module = runner()
    fixture = module.authorized_repair_fixture()
    assert fixture['diagnostic']['code'] == 'event.commit_before_verification'
    assert fixture['authority']['repair_allowed'] is True
    assert fixture['validation']['structural_authority_checked'] is True
    assert fixture['validation']['requires_complete_reverification'] is True
    assert fixture['validation']['semantic_preservation_proved'] is False
    assert fixture['corrected_plan'] != fixture['parent_plan']
    assert fixture['authority']['binding']['task_mode'] == 'model_existing'


def test_source_snapshot_binds_bytes_and_reports_later_drift(tmp_path):
    import hashlib
    module = runner()
    source = tmp_path / 'fixture.py'
    source.write_text('value = 1\n', encoding='utf-8', newline='\n')
    snapshot = getattr(module, 'snapshot_sources', None)
    assert callable(snapshot), 'verification runner must capture a source snapshot before proving'
    rows = snapshot([source], tmp_path / 'evidence')
    assert rows[0]['sha256'] == hashlib.sha256(b'value = 1\n').hexdigest()
    assert Path(rows[0]['snapshot_path']).read_bytes() == b'value = 1\n'
    assert module.source_drift(rows) == []
    source.write_text('value = 2\n', encoding='utf-8', newline='\n')
    assert module.source_drift(rows) == [str(source.resolve())]
