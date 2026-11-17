"""Exercise the delivered CLI, including refusal to overwrite audit evidence."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

from unit.test_layer1_audit_repair import case, SOURCE

ROOT = Path(__file__).parents[2]
CLI = ROOT/'tools/evaluation/verify_layer1_semantics.py'


def invoke(tmp_path, *extra):
    return subprocess.run([sys.executable,'-X','utf8',str(CLI),*map(str,extra)],cwd=ROOT,
                          text=True,encoding='utf8',capture_output=True,timeout=30)


def test_cli_reports_real_source_suspicion_and_never_overwrites_output(tmp_path):
    source = ROOT/'artifacts/layer1-correctness-20260930/recharged-sigfox-source-candidate.json'
    output = tmp_path/'report.json'
    first = invoke(tmp_path,'--case-file',source,'--output',output)
    assert first.returncode==1, first.stderr
    before = output.read_bytes()
    report=json.loads(before)
    assert 'semantic.check_target_suspect' in {r['code'] for r in report['diagnostics']}
    second=invoke(tmp_path,'--case-file',source,'--output',output)
    assert second.returncode==2
    assert output.read_bytes()==before


def test_cli_saves_null_candidate_diagnostics_and_returns_input_error(tmp_path):
    source = tmp_path/'source.txt'; source.write_text(SOURCE,encoding='utf8')
    candidate=tmp_path/'candidate.json'; candidate.write_text('null',encoding='utf8')
    output=tmp_path/'report.json'
    result=invoke(tmp_path,'--source',source,'--candidate',candidate,'--output',output)
    assert result.returncode==2
    assert output.exists(), 'invalid JSON shapes must still produce a diagnostic report'
    report=json.loads(output.read_text(encoding='utf8'))
    assert report['status']=='invalid_input' and not report['semantic_fidelity_passed']
