"""Native CLI selection must reach the E5 asset guard, never fall back to MiniLM."""
from pathlib import Path
import subprocess
import sys

import pytest

ROOT=Path(__file__).resolve().parents[2]
CATALOG=ROOT/'knowledge_base/rag_cards/development/candidate-56-event-message-source-conditions-v1-20261002.json'
LEDGER=ROOT/'knowledge_base/rag_sources/source_ledger_candidate-56-local-cases-20261001.json'

@pytest.mark.parametrize('script,extra',[
    ('build_reviewed_card_index.py',['--output-dir']),
    ('validate_reviewed_card_index.py',['--index-dir']),
    ('query_reviewed_card_index.py',['--index-dir','--query','public']),
])
def test_native_cli_e5_selection_rejects_unprepared_e5_model_without_output(tmp_path,script,extra):
    target=tmp_path/'missing-index'
    option=[extra[0],str(target),*extra[1:]]
    result=subprocess.run([sys.executable,str(ROOT/'tools/rag'/script),
        '--namespace','development','--catalog',str(CATALOG),'--source-ledger',str(LEDGER),
        '--model-cache',str(tmp_path/'unprepared-model'),'--encoder-profile','e5-small',*option],
        capture_output=True,text=True,encoding='utf-8')
    assert result.returncode==2
    assert 'E5' in result.stderr and 'missing' in result.stderr
    assert not target.exists()

def test_unknown_cli_encoder_profile_is_rejected_by_selection_before_source_io(tmp_path):
    result=subprocess.run([sys.executable,str(ROOT/'tools/rag/build_reviewed_card_index.py'),
        '--namespace','development','--output-dir',str(tmp_path/'index'),
        '--encoder-profile','unknown'],capture_output=True,text=True,encoding='utf-8')
    assert result.returncode==2 and 'invalid choice' in result.stderr
    assert not (tmp_path/'index').exists()


def test_native_evaluation_e5_selection_rejects_unprepared_model_without_spec(tmp_path):
    result=subprocess.run([sys.executable,str(ROOT/'tools/rag/evaluate_development_cards.py'),
        'create-spec','--catalog',str(CATALOG),'--source-ledger',str(LEDGER),
        '--queries',str(tmp_path/'queries.json'),'--index-dir',str(tmp_path/'index'),
        '--model-cache',str(tmp_path/'unprepared-model'),'--encoder-profile','e5-small',
        '--spec',str(tmp_path/'spec.json')],capture_output=True,text=True,encoding='utf-8')
    assert result.returncode==2
    assert 'E5' in result.stderr and 'missing' in result.stderr
    assert not (tmp_path/'spec.json').exists()
