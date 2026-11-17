"""Run the actual migration command over fixed source data, without a model."""
import json
import os
from pathlib import Path
import subprocess
import sys

from sylph_tr.hashing import canonical_sha256
from unit.test_rag_development_premise_migration import inputs,ROOT,OUT,LEDGER

CLI=ROOT/'tools/rag/migrate_development_card_premises.py'


def invoke(args):
    return subprocess.run([sys.executable,str(CLI),*args],cwd=ROOT,
        env={**os.environ,'PYTHONPATH':str(ROOT/'src'),'HF_HUB_OFFLINE':'1','PYTHONIOENCODING':'utf-8'},
        capture_output=True,text=True,encoding='utf-8',timeout=60)


def command(tmp_path):
    value=inputs()
    recipe=tmp_path/'recipe.json'
    recipe.write_text(json.dumps(value['recipe']),encoding='utf-8')
    destinations={name:tmp_path/(name+'.json') for name in
        ('output-catalog','output-hierarchy','condition-inventory','machine-claim-proposals','report')}
    args=['--base-catalog',str(ROOT/'knowledge_base/rag_cards/development/candidate-53.json'),
        '--base-hierarchy',str(ROOT/'knowledge_base/rag_hierarchy/development/candidate-53-hierarchy-v1-20260930.json'),
        '--base-claim-proposals',str(OUT/'review-machine-proposals-candidate-53.json'),
        '--source-ledger',str(LEDGER),'--recipe',str(recipe),
        '--expected-recipe-sha256',canonical_sha256(value['recipe'])]
    for name,path in destinations.items():
        args.extend(['--'+name,str(path)])
    return args,destinations


def test_help_exposes_the_pinned_migration_interface():
    result=invoke(['--help'])
    assert result.returncode==0 and '--expected-recipe-sha256' in result.stdout


def test_actual_command_publishes_complete_pending_migration_artifacts(tmp_path):
    args,paths=command(tmp_path)
    result=invoke(args)
    assert result.returncode==0,result.stderr
    assert all(path.is_file() for path in paths.values())
    catalog=json.loads(paths['output-catalog'].read_text(encoding='utf-8'))
    hierarchy=json.loads(paths['output-hierarchy'].read_text(encoding='utf-8'))
    report=json.loads(paths['report'].read_text(encoding='utf-8'))
    assert catalog['runtime_admission_granted'] is False and len(catalog['documents'])==53
    assert hierarchy['catalog_sha256']==canonical_sha256(catalog)
    assert report['typed_card_count']==1 and report['formal_release_activated'] is False


def test_existing_output_is_preserved_and_other_outputs_are_not_created(tmp_path):
    args,paths=command(tmp_path)
    paths['output-catalog'].write_bytes(b'preserved original')
    result=invoke(args)
    assert result.returncode==2 and 'already exists' in result.stderr
    assert paths['output-catalog'].read_bytes()==b'preserved original'
    assert all(not path.exists() for name,path in paths.items() if name!='output-catalog')


def test_bad_recipe_pin_is_rejected_before_any_output_publication(tmp_path):
    args,paths=command(tmp_path)
    args[args.index('--expected-recipe-sha256')+1]='0'*64
    result=invoke(args)
    assert result.returncode==2 and 'pin' in result.stderr
    assert not any(path.exists() for path in paths.values())
