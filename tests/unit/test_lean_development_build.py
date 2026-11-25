"""Dependency reuse must invalidate on source/tool/artifact or failed checks."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sylph_tr.verification import lean_development_build as builds


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    source = tmp_path/'input'; source.write_text('current source')
    monkeypatch.setattr(builds, 'input_identity', lambda _: {'input':builds.digest(source)})
    compiler = tmp_path/'lake'; compiler.write_text('current tool')
    tool = SimpleNamespace(path=compiler, version_result=SimpleNamespace(stdout='Lean 4.33.0'))
    cached=tmp_path/'cached'; (cached/'build').mkdir(parents=True)
    (cached/'build/Module.olean').write_bytes(b'compiled dependency')
    summary={'builds':[{'return_code':0}], 'common_tests':{'return_code':0}, 'cases':[],
             'lean_version':{'stdout':tool.version_result.stdout}}
    (cached/'summary.json').write_text(json.dumps(summary))
    builds.seal_build(tmp_path,cached,summary,tool)
    output=tmp_path/'new'; (output/'build').mkdir(parents=True)
    return tmp_path,source,cached,output,tool


def test_current_dependencies_are_copied_with_explicit_reuse_scope(prepared):
    root,_,cached,output,tool=prepared
    result=builds.restore_build(root,cached,output,tool)
    assert (output/'build/Module.olean').read_bytes()==b'compiled dependency'
    assert 'candidates always recompiled' in result['dependency_reuse']['scope']


@pytest.mark.parametrize('mutation', ['source','tool','artifact','summary','failed_build','failed_theorem','cases','version','traversal'])
def test_changed_or_untrusted_dependency_preparation_cannot_be_reused(prepared,mutation):
    root,source,cached,output,tool=prepared
    manifest=json.loads((cached/'prepared-build.json').read_text())
    if mutation=='source': source.write_text('changed')
    elif mutation=='tool': tool.path.write_text('changed')
    elif mutation=='artifact': (cached/'build/Module.olean').write_bytes(b'changed')
    elif mutation=='traversal': manifest['files']={'../input':builds.digest(source)}
    else:
        summary=json.loads((cached/'summary.json').read_text())
        if mutation=='summary': summary['unexpected']='tampered'
        elif mutation=='failed_build': summary['builds'][0]['return_code']=1
        elif mutation=='failed_theorem': summary['common_tests']['return_code']=1
        elif mutation=='cases': summary['cases']=[{'accepted':True}]
        elif mutation=='version': summary['lean_version']['stdout']='Lean 0.1'
        (cached/'summary.json').write_text(json.dumps(summary))
        if mutation!='summary': manifest['summary_sha256']=builds.digest(cached/'summary.json')
    (cached/'prepared-build.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError): builds.restore_build(root,cached,output,tool)
    assert not list((output/'build').iterdir())


@pytest.mark.parametrize('code,diagnostic,expected', [(1,'error: Tactic `rfl` failed',True),
                                                   (0,'',False),(1,'error: different goal',False)])
def test_negative_batch_retains_each_source_and_original_diagnostic(tmp_path,code,diagnostic,expected):
    import subprocess
    from sylph_tr.verification.lean_development_batch import NegativeControlBatch, PendingNegative
    class Compiler:
        def run(self,args,**kwargs):
            assert kwargs['timeout']==60 and not kwargs['cancelled']()
            result=subprocess.CompletedProcess(args,code,diagnostic,'')
            result.execution={'execution_id':Path(args[0]).name}
            return result
    batch=NegativeControlBatch(Compiler(),tmp_path)
    row={'controls':[]}
    for index in range(9):
        source=tmp_path/f'Negative{index}.lean';source.write_text(f'-- original {index}')
        result=batch.enqueue(source)
        row['controls'].append({'lean':result,'mismatch_rejected':batch.expect(result,'Tactic `rfl` failed')})
    with pytest.raises(RuntimeError): bool(row['controls'][0]['mismatch_rejected'])
    batch.finish(row)
    assert len(row['controls'])==9
    assert all(c['mismatch_rejected'] is expected for c in row['controls'])
    assert len({c['lean']['execution']['execution_id'] for c in row['controls']})==9
    assert row['negative_execution_policy']['workers']<=8


@pytest.mark.parametrize('code,output', [(9,''),(124,'error: timeout'),(1,'host exited')])
def test_process_failure_cannot_satisfy_negative_compiler_assertion(tmp_path,code,output):
    import subprocess
    from sylph_tr.verification.lean_development_batch import NegativeControlBatch
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    class Compiler:
        def run(self,args,**kwargs):
            result=subprocess.CompletedProcess(args,code,output,'')
            result.execution={'status':'abnormal_exit'}
            return result
    source=tmp_path/'Negative.lean';source.write_text('-- unchanged input')
    batch=NegativeControlBatch(Compiler(),tmp_path);result=batch.enqueue(source)
    row={'mismatch_rejected':batch.expect(result)}
    with pytest.raises(LeanKernelError): batch.finish(row)
    with pytest.raises(RuntimeError): bool(row['mismatch_rejected'])
