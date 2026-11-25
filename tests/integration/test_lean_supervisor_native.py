"""Actual Linux group cleanup, including descendants after their leader exits."""
import json
from pathlib import Path
import subprocess
import sys

import pytest


@pytest.mark.real_lean
def test_owned_cleanup_reclaims_orphaned_group_without_killing_other_invocation(tmp_path):
    root=Path(__file__).resolve().parents[2]
    def mapped(path):
        path=str(path.resolve())
        return '/mnt/'+path[0].lower()+'/'+path[3:].replace('\\','/') if sys.platform=='win32' else path
    source = '''import importlib.util,json,os,pathlib,subprocess,sys,time
spec=importlib.util.spec_from_file_location('supervisor',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
folder=pathlib.Path(sys.argv[2]); marker=folder/'orphan';done=folder/'unrelated-done'
child_code="import os,pathlib,time;pathlib.Path("+repr(str(marker))+").write_text(str(os.getpid()));time.sleep(20)"
leader_code="import subprocess,sys,time;subprocess.Popen([sys.executable,'-c',"+repr(child_code)+"]);time.sleep(.5)"
leader=subprocess.Popen([sys.executable,'-c',leader_code],start_new_session=True,env={**os.environ,'SYLPH_TR_LEAN_OWNER':'test-owned-current'})
birth=pathlib.Path('/proc',str(leader.pid),'stat').read_text().rsplit(')',1)[1].split()[19]
owner=folder/'owner.json';owner.write_text(json.dumps({'pid':leader.pid,'token':'test-owned-current','command_sha256':'a'*64,'start_time':birth}))
other=subprocess.Popen([sys.executable,'-c',"import pathlib,time;time.sleep(1);pathlib.Path("+repr(str(done))+").write_text('done')"],start_new_session=True,env={**os.environ,'SYLPH_TR_LEAN_OWNER':'test-unrelated'})
try:
 leader.wait(timeout=3)
 assert marker.exists()
 result=m.cleanup(owner,'test-owned-current','a'*64)
 assert result['signalled_members']>=1 and result['live_members_after']==0,result
 other.wait(timeout=3);assert other.returncode==0 and done.exists()
 print(json.dumps(result))
finally:
 m.cleanup(owner,'test-owned-current','a'*64)
 if other.poll() is None: other.kill();other.wait()
'''
    script=tmp_path/'owned_orphan.py';script.write_text(source,encoding='utf-8')
    command=([sys.executable,str(script),str(root/'tools/environment/lean_process_supervisor.py'),str(tmp_path)]
             if sys.platform!='win32' else ['wsl.exe','-d','Ubuntu-24.04','--exec','/usr/bin/python3',
                 mapped(script),mapped(root/'tools/environment/lean_process_supervisor.py'),mapped(tmp_path)])
    result=subprocess.run(command,capture_output=True,text=True,encoding='utf-8',errors='replace',timeout=15)
    assert result.returncode==0,result.stdout+result.stderr
    assert json.loads(result.stdout)['live_members_after']==0
