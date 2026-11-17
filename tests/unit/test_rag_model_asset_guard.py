"""Exercise owned Windows locks with real files and another process."""
import hashlib
import importlib
import os
from pathlib import Path
import subprocess
import sys

import pytest

pytestmark=pytest.mark.skipif(os.name!='nt',reason='Windows sharing denial is the guard contract')

def guard_class():
    try:
        module=importlib.import_module('sylph_tr.rag.model_asset_guard')
    except ModuleNotFoundError:
        pytest.fail('The immutable model-file session guard has not been implemented')
    return module.WindowsModelAssetGuard

@pytest.fixture
def assets(tmp_path):
    root=tmp_path/'模型只读测试'
    (root/'onnx').mkdir(parents=True)
    data={'config.json':b'{"mode":"mean"}','onnx/model.onnx':b'pinned test weight'}
    for name,value in data.items():(root/name).write_bytes(value)
    return root,{name:hashlib.sha256(value).hexdigest() for name,value in data.items()}

@pytest.mark.parametrize('mutation',['write','delete','replace','root_rename','subdir_rename','hardlink_write'])
def test_active_guard_prevents_replacing_verified_bytes(assets,tmp_path,mutation):
    root,digests=assets
    replacement=tmp_path/'replacement';replacement.write_bytes(b'changed')
    alias=tmp_path/'alias';os.link(root/'onnx/model.onnx',alias)
    with guard_class()(root,digests) as guard:
        with pytest.raises(OSError):
            if mutation=='write':(root/'onnx/model.onnx').write_bytes(b'changed')
            elif mutation=='delete':(root/'onnx/model.onnx').unlink()
            elif mutation=='replace':os.replace(replacement,root/'onnx/model.onnx')
            elif mutation=='root_rename':root.rename(root.with_name('moved'))
            elif mutation=='subdir_rename':(root/'onnx').rename(root/'other')
            else:alias.write_bytes(b'changed')
        guard.revalidate()
        assert (root/'onnx/model.onnx').read_bytes()==b'pinned test weight'
    (root/'onnx/model.onnx').write_bytes(b'changed')
    assert (root/'onnx/model.onnx').read_bytes()==b'changed'

def test_guard_blocks_another_process_and_releases_on_close(assets):
    root,digests=assets
    program='from pathlib import Path; import sys; Path(sys.argv[1]).write_bytes(b"other process")'
    with guard_class()(root,digests):
        result=subprocess.run([sys.executable,'-c',program,str(root/'config.json')],capture_output=True)
        assert result.returncode!=0 and b'PermissionError' in result.stderr
    result=subprocess.run([sys.executable,'-c',program,str(root/'config.json')],capture_output=True)
    assert result.returncode==0

def test_hash_failure_closes_all_partially_acquired_handles(assets):
    root,digests=assets
    digests['onnx/model.onnx']='0'*64
    with pytest.raises(ValueError,match='digest'):
        guard_class()(root,digests)
    (root/'config.json').write_bytes(b'released')
    root.rename(root.with_name('released'))

def test_existing_writer_causes_startup_fault_without_leaking_handles(assets):
    root,digests=assets
    with (root/'onnx/model.onnx').open('r+b'):
        with pytest.raises(OSError):guard_class()(root,digests)
    (root/'config.json').write_bytes(b'released')

def test_closed_guard_cannot_authorize_queries(assets):
    root,digests=assets
    guard=guard_class()(root,digests)
    guard.close();guard.close()
    with pytest.raises(ValueError,match='closed'):guard.revalidate()

def test_guard_rejects_missing_asset_and_escaping_relative_name(assets,tmp_path):
    root,digests=assets
    for invalid in [{**digests,'missing.json':'0'*64},{'../replacement':'0'*64}]:
        with pytest.raises((ValueError,OSError)):guard_class()(root,invalid)
    (root/'config.json').write_bytes(b'released')
