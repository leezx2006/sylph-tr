from pathlib import Path
from unittest.mock import Mock
from sylph_tr.evaluation import preparation


def test_case_directory_retries_transient_windows_cleanup_lock(monkeypatch,tmp_path):
    directory=Mock(name=str(tmp_path/'sylph-tr-case-owned'))
    directory.name=str(tmp_path/'sylph-tr-case-owned')
    directory.cleanup.side_effect=[PermissionError('WSL still holds cwd'),None]
    monkeypatch.setattr(preparation.tempfile,'TemporaryDirectory',lambda **kwargs:directory)
    monkeypatch.setattr(preparation.tempfile,'gettempdir',lambda:str(tmp_path))
    monkeypatch.setattr(preparation.time,'sleep',lambda seconds:None)
    visited=[]
    with preparation._temporary_case_directory() as path:
        visited.append(path)
    assert visited==[directory.name]
    assert directory.cleanup.call_count==2
