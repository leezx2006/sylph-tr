from pathlib import Path
import gzip,hashlib,json,sqlite3,subprocess,sys
import pytest

ROOT=Path(__file__).resolve().parents[2]
SCRIPT=ROOT/'tools/consolidation/materials.py'


def _archive(tmp_path):
    root=tmp_path/'project';folder=root/'.consolidation';folder.mkdir(parents=True)
    data=b'unique source revision';sha=hashlib.sha256(data).hexdigest();rel=f'.consolidation/{sha}.gz'
    with gzip.open(root/rel,'wb') as f:f.write(data)
    db=sqlite3.connect(folder/'materials.sqlite')
    db.execute('create table files(path text,sha256 text,object_path text,disposition text)')
    db.execute('insert into files values (?,?,?,?)',('D:/original/source.py',sha,rel,'unique_preserved'));db.commit();db.close()
    return root,data,rel


def test_restore_verifies_bytes_and_never_overwrites(tmp_path):
    root,data,_=_archive(tmp_path);out=tmp_path/'restored.py'
    args=[sys.executable,str(SCRIPT),'--root',str(root),'--restore','D:/original/source.py','--output',str(out)]
    done=subprocess.run(args,capture_output=True,text=True)
    assert done.returncode==0,done.stderr
    assert out.read_bytes()==data
    out.write_bytes(b'my edits')
    assert subprocess.run(args,capture_output=True).returncode!=0
    assert out.read_bytes()==b'my edits'


def test_corrupt_archive_cannot_produce_restored_file(tmp_path):
    root,_,rel=_archive(tmp_path);out=tmp_path/'restored.py'
    with gzip.open(root/rel,'wb') as f:f.write(b'wrong bytes')
    done=subprocess.run([sys.executable,str(SCRIPT),'--root',str(root),'--restore','D:/original/source.py','--output',str(out)],capture_output=True)
    assert done.returncode!=0
    assert not out.exists()
