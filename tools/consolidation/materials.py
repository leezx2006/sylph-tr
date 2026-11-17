"""Search and recover content-addressed consolidation materials without overwriting files."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile


def restore(root: Path, row: sqlite3.Row, output: Path) -> dict:
    if not row['object_path'] or not row['sha256']:
        raise ValueError('This entry was retained at its source; it has no archived content.')
    source=(root/row['object_path']).resolve()
    if not source.is_relative_to((root/'.consolidation').resolve()):
        raise ValueError('Archive object escapes the consolidation directory.')
    if output.exists():
        raise FileExistsError('Destination already exists; existing work will never be overwritten.')
    with tempfile.TemporaryFile() as checked:
        digest=hashlib.sha256()
        with gzip.open(source,'rb') as compressed:
            for chunk in iter(lambda:compressed.read(1024*1024),b''):
                digest.update(chunk);checked.write(chunk)
        if digest.hexdigest()!=row['sha256']:
            raise ValueError('Archive hash mismatch; nothing restored.')
        checked.seek(0);output.parent.mkdir(parents=True,exist_ok=True)
        with output.open('xb') as destination:
            shutil.copyfileobj(checked,destination)
    return {'restored':str(output),'source':row['path'],'sha256':row['sha256']}


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2])
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--find',help='Literal substring of the original path')
    group.add_argument('--restore',help='Exact original path from a search result')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--limit',type=int,default=50)
    args=parser.parse_args();root=args.root.resolve()
    try:
        db=sqlite3.connect((root/'.consolidation/materials.sqlite').as_uri()+'?mode=ro',uri=True)
        db.row_factory=sqlite3.Row
        with db:
            if args.find is not None:
                escaped=args.find.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')
                rows=db.execute("select path,sha256,object_path,disposition from files where path like ? escape '\\' limit ?",('%'+escaped+'%',max(1,min(args.limit,10000)))).fetchall()
                result=[dict(row) for row in rows]
            else:
                if args.output is None:raise ValueError('--restore requires --output')
                row=db.execute('select path,sha256,object_path,disposition from files where path=?',(args.restore,)).fetchone()
                if row is None:raise ValueError('Original path is not in the consolidation ledger.')
                result=restore(root,row,args.output.resolve())
        db.close();print(json.dumps(result,ensure_ascii=False,indent=2));return 0
    except (OSError,ValueError,sqlite3.Error) as error:
        print(str(error),file=sys.stderr);return 1


if __name__=='__main__':
    raise SystemExit(main())
