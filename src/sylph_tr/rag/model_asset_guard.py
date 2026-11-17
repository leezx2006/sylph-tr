"""Keep verified local Windows model bytes immutable for one owned session.

The guard obtains non-inherited read handles before hashing. Sharing allows
readers, but denies writes/deletion, including through hard links. Ancestor
directories are held too, so a loader cannot follow a renamed parent or a
replaced junction. File IDs are checked against freshly opened paths on every
use. This is an OS-backed read lease, not a size/mtime digest cache.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path, PurePosixPath
from typing import Mapping


class WindowsModelAssetGuard:
    """Own immutable read handles; any unsupported/contended lock is a fault."""

    def __init__(self, root: Path, expected_digests: Mapping[str, str]):
        self._handles=[]
        self._closed=False
        if os.name!='nt':
            raise ValueError('Windows model asset guard requires Windows')
        self.root=Path(root).absolute()
        if len(self.root.anchor)!=3 or self.root.anchor[1:]!=':\\':
            raise ValueError('Windows model asset guard requires a local drive path')
        if not expected_digests or any(
            not isinstance(name,str) or not name or '\\' in name or ':' in name
            or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts
            or not isinstance(digest,str) or len(digest)!=64
            or any(c not in '0123456789abcdef' for c in digest)
            for name,digest in expected_digests.items()):
            raise ValueError('model asset guard requires relative names and pinned digests')
        self._digests=dict(expected_digests)
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        self._create=kernel.CreateFileW
        self._create.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,
            ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
        self._create.restype=wintypes.HANDLE
        self._close=kernel.CloseHandle
        self._close.argtypes=[wintypes.HANDLE];self._close.restype=wintypes.BOOL
        self._info=kernel.GetFileInformationByHandleEx
        self._info.argtypes=[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD]
        self._info.restype=wintypes.BOOL
        files=[self.root/name for name in self._digests]
        directories={parent for file in files for parent in file.parents}
        try:
            # Parents first: never follow an unheld ancestor into a new target.
            for path,is_directory in [(p,True) for p in sorted(directories,key=lambda p:len(p.parts))]+[(p,False) for p in files]:
                handle=self._open(path,metadata=False)
                self._handles.append((path,handle,None))
                identity=self._identity(handle,is_directory=is_directory)
                self._handles[-1]=(path,handle,(identity,is_directory))
            self.revalidate()
            for name,expected in self._digests.items():
                with (self.root/name).open('rb') as stream:
                    actual=hashlib.file_digest(stream,'sha256').hexdigest()
                if actual!=expected:
                    raise ValueError(f'model asset guard pinned digest differs: {name}')
            self.revalidate()
        except BaseException:
            self.close()
            raise

    def _open(self,path:Path,*,metadata:bool):
        # Backup semantics permits directory handles; open-reparse rejects
        # links instead of silently following them. No inherited handles.
        handle=self._create('\\\\?\\'+str(path),0 if metadata else 0x80000000,
            7 if metadata else 1,None,3,0x02000000|0x00200000,None)
        if handle==ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        return handle

    def _identity(self,handle,*,is_directory:bool):
        class FileIdInfo(ctypes.Structure):
            _fields_=[('volume',ctypes.c_ulonglong),('file_id',ctypes.c_ubyte*16)]
        class AttributeInfo(ctypes.Structure):
            _fields_=[('attributes',wintypes.DWORD),('reparse_tag',wintypes.DWORD)]
        identity=FileIdInfo();attributes=AttributeInfo()
        for kind,value in [(18,identity),(9,attributes)]:
            if not self._info(handle,kind,ctypes.byref(value),ctypes.sizeof(value)):
                raise ctypes.WinError(ctypes.get_last_error())
        if attributes.attributes&0x400 or bool(attributes.attributes&0x10)!=is_directory:
            raise ValueError('model asset guard rejects reparse points or wrong file types')
        return identity.volume,bytes(identity.file_id)

    @property
    def verified_digests(self)->dict[str,str]:
        self.revalidate()
        return dict(self._digests)

    def revalidate(self)->None:
        if self._closed:
            raise ValueError('model asset guard is closed; restart required')
        for path,handle,pinned in self._handles:
            if pinned is None:raise ValueError('model asset guard acquisition incomplete')
            identity,is_directory=pinned
            if self._identity(handle,is_directory=is_directory)!=identity:
                raise ValueError('model asset guard held file identity changed')
            current=self._open(path,metadata=True)
            try:
                if self._identity(current,is_directory=is_directory)!=identity:
                    raise ValueError('model asset guard current path differs from held file')
            finally:self._close(current)

    def close(self)->None:
        self._closed=True
        while self._handles:
            _path,handle,_identity=self._handles.pop()
            self._close(handle)

    def __enter__(self):
        self.revalidate()
        return self

    def __exit__(self,*_args):self.close()

    def __del__(self):self.close()
