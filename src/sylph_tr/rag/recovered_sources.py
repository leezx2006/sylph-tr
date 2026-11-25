"""Digest-checked acquired source bytes; no source authorization decisions."""
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from sylph_tr.hashing import text_sha256
from .neural_vector import _sha256_file


class RecoveredSources:
    def __init__(self, repository, manifest):
        self.root = repository.resolve()
        self.manifest = json.loads(Path(manifest).read_text(encoding="utf-8"))
        self.rows = {(r["source_path"], r["content_sha256"]): r for r in self.manifest["sources"] if r["status"] == "restored"}
        self.store = None
        if "source_store" in self.manifest:
            self.store = self._inside(self.manifest["source_store"])
            if _sha256_file(self.store) != self.manifest["source_store_sha256"]:
                raise ValueError("recovered source store identity differs")
        else:
            for row in self.rows.values():
                if _sha256_file(self._inside(row["path"])) != row["content_sha256"]:
                    raise ValueError("recovered source identity differs")

    def _inside(self, name):
        path = (self.root / name).resolve()
        if not path.is_relative_to(self.root):
            raise ValueError("recovered source path escapes repository")
        return path

    def read(self, source_path, digest):
        row = self.rows.get((source_path, digest))
        if row is None:
            return None
        if self.store:
            with closing(sqlite3.connect(self.store.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
                stored = connection.execute("SELECT text FROM sources WHERE source_path=? AND source_sha256=?", (source_path, digest)).fetchone()
            if stored is None:
                raise ValueError("recovered source row absent")
            text = stored[0]
            locator = {"source_store": str(self.store.relative_to(self.root)).replace("\\", "/")}
        else:
            file = self._inside(row["path"])
            text = file.read_text(encoding="utf-8")
            locator = {"source_file": str(file.relative_to(self.root)).replace("\\", "/")}
        if text_sha256(text) != digest:
            raise ValueError("recovered source bytes changed")
        return {"chunk_id": "recovered-source:" + digest, "kind": "complete_model", "source_path": source_path,
                "source_sha256": digest, "text": text, **locator}
