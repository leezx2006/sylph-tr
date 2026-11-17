from __future__ import annotations

import json
import sqlite3

import sylph_tr.rag.semantic_vector as semantic_vector


def test_semantic_vector_loader_and_search_close_sqlite_handles(tmp_path, monkeypatch) -> None:
    database = tmp_path / "semantic_vectors.sqlite3"
    connection = sqlite3.connect(database)
    try:
        connection.executescript(
            "CREATE TABLE metadata(key TEXT PRIMARY KEY, value_json TEXT);"
            "CREATE TABLE feature_idf(feature TEXT PRIMARY KEY, idf REAL);"
            "CREATE TABLE documents(doc_id TEXT, document_type TEXT, source_path TEXT,"
            " title TEXT, trusted INTEGER, metadata_json TEXT, embedding BLOB);"
        )
        connection.execute("INSERT INTO metadata VALUES('manifest', ?)", (json.dumps({}),))
        connection.commit()
    finally:
        connection.close()
    real_connect = sqlite3.connect
    handles = []

    class TrackedConnection:
        def __init__(self, path):
            self.connection = real_connect(path)
            self.closed = False
            handles.append(self)

        def __enter__(self):
            self.connection.__enter__()
            return self

        def __exit__(self, *args):
            return self.connection.__exit__(*args)

        def execute(self, *args):
            return self.connection.execute(*args)

        def close(self):
            self.closed = True
            self.connection.close()

    monkeypatch.setattr(semantic_vector.sqlite3, "connect", TrackedConnection)

    index = semantic_vector.SemanticVectorIndex(database)
    assert index.search("authentication") == []
    assert len(handles) == 2
    assert all(handle.closed for handle in handles)
