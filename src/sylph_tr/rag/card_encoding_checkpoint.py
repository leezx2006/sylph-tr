"""Transactional encoding checkpoints bound to one complete public-card build."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any, Mapping, Sequence

import numpy as np

from sylph_tr.hashing import canonical_sha256


SCHEMA = "sylph-tr.public-card-encoding-checkpoint/1.0"
DIMENSIONS = 384


class CardEncodingCheckpoint:
    """Save completed normalized batches; reject stale or corrupt resumptions."""

    def __init__(self, root: Path, *, binding: Mapping[str, Any],
                 rows: Sequence[Mapping[str, Any]]) -> None:
        self.root = Path(root).resolve()
        self.path = self.root / "checkpoint.sqlite3"
        self.row_hashes = [canonical_sha256(row) for row in rows]
        contract = {"schema_version": SCHEMA, "binding": dict(binding),
                    "rows_sha256": canonical_sha256(rows), "row_count": len(rows),
                    "dimensions": DIMENSIONS, "dtype": "float32",
                    "vectors_normalized_l2": True}
        if self.root.exists() and any(self.root.iterdir()) and not self.path.is_file():
            raise ValueError("card checkpoint directory is not unused or a known checkpoint")
        self.root.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=0)
        self.vectors: dict[int, np.ndarray] = {}
        try:
            # SQLite releases the exclusive lock when a process exits or dies.
            # Retain it between batch commits so two builders cannot share a checkpoint.
            self.connection.execute("PRAGMA locking_mode=EXCLUSIVE")
            self.connection.execute("PRAGMA synchronous=FULL")
            self.connection.execute("BEGIN EXCLUSIVE")
            tables = {row[0] for row in self.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if not tables:
                self.connection.execute("CREATE TABLE contract (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL)")
                self.connection.execute("CREATE TABLE vectors (position INTEGER PRIMARY KEY, row_sha256 TEXT NOT NULL, vector_sha256 TEXT NOT NULL, vector BLOB NOT NULL)")
                self.connection.execute("INSERT INTO contract VALUES (1,?)",
                    (json.dumps(contract, ensure_ascii=False, sort_keys=True),))
            elif tables != {"contract", "vectors"}:
                raise ValueError("card checkpoint contract tables differ")
            if self.connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("card checkpoint SQLite integrity differs")
            saved_contract = self.connection.execute("SELECT id,payload FROM contract").fetchall()
            if (len(saved_contract) != 1 or saved_contract[0][0] != 1
                    or json.loads(saved_contract[0][1]) != contract):
                raise ValueError("card checkpoint contract differs; choose a new checkpoint directory")
            for position, row_hash, vector_hash, payload in self.connection.execute(
                "SELECT position,row_sha256,vector_sha256,vector FROM vectors ORDER BY position"):
                if (type(position) is not int or not 0 <= position < len(rows)
                        or row_hash != self.row_hashes[position]
                        or not isinstance(payload, bytes) or len(payload) != DIMENSIONS * 4
                        or hashlib.sha256(payload).hexdigest() != vector_hash):
                    raise ValueError("card checkpoint vector identity or digest differs")
                vector = np.frombuffer(payload, dtype="float32").copy()
                if (not np.isfinite(vector).all()
                        or abs(float(np.linalg.norm(vector)) - 1.0) > 1e-4):
                    raise ValueError("card checkpoint vector norm or finiteness differs")
                self.vectors[position] = vector
            self.connection.commit()
        except BaseException as exc:
            self.connection.close()
            if isinstance(exc, sqlite3.Error):
                raise ValueError(f"card checkpoint is locked or invalid: {exc}") from exc
            raise

    def store(self, positions: Sequence[int], values: np.ndarray) -> None:
        values = np.asarray(values, dtype="float32")
        if (not positions or len(set(positions)) != len(positions)
                or any(type(position) is not int or not 0 <= position < len(self.row_hashes)
                       or position in self.vectors for position in positions)
                or values.shape != (len(positions), DIMENSIONS)
                or not np.isfinite(values).all()
                or not np.all(np.abs(np.linalg.norm(values, axis=1) - 1.0) <= 1e-4)):
            raise ValueError("card checkpoint batch has invalid positions or vectors")
        try:
            for position, vector in zip(positions, values):
                payload = vector.tobytes()
                self.connection.execute("INSERT INTO vectors VALUES (?,?,?,?)",
                    (position, self.row_hashes[position], hashlib.sha256(payload).hexdigest(), payload))
            self.connection.commit()
        except sqlite3.Error as exc:
            self.connection.rollback()
            raise ValueError(f"card checkpoint batch commit failed: {exc}") from exc
        for position, vector in zip(positions, values):
            self.vectors[position] = vector.copy()

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "CardEncodingCheckpoint":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()
