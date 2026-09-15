#!/usr/bin/env python3
"""Compare two built vector stores at the logical and floating-point levels."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3

import faiss
import numpy as np


def compare(left: Path, right: Path) -> dict[str, object]:
    left_index = faiss.read_index(str(left / "vectors.faiss"))
    right_index = faiss.read_index(str(right / "vectors.faiss"))
    if left_index.ntotal != right_index.ntotal or left_index.d != right_index.d:
        raise ValueError("vector store shapes differ")
    left_vectors = np.vstack([left_index.reconstruct(i) for i in range(left_index.ntotal)])
    right_vectors = np.vstack([right_index.reconstruct(i) for i in range(right_index.ntotal)])
    difference = np.abs(left_vectors - right_vectors)
    with sqlite3.connect(left / "metadata.sqlite3") as left_db, sqlite3.connect(
        right / "metadata.sqlite3"
    ) as right_db:
        left_rows = left_db.execute("SELECT * FROM documents ORDER BY vector_id").fetchall()
        right_rows = right_db.execute("SELECT * FROM documents ORDER BY vector_id").fetchall()
    return {
        "vectors": left_index.ntotal,
        "dimensions": left_index.d,
        "max_absolute_difference": float(difference.max(initial=0.0)),
        "mean_absolute_difference": float(difference.mean()),
        "byte_identical_vectors": int(np.all(difference == 0.0, axis=1).sum()),
        "paired_cosine_minimum": float(np.sum(left_vectors * right_vectors, axis=1).min()),
        "paired_cosine_mean": float(np.sum(left_vectors * right_vectors, axis=1).mean()),
        "metadata_rows_equal": left_rows == right_rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("left", type=Path)
    parser.add_argument("right", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.left, args.right), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
