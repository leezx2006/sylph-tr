"""Numerical and relational admission checks, separate from embedding attestation."""
from contextlib import closing
from pathlib import Path
import sqlite3


def validate_index_file(root: Path, manifest: dict) -> dict:
    from .neural_vector import _imports, faiss_readable_index_path
    faiss, np, _ = _imports()
    index = faiss.read_index(str(faiss_readable_index_path(root / "vectors.faiss",
        expected_sha256=manifest["artifacts_sha256"]["vectors.faiss"])))
    return validate_index_integrity(root, manifest, index, np)


def validate_index_integrity(root: Path, manifest: dict, index, np) -> dict:
    """Read-only, bounded-memory checks before any query encoder is initialized.

    A rehashed artifact is not necessarily a valid cosine index. These checks
    establish layout and numerical invariants, not that vectors encode text.
    """
    if (index.d != manifest.get("dimensions") or index.d != 384
            or index.ntotal != manifest.get("vector_count", manifest.get("document_count"))
            or index.ntotal < 1 or not index.is_trained
            or index.metric_type != 0 or type(index).__name__ != "IndexFlatIP"
            or manifest.get("normalized_l2") is not True):
        raise ValueError("neural index must be a nonempty normalized 384-dimensional IndexFlatIP")
    with closing(sqlite3.connect((root / "metadata.sqlite3").resolve().as_uri()+"?mode=ro", uri=True)) as c:
        if c.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("neural metadata integrity check failed")
        count, distinct, low, high = c.execute(
            "SELECT count(*),count(DISTINCT vector_id),min(vector_id),max(vector_id) FROM documents").fetchone()
        if (count != manifest.get("document_count") or distinct != count or low != 0 or high != count-1
                or c.execute("SELECT count(DISTINCT doc_id) FROM documents").fetchone()[0] != count):
            raise ValueError("neural parent IDs must be unique and dense")
        if manifest.get("schema_version") == "2.0":
            windows, distinct, low, high = c.execute(
                "SELECT count(*),count(DISTINCT window_id),min(window_id),max(window_id) FROM windows").fetchone()
            if (windows != manifest.get("window_count") or distinct != windows or low != 0 or high != windows-1):
                raise ValueError("neural window IDs must be unique and dense")
            vectors, low, high = c.execute(
                "SELECT count(DISTINCT vector_id),min(vector_id),max(vector_id) FROM windows").fetchone()
            if vectors != index.ntotal or low != 0 or high != index.ntotal-1:
                raise ValueError("neural window vector IDs do not match FAISS row IDs")
            if c.execute("SELECT 1 FROM windows w LEFT JOIN documents d ON w.parent_id=d.vector_id "
                         "WHERE d.vector_id IS NULL OR w.start_char<0 OR w.end_char<w.start_char "
                         "OR w.token_count<1 OR w.token_count>? LIMIT 1",
                         (manifest["encoding_contract"]["effective_max_tokens"],)).fetchone():
                raise ValueError("neural window has missing parent or invalid bounds")
            if c.execute("SELECT 1 FROM documents d LEFT JOIN windows w ON d.vector_id=w.parent_id "
                         "GROUP BY d.vector_id HAVING count(w.window_id)=0 OR min(w.ordinal)!=0 "
                         "OR max(w.ordinal)!=count(w.window_id)-1 "
                         "OR count(DISTINCT w.ordinal)!=count(w.window_id) LIMIT 1").fetchone():
                raise ValueError("neural parent window ordinals must be complete and unique")
            for group, other in (("vector_id", "text_sha256"), ("text_sha256", "vector_id")):
                if c.execute(f"SELECT 1 FROM windows GROUP BY {group} HAVING count(DISTINCT {other})!=1 LIMIT 1").fetchone():
                    raise ValueError("neural exact-input vector sharing is not one-to-one")
        elif count != index.ntotal:
            raise ValueError("neural document/index row mismatch")
    maximum_error = 0.0
    for offset in range(0, index.ntotal, 1024):
        vectors = index.reconstruct_n(offset, min(1024, index.ntotal-offset))
        norms = np.linalg.norm(vectors, axis=1)
        if not np.isfinite(vectors).all() or not np.isfinite(norms).all():
            raise ValueError("neural index contains non-finite vectors")
        error = float(np.max(np.abs(norms-1)))
        maximum_error = max(maximum_error, error)
        if error > 1e-5:
            raise ValueError("neural index vectors must have unit L2 norm")
    return {"index_invariants_valid": True, "vectors_checked": int(index.ntotal),
            "dimensions": int(index.d), "metric": "inner_product_on_unit_vectors",
            "maximum_norm_error": maximum_error, "vector_embedding_attested": False}
