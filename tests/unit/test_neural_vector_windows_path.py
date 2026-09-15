from __future__ import annotations

import hashlib
import os

import pytest

from sylph_tr.rag.neural_vector import faiss_readable_index_path


@pytest.mark.skipif(os.name != "nt", reason="FAISS Unicode path workaround is Windows-specific")
def test_unicode_faiss_path_is_mirrored_and_hash_bound(tmp_path) -> None:
    source_dir = tmp_path / "论文索引"
    source_dir.mkdir()
    source = source_dir / "vectors.faiss"
    source.write_bytes(b"not-a-real-index-but-integrity-bound")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    cache = tmp_path / "ascii-cache"
    # pytest's temporary root is ASCII in the supported Windows runner.
    mirror = faiss_readable_index_path(
        source,
        expected_sha256=digest,
        cache_root=cache,
    )
    assert str(mirror).isascii()
    assert mirror.read_bytes() == source.read_bytes()
    assert mirror.parent.name == digest
    with pytest.raises(ValueError, match="hash does not match"):
        faiss_readable_index_path(
            source,
            expected_sha256="0" * 64,
            cache_root=cache,
        )

