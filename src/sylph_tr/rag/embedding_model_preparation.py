"""Explicit preparation of an immutable, byte-pinned MiniLM cache."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
from pathlib import Path
import platform
import shutil
import tempfile
import time
from typing import Any

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag import neural_vector


MODEL_REVISION = "faf4aa4225822f3bc6376869cb1164e8e3feedd0"
# Official immutable-revision LFS metadata and raw files were checked separately.
MODEL_FILES = {
    "model_optimized.onnx": (235052644, "634d0f66c29dc934c8fa72b8a4fe91dd4d420a22f1d82a241058d4316e659a99"),
    "tokenizer.json": (17083009, "fa685fc160bbdbab64058d4fc91b60e62d207e8dc60b9af5c002c5ab946ded00"),
    "tokenizer_config.json": (1416, "0666eebf692422757e1dddf3c9fb1ded73ba3dc726c5828671fc89e45bf3609f"),
    "special_tokens_map.json": (964, "8c785abebea9ae3257b61681b4e6fd8365ceafde980c21970d001e834cf10835"),
    "config.json": (673, "c8ec081fdad2df991bf5abbf18418fec7a5cdaa421f60ffb060a30040b8c376f"),
}
PROBE_TEXT = "signed Diffie-Hellman identity binding"


def verify_preparation_files(model_directory: Path) -> dict[str, dict[str, Any]]:
    """Approve only the exact five official files, without repairing a cache."""
    actual = {}
    for name, (size, digest) in MODEL_FILES.items():
        path = model_directory / name
        if (not path.is_file() or path.stat().st_size != size
                or neural_vector._sha256_file(path) != digest):
            raise ValueError(f"model preparation file differs from fixed revision: {name}")
        actual[name] = {"bytes": size, "sha256": digest}
    return actual


def _probe_prepared_model(model_directory: Path, *, threads: int) -> dict[str, Any]:
    """Load only the verified local files and check a genuine ONNX vector."""
    import numpy as np

    verify_preparation_files(model_directory)
    encoder = neural_vector._configured_text_embedding()(
        model_name=neural_vector.RUNTIME_MODEL_NAME, cache_dir=str(model_directory),
        specific_model_path=str(model_directory), local_files_only=True,
        threads=threads, lazy_load=False, enable_cpu_mem_arena=False,
        providers=["CPUExecutionProvider"],
    )
    vector = np.asarray(list(encoder.embed([PROBE_TEXT], batch_size=1)), dtype="float32")
    if (vector.shape != (1, neural_vector.VECTOR_DIMENSIONS)
            or not np.isfinite(vector).all() or float(np.linalg.norm(vector)) == 0):
        raise ValueError("prepared embedding model returned an invalid probe vector")
    verify_preparation_files(model_directory)
    return {"text": PROBE_TEXT, "text_sha256": hashlib.sha256(PROBE_TEXT.encode("utf-8")).hexdigest(),
            "dimensions": neural_vector.VECTOR_DIMENSIONS, "dtype": "float32",
            "finite": True, "norm": float(np.linalg.norm(vector)),
            "vector_sha256": hashlib.sha256(vector.tobytes()).hexdigest(),
            "providers": ["CPUExecutionProvider"], "batch_size": 1, "threads": threads}


def prepare_minilm_cache(cache: Path, *, reuse_cache: Path | None = None,
                         threads: int = 1) -> dict[str, Any]:
    """Verify an existing cache, or publish a probed same-volume preparation."""
    if type(threads) is not int or threads < 1:
        raise ValueError("model preparation threads must be a positive integer")
    started = time.perf_counter()
    cache = Path(cache).expanduser().resolve()
    stage = None
    if cache.exists():
        if not cache.is_dir() or reuse_cache is not None:
            raise ValueError("reuse preparation needs an unused cache destination")
        model_file = neural_vector._verify_cached_model_file(cache, required=True)
        assert model_file is not None
        model_directory = model_file.parent
        mode = "existing_cache_verified"
    else:
        source_directory = None
        if reuse_cache is not None:
            source_file = neural_vector._verify_cached_model_file(Path(reuse_cache).resolve(), required=True)
            assert source_file is not None
            source_directory = source_file.parent
            verify_preparation_files(source_directory)
        cache.parent.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=f".{cache.name}.prepare-", dir=cache.parent)).resolve()
        if stage.parent != cache.parent or stage.anchor.lower() != cache.anchor.lower():
            raise ValueError("model preparation stage must be beside the destination on the same volume")
        model_directory = stage / "model"
        model_directory.mkdir()
        mode = "offline_copy" if source_directory is not None else "pinned_revision_download"
        try:
            if source_directory is not None:
                for name in MODEL_FILES:
                    shutil.copyfile(source_directory / name, model_directory / name)
                verify_preparation_files(source_directory)
            else:
                from huggingface_hub import snapshot_download

                snapshot_download(
                    repo_id=neural_vector.MODEL_SOURCE, revision=MODEL_REVISION,
                    local_dir=str(model_directory), allow_patterns=list(MODEL_FILES),
                    token=False, max_workers=1, etag_timeout=10,
                )
        except Exception as error:
            raise RuntimeError(f"model preparation failed; stage retained at {stage}: {error}") from error
    try:
        files = verify_preparation_files(model_directory)
        probe = _probe_prepared_model(model_directory, threads=threads)
        fingerprint = neural_vector._encoder_fingerprint(model_directory)
        dependencies = {name: importlib.metadata.version(name) for name in (
            "fastembed", "onnxruntime", "tokenizers", "numpy", "faiss-cpu", "huggingface-hub")}
        dependencies["python"] = platform.python_version()
        execution_lock = {"schema_version": "sylph-tr.embedding-execution-lock/1.0",
            "repository": neural_vector.MODEL_SOURCE, "revision": MODEL_REVISION,
            "files": files, "encoder_fingerprint": fingerprint,
            "dependencies": dependencies, "providers": ["CPUExecutionProvider"],
            "dtype": "float32", "quantization": "upstream ONNX quantized weights"}
        result = {"schema_version": "sylph-tr.embedding-model-preparation/1.0",
            "status": "fixed_revision_files_and_real_local_probe_verified",
            "prepared_at_utc": datetime.now(timezone.utc).isoformat(), "mode": mode,
            "cache": str(cache), "model_directory": str(cache / "model" if stage else model_directory),
            "repository": neural_vector.MODEL_SOURCE, "revision": MODEL_REVISION,
            "license_metadata": neural_vector.MODEL_LICENSE,
            "files": files, "encoder_fingerprint": fingerprint,
            "execution_lock": execution_lock, "execution_lock_sha256": canonical_sha256(execution_lock),
            "probe": probe, "seconds": round(time.perf_counter() - started, 6),
            "formal_admission": False,
            "limit": "Byte provenance and local encoder preparation, not original acquisition-time proof, rights review or knowledge admission"}
        if stage is not None:
            manifest = stage / "prepared-model.json"
            with manifest.open("x", encoding="utf-8") as stream:
                json.dump(result, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
            verify_preparation_files(model_directory)
            if cache.exists():
                raise ValueError("model cache destination became occupied; refusing replacement")
            stage.rename(cache)
        return result
    except Exception as error:
        if stage is not None:
            raise RuntimeError(f"model preparation failed; stage retained at {stage}: {error}") from error
        raise
