"""Versioned, source-positioned encoding windows; no silent tokenizer truncation."""
from __future__ import annotations

from bisect import bisect_right
import hashlib
import inspect
from importlib.metadata import version as package_version
import json
import platform
from pathlib import Path
from typing import Any

from sylph_tr.hashing import canonical_sha256
from .neural_vector import (FASTEMBED_VERSION, MODEL_FILE_SHA256, POOLING,
                            RUNTIME_MODEL_NAME, _sha256_file, _verify_cached_model_file)

LEGACY_WINDOW_VERSION = "sylph-tr.encoding-windows/2.0"
STRUCTURAL_WINDOW_VERSION = "sylph-tr.encoding-windows/4.0"
WINDOW_VERSION = "sylph-tr.encoding-windows/5.0"
TOKENIZER_FILES = ("config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json")


def encoding_contract(cache: Path, *, version: str = WINDOW_VERSION) -> tuple[dict[str, Any], Any]:
    """Bind the actual preprocessor, not just its ONNX weights or model name."""
    from fastembed.common.preprocessor_utils import load_tokenizer
    model = _verify_cached_model_file(cache, required=True)
    directory = model.parent
    config = json.loads((directory / "tokenizer_config.json").read_text(encoding="utf-8"))
    limits = [config[key] for key in ("model_max_length", "max_length") if key in config]
    if not limits or any(type(limit) is not int or limit < 16 for limit in limits):
        raise ValueError("invalid encoder tokenizer length contract")
    tokenizer, _ = load_tokenizer(directory)
    limit = min(limits)
    if tokenizer.truncation["max_length"] != limit:
        raise ValueError("runtime tokenizer length differs from encoding contract")
    tokenizer.no_truncation()
    tokenizer.no_padding()
    if version not in {LEGACY_WINDOW_VERSION, STRUCTURAL_WINDOW_VERSION, WINDOW_VERSION}:
        raise ValueError("unsupported window encoding version")
    body = {"schema_version": version, "runtime_model": RUNTIME_MODEL_NAME,
            "fastembed_version": FASTEMBED_VERSION, "model_file_sha256": MODEL_FILE_SHA256,
            "tokenizer_sha256": {name: _sha256_file(directory / name) for name in TOKENIZER_FILES},
            "effective_max_tokens": limit, "special_tokens": tokenizer.num_special_tokens_to_add(False),
            "overlap_tokens": min(16, limit // 8), "pooling": POOLING, "normalized_l2": True,
            "text_projection": "neural-vector-parent-text/1.0",
            "splitter": "token-offsets-newline-boundary/2.0",
            "query_aggregation": "mean_of_all_bounded_windows_then_l2",
            "document_aggregation": "best_window_per_parent"}
    if version in {STRUCTURAL_WINDOW_VERSION, WINDOW_VERSION}:
        from . import neural_vector, source_units, model_catalog, paper_aligned
        from .windowed_vector import WindowedNeuralVectorStore
        functions = [text_windows, projected_text, neural_vector._embedding_text, neural_vector._chunk_text,
                     neural_vector._model_text, neural_vector._template_text, source_units.structural_units,
                     source_units.surface_check, source_units._code_mask]
        body.update(text_projection="source-plus-explicit-rule-interface/2.0",
            implementation_sha256={f.__module__ + "." + f.__name__: hashlib.sha256(inspect.getsource(f).encode()).hexdigest()
                                   for f in functions},
            dependencies={name: package_version(name) for name in ("fastembed", "tokenizers", "onnxruntime", "numpy")},
            projection_modules_sha256={module.__name__: _sha256_file(Path(module.__file__))
                for module in (neural_vector, source_units, model_catalog, paper_aligned)},
            query_implementation_sha256=hashlib.sha256(inspect.getsource(WindowedNeuralVectorStore._rank).encode()).hexdigest(),
            execution_provider="CPUExecutionProvider")
    if version == WINDOW_VERSION:
        from .windowed_vector import build_windowed_store
        body["dependencies"]["faiss-cpu"] = package_version("faiss-cpu")
        body["build_implementation_sha256"] = hashlib.sha256(inspect.getsource(build_windowed_store).encode()).hexdigest()
        body["execution_platform"] = {"system": platform.system(), "machine": platform.machine(),
                                      "python": platform.python_version(), "implementation": platform.python_implementation()}
    return {**body, "contract_sha256": canonical_sha256(body)}, tokenizer


def projected_text(kind, metadata, contract):
    from .neural_vector import _embedding_text
    original = _embedding_text(kind, metadata)
    if contract["schema_version"] == LEGACY_WINDOW_VERSION or kind != "chunk" or metadata.get("kind") != "rule":
        return original
    from .source_units import structural_units
    units = structural_units(metadata.get("text", ""))
    if len(units) == 1 and units[0]["surface_check"]["status"] == "bounded_surface_pass":
        summary = units[0]["surface_check"]["mechanism_summary"]
        return original + "\nMECHANISM INTERFACE (source names; target applicability unknown):\n" + json.dumps(
            summary, ensure_ascii=False, sort_keys=True)
    return original


def text_windows(text: str, tokenizer: Any, contract: dict[str, Any]) -> list[dict[str, Any]]:
    """Cover every source token, using original text slices rather than decode()."""
    encoded = tokenizer.encode(text, add_special_tokens=False)
    offsets = encoded.offsets
    capacity = contract["effective_max_tokens"] - contract["special_tokens"]
    if capacity < 4:
        raise ValueError("encoder has no usable body budget")
    if not offsets:
        return [{"ordinal": 0, "start_char": 0, "end_char": len(text),
                 "token_count": len(tokenizer.encode(text).ids), "text_sha256": hashlib.sha256(text.encode()).hexdigest(),
                 "text": text}]
    ends = [end for _, end in offsets]
    result, start = [], 0
    while start < len(offsets):
        end = min(start + capacity, len(offsets))
        if end < len(offsets):
            # Prefer a complete line, while retaining at least 3/4 of a window.
            floor = start + capacity * 3 // 4
            newline = text.rfind("\n", offsets[min(floor, end - 1)][0], offsets[end - 1][1])
            boundary = bisect_right(ends, newline) if newline >= 0 else 0
            if start < boundary < end:
                end = boundary
        begin_char = 0 if start == 0 else offsets[start][0]
        while True:
            end_char = len(text) if end == len(offsets) else offsets[end - 1][1]
            fragment = text[begin_char:end_char]
            count = len(tokenizer.encode(fragment).ids)
            if count <= contract["effective_max_tokens"]:
                break
            end -= 1
            if end <= start:
                raise ValueError("single source token cannot fit encoder contract")
        result.append({"ordinal": len(result), "start_char": begin_char, "end_char": end_char,
                       "token_count": count, "text_sha256": hashlib.sha256(fragment.encode()).hexdigest(),
                       "text": fragment})
        if end == len(offsets):
            break
        start = max(start + 1, end - contract["overlap_tokens"])
    return result
