#!/usr/bin/env python3
"""Isolated, machine-label-only E5 ONNX comparison for development cards."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import sys
import time
from typing import Any, Mapping, Sequence

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer
import tokenizers

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from fastembed.common.preprocessor_utils import load_tokenizer  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_development_eval import compare_development_retrieval  # noqa: E402
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, project_card_encoding_views  # noqa: E402
from sylph_tr.rag.card_index_admission import load_card_snapshot, open_card_index  # noqa: E402
from sylph_tr.rag.neural_vector import _verify_cached_model_file  # noqa: E402


MODEL_ID = "intfloat/multilingual-e5-small"
MODEL_REVISION = "614241f622f53c4eeff9890bdc4f31cfecc418b3"
WEIGHT_SHA256 = "ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665"
TOKENIZER_SHA256 = "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39"
MAX_TOKENS = 512
DIMENSIONS = 384


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_model_artifacts(model_dir: Path) -> dict[str, str]:
    """Check the pinned official ONNX/tokenizer bytes and required model contract."""
    model_dir = Path(model_dir)
    weight = model_dir / "onnx/model.onnx"
    if not weight.is_file() or _file_sha256(weight) != WEIGHT_SHA256:
        raise ValueError("E5 weight digest differs from pinned official revision")
    tokenizer_file = model_dir / "tokenizer.json"
    if not tokenizer_file.is_file() or _file_sha256(tokenizer_file) != TOKENIZER_SHA256:
        raise ValueError("E5 tokenizer digest differs from pinned official revision")
    files = ("README.md", "config.json", "1_Pooling/config.json", "tokenizer.json",
             "tokenizer_config.json", "special_tokens_map.json", "onnx/model.onnx")
    digests = {}
    for name in files:
        path = model_dir / name
        if not path.is_file():
            raise ValueError(f"E5 required model file is missing: {name}")
        digests[name] = _file_sha256(path)
    config = json.loads((model_dir / "config.json").read_text(encoding="utf-8"))
    pooling = json.loads((model_dir / "1_Pooling/config.json").read_text(encoding="utf-8"))
    tokenizer_config = json.loads((model_dir / "tokenizer_config.json").read_text(encoding="utf-8"))
    if (config.get("hidden_size") != DIMENSIONS
            or config.get("max_position_embeddings") != MAX_TOKENS
            or tokenizer_config.get("model_max_length") != MAX_TOKENS
            or pooling.get("pooling_mode_mean_tokens") is not True
            or any(pooling.get(key) is not False for key in (
                "pooling_mode_cls_token", "pooling_mode_max_tokens",
                "pooling_mode_mean_sqrt_len_tokens"))):
        raise ValueError("E5 model/tokenizer/pooling contract differs from pinned experiment")
    return digests


def make_e5_batch(texts: Sequence[str], *, prefix: str, tokenizer: Tokenizer,
                  max_tokens: int, pad_token_id: int) -> tuple[dict[str, np.ndarray], list[int]]:
    """Apply the E5 retrieval prefix and reject any input that would truncate."""
    if prefix not in ("query: ", "passage: ") or not texts:
        raise ValueError("E5 requires a nonempty batch and its official retrieval prefix")
    if type(max_tokens) is not int or max_tokens < 1 or type(pad_token_id) is not int:
        raise ValueError("E5 requires a valid tokenizer limit and padding ID")
    if any(not isinstance(value, str) or not value.strip() for value in texts):
        raise ValueError("E5 requires nonempty text")
    tokenizer.no_truncation()
    tokenizer.no_padding()
    encoded = tokenizer.encode_batch([prefix + value for value in texts])
    counts = [len(value.ids) for value in encoded]
    if max(counts) > max_tokens:
        raise ValueError("E5 input exceeds the pinned token limit")
    width = max(counts)
    batch = {
        "input_ids": np.full((len(encoded), width), pad_token_id, dtype=np.int64),
        "attention_mask": np.zeros((len(encoded), width), dtype=np.int64),
        "token_type_ids": np.zeros((len(encoded), width), dtype=np.int64),
    }
    for index, value in enumerate(encoded):
        end = len(value.ids)
        batch["input_ids"][index, :end] = value.ids
        batch["attention_mask"][index, :end] = value.attention_mask
        batch["token_type_ids"][index, :end] = value.type_ids
    return batch, counts


def masked_mean_l2(hidden: np.ndarray, attention_mask: np.ndarray) -> np.ndarray:
    """Match the official E5 masked mean pooling and L2 normalization rule."""
    hidden = np.asarray(hidden, dtype=np.float32)
    attention_mask = np.asarray(attention_mask)
    if (hidden.ndim != 3 or attention_mask.shape != hidden.shape[:2]
            or not np.isfinite(hidden).all() or not np.isin(attention_mask, (0, 1)).all()
            or not attention_mask.any(axis=1).all()):
        raise ValueError("E5 returned invalid hidden states or attention mask")
    active = attention_mask[:, :, None].astype(np.float32)
    pooled = (hidden * active).sum(axis=1) / active.sum(axis=1)
    norm = np.linalg.norm(pooled, axis=1, keepdims=True)
    if not np.isfinite(norm).all() or (norm <= 0).any():
        raise ValueError("E5 returned a zero or nonfinite vector")
    return np.asarray(pooled / norm, dtype=np.float32)


def rank_card_vectors(query_vector: np.ndarray, vectors: np.ndarray,
                      rows: Sequence[Mapping[str, Any]], *,
                      allowed_document_ids: set[str], limit: int,
                      min_score: float) -> list[dict[str, Any]]:
    """Exact cosine search in the allowed set, taking each card's best view."""
    query_vector = np.asarray(query_vector, dtype=np.float32)
    vectors = np.asarray(vectors, dtype=np.float32)
    if (vectors.ndim != 2 or query_vector.shape != (vectors.shape[1],)
            or len(rows) != len(vectors) or not np.isfinite(vectors).all()
            or not np.isfinite(query_vector).all()
            or type(limit) is not int or limit < 1 or not isinstance(allowed_document_ids, set)
            or not math.isfinite(min_score) or not -1 <= min_score <= 1):
        raise ValueError("E5 exact search has invalid vectors or policy")
    best: dict[str, dict[str, Any]] = {}
    scores = vectors @ query_vector
    for vector_id, (row, raw_score) in enumerate(zip(rows, scores)):
        document_id = row["document_id"]
        if document_id not in allowed_document_ids:
            continue
        score = float(np.clip(raw_score, -1.0, 1.0))
        if score < min_score:
            continue
        if document_id not in best or score > best[document_id]["score"]:
            best[document_id] = {"document_id": document_id, "view_id": row["view_id"],
                                 "vector_id": vector_id, "score": score}
    return sorted(best.values(), key=lambda hit: (-hit["score"], hit["document_id"]))[:limit]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("catalog", "source-ledger", "queries", "model-dir", "index-dir",
                 "spec", "minilm-report", "output-dir", "report"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--batch-size", type=int, default=4)
    args = parser.parse_args(argv)
    if args.output_dir.exists() or args.report.exists():
        raise ValueError("E5 experiment output already exists; use new isolated paths")
    if args.batch_size < 1 or args.batch_size > 8:
        raise ValueError("E5 CPU experiment batch size must be 1..8")
    os.environ["HF_HUB_OFFLINE"] = "1"
    model_digests = verify_model_artifacts(args.model_dir)
    snapshot = load_card_snapshot(namespace="development", source_ledger=args.source_ledger,
                                  repository_root=ROOT, catalog_path=args.catalog)
    spec = json.loads(args.spec.read_text(encoding="utf-8"))
    query_file = json.loads(args.queries.read_text(encoding="utf-8"))
    baseline = json.loads(args.minilm_report.read_text(encoding="utf-8"))
    with open_card_index(snapshot=snapshot, namespace="development", index_dir=args.index_dir,
                         model_cache=args.model_cache) as index:
        allowed = {card["document_id"] for card in snapshot.documents}
        if (spec.get("catalog_sha256") != canonical_sha256(snapshot.catalog)
                or spec.get("source_ledger_sha256") != snapshot.source_ledger_sha256
                or spec.get("query_file_sha256") != canonical_sha256(query_file)
                or spec.get("index_manifest_sha256") != canonical_sha256(index.manifest)
                or spec.get("allowed_document_ids") != sorted(allowed)
                or spec.get("view_count") != index.manifest["vector_count"]
                or spec.get("query_count") != len(query_file["queries"])
                or spec.get("top_k") != 5 or spec.get("min_dense_score") != 0.0
                or spec.get("fusion") != {"algorithm": "equal_weight_rrf", "rrf_k": 60}
                or baseline.get("run_spec_sha256") != canonical_sha256(spec)
                or baseline.get("index_manifest_sha256") != spec["index_manifest_sha256"]):
            raise ValueError("E5 experiment differs from the fixed MiniLM comparison inputs")
        model_file = _verify_cached_model_file(args.model_cache, required=True)
        assert model_file is not None
        mini_tokenizer, _special = load_tokenizer(model_file.parent)
        mini_tokenizer.no_truncation()
        mini_tokenizer.no_padding()
        count_minilm = lambda value: len(mini_tokenizer.encode(value).ids)
        views = []
        for card in snapshot.documents:
            for view in project_card_encoding_views(card, token_count=count_minilm,
                max_tokens=index.manifest["binding"]["encoder_fingerprint"]["max_input_tokens"]):
                views.append({"document_id": card["document_id"], "view_id": view["view_id"],
                              "text": view["text"], "text_sha256": view["text_sha256"],
                              "minilm_token_count": view["token_count"],
                              "card_sha256": canonical_sha256(card)})
        row_identity = [(row["document_id"], row["view_id"], row["text_sha256"],
                         row["minilm_token_count"], row["card_sha256"]) for row in views]
        pinned_identity = [(row["document_id"], row["view_id"], row["text_sha256"],
                            row["token_count"], row["card_sha256"]) for row in index.rows]
        if row_identity != pinned_identity:
            raise ValueError("E5 experiment changed a pinned MiniLM encoding view")

    tokenizer = Tokenizer.from_file(str(args.model_dir / "tokenizer.json"))
    pad_token_id = tokenizer.token_to_id("<pad>")
    if pad_token_id is None:
        raise ValueError("E5 tokenizer has no padding token")
    view_token_counts = [make_e5_batch([row["text"]], prefix="passage: ",
        tokenizer=tokenizer, max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)[1][0]
        for row in views]
    query_token_counts = [make_e5_batch([row["text"]], prefix="query: ",
        tokenizer=tokenizer, max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)[1][0]
        for row in query_file["queries"]]

    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    options.enable_cpu_mem_arena = False
    options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_BASIC
    load_started = time.perf_counter()
    session = ort.InferenceSession(str(args.model_dir / "onnx/model.onnx"),
                                   sess_options=options, providers=["CPUExecutionProvider"])
    load_seconds = time.perf_counter() - load_started
    if ({value.name for value in session.get_inputs()}
            != {"input_ids", "attention_mask", "token_type_ids"}
            or len(session.get_outputs()) != 1):
        raise ValueError("E5 ONNX input/output contract differs")

    started = time.perf_counter()
    encoded_vectors = []
    for offset in range(0, len(views), args.batch_size):
        texts = [row["text"] for row in views[offset:offset + args.batch_size]]
        batch, counts = make_e5_batch(texts, prefix="passage: ", tokenizer=tokenizer,
                                      max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)
        if counts != view_token_counts[offset:offset + args.batch_size]:
            raise ValueError("E5 document token counts changed during encoding")
        hidden = session.run(None, batch)[0]
        encoded_vectors.append(masked_mean_l2(hidden, batch["attention_mask"]))
    vectors = np.concatenate(encoded_vectors, axis=0)
    build_seconds = time.perf_counter() - started
    if (vectors.shape != (len(views), DIMENSIONS) or not np.isfinite(vectors).all()
            or not np.allclose(np.linalg.norm(vectors, axis=1), 1.0, atol=1e-5)):
        raise ValueError("E5 document vectors failed dimension or norm verification")

    def search(query: str, *, allowed_document_ids: set[str], limit: int,
               min_score: float) -> list[dict[str, Any]]:
        batch, _ = make_e5_batch([query], prefix="query: ", tokenizer=tokenizer,
                                 max_tokens=MAX_TOKENS, pad_token_id=pad_token_id)
        hidden = session.run(None, batch)[0]
        vector = masked_mean_l2(hidden, batch["attention_mask"])[0]
        return rank_card_vectors(vector, vectors, views,
            allowed_document_ids=allowed_document_ids, limit=limit, min_score=min_score)

    report = compare_development_retrieval(queries=query_file["queries"], views=views,
        dense_search=search, allowed_document_ids=allowed, top_k=5, min_dense_score=0.0)
    if (len(report["queries"]) != len(baseline["queries"])
            or any((left["query_id"] != right["query_id"]
                    or left["query_sha256"] != right["query_sha256"]
                    or left["lexical_view_ranking_sha256"] != right["lexical_view_ranking_sha256"]
                    or left["rankings"]["bm25"] != right["rankings"]["bm25"])
                   for left, right in zip(report["queries"], baseline["queries"]))):
        raise ValueError("E5 and MiniLM runs do not share identical lexical inputs")

    args.output_dir.parent.mkdir(parents=True, exist_ok=True)
    args.output_dir.mkdir()
    vector_file = args.output_dir / "vectors.npy"
    np.save(vector_file, vectors, allow_pickle=False)
    rows_file = args.output_dir / "views.jsonl"
    with rows_file.open("w", encoding="utf-8", newline="\n") as stream:
        for vector_id, (row, count) in enumerate(zip(views, view_token_counts)):
            stream.write(json.dumps({
                "vector_id": vector_id, "document_id": row["document_id"],
                "view_id": row["view_id"], "text_sha256": row["text_sha256"],
                "e5_encoding_text_sha256": hashlib.sha256(
                    ("passage: " + row["text"]).encode("utf-8")).hexdigest(),
                "minilm_token_count": row["minilm_token_count"],
                "e5_token_count": count, "card_sha256": row["card_sha256"],
            }, ensure_ascii=False, sort_keys=True) + "\n")
    fingerprint = {
        "model_id": MODEL_ID, "revision": MODEL_REVISION, "model_files_sha256": model_digests,
        "runtime": {"onnxruntime": ort.__version__, "tokenizers": tokenizers.__version__,
                    "numpy": np.__version__},
        "document_prefix": "passage: ", "query_prefix": "query: ",
        "max_input_tokens": MAX_TOKENS, "pooling": "masked_mean", "normalization": "L2",
        "dimensions": DIMENSIONS, "dtype": "float32", "quantization": "none",
        "view_version": VIEW_VERSION,
    }
    manifest = {
        "schema_version": "sylph-tr.e5-development-experiment-index/1.0",
        "namespace": "development_experiment_pending_independent_review",
        "formal_runtime_admission": False,
        "catalog_sha256": spec["catalog_sha256"],
        "source_ledger_sha256": spec["source_ledger_sha256"],
        "query_file_sha256": spec["query_file_sha256"],
        "minilm_index_manifest_sha256": spec["index_manifest_sha256"],
        "comparison_spec_sha256": canonical_sha256(spec),
        "encoder_fingerprint": fingerprint,
        "encoder_fingerprint_sha256": canonical_sha256(fingerprint),
        "card_count": len(allowed), "view_count": len(views),
        "document_token_count_max": max(view_token_counts),
        "query_token_count_max": max(query_token_counts),
        "index_files_sha256": {"vectors.npy": _file_sha256(vector_file),
                               "views.jsonl": _file_sha256(rows_file)},
    }
    manifest_file = args.output_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                             encoding="utf-8")
    report["comparison_spec_sha256"] = canonical_sha256(spec)
    report["baseline_minilm_report_sha256"] = _file_sha256(args.minilm_report)
    report["e5_index_manifest_sha256"] = canonical_sha256(manifest)
    report["model_load_seconds"] = load_seconds
    report["document_build_seconds"] = build_seconds
    report["minilm_provisional_aggregates"] = baseline["provisional_aggregates"]
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps({"e5_index": str(args.output_dir), "report": str(args.report),
                      "cards": len(allowed), "views": len(views),
                      "query_count": len(report["queries"]),
                      "document_build_seconds": build_seconds,
                      "e5_provisional_aggregates": report["provisional_aggregates"]},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"E5 development experiment rejected: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
