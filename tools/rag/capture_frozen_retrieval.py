#!/usr/bin/env python3
"""Capture offline native four-channel retrieval from frozen Layer1 handoffs.

This uses the real host entry and reviewed-card runtime admission, but does
not attest a live service, an actual model message, or independent gold.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.formal_retrieval_capture import capture_frozen_channel  # noqa: E402
from sylph_tr.rag.formal_retrieval_eval import CHANNELS, _validate_spec  # noqa: E402
from sylph_tr.rag.reviewed_card_runtime import (  # noqa: E402
    CONFIG_SCHEMA, LEGACY_CONFIG_SCHEMA, HIERARCHICAL_CONFIG_SCHEMA,
    PROFILE_CONFIG_SCHEMA, VIEW_CONFIG_SCHEMA, load_reviewed_card_runtime,
)


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _pinned_json(path: Path, expected_sha256: str, label: str):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"{label} file differs from externally supplied SHA-256")
    return json.loads(raw.decode("utf-8"))


def _configs(paths: dict[str, Path], spec: dict) -> dict[str, dict]:
    result = {}
    for backend, path in paths.items():
        value = json.loads(path.read_text(encoding="utf-8"))
        if (not isinstance(value, dict)
                or value.get("schema_version") not in {
                    CONFIG_SCHEMA, LEGACY_CONFIG_SCHEMA, HIERARCHICAL_CONFIG_SCHEMA,
                    PROFILE_CONFIG_SCHEMA, VIEW_CONFIG_SCHEMA}
                or value.get("backend") != backend
                or canonical_sha256(value) != spec["host_config_sha256"][backend]):
            raise ValueError(f"{backend} host config differs from frozen run spec")
        result[backend] = value
    common = (
        "schema_version", "release_path", "expected_release_sha256", "source_ledger_path",
        "expected_source_ledger_sha256", "revocations_path",
        "layer1_query_strategy", "layer1_query_revision", "query_analysis_revision",
        "document_analysis_revision", "candidate_limit",
        "delivery_token_budget", "min_dense_score", "fallback",
        "knowledge_hierarchy_path", "expected_knowledge_hierarchy_sha256",
        "knowledge_hierarchy_revocations_path", "knowledge_hierarchy_routing", "forbidden_source_ids",
    )
    baseline = result["bm25"]
    if (any(any(value.get(key) != baseline.get(key) for key in common)
            for value in result.values())
            or baseline.get("expected_release_sha256") != spec["reviewed_release_sha256"]
            or any(value.get("fallback") != "error" for value in result.values())):
        raise ValueError("formal capture channels do not share one host task and budget")
    dense, rrf = result["dense"], result["bm25_dense_rrf"]
    vector_fields = ("index_path", "model_cache_path",
                     "expected_index_manifest_sha256",
                     "expected_encoder_fingerprint_sha256", "encoder_profile", "encoding_view_version")
    if (any(dense.get(key) != rrf.get(key) for key in vector_fields)
            or dense.get("expected_index_manifest_sha256") != spec["index_manifest_sha256"]
            or any(baseline.get(key) is not None for key in vector_fields)):
        raise ValueError("formal capture channels differ in vector index admission")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-spec", type=Path, required=True)
    parser.add_argument("--expected-run-spec-sha256", required=True)
    parser.add_argument("--handoffs", type=Path, required=True)
    parser.add_argument("--expected-handoffs-sha256", required=True)
    parser.add_argument("--bm25-host-config", type=Path, required=True)
    parser.add_argument("--dense-host-config", type=Path, required=True)
    parser.add_argument("--rrf-host-config", type=Path, required=True)
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument("--contexts", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.contexts.exists():
            raise ValueError("native context output path already exists")
        spec = _pinned_json(args.run_spec, args.expected_run_spec_sha256, "run spec")
        queries = _validate_spec(spec)
        handoffs = _pinned_json(args.handoffs, args.expected_handoffs_sha256,
                                "Layer1 handoffs")
        if not isinstance(handoffs, dict) or set(handoffs) != set(queries):
            raise ValueError("Layer1 handoff query set differs from run spec")
        config_paths = {"bm25": args.bm25_host_config,
                        "dense": args.dense_host_config,
                        "bm25_dense_rrf": args.rrf_host_config}
        configs = _configs(config_paths, spec)
        tracked = {path.resolve() for path in (
            args.run_spec, args.handoffs, *config_paths.values(),
            *(Path(configs["bm25"][key]) for key in
              ("release_path", "source_ledger_path", "revocations_path")))}
        input_hashes = {path: _file_sha256(path) for path in tracked}
        contexts = {identifier: {} for identifier in queries}
        for backend in ("bm25", "dense", "bm25_dense_rrf"):
            runtime = load_reviewed_card_runtime(
                config_paths[backend], repository_root=args.repository_root)
            try:
                selected = ("no_rag", "bm25") if backend == "bm25" else (backend,)
                for channel in selected:
                    rows = capture_frozen_channel(
                        spec=spec, handoffs=handoffs, channel=channel, runtime=runtime)
                    for identifier, row in rows.items():
                        contexts[identifier][channel] = row
                runtime.revalidate()
            finally:
                runtime.close()
        if any(_file_sha256(path) != digest for path, digest in input_hashes.items()):
            raise ValueError("formal capture input changed during four-channel run")
        if any(set(rows) != set(CHANNELS) for rows in contexts.values()):
            raise ValueError("formal capture did not produce every query and channel")
        args.contexts.parent.mkdir(parents=True, exist_ok=True)
        with args.contexts.open("x", encoding="utf-8") as stream:
            json.dump(contexts, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        errors = sum("error_type" in row for rows in contexts.values()
                     for row in rows.values())
        print(json.dumps({"contexts": str(args.contexts),
                          "sha256": _file_sha256(args.contexts),
                          "query_count": len(contexts), "retrieval_error_count": errors,
                          "origin_scope": "offline_host_entry_not_live_service_attestation"},
                         ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RuntimeError) as exc:
        print(f"frozen offline retrieval capture rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
