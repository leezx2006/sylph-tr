#!/usr/bin/env python3
"""Project pinned native host receipts into card-only offline scoring results.

This command validates a formal release and index but cannot attest that the
supplied contexts originated in a live service or predate independent gold.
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
sys.path.insert(0, str(Path(__file__).resolve().parent))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.formal_receipt_projection import project_frozen_retrieval_results  # noqa: E402
from validate_reviewed_card_index import add_admission_arguments, load_checked  # noqa: E402


def _read_pinned_json(path: Path, expected_sha256: str, label: str):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"{label} file differs from externally supplied SHA-256")
    return json.loads(raw.decode("utf-8"))


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_admission_arguments(parser)
    parser.add_argument("--run-spec", type=Path, required=True)
    parser.add_argument("--expected-run-spec-sha256", required=True)
    parser.add_argument("--contexts", type=Path, required=True)
    parser.add_argument("--expected-contexts-sha256", required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.namespace != "formal":
            raise ValueError("frozen retrieval results require formal namespace")
        if args.results.exists():
            raise ValueError("results path already exists")
        if args.revocations is None:
            raise ValueError("formal host revocation file is required")
        revocations_file_sha256 = _file_sha256(args.revocations)
        spec = _read_pinned_json(args.run_spec, args.expected_run_spec_sha256,
                                 "run spec")
        contexts = _read_pinned_json(args.contexts, args.expected_contexts_sha256,
                                     "contexts")
        snapshot, index = load_checked(args)
        with index:
            if snapshot.release is None or (snapshot.release.release_sha256 !=
                                            args.expected_release_sha256):
                raise ValueError("reviewed release differs from host pin")
            if snapshot.source_ledger_sha256 != args.expected_source_ledger_sha256:
                raise ValueError("source ledger differs from host pin")
            index_sha256 = canonical_sha256(index.manifest)
            if index_sha256 != args.expected_index_manifest_sha256:
                raise ValueError("index manifest differs from host pin")
            encoder_sha256 = canonical_sha256(
                index.manifest["binding"]["encoder_fingerprint"])
            if encoder_sha256 != args.expected_encoder_fingerprint_sha256:
                raise ValueError("encoder fingerprint differs from host pin")
            results = project_frozen_retrieval_results(
                spec=spec, reviewed_release=snapshot.release,
                index_manifest_sha256=index_sha256, contexts=contexts)
        if _file_sha256(args.revocations) != revocations_file_sha256:
            raise ValueError("host revocation file changed during projection")
        results["source_run_spec_file_sha256"] = args.expected_run_spec_sha256
        results["source_contexts_file_sha256"] = args.expected_contexts_sha256
        results["host_admission"] = {
            "reviewed_release_sha256": snapshot.release.release_sha256,
            "source_ledger_sha256": snapshot.source_ledger_sha256,
            "revocations_file_sha256": revocations_file_sha256,
            "index_manifest_sha256": index_sha256,
            "encoder_fingerprint_sha256": encoder_sha256}
        results["projection_scope"] = "card_only_offline_not_runtime_attested"
        args.results.parent.mkdir(parents=True, exist_ok=True)
        with args.results.open("x", encoding="utf-8") as stream:
            json.dump(results, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({"results": str(args.results),
                          "sha256": hashlib.sha256(args.results.read_bytes()).hexdigest(),
                          "query_count": len(results["queries"]),
                          "origin_scope": results["origin_scope"]}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RuntimeError) as exc:
        print(f"frozen receipt projection rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
