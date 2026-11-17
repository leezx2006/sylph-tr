"""Switch a prevalidated legacy template bundle and all three dependent indexes.

Stop live readers first. This is four same-volume directory renames, not an
atomic multi-directory transaction; failure restores the old directories.
It does not activate reviewed public cards or a formal RAG release.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.template_promotion import (  # noqa: E402
    switch_stage_directories, validate_template_promotion_bundle,
)


QUERY = "authentication injective agreement"


def _query_active(root: Path, mode: str) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    env["HF_HUB_OFFLINE"] = "1"
    process = subprocess.run(
        [sys.executable, "-B", str(root / "tools/rag/query_hybrid_rag.py"),
         QUERY, "--top-k", "5", "--channel-mode", mode],
        cwd=root, env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=180, check=False,
    )
    if process.returncode:
        raise ValueError(f"active {mode} query failed: {process.stderr[-1200:]}")
    result = json.loads(process.stdout)
    if not result.get("hits"):
        raise ValueError(f"active {mode} query returned no hits")
    return {
        "mode": mode,
        "query": QUERY,
        "hits": len(result["hits"]),
        "template_channel": int(result["channels"]["property_template_bm25"]),
        "governance_corpus_hash": result["governance"]["corpus_hash"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--staged-template-library-root", type=Path, required=True)
    parser.add_argument("--staged-governance-root", type=Path, required=True)
    parser.add_argument("--staged-semantic-root", type=Path, required=True)
    parser.add_argument("--staged-neural-root", type=Path, required=True)
    parser.add_argument("--archive-tag", required=True)
    parser.add_argument("--expected-governance-corpus-hash", required=True)
    parser.add_argument("--services-stopped", action="store_true",
                        help="Affirm that service and retrieval processes have been stopped")
    args = parser.parse_args()
    if not args.services_stopped:
        parser.error("--services-stopped is required for four-directory activation")
    if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", args.archive_tag) is None:
        parser.error("--archive-tag must be a short lowercase name")
    if re.fullmatch(r"[0-9a-f]{64}", args.expected_governance_corpus_hash) is None:
        parser.error("--expected-governance-corpus-hash must be a SHA-256 digest")
    os.environ["HF_HUB_OFFLINE"] = "1"

    root = args.repository_root.resolve()
    kb = root / "knowledge_base"
    active = {
        "template": kb / "security_property_templates",
        "governance": kb / "governance",
        "semantic": kb / "hybrid_retrieval",
        "neural": kb / "vector_store",
    }
    stage = {
        "template": args.staged_template_library_root,
        "governance": args.staged_governance_root,
        "semantic": args.staged_semantic_root,
        "neural": args.staged_neural_root,
    }
    archives = {
        key: kb / f"{active[key].name}-archive-{args.archive_tag}"
        for key in active
    }
    pairs = [(active[key], stage[key], archives[key]) for key in active]
    try:
        staged = validate_template_promotion_bundle(
            root, stage["template"], stage["governance"],
            stage["semantic"], stage["neural"],
            model_cache=stage["neural"] / "model_cache",
        )
        if staged["governance_corpus_hash"] != args.expected_governance_corpus_hash:
            raise ValueError("expected governance corpus hash does not match staged bundle")

        # Preserve a known-valid old version for automatic rollback.
        from sylph_tr.rag.governance_bundle import validate_governance_bundle
        validate_governance_bundle(root, active["governance"])
        _query_active(root, "bm25_only")
        _query_active(root, "hybrid")

        def after_switch() -> dict:
            verified = validate_template_promotion_bundle(
                root, active["template"], active["governance"],
                active["semantic"], active["neural"],
                model_cache=active["neural"] / "model_cache",
            )
            if verified["governance_corpus_hash"] != args.expected_governance_corpus_hash:
                raise ValueError("activated governance corpus hash differs from expected")
            queries = [_query_active(root, mode) for mode in ("bm25_only", "hybrid")]
            if any(row["template_channel"] < 1 for row in queries):
                raise ValueError("activated template channel returned no bound templates")
            if any(row["governance_corpus_hash"] != verified["governance_corpus_hash"] for row in queries):
                raise ValueError("activated query governance corpus mismatch")
            return {
                **verified,
                "status": "activated_legacy_template_bundle",
                "archived_previous_roots": {key: str(path) for key, path in archives.items()},
                "queries": queries,
                "formal_public_card_release_activated": False,
            }

        report = switch_stage_directories(pairs, after_switch=after_switch)
    except (OSError, ValueError, KeyError, IndexError, TypeError, sqlite3.DatabaseError,
            subprocess.TimeoutExpired, RuntimeError) as exc:
        print(json.dumps({"status": "failed", "reason": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
