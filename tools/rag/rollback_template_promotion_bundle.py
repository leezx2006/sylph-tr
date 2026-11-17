"""Restore a verified historical legacy RAG bundle while preserving the current one.

This rollback intentionally restores default-denied historical templates. It does
not change reviewed public-card release or formal admission state.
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
    switch_stage_directories, validate_historical_template_bundle,
    validate_template_promotion_bundle,
)


def _query_active(root: Path, mode: str) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    env["HF_HUB_OFFLINE"] = "1"
    process = subprocess.run(
        [sys.executable, "-B", str(root / "tools/rag/query_hybrid_rag.py"),
         "authentication injective agreement", "--top-k", "5", "--channel-mode", mode],
        cwd=root, env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=180, check=False,
    )
    if process.returncode:
        raise ValueError(f"historical active {mode} query failed: {process.stderr[-1200:]}")
    result = json.loads(process.stdout)
    if not result.get("hits"):
        raise ValueError(f"historical active {mode} query returned no hits")
    return {
        "mode": mode,
        "hits": len(result["hits"]),
        "template_channel": int(result["channels"]["property_template_bm25"]),
        "governance_corpus_hash": result["governance"]["corpus_hash"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--archived-template-library-root", type=Path, required=True)
    parser.add_argument("--archived-governance-root", type=Path, required=True)
    parser.add_argument("--archived-semantic-root", type=Path, required=True)
    parser.add_argument("--archived-neural-root", type=Path, required=True)
    parser.add_argument("--archive-tag", required=True)
    parser.add_argument("--expected-governance-corpus-hash", required=True)
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--services-stopped", action="store_true")
    args = parser.parse_args()
    if not args.preflight_only and not args.services_stopped:
        parser.error("--services-stopped is required for four-directory rollback")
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
    historical = {
        "template": args.archived_template_library_root,
        "governance": args.archived_governance_root,
        "semantic": args.archived_semantic_root,
        "neural": args.archived_neural_root,
    }
    archives = {
        key: kb / f"{active[key].name}-archive-{args.archive_tag}"
        for key in active
    }
    pairs = [(active[key], historical[key], archives[key]) for key in active]
    try:
        old = validate_historical_template_bundle(
            root, historical["template"], historical["governance"],
            historical["semantic"], historical["neural"],
            model_cache=historical["neural"] / "model_cache",
        )
        if old["governance_corpus_hash"] != args.expected_governance_corpus_hash:
            raise ValueError("expected historical governance corpus hash mismatch")
        current = validate_template_promotion_bundle(
            root, active["template"], active["governance"],
            active["semantic"], active["neural"],
            model_cache=active["neural"] / "model_cache",
        )
        if args.preflight_only:
            report = {
                "status": "preflight_valid_historical_rollback",
                "historical": old,
                "current_governance_corpus_hash": current["governance_corpus_hash"],
                "formal_public_card_release_activated": False,
            }
        else:
            before_queries = [_query_active(root, mode) for mode in ("bm25_only", "hybrid")]
            if any(row["template_channel"] < 1 for row in before_queries):
                raise ValueError("current bound template bundle is not active")

            def after_switch() -> dict:
                restored = validate_historical_template_bundle(
                    root, active["template"], active["governance"],
                    active["semantic"], active["neural"],
                    model_cache=active["neural"] / "model_cache",
                )
                if restored["governance_corpus_hash"] != args.expected_governance_corpus_hash:
                    raise ValueError("restored historical governance corpus hash mismatch")
                queries = [_query_active(root, mode) for mode in ("bm25_only", "hybrid")]
                if any(row["template_channel"] != 0
                       or row["governance_corpus_hash"] != restored["governance_corpus_hash"]
                       for row in queries):
                    raise ValueError("historical rollback did not restore default-denied templates")
                preserved = validate_template_promotion_bundle(
                    root, archives["template"], archives["governance"],
                    archives["semantic"], archives["neural"],
                    model_cache=archives["neural"] / "model_cache",
                )
                if preserved["governance_corpus_hash"] != current["governance_corpus_hash"]:
                    raise ValueError("newer bundle archive changed during rollback")
                return {
                    **restored,
                    "status": "restored_historical_default_denied",
                    "preserved_newer_roots": {key: str(path) for key, path in archives.items()},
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
