#!/usr/bin/env python3
"""Freeze source-family-separated query splits before gold labels are supplied."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.frozen_family_split import build_frozen_family_split_spec  # noqa: E402
from sylph_tr.rag.source_ledger import verify_source_ledger  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-packet", type=Path, required=True)
    parser.add_argument("--packet-manifest", type=Path, required=True)
    parser.add_argument("--expected-packet-manifest-sha256", required=True)
    parser.add_argument("--source-ledger", type=Path, required=True)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--split-plan", type=Path, required=True)
    parser.add_argument("--prior-comparison", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.output.exists():
            raise ValueError("frozen split output already exists")
        if _sha256(args.packet_manifest) != args.expected_packet_manifest_sha256:
            raise ValueError("review packet manifest differs from external expected SHA-256")
        manifest = json.loads(args.packet_manifest.read_text(encoding="utf-8"))
        if (manifest.get("schema_version") != "sylph-tr.rag-review-packet-files/1.0"
                or manifest.get("files_sha256", {}).get("review-packet.json") !=
                   _sha256(args.review_packet)):
            raise ValueError("review packet bytes differ from pinned manifest")
        if not verify_source_ledger(args.source_ledger,
                                    root=args.repository_root)["ok"]:
            raise ValueError("source ledger files or passages failed verification")
        packet = json.loads(args.review_packet.read_text(encoding="utf-8"))
        ledger = json.loads(args.source_ledger.read_text(encoding="utf-8"))
        plan = json.loads(args.split_plan.read_text(encoding="utf-8"))
        prior_comparison = json.loads(args.prior_comparison.read_text(encoding="utf-8"))
        spec = build_frozen_family_split_spec(packet, ledger, plan, prior_comparison)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(spec, ensure_ascii=False, indent=2) + "\n",
                               encoding="utf-8")
        print(json.dumps({"output": str(args.output),
                          "sha256": _sha256(args.output),
                          "query_count": spec["query_count"],
                          "split_counts": spec["split_counts"],
                          "evaluation_scope": spec["evaluation_scope"],
                          "status": spec["status"]}, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as exc:
        print(f"query split freeze rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
