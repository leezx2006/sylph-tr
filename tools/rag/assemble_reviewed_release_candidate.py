#!/usr/bin/env python3
"""Assemble a v2 release candidate from pinned, externally reviewed decisions.

This checks files and review structure only. Human identity, source judgments,
host task-policy authority, and activation remain external acceptance gates.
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

from sylph_tr.rag.independent_review_packet import _source_passages  # noqa: E402
from sylph_tr.rag.reviewed_release_assembly import (  # noqa: E402
    assemble_reviewed_release_candidate,
)


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _pinned_json(path: Path, expected_sha256: str, label: str):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"{label} file differs from externally supplied SHA-256")
    return json.loads(raw.decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("packet", "catalog", "source-ledger", "decisions", "host-policy"):
        parser.add_argument(f"--{name}", type=Path, required=True)
        parser.add_argument(f"--expected-{name}-sha256", required=True)
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--release", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.release.exists():
            raise ValueError("reviewed release candidate path already exists")
        input_paths = {name: getattr(args, name.replace("-", "_"))
                       for name in ("packet", "catalog", "source-ledger",
                                    "decisions", "host-policy")}
        expected = {name: getattr(args, "expected_" + name.replace("-", "_") + "_sha256")
                    for name in input_paths}
        values = {name: _pinned_json(path, expected[name], name)
                  for name, path in input_paths.items()}
        release = assemble_reviewed_release_candidate(
            packet=values["packet"], catalog=values["catalog"],
            source_ledger=values["source-ledger"],
            decisions=values["decisions"], host_policy=values["host-policy"],
            repository_root=args.repository_root, release_id=args.release_id)
        if any(_file_sha256(path) != expected[name]
               for name, path in input_paths.items()):
            raise ValueError("review assembly input changed during processing")
        if values["packet"]["passages"] != _source_passages(
                values["source-ledger"], args.repository_root.resolve()):
            raise ValueError("review assembly source files changed during processing")
        args.release.parent.mkdir(parents=True, exist_ok=True)
        with args.release.open("x", encoding="utf-8") as stream:
            json.dump(release, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({"release": str(args.release),
                          "release_file_sha256": _file_sha256(args.release),
                          "release_sha256": release["release_sha256"],
                          "accepted_card_count": len(release["documents"]),
                          "excluded_card_count": (len(values["packet"]["cards"])
                                                  - len(release["documents"])),
                          "decisions_file_sha256": expected["decisions"],
                          "admission_scope": "structural_candidate_only_external_review_and_activation_required"},
                         ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError, RuntimeError) as exc:
        print(f"reviewed release candidate assembly rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
