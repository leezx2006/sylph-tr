#!/usr/bin/env python3
"""Refresh size/hash bindings for the generated active runtime snapshot."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "knowledge_base/distribution-manifest.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    payload = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for row in payload["git_lfs"]["artifacts"]:
        path = ROOT / row["path"]
        row["bytes"] = path.stat().st_size
        row["sha256"] = sha256_file(path)
    MANIFEST.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(json.dumps({"manifest": str(MANIFEST), "artifacts": payload["git_lfs"]["artifacts"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
