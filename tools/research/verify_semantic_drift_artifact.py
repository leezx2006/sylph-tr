"""Verify a semantic-drift snapshot and its code bindings."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = ROOT / "benchmarks/semantic-drift/extended-v2-manifest.json"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(manifest_path: Path) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    checks: list[dict[str, Any]] = []

    def check(relative: str, expected: str) -> None:
        path = ROOT / relative
        observed = _sha256(path) if path.is_file() else None
        checks.append(
            {
                "path": relative,
                "passed": observed == expected,
                "expected_sha256": expected,
                "observed_sha256": observed,
            }
        )

    artifact = manifest["artifact"]
    check(str(artifact["path"]), str(artifact["sha256"]))
    for relative, expected in manifest.get("auxiliary_artifacts", {}).items():
        check(str(relative), str(expected))
    for relative, expected in manifest["source_files"].items():
        check(str(relative), str(expected))
    report_path = ROOT / str(artifact["path"])
    bound_field = str(artifact.get("bound_hash_field") or "semantic_result_sha256")
    expected_bound_hash = str(
        artifact.get("bound_hash") or artifact.get("semantic_result_sha256")
    )
    semantic_hash = None
    if report_path.is_file():
        semantic_hash = json.loads(report_path.read_text(encoding="utf-8")).get(bound_field)
    semantic_check = {
        "path": f"{artifact['path']}#{bound_field}",
        "passed": semantic_hash == expected_bound_hash,
        "expected_sha256": expected_bound_hash,
        "observed_sha256": semantic_hash,
    }
    checks.append(semantic_check)
    return {
        "schema_version": "sylph-tr.semantic-drift-verification/1.0",
        "passed": all(row["passed"] for row in checks),
        "manifest": str(manifest_path),
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    args = parser.parse_args()
    report = verify(args.manifest.resolve())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
