"""Fetch only licensed, commit-pinned GitHub protocol-model sources.

The command is intentionally fail-closed: it never updates an existing
checkout, never checks out a moving branch, and never ingests an unpinned or
unlicensed source.  A second run verifies the existing checkout instead.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
FULL_SHA = re.compile(r"[0-9a-f]{40}\Z")


def _git(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=cwd, text=True, encoding="utf-8", errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )


def fetch(manifest_path: Path, destination_root: Path, selected: set[str]) -> dict:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    destination_root.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []
    for source in manifest["sources"]:
        source_id = str(source["source_id"])
        if selected and source_id not in selected:
            continue
        revision = source.get("revision")
        license_id = str(source.get("license") or "").strip()
        if source.get("ingestion_status") != "accepted_pinned":
            results.append({"source_id": source_id, "status": "skipped", "reason": "source_not_accepted_and_pinned"})
            continue
        if not license_id or not isinstance(revision, str) or not FULL_SHA.fullmatch(revision):
            results.append({"source_id": source_id, "status": "rejected", "reason": "missing_license_or_full_revision"})
            continue
        target = (destination_root / str(source["destination"])).resolve()
        if destination_root.resolve() not in target.parents:
            results.append({"source_id": source_id, "status": "rejected", "reason": "destination_escape"})
            continue
        if target.exists():
            if not (target / ".git").is_dir():
                results.append({"source_id": source_id, "status": "rejected", "reason": "existing_destination_is_not_git"})
                continue
            head = _git("rev-parse", "HEAD", cwd=target)
            observed = head.stdout.strip().splitlines()[-1] if head.returncode == 0 and head.stdout.strip() else ""
            status = "verified_existing" if observed == revision else "revision_mismatch"
            results.append({"source_id": source_id, "status": status, "expected_revision": revision, "observed_revision": observed, "path": str(target)})
            continue
        clone = _git("clone", "--no-checkout", "--filter=blob:none", str(source["repository"]), str(target))
        if clone.returncode != 0:
            results.append({"source_id": source_id, "status": "fetch_failed", "diagnostic": clone.stdout[-1200:]})
            continue
        checkout = _git("checkout", "--detach", revision, cwd=target)
        if checkout.returncode != 0:
            results.append({"source_id": source_id, "status": "checkout_failed", "diagnostic": checkout.stdout[-1200:], "path": str(target)})
            continue
        observed = _git("rev-parse", "HEAD", cwd=target).stdout.strip().splitlines()[-1]
        results.append({"source_id": source_id, "status": "fetched" if observed == revision else "revision_mismatch", "expected_revision": revision, "observed_revision": observed, "path": str(target)})
    return {"schema_version": "sylph-tr.github-protocol-fetch/1.0", "manifest": str(manifest_path.resolve()), "results": results}


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch pinned, licensed protocol repositories")
    parser.add_argument("source_ids", nargs="*")
    parser.add_argument("--manifest", type=Path, default=ROOT / "knowledge_base/protocol_census/source_manifest.json")
    parser.add_argument("--destination", type=Path, default=ROOT / "knowledge_base/protocol_census/sources")
    parser.add_argument("--report", type=Path, default=ROOT / "artifacts/protocol-census-pinned/source_fetch_report.json")
    args = parser.parse_args()
    report = fetch(args.manifest, args.destination, set(args.source_ids))
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if any(row["status"] in {"rejected", "fetch_failed", "checkout_failed", "revision_mismatch"} for row in report["results"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
