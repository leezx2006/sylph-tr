#!/usr/bin/env python3
"""Materialize the pinned CrypFormBench snapshot and verify its provenance."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import time
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parents[2]
PROVENANCE = ROOT / "benchmark" / "PROVENANCE.json"
TARGET = ROOT / "benchmark" / "upstream"
SNAPSHOT_HASHES = ROOT / "benchmark" / "SNAPSHOT.sha256"
USER_AGENT = "sylph-tr-reproducible-benchmark-fetch/1.0"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def snapshot_stats(root: Path) -> dict[str, int]:
    files = [path for path in root.rglob("*") if path.is_file()]
    return {"files": len(files), "bytes": sum(path.stat().st_size for path in files)}


def canonical_sha256(path: Path) -> str:
    data = path.read_bytes()
    if b"\0" not in data:
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            pass
        else:
            data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def snapshot_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): canonical_sha256(path)
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def load_expected_hashes() -> dict[str, str]:
    expected: dict[str, str] = {}
    for line in SNAPSHOT_HASHES.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, relative = line.split("  ", 1)
        expected[relative] = digest
    return expected


def verify_snapshot(root: Path, provenance: dict[str, object]) -> dict[str, object]:
    stats = snapshot_stats(root) if root.is_dir() else {"files": 0, "bytes": 0}
    errors: list[str] = []
    if stats["files"] != provenance["snapshot_file_count"]:
        errors.append(
            f"file count mismatch: {stats['files']} != {provenance['snapshot_file_count']}"
        )
    actual_hashes = snapshot_hashes(root) if root.is_dir() else {}
    expected_hashes = load_expected_hashes()
    if actual_hashes != expected_hashes:
        missing = sorted(set(expected_hashes) - set(actual_hashes))
        unexpected = sorted(set(actual_hashes) - set(expected_hashes))
        changed = sorted(
            path for path in set(expected_hashes).intersection(actual_hashes)
            if expected_hashes[path] != actual_hashes[path]
        )
        errors.append(
            "snapshot content hashes differ: "
            f"missing={missing[:3]}, unexpected={unexpected[:3]}, changed={changed[:3]}"
        )
    return {
        "ok": not errors,
        "commit": provenance["commit"],
        "git_tree": provenance["git_tree"],
        "snapshot": stats,
        "errors": errors,
    }


def download(url: str, target: Path, *, attempts: int = 4) -> None:
    error: Exception | None = None
    for attempt in range(attempts):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=240) as response, target.open("wb") as stream:
                shutil.copyfileobj(response, stream)
            return
        except Exception as exc:  # pragma: no cover - depends on network
            error = exc
            if target.exists():
                target.unlink()
            time.sleep(min(8, 2**attempt))
    raise RuntimeError(f"download failed after {attempts} attempts: {error}")


def materialize(target: Path, provenance: dict[str, object], cache: Path | None) -> None:
    url = str(provenance["distribution_archive_url"])
    expected_archive = str(provenance["distribution_archive_sha256"])
    with tempfile.TemporaryDirectory(prefix="crypformbench-fetch-") as temp_name:
        temporary = Path(temp_name)
        archive = cache or temporary / "CrypFormBench.zip"
        archive.parent.mkdir(parents=True, exist_ok=True)
        if not archive.is_file() or sha256_file(archive) != expected_archive:
            download(url, archive)
        digest = sha256_file(archive)
        if digest != expected_archive:
            raise RuntimeError(f"archive SHA-256 mismatch: {digest}")
        extracted = temporary / "expanded"
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(extracted)
        roots = [path for path in extracted.iterdir() if path.is_dir()]
        if len(roots) != 1:
            raise RuntimeError("unexpected archive layout")
        candidate = roots[0]
        report = verify_snapshot(candidate, provenance)
        if not report["ok"]:
            raise RuntimeError("extracted snapshot failed integrity checks: " + "; ".join(report["errors"]))
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            shutil.rmtree(target)
        shutil.move(str(candidate), str(target))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-only", action="store_true")
    parser.add_argument("--cache", type=Path)
    parser.add_argument("--write-hash-manifest", action="store_true")
    args = parser.parse_args()
    provenance = json.loads(PROVENANCE.read_text(encoding="utf-8"))
    if args.write_hash_manifest:
        stats = snapshot_stats(TARGET)
        if stats["files"] != provenance["snapshot_file_count"]:
            raise SystemExit("refusing to hash a snapshot with the wrong file count")
        hashes = snapshot_hashes(TARGET)
        SNAPSHOT_HASHES.write_text(
            "".join(f"{digest}  {relative}\n" for relative, digest in hashes.items()),
            encoding="utf-8",
            newline="\n",
        )
        print(f"wrote {len(hashes)} hashes to {SNAPSHOT_HASHES}")
        return 0
    report = verify_snapshot(TARGET, provenance)
    if not report["ok"] and not args.verify_only:
        materialize(TARGET, provenance, args.cache)
        report = verify_snapshot(TARGET, provenance)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
