#!/usr/bin/env python3
"""Build a deterministic ZIP containing the Paper A formal proof artifact."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path, PurePosixPath
import os
import sys
import zipfile


SCRIPT = Path(__file__).resolve()
CORE = SCRIPT.parents[2]
REPOSITORY = SCRIPT.parents[4]
ARTIFACT = CORE / "artifact"
VERSION = "0.1.0"
PACKAGE_NAME = f"paper-a-formal-proof-artifact-v{VERSION}"


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def release_paths() -> list[str]:
    values: list[str] = []
    for raw in (ARTIFACT / "release-files.txt").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        normalized = PurePosixPath(line)
        if normalized.is_absolute() or ".." in normalized.parts:
            raise ValueError(f"unsafe release path: {line}")
        values.append(normalized.as_posix())
    if len(values) != len(set(values)):
        raise ValueError("release-files.txt contains duplicates")
    return values


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=REPOSITORY / "dist" / f"{PACKAGE_NAME}.zip",
    )
    parser.add_argument(
        "--submission",
        action="store_true",
        help="require and include the repository-owner LICENSE file",
    )
    args = parser.parse_args()

    files = release_paths()
    license_path = REPOSITORY / "LICENSE"
    if args.submission and not license_path.is_file():
        print(
            "REFUSED: submission archive requires a repository-owner LICENSE file",
            file=sys.stderr,
        )
        return 2
    if args.submission:
        files.append("LICENSE")

    missing = [relative for relative in files if not (REPOSITORY / relative).is_file()]
    if missing:
        for relative in missing:
            print(f"MISSING: {relative}", file=sys.stderr)
        return 2

    entries: list[tuple[str, bytes]] = []
    for relative in sorted(files):
        entries.append((relative, (REPOSITORY / relative).read_bytes()))

    checksum_lines = [f"{sha256_bytes(payload)}  {relative}" for relative, payload in entries]
    checksum_payload = ("\n".join(checksum_lines) + "\n").encode("utf-8")
    entries.append(("ARCHIVE_CONTENTS.sha256", checksum_payload))

    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_suffix(args.output.suffix + ".tmp")
    if temporary.exists():
        temporary.unlink()

    source_epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "1787414400"))
    import datetime

    timestamp = datetime.datetime.fromtimestamp(source_epoch, tz=datetime.timezone.utc)
    zip_time = (
        max(1980, timestamp.year),
        timestamp.month,
        timestamp.day,
        timestamp.hour,
        timestamp.minute,
        timestamp.second - timestamp.second % 2,
    )
    with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for relative, payload in entries:
            info = zipfile.ZipInfo(f"{PACKAGE_NAME}/{relative}", date_time=zip_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, payload)
    temporary.replace(args.output)

    print(f"Archive: {args.output}")
    print(f"Files: {len(entries)}")
    print(f"SHA-256: {hashlib.sha256(args.output.read_bytes()).hexdigest()}")
    print("Submission-ready license check: " + ("passed" if args.submission else "not requested"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
