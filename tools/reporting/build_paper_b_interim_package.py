"""Build a hash-bound V4 package while the paid provider matrix is incomplete."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import zipfile


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "artifacts" / "paper-b-full"
PDF = ROOT / "output" / "pdf" / "paper-b-v4-deterministic-interim.pdf"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def selected_files() -> list[Path]:
    explicit = [
        ROOT / "benchmarks" / "paper-b" / "full-experiment-v4.json",
        OUT / "prefix-benchmark-v4.json",
        OUT / "prefix-benchmark-lean-v4.json",
        OUT / "certificate-benchmark-v4.json",
        OUT / "gold-tamarin-v4.json",
        PDF,
        ROOT / "docs" / "research" / "paper-b-experiment-amendments.md",
        ROOT / "docs" / "research" / "paper-b-literature-ledger.md",
    ]
    trees = [
        ROOT / "paper" / "paper-b-tacas",
        ROOT / "formal",
    ]
    files = list(explicit)
    for tree in trees:
        files.extend(path for path in tree.rglob("*") if path.is_file())
    return sorted(
        {
            path.resolve()
            for path in files
            if path.is_file()
            and ".lake" not in path.parts
            and path.name not in {"MANIFEST.json", "main.aux", "main.bbl", "main.blg", "main.log", "main.out"}
        },
        key=lambda path: path.relative_to(ROOT).as_posix(),
    )


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    files = selected_files()
    manifest = {
        "schema_version": "sylph-tr.paper-b-interim-package/1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "status": "deterministic evidence complete; provider matrix incomplete",
        "experiment_sha256": "c700e8c53a3356900ff54ad11cf73bb9cbe233fccfed70f51751dd55291eb4e6",
        "provider_confirmatory_claims": False,
        "files": [
            {
                "path": path.relative_to(ROOT).as_posix(),
                "sha256": sha256(path),
                "bytes": path.stat().st_size,
            }
            for path in files
        ],
    }
    manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    manifest_path = OUT / "paper-b-v4-deterministic-interim-manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    archive = OUT / "paper-b-v4-deterministic-interim.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        bundle.writestr("INTERIM_MANIFEST.json", manifest_bytes)
        for path in files:
            bundle.write(path, path.relative_to(ROOT).as_posix())
    report = {
        "archive": str(archive),
        "archive_sha256": sha256(archive),
        "manifest": str(manifest_path),
        "files": len(files),
        "bytes": archive.stat().st_size,
    }
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
