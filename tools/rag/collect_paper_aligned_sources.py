"""Collect the compact, licensed source set used by the active Tamarin RAG index."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import time
import urllib.request
import zipfile


ROOT = Path(__file__).resolve().parents[2]
KB = ROOT / "knowledge_base"
USER_AGENT = "sylph-tr-paper-aligned-collector/1.0"

CRYPFORMBENCH_FILES = [
    "README.md",
    "LICENSE",
    "datasets/README.md",
    "datasets/generation/spthy_datasets_data_eng_100.json",
    "datasets/generation/spthy_datasets_logic_map_100.json",
    "datasets/completion/spthy_com_datasets_data_eng_100.json",
    "datasets/correction/spthy_corr_error_datasets_data_eng_100.json",
    "datasets/correction/spthy_corr_false_datasets_data_eng_100.json",
    "datasets/interpretation/spthy_inters_datasets_data_eng_100.json",
    "datasets/transformation/trans_datasets_data_eng_100.json",
    "datasets/transformation/README.md",
]

RAW_FILES = [
    *[
        (
            f"https://raw.githubusercontent.com/Secbrain/CrypFormBench/main/{name}",
            KB / "sources/crypformbench" / name,
            "CrypFormBench",
            "GPL-3.0",
        )
        for name in CRYPFORMBENCH_FILES
    ],
    (
        "https://raw.githubusercontent.com/SoundVerification/wireguard/main/wireguard/model/wireguard.spthy",
        KB / "sources/curated-github/soundverification-wireguard/wireguard/model/wireguard.spthy",
        "SoundVerification/wireguard",
        "MPL-2.0",
    ),
    (
        "https://raw.githubusercontent.com/SoundVerification/wireguard/main/dh/model/dh.spthy",
        KB / "sources/curated-github/soundverification-wireguard/dh/model/dh.spthy",
        "SoundVerification/wireguard",
        "MPL-2.0",
    ),
    (
        "https://raw.githubusercontent.com/SoundVerification/wireguard/main/LICENSE",
        KB / "sources/curated-github/soundverification-wireguard/LICENSE",
        "SoundVerification/wireguard",
        "MPL-2.0",
    ),
    (
        "https://raw.githubusercontent.com/SoundVerification/wireguard/main/README.md",
        KB / "sources/curated-github/soundverification-wireguard/README.md",
        "SoundVerification/wireguard",
        "MPL-2.0",
    ),
]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str, *, attempts: int = 5) -> bytes:
    error: Exception | None = None
    for attempt in range(attempts):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=240) as response:
                return response.read()
        except Exception as exc:  # network failures differ by platform
            error = exc
            time.sleep(min(8, 2 ** attempt))
    raise RuntimeError(f"download failed after {attempts} attempts: {url}: {error}")


def write_download(url: str, target: Path, *, refresh: bool) -> tuple[bytes, bool]:
    if target.is_file() and target.stat().st_size and not refresh:
        return target.read_bytes(), False
    data = fetch(url)
    if target.suffix.lower() == ".json":
        json.loads(data.decode("utf-8"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return data, True


def collect_bluetooth(*, refresh: bool) -> list[dict[str, object]]:
    url = "https://codeload.github.com/OSUSecLab/bluetooth-pairing-formal-verification/zip/refs/heads/main"
    archive = KB / "sources/_downloads/bluetooth-pairing-formal-verification.zip"
    data, downloaded = write_download(url, archive, refresh=refresh)
    target_root = (KB / "sources/curated-github/bluetooth-pairing-formal-verification").resolve()
    target_root.mkdir(parents=True, exist_ok=True)
    extracted = 0
    with zipfile.ZipFile(archive) as bundle:
        for entry in bundle.infolist():
            parts = Path(entry.filename).parts[1:]
            if not parts or entry.is_dir():
                continue
            relative = Path(*parts)
            if relative.suffix.lower() != ".spthy" and relative.name not in {"LICENSE", "README.md"}:
                continue
            destination = (target_root / relative).resolve()
            if target_root not in destination.parents:
                raise ValueError(f"unsafe archive path: {entry.filename}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(bundle.read(entry))
            extracted += 1
    return [{
        "name": "OSUSecLab/bluetooth-pairing-formal-verification",
        "url": url,
        "local_path": archive.relative_to(ROOT).as_posix(),
        "license": "MIT",
        "sha256": digest(data),
        "bytes": len(data),
        "downloaded": downloaded,
        "selected_files_extracted": extracted,
    }]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()
    records: list[dict[str, object]] = []
    for url, target, family, license_id in RAW_FILES:
        data, downloaded = write_download(url, target, refresh=args.refresh)
        records.append({
            "name": family,
            "url": url,
            "local_path": target.relative_to(ROOT).as_posix(),
            "license": license_id,
            "sha256": digest(data),
            "bytes": len(data),
            "downloaded": downloaded,
        })
    records.extend(collect_bluetooth(refresh=args.refresh))
    payload = {
        "schema_version": "1.0",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sources": records,
        "note": "Run build_tamarin_knowledge_base.py separately if the official Tamarin snapshot is absent.",
    }
    target = KB / "collection_manifest.json"
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
