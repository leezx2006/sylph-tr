"""Package a clean checkout, its materialized retrieval data and the V8 adapter."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile
import zipfile

from release_support import inspect, sha256_file


ROOT = Path(__file__).resolve().parents[2]
DERIVED_INDEXES = [
    Path("knowledge_base/security_property_templates/property_templates.sqlite3"),
    Path("knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3"),
]


def member_sha256(archive: zipfile.ZipFile, name: str) -> str:
    digest = hashlib.sha256()
    with archive.open(name) as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build(adapter: Path, destination: Path) -> None:
    destination = destination.resolve()
    if destination.is_relative_to(ROOT) or destination.exists():
        raise ValueError("Choose a new archive path outside the checkout")
    inventory = inspect(ROOT)
    if not inventory["ok"] or inventory["dirty_source"]:
        raise ValueError(f"A clean, materialized release checkout is required: {inventory['errors']}")
    manifest = json.loads((ROOT / "deploy/v8/model_manifest.json").read_text(encoding="utf-8"))
    expected = manifest["adapter_weights"]
    if adapter.stat().st_size != expected["bytes"] or sha256_file(adapter) != expected["sha256"]:
        raise ValueError("The adapter does not match the released V8 checkpoint")
    config = ROOT / "deploy/v8/adapter_config.json"
    indexes = {p.as_posix(): sha256_file(ROOT / p) for p in DERIVED_INDEXES}
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
        temporary_path = Path(temporary.name)
    try:
        with zipfile.ZipFile(temporary_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=4) as archive:
            for row in inventory["files"]:
                archive.write(ROOT / row["path"], row["path"])
            archive.writestr("release-snapshot.json", json.dumps(inventory, ensure_ascii=False, indent=2) + "\n")
            archive.write(adapter, ".local/models/v8/adapter_model.safetensors")
            archive.write(config, ".local/models/v8/adapter_config.json")
            for name in indexes:
                archive.write(ROOT / name, name)
            archive.writestr(".local/bundled-indexes.json", json.dumps(indexes, indent=2) + "\n")
        with zipfile.ZipFile(temporary_path) as archive:
            for row in inventory["files"]:
                if member_sha256(archive, row["path"]) != row["sha256"]:
                    raise ValueError(f"Archive member changed during packaging: {row['path']}")
            if json.loads(archive.read("release-snapshot.json")) != inventory:
                raise ValueError("Snapshot manifest mismatch")
            if json.loads(archive.read(".local/bundled-indexes.json")) != indexes:
                raise ValueError("Derived index manifest mismatch")
            for name, expected_digest in indexes.items():
                if member_sha256(archive, name) != expected_digest:
                    raise ValueError(f"Bundled index mismatch: {name}")
            if member_sha256(archive, ".local/models/v8/adapter_model.safetensors") != expected["sha256"]:
                raise ValueError("Bundled V8 weights changed")
            if archive.read(".local/models/v8/adapter_config.json") != config.read_bytes():
                raise ValueError("Bundled V8 weights or configuration changed")
        os.link(temporary_path, destination)
    finally:
        temporary_path.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    build(arguments.adapter, arguments.output)
    print(f"{sha256_file(arguments.output)}  {arguments.output.name}")
