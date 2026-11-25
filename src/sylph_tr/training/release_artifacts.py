"""Hash-bound archival import. Never execute bundled code or load model weights."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile


@dataclass(frozen=True)
class ArchiveSpec:
    sha256: str
    bytes: int
    manifest_sha256: str
    member_limit: int = 20000
    unpacked_limit: int = 1024 * 1024 * 1024


def sha256_file(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def archive_path(name: str) -> str:
    if not isinstance(name, str) or "\x00" in name:
        raise ValueError("archive.unsafe_path")
    parts = name.split("/")
    if (not name or name.startswith("/") or "\\" in name or ":" in name
            or any(p in {"", ".", ".."} or p.rstrip(". ") != p for p in parts)
            or any(p.split(".")[0].upper() in {"CON", "PRN", "AUX", "NUL", *("COM"+str(i) for i in range(1,10)), *("LPT"+str(i) for i in range(1,10))} for p in parts)):
        raise ValueError("archive.unsafe_path")
    return PurePosixPath(name).as_posix()


def _manifest(data: bytes) -> dict[str, dict]:
    payload = json.loads(data)
    records = payload.get("files") if isinstance(payload, dict) else None
    if not isinstance(records, list) or len(records) > 20000:
        raise ValueError("archive.invalid_manifest")
    result, names = {}, set()
    for row in records:
        if not isinstance(row, dict) or set(row) != {"path", "bytes", "sha256"}:
            raise ValueError("archive.invalid_record")
        name = archive_path(row["path"])
        if name.casefold() in names or name == "backup_manifest.json":
            raise ValueError("archive.duplicate_record")
        if (type(row["bytes"]) is not int or not 0 <= row["bytes"] <= 256 * 1024 * 1024
                or not isinstance(row["sha256"], str) or len(row["sha256"]) != 64
                or any(c not in "0123456789abcdef" for c in row["sha256"])):
            raise ValueError("archive.invalid_record_identity")
        names.add(name.casefold())
        result[name] = row
    return result


def inspect_archive(archive: Path, spec: ArchiveSpec) -> dict:
    """Check every member, including excluded historical source/tool snapshots."""
    if archive.is_symlink() or archive.stat().st_size != spec.bytes or sha256_file(archive) != spec.sha256:
        raise ValueError("archive.identity_mismatch")
    records, names, total, manifest_data = {}, set(), 0, None
    with tarfile.open(archive, "r|gz") as bundle:
        for member in bundle:
            name = archive_path(member.name)
            total += member.size
            if (name.casefold() in names or not member.isfile() or member.size < 0
                    or member.size > 256 * 1024 * 1024 or total > spec.unpacked_limit
                    or len(names) >= spec.member_limit):
                raise ValueError("archive.member_rejected")
            names.add(name.casefold())
            stream = bundle.extractfile(member)
            digest, size = hashlib.sha256(), 0
            pieces = [] if name == "backup_manifest.json" else None
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(block)
                digest.update(block)
                if pieces is not None:
                    if size > 8 * 1024 * 1024:
                        raise ValueError("archive.manifest_too_large")
                    pieces.append(block)
            if size != member.size:
                raise ValueError("archive.truncated_member")
            if pieces is not None:
                manifest_data = b"".join(pieces)
            else:
                records[name] = {"path": name, "bytes": size, "sha256": digest.hexdigest()}
    if manifest_data is None or hashlib.sha256(manifest_data).hexdigest() != spec.manifest_sha256:
        raise ValueError("archive.manifest_identity_mismatch")
    if records != _manifest(manifest_data):
        raise ValueError("archive.member_manifest_mismatch")
    return {"archive_sha256": spec.sha256, "manifest_sha256": spec.manifest_sha256,
            "member_count": len(names), "unpacked_bytes": total, "files": records}


def install_archive(archive: Path, destination: Path, spec: ArchiveSpec) -> dict:
    """Extract only experiment material and base metadata into a new local tree."""
    archive, destination = archive.resolve(), destination.resolve()
    if destination.exists():
        raise ValueError("archive.destination_exists")
    checked = inspect_archive(archive, spec)  # No output exists until full validation.
    selected = {k: v for k, v in checked["files"].items()
                if k.startswith(("experiment/", "base_model_metadata/"))}
    for name in selected:
        if PurePosixPath(name).name.casefold() in {".env", "provider.env", "blind-oracle.json", "blind_oracle.json"}:
            raise ValueError("archive.private_member")
    destination.mkdir(parents=True)
    extracted = set()
    with tarfile.open(archive, "r|gz") as bundle:
        for member in bundle:
            if member.name not in selected and member.name != "backup_manifest.json":
                continue
            # The first pass validated types, names, duplicate paths and hashes.
            name = archive_path(member.name)
            if name in extracted or not member.isfile():
                raise ValueError("archive.changed_during_import")
            extracted.add(name)
            target = destination / name
            if not target.resolve().is_relative_to(destination):
                raise ValueError("archive.escape")
            target.parent.mkdir(parents=True, exist_ok=True)
            digest, count = hashlib.sha256(), 0
            with bundle.extractfile(member) as source, target.open("xb") as output:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    count += len(block)
                    digest.update(block)
                    output.write(block)
            expected = selected.get(name, {"bytes": member.size, "sha256": spec.manifest_sha256})
            if count != expected["bytes"] or digest.hexdigest() != expected["sha256"]:
                raise ValueError("archive.changed_during_import")
    if extracted != set(selected) | {"backup_manifest.json"} or sha256_file(archive) != spec.sha256:
        raise ValueError("archive.changed_during_import")
    receipt = {"schema_version": "sylph-tr.archival-import/1", "archive_sha256": spec.sha256,
               "manifest_sha256": spec.manifest_sha256, "archive_member_count": checked["member_count"],
               "files": list(selected.values()), "source_snapshot_merged": False,
               "bundled_tools_executed": False, "model_loaded": False,
               "historical_results_authoritative_for_current_code": False, "accepted": False}
    (destination / "import-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def verify_installation(destination: Path, spec: ArchiveSpec) -> dict:
    """Rehash original manifest and selected bytes, rather than trusting a receipt."""
    destination = destination.resolve()
    manifest = destination / "backup_manifest.json"
    if manifest.is_symlink() or sha256_file(manifest) != spec.manifest_sha256:
        raise ValueError("installation.manifest_mismatch")
    records = _manifest(manifest.read_bytes())
    selected = {k: v for k, v in records.items() if k.startswith(("experiment/", "base_model_metadata/"))}
    for name, row in selected.items():
        path = destination / name
        for parent in (path, *path.parents):
            if parent == destination:
                break
            if parent.is_symlink() or getattr(parent, "is_junction", lambda: False)():
                raise ValueError("installation.linked_path")
        if not path.resolve().is_relative_to(destination) or path.stat().st_size != row["bytes"] or sha256_file(path) != row["sha256"]:
            raise ValueError("installation.content_mismatch: " + name)
    return {"verified": True, "file_count": len(selected), "archive_sha256": spec.sha256,
            "manifest_sha256": spec.manifest_sha256, "model_loaded": False, "accepted": False}
