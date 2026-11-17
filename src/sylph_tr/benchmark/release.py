"""Verified release identity for runtime and evidence provenance."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tree_hash(files: list[dict[str, str]]) -> str:
    canonical = json.dumps(
        files, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return _sha256_bytes(canonical)


RUNTIME_CLOSURE_DIRECTORIES = (
    "src",
    "apps/benchmark-web/app",
    "apps/benchmark-web/build",
    "apps/benchmark-web/public",
    "apps/benchmark-web/worker",
    "apps/benchmark-web/.openai",
    "deploy",
    "configs",
    "knowledge_base/governance",
)
RUNTIME_TOP_LEVEL_SUFFIXES = (".json", ".yaml", ".yml", ".toml", ".ts", ".mjs", ".js", ".cjs")
RUNTIME_IGNORED_NAMES = {"next-env.d.ts", "tsconfig.tsbuildinfo"}


def runtime_closure_files(repository_root: Path) -> set[str]:
    """Return executable/configuration files that must be closed by a release."""

    root = repository_root.resolve()
    discovered: set[str] = {"pyproject.toml"} if (root / "pyproject.toml").is_file() else set()
    for relative_root in RUNTIME_CLOSURE_DIRECTORIES:
        directory = root / relative_root
        if not directory.is_dir():
            continue
        for target in directory.rglob("*"):
            if (
                "__pycache__" in target.parts
                or any(part.endswith(".egg-info") for part in target.parts)
                or target.suffix in {".pyc", ".pyo"}
            ):
                continue
            if target.is_file() or target.is_symlink():
                discovered.add(target.relative_to(root).as_posix())
    web_root = root / "apps" / "benchmark-web"
    if web_root.is_dir():
        for target in web_root.iterdir():
            if (
                target.is_file()
                and target.name not in RUNTIME_IGNORED_NAMES
                and target.name.endswith(RUNTIME_TOP_LEVEL_SUFFIXES)
            ):
                discovered.add(target.relative_to(root).as_posix())
    return discovered


@dataclass(frozen=True)
class ReleaseIdentity:
    manifest_path: str | None
    build_id: str | None
    git_commit: str | None
    source_tree_sha256: str | None
    manifest_sha256: str | None
    verified: bool
    blockers: tuple[str, ...]

    @classmethod
    def load(cls, repository_root: Path) -> "ReleaseIdentity":
        configured = os.environ.get("SYLPH_TR_RELEASE_MANIFEST", "").strip()
        path = Path(configured).expanduser() if configured else repository_root / "release-manifest.json"
        path = path.resolve()
        if not path.is_file():
            return cls(
                manifest_path=str(path), build_id=None, git_commit=None,
                source_tree_sha256=None, manifest_sha256=None, verified=False,
                blockers=("release_manifest.missing",),
            )
        manifest_bytes = path.read_bytes()
        try:
            payload = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return cls(
                manifest_path=str(path), build_id=None, git_commit=None,
                source_tree_sha256=None,
                manifest_sha256=_sha256_bytes(manifest_bytes), verified=False,
                blockers=("release_manifest.invalid_json",),
            )
        if not isinstance(payload, Mapping) or payload.get("schema_version") != "1.0":
            return cls(
                manifest_path=str(path), build_id=None, git_commit=None,
                source_tree_sha256=None,
                manifest_sha256=_sha256_bytes(manifest_bytes), verified=False,
                blockers=("release_manifest.invalid_schema",),
            )
        rows = payload.get("files")
        declared_tree = payload.get("source_tree_sha256")
        build_id = payload.get("build_id")
        blockers: list[str] = []
        normalized: list[dict[str, str]] = []
        if not isinstance(rows, list) or not isinstance(declared_tree, str):
            blockers.append("release_manifest.files_invalid")
        else:
            root = repository_root.resolve()
            declared_paths: set[str] = set()
            for row in rows:
                if not isinstance(row, Mapping):
                    blockers.append("release_manifest.file_entry_invalid")
                    continue
                relative = row.get("path")
                expected = row.get("sha256")
                if not isinstance(relative, str) or not isinstance(expected, str):
                    blockers.append("release_manifest.file_entry_invalid")
                    continue
                canonical_relative = relative.replace("\\", "/")
                if (
                    canonical_relative != relative
                    or canonical_relative.startswith("/")
                    or any(part in {"", ".", ".."} for part in canonical_relative.split("/"))
                    or not re.fullmatch(r"[0-9a-f]{64}", expected)
                ):
                    blockers.append("release_manifest.file_entry_invalid")
                    continue
                if canonical_relative in declared_paths:
                    blockers.append(f"release_manifest.file_duplicate:{canonical_relative}")
                    continue
                declared_paths.add(canonical_relative)
                unresolved_target = root / canonical_relative
                target = unresolved_target.resolve()
                if (
                    root not in target.parents
                    or unresolved_target.is_symlink()
                    or not target.is_file()
                ):
                    blockers.append(f"release_manifest.file_missing:{canonical_relative}")
                    continue
                actual = _sha256_bytes(target.read_bytes())
                normalized.append({"path": canonical_relative, "sha256": actual})
                if actual != expected:
                    blockers.append(f"release_manifest.file_hash_mismatch:{canonical_relative}")
            for unexpected in sorted(runtime_closure_files(root) - declared_paths):
                blockers.append(f"release_manifest.file_unexpected:{unexpected}")
            normalized.sort(key=lambda row: row["path"])
            if _tree_hash(normalized) != declared_tree:
                blockers.append("release_manifest.tree_hash_mismatch")
        expected_build = (
            f"sylph-{declared_tree[:16]}" if isinstance(declared_tree, str) else None
        )
        if build_id != expected_build:
            blockers.append("release_manifest.build_id_mismatch")
        return cls(
            manifest_path=str(path),
            build_id=str(build_id) if isinstance(build_id, str) else None,
            git_commit=(str(payload["git_commit"]) if isinstance(payload.get("git_commit"), str) else None),
            source_tree_sha256=(declared_tree if isinstance(declared_tree, str) else None),
            manifest_sha256=_sha256_bytes(manifest_bytes),
            verified=not blockers,
            blockers=tuple(blockers),
        )

    def public_dict(self) -> dict[str, Any]:
        return {
            "build_id": self.build_id,
            "git_commit": self.git_commit,
            "source_tree_sha256": self.source_tree_sha256,
            "manifest_sha256": self.manifest_sha256,
            "manifest_path": self.manifest_path,
            "verified": self.verified,
            "blockers": list(self.blockers),
        }


__all__ = ["ReleaseIdentity", "runtime_closure_files"]
