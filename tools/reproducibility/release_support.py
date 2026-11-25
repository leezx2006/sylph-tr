"""Release inventory and integrity checks; hashes are never proof authority."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

SCHEMA = "sylph-tr.release-snapshot/1"
PUBLIC_REFERENCE_PREFIX = "knowledge_base/sources/sylph-tr-phase2-models/"
PUBLIC_REFERENCE_PATHS = frozenset(PUBLIC_REFERENCE_PREFIX + name + ".spthy" for name in (
    "mlkem_handshake", "mls_group_key_update", "oauth_pkce_fixed", "openid4vci_holder_binding_fixed",
    "replay_repair_pattern", "signal_double_ratchet", "state_compromise_recovery", "tls13_handshake",
    "v2x_pseudonym_rotation"))
LOCAL_PARTS = {".git", ".local", ".cache", ".runtime", ".venv", ".venv-vector", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".wrangler", ".lake", ".next", ".vinext"}
LOCAL_PREFIXES = ("artifacts/", "output/", "runs/", "wandb/", "checkpoints/", "tmp/", "tamarin_check_results/", "benchmark/upstream/", "knowledge_base/sources/", "knowledge_base/protocol_census/sources/", "knowledge_base/vector_store/model_cache/", "knowledge_base/security_property_templates/validation_raw/", "apps/benchmark-web/dist/")
DERIVED = {"knowledge_base/vector_store/vectors.faiss", "knowledge_base/vector_store/metadata.sqlite3", "knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3", "knowledge_base/security_property_templates/property_templates.sqlite3"}
PRIVATE_NAMES = {".env", "provider.env", "id_rsa", "id_ed25519", ".vm_tamarin_ed25519", ".vm_tamarin_ed25519.pub", "blind-oracle.json", "blind_oracle.json"}
SECRET_PATTERNS = {
    "private_key_block": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    "github_token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b"),
    "provider_token": re.compile(rb"\bsk-proj-[A-Za-z0-9_-]{40,}\b"),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def safe_relative(relative: str) -> bool:
    return bool(PurePosixPath(relative).parts) and not relative.startswith("/") and "\\" not in relative and ":" not in relative and all(part not in {"", ".", ".."} for part in relative.split("/"))


def exclusion(relative: str) -> str | None:
    if not safe_relative(relative):
        return "unsafe_path"
    relative = relative.casefold()
    path = PurePosixPath(relative)
    if path.name in PRIVATE_NAMES or (path.name.startswith(".env.") and path.name != ".env.example"):
        return "private_or_hidden_input"
    if path.suffix.lower() in {".pem", ".p12", ".pfx", ".safetensors", ".ckpt", ".pth"}:
        return "private_or_model_binary"
    if any(part in LOCAL_PARTS or part.endswith(".egg-info") for part in path.parts):
        return "machine_local_path"
    if relative in PUBLIC_REFERENCE_PATHS:
        return None
    # paper_mechanisms/paper_neural publish only after validating and renaming
    # this staging directory. Forced tracked staging still fails inspect(),
    # like other generated/private inputs; unrelated .building paths are source.
    if (len(path.parts) >= 4 and path.parts[:2] == ('knowledge_base', 'paper_artifacts')
            and path.parts[3].endswith('.building')):
        return "generated_or_acquired_path"
    if relative.startswith(LOCAL_PREFIXES) or relative in DERIVED or relative.endswith((".pyc", ".tsbuildinfo")):
        return "generated_or_acquired_path"
    return None


def git(root: Path, *args: str, data: bytes | None = None) -> bytes:
    result = subprocess.run(["git", "-C", str(root), *args], input=data, capture_output=True, check=False,
                            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
    if result.returncode:
        raise ValueError("Git inventory failed: " + result.stderr.decode("utf-8", errors="replace").strip())
    return result.stdout


def candidates(root: Path) -> list[str]:
    return sorted({p.decode("utf-8") for p in git(root, "ls-files", "-c", "-o", "--exclude-standard", "-z").split(b"\0") if p})


def lfs_paths(root: Path, paths: list[str]) -> set[str]:
    if not paths:
        return set()
    fields = git(root, "check-attr", "-z", "--stdin", "filter", data=b"\0".join(p.encode() for p in paths) + b"\0").split(b"\0")
    return {fields[i].decode("utf-8") for i in range(0, len(fields) - 2, 3) if fields[i + 2] == b"lfs"}


def confined_file(root: Path, relative: str) -> Path:
    if not safe_relative(relative):
        raise ValueError("unsafe_path")
    path = root / relative
    current = path
    while current != root:
        st = current.lstat()
        if current.is_symlink() or getattr(st, "st_file_attributes", 0) & 1024:
            raise ValueError("linked_path")
        current = current.parent
    if not path.is_file() or not path.resolve().is_relative_to(root):
        raise ValueError("not_confined_regular_file")
    return path


def tree_digest(files: list[dict]) -> str:
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def check_public_references(root: Path) -> list[dict]:
    """Validate the existing public fixture contract without loading hidden answers."""
    dataset = root / "benchmarks/effectiveness/verifier-search-repair-v1.json"
    if not dataset.is_file():
        return []  # The inventory also supports small standalone Git fixtures.
    tasks = json.loads(dataset.read_text(encoding="utf-8"))["tasks"]
    required = {t["verified_reference_path"]: t["verified_reference_sha256"] for t in tasks
                if str(t.get("verified_reference_path", "")).startswith(PUBLIC_REFERENCE_PREFIX)}
    if set(required) != PUBLIC_REFERENCE_PATHS:
        return [{"code": "public_reference_allowlist_drift"}]
    errors = []
    for relative, expected in sorted(required.items()):
        try:
            path = confined_file(root, relative)
            if sha256_file(path) != expected:
                errors.append({"path": relative, "code": "public_reference_hash_mismatch"})
        except (ValueError, OSError):
            errors.append({"path": relative, "code": "public_reference_missing_or_unsafe"})
    return errors


def inspect(root: Path) -> dict:
    root = root.resolve()
    top = Path(git(root, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    if top != root:
        raise ValueError("Use the Git checkout root, or --snapshot for an exported tree")
    paths = candidates(root)
    lfs = lfs_paths(root, paths)
    errors, files, deleted = check_public_references(root), [], []
    for relative in paths:
        reason = exclusion(relative)
        if reason:
            errors.append({"path": relative, "code": reason})
            continue
        try:
            path = confined_file(root, relative)
        except FileNotFoundError:
            deleted.append(relative)
            continue
        except ValueError as exc:
            errors.append({"path": relative, "code": str(exc)})
            continue
        size = path.stat().st_size
        with path.open("rb") as stream:
            prefix = stream.read(128)
        if prefix.startswith(b"version https://git-lfs.github.com/spec/v1"):
            errors.append({"path": relative, "code": "unmaterialized_lfs_pointer"})
        if size >= 100 * 1024 * 1024 and relative not in lfs:
            errors.append({"path": relative, "code": "oversize_non_lfs_file"})
        # High-confidence patterns only; report paths/codes, never credential bytes.
        if size <= 8 * 1024 * 1024 and b"\0" not in prefix:
            content = path.read_bytes()
            for name, pattern in SECRET_PATTERNS.items():
                if pattern.search(content):
                    errors.append({"path": relative, "code": name})
        files.append({"path": relative, "bytes": size, "sha256": sha256_file(path), "lfs": relative in lfs})
    return {"schema_version": SCHEMA, "ok": not errors,
            "git_commit": git(root, "rev-parse", "HEAD").decode().strip(),
            "dirty_source": bool(git(root, "status", "--porcelain=v1", "-z")),
            "files": files, "file_count": len(files), "bytes": sum(f["bytes"] for f in files),
            "source_tree_sha256": tree_digest(files), "deleted_paths": deleted, "errors": errors,
            "checks_scope": "Current Git candidates; credential patterns in files <=8 MiB; no history or license certification.",
            "proof_or_acceptance_authority": False}


def verify_snapshot(root: Path) -> dict:
    root = root.resolve()
    payload = json.loads((root / "release-snapshot.json").read_text(encoding="utf-8"))
    if payload.get("schema_version") != SCHEMA or not isinstance(payload.get("files"), list):
        raise ValueError("Unsupported release manifest")
    seen, errors = set(), []
    for record in payload["files"]:
        relative = record["path"]
        if relative in seen or exclusion(relative):
            raise ValueError("Duplicate or forbidden manifest path")
        seen.add(relative)
        try:
            path = confined_file(root, relative)
            if path.stat().st_size != record["bytes"] or sha256_file(path) != record["sha256"]:
                errors.append({"path": relative, "code": "content_mismatch"})
        except (ValueError, OSError) as exc:
            errors.append({"path": relative, "code": type(exc).__name__})
    if len(seen) != payload.get("file_count") or tree_digest(payload["files"]) != payload.get("source_tree_sha256"):
        errors.append({"code": "manifest_identity_mismatch"})
    for directory, names, filenames in os.walk(root, followlinks=False):
        parent = Path(directory)
        for name in list(names):
            item = parent / name
            rel = item.relative_to(root).as_posix()
            if exclusion(rel + "/placeholder"):
                names.remove(name)
            elif item.is_symlink() or getattr(item.lstat(), "st_file_attributes", 0) & 1024:
                names.remove(name)
                errors.append({"path": rel, "code": "unexpected_link"})
        for name in filenames:
            rel = (parent / name).relative_to(root).as_posix()
            reason = exclusion(rel)
            if rel not in seen and rel != "release-snapshot.json":
                if reason and reason.startswith("private_"):
                    errors.append({"path": rel, "code": "unexpected_private_file"})
                elif not reason:
                    errors.append({"path": rel, "code": "unexpected_file"})
    return {"ok": not errors, "file_count": len(seen), "source_tree_sha256": payload.get("source_tree_sha256"),
            "errors": errors, "proof_or_acceptance_authority": False}
