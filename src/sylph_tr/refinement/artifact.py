"""Reproducible adapter for the Arquint et al. refinement artifact.

The upstream generator is a Haskell/Tamarin fork, not a Python library.  This
module deliberately keeps it out of the Python distribution: it materializes
the immutable Zenodo v1.0.0 archives, verifies them, prepares the generator's
configuration, and runs it without a shell.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Callable
import urllib.request
import zipfile


ARTIFACT_VERSION = "v1.0.0"
ZENODO_RECORD = 7409708
VERSION_DOI = "10.5281/zenodo.7409708"
USER_AGENT = "sylph-tr-protocol-refinement-fetch/1.0"

ASSET_CATALOG: dict[str, dict[str, Any]] = {
    "specification-generator": {
        "url": "https://zenodo.org/api/records/7409708/files/specification-generator.zip/content",
        "sha256": "b9f121f65fc2e60bb6efe5b5098b3fd5b2451718218eba6b94e265dc1be36501",
        "size": 17_799_946,
        "archive_root": "specification-generator",
    },
    "dh": {
        "url": "https://zenodo.org/api/records/7409708/files/dh.zip/content",
        "sha256": "d9f7987e0611fe72810680f27694b51b0ef7985f4509ae27c57e1008ae9460ea",
        "size": 145_848,
        "archive_root": "dh",
    },
}

METADATA_CATALOG: dict[str, dict[str, str]] = {
    "UPSTREAM_README.md": {
        "url": "https://zenodo.org/api/records/7409708/files/0_README.md/content",
        "sha256": "499ee739bb64c1b9330561b27f842a6e0730bfc393e91e1e89740fe7cc8ccd19",
    },
    "LICENSE": {
        "url": "https://zenodo.org/api/records/7409708/files/1_LICENSE/content",
        "sha256": "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5",
    },
}


class ArtifactError(RuntimeError):
    """Base error for artifact acquisition and execution."""


class ArtifactIntegrityError(ArtifactError):
    """Downloaded or materialized content does not match its binding."""


class ArtifactUnavailableError(ArtifactError):
    """A required local artifact or executable is unavailable."""


def _native_io_path(path: Path) -> Path:
    """Return a Windows extended-length path for deep artifact trees."""

    resolved = str(path.resolve())
    if os.name == "nt" and not resolved.startswith("\\\\?\\"):
        return Path("\\\\?\\" + resolved)
    return Path(resolved)


def _remove_tree(path: Path) -> None:
    shutil.rmtree(_native_io_path(path))


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _tree_identity(root: Path) -> dict[str, Any]:
    digest = hashlib.sha256()
    io_root = _native_io_path(root)
    files = sorted(path for path in io_root.rglob("*") if path.is_file())
    total_bytes = 0
    for path in files:
        relative = path.relative_to(io_root).as_posix()
        size = path.stat().st_size
        total_bytes += size
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(size).encode("ascii"))
        digest.update(b"\0")
        digest.update(bytes.fromhex(_sha256_file(path)))
    return {
        "file_count": len(files),
        "bytes": total_bytes,
        "tree_sha256": digest.hexdigest(),
    }


def _fetch_url_to_path(url: str, target: Path, *, attempts: int = 4) -> None:
    error: Exception | None = None
    for attempt in range(attempts):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=240) as response:
                with target.open("wb") as output:
                    shutil.copyfileobj(response, output)
            return
        except Exception as exc:  # pragma: no cover - network dependent
            error = exc
            target.unlink(missing_ok=True)
            if attempt + 1 < attempts:
                time.sleep(min(8, 2**attempt))
    raise ArtifactUnavailableError(f"download failed after {attempts} attempts: {url}: {error}")


def _safe_extract(archive: Path, destination: Path) -> None:
    """Extract a zip while rejecting traversal and unsafe links.

    Zenodo preserves the artifact's relative Unix symlinks.  Windows cannot
    reliably create them without elevated privileges, so safe in-tree file
    links are materialized as copies after their targets have been extracted.
    """

    with zipfile.ZipFile(archive) as bundle:
        links: list[tuple[zipfile.ZipInfo, str]] = []
        for member in bundle.infolist():
            normalized = member.filename.replace("\\", "/")
            relative = PurePosixPath(normalized)
            unix_mode = member.external_attr >> 16
            is_symlink = (unix_mode & 0o170000) == 0o120000
            if (
                relative.is_absolute()
                or ".." in relative.parts
                or (relative.parts and ":" in relative.parts[0])
            ):
                raise ArtifactIntegrityError(f"unsafe zip member: {member.filename}")
            if relative.parts and relative.parts[0] == "__MACOSX":
                continue
            if is_symlink:
                link_target = bundle.read(member).decode("utf-8")
                resolved = posixpath.normpath(
                    posixpath.join(posixpath.dirname(normalized), link_target.replace("\\", "/"))
                )
                resolved_path = PurePosixPath(resolved)
                if (
                    PurePosixPath(link_target).is_absolute()
                    or resolved == ".."
                    or resolved.startswith("../")
                    or (resolved_path.parts and ":" in resolved_path.parts[0])
                ):
                    raise ArtifactIntegrityError(
                        f"unsafe zip symlink: {member.filename} -> {link_target}"
                    )
                links.append((member, resolved))
                continue
            output = _native_io_path(destination.joinpath(*relative.parts))
            if member.is_dir():
                output.mkdir(parents=True, exist_ok=True)
                continue
            output.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(member) as source, output.open("wb") as target:
                shutil.copyfileobj(source, target)
        for member, resolved in links:
            output = _native_io_path(
                destination.joinpath(*PurePosixPath(member.filename).parts)
            )
            target = _native_io_path(destination.joinpath(*PurePosixPath(resolved).parts))
            if not target.is_file():
                # The published archive contains one dangling, build-irrelevant
                # .cabal-sandbox link. Preserve its link payload as a regular
                # file on Windows instead of silently dropping the entry.
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(
                    bundle.read(member).decode("utf-8"), encoding="utf-8", newline="\n"
                )
                continue
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(target, output)


def _verified_download(
    spec: Mapping[str, Any],
    target: Path,
    *,
    downloader: Callable[[str, Path], None],
) -> None:
    downloader(str(spec["url"]), target)
    actual_size = target.stat().st_size
    expected_size = spec.get("size")
    if isinstance(expected_size, int) and actual_size != expected_size:
        raise ArtifactIntegrityError(
            f"archive size mismatch for {target.name}: {actual_size} != {expected_size}"
        )
    actual_sha = _sha256_file(target)
    if actual_sha != spec["sha256"]:
        raise ArtifactIntegrityError(
            f"SHA-256 mismatch for {target.name}: {actual_sha} != {spec['sha256']}"
        )


def artifact_status(
    target: str | Path,
    *,
    metadata_catalog: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    root = Path(target).resolve()
    marker_path = root / ".sylph-tr-artifact.json"
    errors: list[str] = []
    marker: dict[str, Any] = {}
    if not marker_path.is_file():
        errors.append("installation marker is missing")
    else:
        try:
            marker = json.loads(marker_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"installation marker is invalid: {exc}")
    if marker and marker.get("version_doi") != VERSION_DOI:
        errors.append(f"version DOI mismatch: {marker.get('version_doi')} != {VERSION_DOI}")
    component_reports: dict[str, Any] = {}
    installed = marker.get("components", {}) if isinstance(marker.get("components"), Mapping) else {}
    for name, expected in sorted(installed.items()):
        path = root / name
        if not path.is_dir():
            component_reports[name] = {"ok": False, "error": "component directory is missing"}
            errors.append(f"component {name} is missing")
            continue
        actual = _tree_identity(path)
        ok = all(actual.get(key) == expected.get(key) for key in ("file_count", "bytes", "tree_sha256"))
        component_reports[name] = {"ok": ok, **actual}
        if not ok:
            errors.append(f"component {name} content differs from its installation marker")
    metadata = metadata_catalog or METADATA_CATALOG
    for filename, spec in metadata.items():
        path = root / filename
        if not path.is_file() or _sha256_file(path) != spec["sha256"]:
            errors.append(f"metadata file {filename} is missing or changed")
    return {
        "schema_version": "1.0",
        "ok": not errors,
        "artifact_version": ARTIFACT_VERSION,
        "version_doi": VERSION_DOI,
        "target": str(root),
        "components": component_reports,
        "errors": errors,
    }


def fetch_artifact(
    target: str | Path,
    *,
    components: Sequence[str] = ("specification-generator",),
    force: bool = False,
    asset_catalog: Mapping[str, Mapping[str, Any]] | None = None,
    metadata_catalog: Mapping[str, Mapping[str, Any]] | None = None,
    downloader: Callable[[str, Path], None] = _fetch_url_to_path,
) -> dict[str, Any]:
    """Download and materialize selected immutable Zenodo components."""

    assets = asset_catalog or ASSET_CATALOG
    metadata = metadata_catalog or METADATA_CATALOG
    requested = list(dict.fromkeys(components))
    unknown = sorted(set(requested) - set(assets))
    if unknown:
        raise ValueError(f"unknown artifact components: {', '.join(unknown)}")
    root = Path(target).resolve()
    root.mkdir(parents=True, exist_ok=True)
    marker_path = root / ".sylph-tr-artifact.json"
    marker: dict[str, Any] = {
        "schema_version": "1.0",
        "artifact_version": ARTIFACT_VERSION,
        "version_doi": VERSION_DOI,
        "zenodo_record": ZENODO_RECORD,
        "components": {},
    }
    if marker_path.is_file():
        try:
            previous = json.loads(marker_path.read_text(encoding="utf-8"))
            if previous.get("version_doi") == VERSION_DOI and isinstance(previous.get("components"), Mapping):
                marker["components"].update(previous["components"])
        except (OSError, json.JSONDecodeError):
            if not force:
                raise ArtifactIntegrityError("existing installation marker is invalid; use force to replace it")
    with tempfile.TemporaryDirectory(
        prefix=".fetch-", dir=root, ignore_cleanup_errors=True
    ) as temporary_name:
        temporary = Path(temporary_name)
        for name in requested:
            spec = assets[name]
            installed = root / name
            previous_identity = marker["components"].get(name)
            if installed.is_dir() and previous_identity and not force:
                if _tree_identity(installed) == {
                    key: previous_identity[key] for key in ("file_count", "bytes", "tree_sha256")
                }:
                    continue
                raise ArtifactIntegrityError(f"installed component {name} was modified; use force to replace it")
            archive = temporary / f"{name}.zip"
            _verified_download(spec, archive, downloader=downloader)
            expanded = temporary / f"expanded-{name}"
            expanded.mkdir()
            _safe_extract(archive, expanded)
            source = expanded / str(spec["archive_root"])
            if not source.is_dir():
                raise ArtifactIntegrityError(
                    f"archive {name} does not contain expected root {spec['archive_root']}"
                )
            identity = _tree_identity(source)
            staging = root / f".{name}.staging"
            if staging.exists():
                _remove_tree(staging)
            shutil.move(str(source), str(staging))
            if installed.exists():
                if not force:
                    _remove_tree(staging)
                    raise ArtifactIntegrityError(f"component path already exists without a valid marker: {installed}")
                _remove_tree(installed)
            staging.replace(installed)
            marker["components"][name] = {
                **identity,
                "archive_sha256": spec["sha256"],
                "source_url": spec["url"],
            }
        for filename, spec in metadata.items():
            downloaded = temporary / filename
            _verified_download(spec, downloaded, downloader=downloader)
            shutil.copyfile(downloaded, root / filename)
    marker_path.write_text(
        json.dumps(marker, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    report = artifact_status(root, metadata_catalog=metadata)
    if not report["ok"]:
        raise ArtifactIntegrityError("materialized artifact failed verification: " + "; ".join(report["errors"]))
    return report


_SETUP_FACT = re.compile(r"\bSetup_([A-Za-z][A-Za-z0-9_]*)\s*\(")
_STATE_FACT = re.compile(r"\bSt_([A-Za-z][A-Za-z0-9_]*)_(\d+)\s*\(")


def inspect_tamigloo_profile(model: str) -> dict[str, Any]:
    """Report obvious upstream naming-profile mismatches without changing DSL validity."""

    setup_roles = sorted(set(_SETUP_FACT.findall(model)))
    states = sorted(set((role, int(step)) for role, step in _STATE_FACT.findall(model)))
    state_roles = sorted({role for role, _ in states})
    diagnostics: list[dict[str, Any]] = []
    if not setup_roles:
        diagnostics.append({
            "code": "tamigloo.profile.missing_setup_fact",
            "severity": "error",
            "expected": "at least one Setup_<Role>(...) fact",
            "reason": "the upstream compiler uses this name to initialize a role-local I/O specification",
        })
    if not states:
        diagnostics.append({
            "code": "tamigloo.profile.missing_state_fact",
            "severity": "error",
            "expected": "at least one St_<Role>_<Step>(...) fact",
            "reason": "the upstream compiler recognizes protocol state by this exact naming convention",
        })
    missing_setup = sorted(set(state_roles) - set(setup_roles))
    if missing_setup:
        diagnostics.append({
            "code": "tamigloo.profile.uninitialized_role",
            "severity": "error",
            "current": missing_setup,
            "expected": "every role occurring in St_<Role>_<Step> has a Setup_<Role> fact",
            "reason": "the upstream consistency pass rejects state roles without a setup rule",
        })
    return {
        "schema_version": "1.0",
        "passed": not any(row["severity"] == "error" for row in diagnostics),
        "setup_roles": setup_roles,
        "state_facts": [{"role": role, "step": step} for role, step in states],
        "diagnostics": diagnostics,
        "scope": "lexical preflight only; the upstream compiler remains authoritative",
    }


def _config_value(value: str, *, name: str) -> str:
    if not value or any(char.isspace() for char in value):
        raise ValueError(f"{name} must be non-empty and contain no whitespace (upstream parser limitation)")
    return value


def prepare_io_spec_job(
    model_path: str | Path,
    output_dir: str | Path,
    *,
    module: str,
    verifier: str = "gobra",
    gobra_jar: str | Path | None = None,
    make_go_mod: bool = False,
    triggers: str = "Lhs",
) -> dict[str, Any]:
    """Create a deterministic Tamigloo config and an auditable job manifest."""

    model = Path(model_path).resolve()
    if not model.is_file() or model.suffix.lower() != ".spthy":
        raise ValueError(f"model_path must be an existing .spthy file: {model}")
    if verifier not in {"gobra", "verifast"}:
        raise ValueError("verifier must be 'gobra' or 'verifast'")
    _config_value(module, name="module")
    destination = Path(output_dir).resolve()
    generated = destination / "generated"
    destination.mkdir(parents=True, exist_ok=True)
    generated.mkdir(parents=True, exist_ok=True)
    values = [
        ("input_file", _config_value(str(model), name="input_file")),
        ("base_dir", _config_value(str(generated), name="base_dir")),
        ("module", module),
        ("make_go_mod", "True" if make_go_mod else "False"),
        ("verifier", verifier),
        ("triggers", _config_value(triggers, name="triggers")),
    ]
    if gobra_jar is not None:
        values.append(("gobra_jar", _config_value(str(Path(gobra_jar).resolve()), name="gobra_jar")))
    config_path = destination / f"tamigloo-{verifier}.conf"
    config_path.write_text("".join(f"{key} {value}\n" for key, value in values), encoding="utf-8", newline="\n")
    model_text = model.read_text(encoding="utf-8")
    profile = inspect_tamigloo_profile(model_text)
    manifest = {
        "schema_version": "1.0",
        "backend": "protocol-verification-refinement/tamigloo",
        "artifact_version": ARTIFACT_VERSION,
        "version_doi": VERSION_DOI,
        "model": str(model),
        "model_sha256": _sha256_file(model),
        "config": str(config_path),
        "config_sha256": _sha256_file(config_path),
        "output": str(generated),
        "verifier": verifier,
        "module": module,
        "profile": profile,
        "assurance_boundary": "job preparation and hash binding only; no Tamarin or code-refinement proof is claimed",
    }
    manifest_path = destination / "refinement-job.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return {**manifest, "manifest": str(manifest_path)}


def prepare_compiled_protocol_job(
    compiled: Mapping[str, Any],
    output_dir: str | Path,
    *,
    module: str,
    verifier: str = "gobra",
    gobra_jar: str | Path | None = None,
    make_go_mod: bool = False,
    triggers: str = "Lhs",
) -> dict[str, Any]:
    """Bind a ``compile_protocol_dsl`` result to a refinement job.

    This is the explicit Sylph-TR integration seam.  It preserves the exact
    deterministic model and compiler hashes; it does not rewrite the model to
    disguise an upstream profile mismatch.
    """

    source = compiled.get("model_spthy")
    model_sha256 = compiled.get("model_sha256")
    if not isinstance(source, str) or not source.strip():
        raise ValueError("compiled result must contain non-empty model_spthy")
    actual = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if not isinstance(model_sha256, str) or model_sha256 != actual:
        raise ArtifactIntegrityError("compiled model_sha256 does not bind model_spthy")
    destination = Path(output_dir).resolve()
    input_dir = destination / "input"
    input_dir.mkdir(parents=True, exist_ok=True)
    model = input_dir / "model.spthy"
    model.write_text(source, encoding="utf-8", newline="\n")
    job = prepare_io_spec_job(
        model,
        destination,
        module=module,
        verifier=verifier,
        gobra_jar=gobra_jar,
        make_go_mod=make_go_mod,
        triggers=triggers,
    )
    job["sylph_tr_binding"] = {
        "protocol_dsl_sha256": compiled.get("protocol_dsl_sha256"),
        "model_sha256": model_sha256,
        "compiler_artifact_binding": (
            compiled.get("compiler_report", {}).get("artifact_binding")
            if isinstance(compiled.get("compiler_report"), Mapping)
            else None
        ),
    }
    manifest = Path(job["manifest"])
    manifest.write_text(
        json.dumps({key: value for key, value in job.items() if key != "manifest"}, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return job


def run_io_spec_generator(
    artifact_root: str | Path,
    job: Mapping[str, Any],
    *,
    stack: str = "stack",
    timeout_seconds: float = 1800.0,
    allow_profile_mismatch: bool = False,
) -> dict[str, Any]:
    """Run the pinned upstream generator and capture machine-readable evidence."""

    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    profile = job.get("profile", {})
    if not allow_profile_mismatch and isinstance(profile, Mapping) and not profile.get("passed", False):
        raise ArtifactError("model does not satisfy the upstream Tamigloo lexical profile")
    root = Path(artifact_root).resolve()
    status = artifact_status(root)
    if not status["ok"] or "specification-generator" not in status["components"]:
        raise ArtifactUnavailableError("verified specification-generator component is not installed")
    source = root / "specification-generator" / "src"
    config = Path(str(job["config"])).resolve()
    if not config.is_file() or _sha256_file(config) != job.get("config_sha256"):
        raise ArtifactIntegrityError("job config is missing or differs from its recorded SHA-256")
    executable = shutil.which(stack)
    if executable is None:
        candidate = Path(stack)
        if candidate.is_file():
            executable = str(candidate.resolve())
        else:
            raise ArtifactUnavailableError("Haskell Stack executable was not found")
    command = [executable, "exec", "--", "tamarin-prover", "--tamigloo-compiler", str(config)]
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=source,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=timeout_seconds,
            check=False,
        )
        timed_out = False
        return_code: int | None = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        return_code = None
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
    report = {
        "schema_version": "1.0",
        "passed": return_code == 0 and not timed_out,
        "timed_out": timed_out,
        "return_code": return_code,
        "duration_seconds": round(time.monotonic() - started, 3),
        "command": command,
        "cwd": str(source),
        "stdout": stdout,
        "stderr": stderr,
        "artifact_version": ARTIFACT_VERSION,
        "model_sha256": job.get("model_sha256"),
        "config_sha256": job.get("config_sha256"),
        "assurance_boundary": "generator execution only; implementation refinement requires a successful Gobra or VeriFast proof",
    }
    manifest = Path(str(job.get("manifest", "")))
    report_path = manifest.parent / "generator-run.json" if manifest.parent.is_dir() else config.parent / "generator-run.json"
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return {**report, "report": str(report_path)}
