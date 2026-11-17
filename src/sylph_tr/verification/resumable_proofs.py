"""Crash-safe, per-lemma Tamarin proof scheduling.

The queue intentionally serializes Tamarin work.  Every lemma has its own
durable state and only a verified result is reusable as positive proof
evidence.  Timeout, unknown, and tool errors are never promoted to success.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from copy import deepcopy
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256, text_sha256

from .checker import get_tamarin_version, resolve_tamarin_binary
from .environment import collect_toolchain_fingerprint, collect_proof_toolchain_fingerprint
from .proofs import ProofConfig, classify_proof_output, run_proof
from .checker import CheckStatus, classify_result
from .bounded_process import DEFAULT_MAX_MEMORY_BYTES, execution_command_for, execution_runtime_identity


QUEUE_SCHEMA_VERSION = "sylph-tr.resumable-proof-queue/2.0"
LEMMA_SCHEMA_VERSION = "sylph-tr.resumable-proof-state/2.0"
CACHE_SCHEMA_VERSION = "sylph-tr.verified-proof-cache/2.0"


class ProofRunBusyError(ValueError):
    """The proof execution lease is owned by a live worker."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(5):
            try:
                temporary.replace(path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                # Windows readers/antivirus can briefly deny replacement.
                # Never fall back to truncating an existing evidence file.
                time.sleep(0.01 * (2 ** attempt))
    finally:
        if temporary.exists():
            temporary.unlink()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class ResumableProofConfig:
    tamarin: str
    store_dir: Path
    timeout_seconds: float = 180.0
    extra_args: tuple[str, ...] = ()
    max_output_chars: int = 1_000_000
    max_attempts_per_lemma: int = 2
    max_memory_bytes: int = DEFAULT_MAX_MEMORY_BYTES


class ResumableProofQueue:
    """Persist host-authenticated proof records, not caller-supplied verdicts.

    The local service account, its executable/configuration, and the separate
    store key are trusted. HMAC detects cache/manifest edits without that key;
    it is NOT protection against the same OS user/admin controlling the key,
    nor an independent mathematical certificate of the prover. A JSON hash
    alone never authenticates evidence. Legacy stores are readable externally
    but cannot be promoted by this queue.
    """

    def __init__(self, config: ResumableProofConfig):
        self.config = config
        self.tamarin = resolve_tamarin_binary(config.tamarin)
        self.store_dir = config.store_dir.resolve()
        self.jobs_dir = self.store_dir / "jobs"
        self.cache_dir = self.store_dir / "verified-cache"
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        executable = Path(self.tamarin)
        if not math.isfinite(config.timeout_seconds) or config.timeout_seconds <= 0:
            raise ValueError("per-lemma timeout must be finite and positive")
        if type(config.max_attempts_per_lemma) is not int or config.max_attempts_per_lemma < 1:
            raise ValueError("max_attempts_per_lemma must be positive")
        # Alternate tools, external oracles and input files would not be bound
        # by this self-contained-model adapter. Admit only supported controls.
        safe_arg = re.compile(r"^--(?:derivcheck-timeout|heuristic|stop-on-trace|bound|auto-sources)(?:=[A-Za-z0-9_.:+-]+)?$")
        if any(not isinstance(arg, str) or not safe_arg.fullmatch(arg) for arg in config.extra_args):
            raise ValueError("unsupported proof parameter: external dependencies are not fingerprinted")
        self.toolchain = collect_proof_toolchain_fingerprint(self.tamarin)
        if self.toolchain.get("verified_identity") is not True:
            raise ValueError("proof toolchain identity is unknown or unsupported")
        runtime = self.toolchain.get("runtime", {})
        for field, expected in (("tamarin_version", "1.12.0"), ("maude_version", "3.2.1")):
            version = re.search(r"\b\d+\.\d+(?:\.\d+)?\b", str(runtime.get(field, "")))
            if version is None or version.group(0) != expected:
                raise ValueError(f"unsupported {field}: locked version is {expected}")
        self.toolchain_sha256 = canonical_sha256(self.toolchain)
        self.execution_runtime = execution_runtime_identity(self.tamarin)
        self.proof_parameters = {
            "extra_args": list(config.extra_args), "max_output_chars": config.max_output_chars,
            "max_attempts_per_lemma": config.max_attempts_per_lemma,
            "max_memory_bytes": config.max_memory_bytes,
            "execution_runtime": self.execution_runtime,
            "budget_policy": "per_attempt_timeout_bound_verified_results_reusable",
        }
        # Resource-only timeout increases do not invalidate a completed proof;
        # every receipt binds its actual limit. They never upgrade a timeout.
        key_path = self.store_dir / ".proof-evidence-key"
        if key_path.is_symlink():
            raise ValueError("proof evidence key must not be a symlink")
        try:
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as handle:
                handle.write(os.urandom(32))
        self._evidence_key = key_path.read_bytes()
        if len(self._evidence_key) != 32:
            raise ValueError("proof evidence key is invalid; existing evidence is not trusted")

    def _tag(self, payload: Mapping[str, Any], domain: str) -> str:
        return hmac.new(self._evidence_key, (domain + ":" + canonical_sha256(payload)).encode(), hashlib.sha256).hexdigest()

    @contextmanager
    def _state_lock(self, path: Path):
        """Short cross-process transaction, separate from the long worker lease."""
        with path.with_name(".proof-state.lock").open("a+b") as handle:
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            deadline = time.monotonic() + 10
            while True:
                try:
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ValueError("proof state transaction busy")
                    time.sleep(0.01)
            try:
                yield
            finally:
                handle.seek(0)
                if os.name == "nt":
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _persist(self, path: Path, manifest: Mapping[str, Any], *, control: str | None = None) -> dict[str, Any]:
        with self._state_lock(path):
            body = deepcopy(dict(manifest))
            if path.exists():
                current = self._load_json(path)
                self._validate_manifest(current, manifest["run_id"])
                revision = current.get("control_revision", 0)
                # Controls never write worker-owned lemma snapshots. The worker
                # owns progress under _lease, but cannot clear newer controls.
                if control in {"pause", "cancel"}:
                    body = deepcopy(current)
                    body[control + "_requested"] = True
                    body["control_revision"] = revision + 1
                    body["state"] = ("cancelling" if control == "cancel" else "pausing") if any(
                        row["state"] == "running" for row in body["lemmas"]
                    ) else ("cancelled" if control == "cancel" else "paused")
                elif control == "resume" and body.get("control_revision", 0) == revision:
                    body["pause_requested"] = False
                    body["control_revision"] = revision + 1
                else:
                    body["control_revision"] = revision
                    body["pause_requested"] = current.get("pause_requested", False)
                if current.get("cancel_requested") or current["state"] == "cancelled":
                    body["cancel_requested"] = True
                    body["state"] = "cancelled" if current["state"] == "cancelled" or body["state"] == "cancelled" else "cancelling"
                elif body.get("pause_requested") and body["state"] not in {"paused", "cancelled"}:
                    body["state"] = "pausing"
            body.pop("queue_authentication", None)
            body.pop("queue_sha256", None)
            body["queue_sha256"] = canonical_sha256(body)
            body["queue_authentication"] = self._tag(body, QUEUE_SCHEMA_VERSION)
            _atomic_json(path, body)
            return body

    @staticmethod
    def _load_json(path: Path) -> dict[str, Any]:
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("unreadable proof evidence; revalidation required") from exc
        if not isinstance(value, dict):
            raise ValueError("proof evidence must be an object")
        return value

    def _assert_live_toolchain(self) -> None:
        current = collect_proof_toolchain_fingerprint(self.tamarin)
        if current.get("verified_identity") is not True or canonical_sha256(current) != self.toolchain_sha256:
            raise ValueError("live proof toolchain differs from the bound identity")
        if execution_runtime_identity(self.tamarin) != self.execution_runtime:
            raise ValueError("proof execution supervisor differs from the bound identity")

    def _identity(self, model_sha256: str, properties: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        return {"model_sha256": model_sha256, "properties": deepcopy(list(properties)),
                "property_ast_sha256": canonical_sha256(list(properties)),
                "toolchain_sha256": self.toolchain_sha256,
                "proof_parameters": self.proof_parameters,
                "obligations": self._obligations(properties), "evidence_schema": QUEUE_SCHEMA_VERSION}

    @staticmethod
    def _proof_key(identity_sha256: str, obligation: Mapping[str, Any]) -> str:
        return canonical_sha256({"identity_sha256": identity_sha256, "obligation": dict(obligation),
                                 "cache_schema": CACHE_SCHEMA_VERSION})

    def _validate_result(self, result: Any, row: Mapping[str, Any], manifest: Mapping[str, Any], *, state: str) -> None:
        if not isinstance(result, Mapping) or result.get("status") != state:
            raise ValueError("proof record contradicts its internal result")
        expected = {"lemma": row["lemma"], "trace_quantifier": row["trace_quantifier"],
                    "model_sha256": manifest["model_sha256"], "identity_sha256": manifest["identity_sha256"],
                    "toolchain_sha256": self.toolchain_sha256, "proof_key": row["proof_key"]}
        if any(result.get(k) != v for k, v in expected.items()):
            raise ValueError("proof result is bound to another obligation or candidate")
        if result.get("proof_parameters") != self.proof_parameters:
            raise ValueError("proof result parameters differ")
        if not isinstance(result.get("timeout_seconds"), (float, int)) or not math.isfinite(result["timeout_seconds"]) or result["timeout_seconds"] <= 0:
            raise ValueError("missing proof attempt budget")
        if state in {"verified", "falsified"}:
            if result.get("runtime_identity") != self.execution_runtime or not result.get("execution_command"):
                raise ValueError("conclusive proof lacks the actual bound execution supervisor")
            if not isinstance(result.get("snapshot_path"), str):
                raise ValueError("conclusive proof lacks its execution snapshot")
            snapshot = Path(result["snapshot_path"])
            logical_command = [self.tamarin, snapshot.name, f"--prove={row['lemma']}", "--quit-on-warning", *self.config.extra_args]
            expected_execution = execution_command_for(logical_command, cwd=snapshot.parent,
                runtime=self.execution_runtime, timeout_seconds=result["timeout_seconds"], max_memory_bytes=self.config.max_memory_bytes)
            if result.get("command") != logical_command or result.get("execution_command") != expected_execution:
                raise ValueError("proof receipt execution command contradicts its bound invocation")
            if type(result.get("return_code")) is not int or result["return_code"] != 0 or result.get("output_truncated") is not False:
                raise ValueError("conclusive proof has abnormal exit or incomplete output")
            if not isinstance(result.get("stdout"), str) or not isinstance(result.get("stderr"), str):
                raise ValueError("conclusive proof has no raw output")
            verdict = classify_proof_output(row["lemma"], row["trace_quantifier"], 0, result["stdout"], result["stderr"])[0].value
            static = classify_result(0, result["stdout"], result["stderr"])[0]
            if verdict != state or static != CheckStatus.PASSED:
                raise ValueError("raw proof output does not establish the claimed verdict")

    def _validate_manifest(self, manifest: Mapping[str, Any], run_id: str) -> None:
        if manifest.get("schema_version") != QUEUE_SCHEMA_VERSION:
            raise ValueError("legacy or unknown queue schema: needs_revalidation")
        tag = manifest.get("queue_authentication")
        unsigned = {k: v for k, v in manifest.items() if k != "queue_authentication"}
        if not isinstance(tag, str) or not hmac.compare_digest(tag, self._tag(unsigned, QUEUE_SCHEMA_VERSION)):
            raise ValueError("queue evidence authentication failed: needs_revalidation")
        digest_body = {k: v for k, v in unsigned.items() if k != "queue_sha256"}
        if manifest.get("queue_sha256") != canonical_sha256(digest_body) or manifest.get("run_id") != run_id:
            raise ValueError("queue identity or digest mismatch")
        if manifest.get("toolchain") != self.toolchain:
            raise ValueError("queue toolchain mismatch")
        if "attempt_budget" in manifest:
            budget = manifest["attempt_budget"]
            if (not isinstance(budget, Mapping)
                    or set(budget) != {"policy", "group", "limit"}
                    or budget.get("policy") != "workflow_proof_attempts/1"
                    or not isinstance(budget.get("group"), str)
                    or not run_id.startswith(budget["group"] + "-")
                    or type(budget.get("limit")) is not int
                    or budget["limit"] < 1):
                raise ValueError("authenticated proof attempt budget is invalid")
        properties = manifest.get("properties")
        if not isinstance(properties, list):
            raise ValueError("queue has no frozen Property AST")
        model = self._job_dir(run_id) / "model.spthy"
        if model.is_symlink() or not model.is_file():
            raise ValueError("model snapshot missing or redirected")
        identity = self._identity(_file_sha256(model), properties)
        if any(manifest.get(k) != v for k, v in identity.items()) or manifest.get("identity_sha256") != canonical_sha256(identity):
            raise ValueError("model bytes, properties, toolchain, or parameters drifted")
        rows = manifest.get("lemmas")
        if not isinstance(rows, list) or len(rows) != len(identity["obligations"]):
            raise ValueError("proof obligation coverage changed")
        for row, obligation in zip(rows, identity["obligations"]):
            if not isinstance(row, Mapping) or row.get("schema_version") != LEMMA_SCHEMA_VERSION or any(row.get(k) != v for k, v in obligation.items()):
                raise ValueError("proof obligation mismatch")
            if (type(row.get("attempt_count")) is not int
                    or row["attempt_count"] < 0):
                raise ValueError("proof attempt count is invalid")
            if row.get("proof_key") != self._proof_key(manifest["identity_sha256"], obligation):
                raise ValueError("proof key mismatch")
            if row.get("state") in {"verified", "falsified"}:
                self._validate_result(row.get("result"), row, manifest, state=row["state"])

    def _read(self, run_id: str) -> dict[str, Any]:
        manifest = self._load_json(self._job_dir(run_id) / "queue.json")
        self._validate_manifest(manifest, run_id)
        return manifest

    def validate_evidence(self, manifest: Mapping[str, Any]) -> bool:
        """Recheck published evidence against this trusted queue and live bytes."""
        try:
            self._assert_live_toolchain()
            run_id = manifest.get("run_id")
            if not isinstance(run_id, str):
                return False
            self._validate_manifest(manifest, run_id)
            return dict(manifest) == self._read(run_id)
        except (ValueError, OSError, TypeError, KeyError):
            return False

    def _job_dir(self, run_id: str) -> Path:
        if not run_id or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in run_id):
            raise ValueError("proof queue run_id must contain only letters, digits, '-' or '_'")
        directory = self.jobs_dir / run_id
        if directory.resolve().parent != self.jobs_dir.resolve():
            raise ValueError("proof run path must remain inside the trusted store")
        return directory

    @contextmanager
    def _lease(self, run_id: str):
        """OS-released on crash; a live worker cannot be 'recovered' by another."""
        directory = self._job_dir(run_id)
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / ".proof-run.lock").open("a+b") as handle:
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise ProofRunBusyError("proof run is busy; another worker holds the lease") from exc
            try:
                yield
            finally:
                handle.seek(0)
                if os.name == "nt":
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    @staticmethod
    def _obligations(properties: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
        obligations: list[dict[str, str]] = []
        seen: set[str] = set()
        for prop in properties:
            lemma = str(prop.get("tamarin_lemma") or prop.get("id") or "").strip()
            if not lemma or lemma in seen:
                raise ValueError("every Property AST entry must name one unique Tamarin lemma")
            seen.add(lemma)
            obligations.append({
                "lemma": lemma,
                "trace_quantifier": (
                    "exists-trace" if prop.get("kind") == "exists_trace" else "all-traces"
                ),
                "property_id": str(prop.get("property_id") or prop.get("id") or lemma),
                "property_kind": str(prop.get("kind") or "trace_property"),
            })
        if not obligations:
            raise ValueError("proof queue requires at least one Property AST obligation")
        return obligations

    def create_or_load(
        self, *, run_id: str, model_source: str, properties: Sequence[Mapping[str, Any]],
        attempt_budget_group: str | None = None,
        max_group_attempts: int | None = None,
    ) -> dict[str, Any]:
        budget = self._attempt_budget(run_id, attempt_budget_group, max_group_attempts)
        with self._lease(run_id):
            return self._create_or_load(run_id=run_id, model_source=model_source,
                                        properties=properties, attempt_budget=budget)

    def _attempt_budget(self, run_id: str, group: str | None,
                        limit: int | None) -> dict[str, Any] | None:
        if (group is None) != (limit is None):
            raise ValueError("proof attempt budget group and limit must be supplied together")
        if group is None:
            return None
        self._job_dir(group)
        if (not run_id.startswith(group + "-")
                or type(limit) is not int or limit < 1):
            raise ValueError("proof attempt budget does not match this run")
        return {"policy": "workflow_proof_attempts/1", "group": group, "limit": limit}

    def _create_or_load(
        self,
        *,
        run_id: str,
        model_source: str,
        properties: Sequence[Mapping[str, Any]],
        attempt_budget: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        job_dir = self._job_dir(run_id)
        manifest_path = job_dir / "queue.json"
        self._assert_live_toolchain()
        if re.search(r"(?m)^\s*#\s*include\b", model_source):
            raise ValueError("external model includes require a separate dependency-binding adapter")
        model_bytes = model_source.encode("utf-8")
        identity = self._identity(hashlib.sha256(model_bytes).hexdigest(), properties)
        obligations = identity["obligations"]
        identity_sha256 = canonical_sha256(identity)
        if manifest_path.is_file():
            manifest = self._read(run_id)
            if manifest.get("identity_sha256") != identity_sha256:
                raise ValueError("run_id is already bound to a different model, toolchain, or Property AST")
            if manifest.get("attempt_budget") != attempt_budget:
                raise ValueError("proof attempt budget changed for an existing queue")
            self._recover_interrupted(job_dir, manifest)
            return self._read(run_id)

        job_dir.mkdir(parents=True, exist_ok=True)
        model_path = job_dir / "model.spthy"
        # Never overwrite an orphaned/previous model under a reused run id.
        with model_path.open("xb") as handle:
            handle.write(model_bytes)
        now = _utc_now()
        lemma_states = []
        for index, obligation in enumerate(obligations, 1):
            proof_key = self._proof_key(identity_sha256, obligation)
            lemma_states.append({
                "schema_version": LEMMA_SCHEMA_VERSION,
                "index": index,
                **obligation,
                "proof_key": proof_key,
                "state": "pending",
                "attempt_count": 0,
                "last_timeout_seconds": None,
                "cache_hit": False,
                "created_at": now,
                "updated_at": now,
                "result": None,
            })
        manifest = {
            "schema_version": QUEUE_SCHEMA_VERSION,
            "run_id": run_id,
            "identity_sha256": identity_sha256,
            **identity,
            "toolchain": self.toolchain,
            "state": "pending",
            "pause_requested": False,
            "created_at": now,
            "updated_at": now,
            "lemmas": lemma_states,
            **({"attempt_budget": dict(attempt_budget)} if attempt_budget is not None else {}),
        }
        return self._persist(manifest_path, manifest)

    def _recover_interrupted(self, job_dir: Path, manifest: Mapping[str, Any]) -> None:
        changed = False
        recovered = dict(manifest)
        lemmas = []
        for raw in manifest.get("lemmas", []):
            row = dict(raw)
            if row.get("state") == "running":
                row["state"] = "interrupted"
                row["updated_at"] = _utc_now()
                changed = True
            lemmas.append(row)
        if changed:
            recovered["lemmas"] = lemmas
            recovered["state"] = "interrupted"
            recovered["updated_at"] = _utc_now()
            self._persist(job_dir / "queue.json", recovered)

    def reconcile_control(self, run_id: str, *, expected_identity: str) -> dict[str, Any]:
        """Acknowledge orphaned controls under the execution lease; run no proofs."""
        with self._lease(run_id):
            manifest = self._read(run_id)
            if manifest["identity_sha256"] != expected_identity:
                raise ValueError("proof recovery identity mismatch")
            if not (manifest.get("pause_requested") or manifest.get("cancel_requested")):
                return manifest
            self._recover_interrupted(self._job_dir(run_id), manifest)
            manifest = self._read(run_id)
            manifest["state"] = "cancelled" if manifest.get("cancel_requested") else "paused"
            return self._persist(self._job_dir(run_id) / "queue.json", manifest)

    def pause(self, run_id: str) -> dict[str, Any]:
        path = self._job_dir(run_id) / "queue.json"
        manifest = self._read(run_id)
        manifest["pause_requested"] = True
        manifest["state"] = "paused"
        manifest["updated_at"] = _utc_now()
        return self._persist(path, manifest, control="pause")

    def cancel(self, run_id: str) -> dict[str, Any]:
        """Request terminal cancellation; an active subprocess polls this flag."""
        path = self._job_dir(run_id) / "queue.json"
        manifest = self._read(run_id)
        manifest["cancel_requested"] = True
        manifest["state"] = "cancelled"
        manifest["updated_at"] = _utc_now()
        return self._persist(path, manifest, control="cancel")

    def _cached_result(self, cache: Mapping[str, Any], row: Mapping[str, Any], manifest: Mapping[str, Any]) -> dict[str, Any]:
        body = {k: v for k, v in cache.items() if k != "cache_authentication"}
        tag = cache.get("cache_authentication")
        if not isinstance(tag, str) or not hmac.compare_digest(tag, self._tag(body, CACHE_SCHEMA_VERSION)):
            raise ValueError("cache authentication failed; revalidation required")
        digest_body = {k: v for k, v in body.items() if k != "cache_record_sha256"}
        expected = {"schema_version": CACHE_SCHEMA_VERSION, "status": "verified",
                    "proof_key": row["proof_key"], "model_sha256": manifest["model_sha256"],
                    "identity_sha256": manifest["identity_sha256"], "toolchain_sha256": self.toolchain_sha256,
                    "lemma": row["lemma"], "trace_quantifier": row["trace_quantifier"]}
        if cache.get("cache_record_sha256") != canonical_sha256(digest_body) or any(cache.get(k) != v for k, v in expected.items()):
            raise ValueError("cache digest, schema, or proof identity mismatch")
        self._validate_result(cache.get("result"), row, manifest, state="verified")
        return deepcopy(dict(cache["result"]))

    def resume(
        self, run_id: str, *, timeout_seconds: float | None = None, retry_timeouts: bool = True,
        cancelled: Callable[[], bool] | None = None,
        on_progress: Callable[[Mapping[str, Any]], None] | None = None,
        attempt_budget_group: str | None = None,
        max_group_attempts: int | None = None,
    ) -> dict[str, Any]:
        self._attempt_budget(run_id, attempt_budget_group, max_group_attempts)
        budget_lease = (self._lease("budget-" + attempt_budget_group)
                        if attempt_budget_group is not None else nullcontext())
        with budget_lease:
            with self._lease(run_id):
                return self._resume(
                    run_id, timeout_seconds=timeout_seconds, retry_timeouts=retry_timeouts,
                    cancelled=cancelled, on_progress=on_progress,
                    attempt_budget_group=attempt_budget_group,
                    max_group_attempts=max_group_attempts)

    def _group_attempt_count(self, group: str, limit: int) -> int:
        total = 0
        for directory in self.jobs_dir.iterdir():
            if not directory.name.startswith(group + "-"):
                continue
            if directory.is_symlink() or not directory.is_dir():
                raise ValueError("proof attempt budget group contains a redirected job")
            manifest = self._read(directory.name)
            if manifest.get("attempt_budget") != self._attempt_budget(
                    directory.name, group, limit):
                raise ValueError("proof attempt budget group contains an unbound job")
            total += sum(int(row["attempt_count"]) for row in manifest["lemmas"])
        return total

    def _resume(
        self,
        run_id: str,
        *,
        timeout_seconds: float | None = None,
        retry_timeouts: bool = True,
        cancelled: Callable[[], bool] | None = None,
        on_progress: Callable[[Mapping[str, Any]], None] | None = None,
        attempt_budget_group: str | None = None,
        max_group_attempts: int | None = None,
    ) -> dict[str, Any]:
        job_dir = self._job_dir(run_id)
        path = job_dir / "queue.json"
        self._assert_live_toolchain()
        manifest = self._read(run_id)
        if manifest.get("attempt_budget") != self._attempt_budget(
                run_id, attempt_budget_group, max_group_attempts):
            raise ValueError("proof attempt budget differs from authenticated queue")
        if manifest.get("state") == "cancelled" or manifest.get("cancel_requested"):
            # resume owns the OS lease: no live worker remains to acknowledge
            # a cancellation left pending by a crash.
            for row in manifest["lemmas"]:
                if row["state"] == "running":
                    row["state"] = "interrupted"
            manifest["state"] = "cancelled"
            return self._persist(path, manifest)
        self._recover_interrupted(job_dir, manifest)
        manifest = self._read(run_id)
        timeout = float(self.config.timeout_seconds if timeout_seconds is None else timeout_seconds)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("per-lemma timeout must be finite and positive")
        manifest["pause_requested"] = False
        manifest["state"] = "running"
        manifest["updated_at"] = _utc_now()
        manifest = self._persist(path, manifest, control="resume")
        model_path = job_dir / "model.spthy"

        for index, raw in enumerate(list(manifest["lemmas"])):
            latest = self._read(run_id)
            if latest.get("pause_requested") or latest.get("cancel_requested") or (cancelled is not None and cancelled()):
                latest["state"] = "paused" if latest.get("pause_requested") and not latest.get("cancel_requested") else "cancelled"
                latest["updated_at"] = _utc_now()
                return self._persist(path, latest)
            row = dict(latest["lemmas"][index])
            state = str(row.get("state"))
            if state == "verified":
                manifest = latest
                continue
            if state == "falsified":
                # A counterexample is conclusive for these exact bytes and is
                # retained for diagnosis/repair instead of being rerun.
                manifest = latest
                continue
            if state == "timeout" and (
                not retry_timeouts or timeout <= float(row.get("last_timeout_seconds") or 0)
            ):
                manifest = latest
                continue
            if state not in {"pending", "timeout", "unknown", "tool_error", "interrupted"}:
                manifest = latest
                continue
            if int(row.get("attempt_count", 0)) >= self.config.max_attempts_per_lemma:
                manifest = latest
                continue

            cache_path = self.cache_dir / f"{row['proof_key']}.json"
            if cache_path.is_file():
                cached = self._load_json(cache_path)
                result = self._cached_result(cached, row, latest)
                row.update({"state": "verified", "cache_hit": True,
                            "updated_at": _utc_now(), "result": result})
                latest["lemmas"][index] = row
                latest["updated_at"] = _utc_now()
                manifest = self._persist(path, latest)
                if on_progress:
                    on_progress(deepcopy(row))
                continue

            if (attempt_budget_group is not None
                    and self._group_attempt_count(attempt_budget_group, max_group_attempts) >=
                    max_group_attempts):
                latest["state"] = "budget_exhausted"
                latest["updated_at"] = _utc_now()
                return self._persist(path, latest)

            row["state"] = "running"
            row["attempt_count"] = int(row.get("attempt_count", 0)) + 1
            row["last_timeout_seconds"] = timeout
            row["cache_hit"] = False
            row["updated_at"] = _utc_now()
            latest["lemmas"][index] = row
            latest["updated_at"] = _utc_now()
            self._persist(path, latest)
            if on_progress:
                on_progress(deepcopy(row))

            # A separate per-attempt, byte-exact input stops edits of the public
            # model path from changing what the subprocess loads. Pre/post hash
            # checks also detect accidental edits to this snapshot. Same-user
            # malicious processes controlling the service remain outside TCB.
            latest = self._read(run_id)
            if latest.get("pause_requested") or latest.get("cancel_requested") or (cancelled and cancelled()):
                latest["lemmas"][index]["state"] = "interrupted"
                latest["state"] = "paused" if latest.get("pause_requested") and not latest.get("cancel_requested") and not (cancelled and cancelled()) else "cancelled"
                return self._persist(path, latest)
            self._assert_live_toolchain()
            attempt_dir = Path(tempfile.mkdtemp(prefix=f"attempt-{index:03d}-", dir=job_dir))
            snapshot = attempt_dir / "model.spthy"
            snapshot.write_bytes(model_path.read_bytes())
            if _file_sha256(snapshot) != latest["model_sha256"]:
                raise ValueError("model changed while making execution snapshot")
            result = asdict(run_proof(
                snapshot,
                str(row["lemma"]),
                str(row["trace_quantifier"]),
                ProofConfig(
                    tamarin=self.tamarin,
                    timeout_seconds=timeout,
                    extra_args=self.config.extra_args,
                    max_output_chars=self.config.max_output_chars,
                    cancelled=lambda: bool((cancelled is not None and cancelled())
                        or self._read(run_id).get("pause_requested") or self._read(run_id).get("cancel_requested")),
                    max_memory_bytes=self.config.max_memory_bytes,
                ),
            ))
            self._assert_live_toolchain()
            latest = self._read(run_id)
            if _file_sha256(snapshot) != latest["model_sha256"]:
                raise ValueError("executed model snapshot changed during proof")
            row = dict(latest["lemmas"][index])
            expected_command = [self.tamarin, snapshot.name, f"--prove={row['lemma']}", "--quit-on-warning", *self.config.extra_args]
            if result.get("command") != expected_command:
                raise ValueError("prover command does not match the bound invocation")
            if result.get("lemma") != row["lemma"] or result.get("trace_quantifier") != row["trace_quantifier"]:
                raise ValueError("prover returned a different target")
            result.update({"model_sha256": latest["model_sha256"], "snapshot_path": str(snapshot),
                           "identity_sha256": latest["identity_sha256"], "proof_key": row["proof_key"],
                           "toolchain_sha256": self.toolchain_sha256, "proof_parameters": self.proof_parameters,
                           "timeout_seconds": timeout})
            if result.get("status") not in {"verified", "falsified", "timeout", "unknown", "tool_error", "cancelled"}:
                raise ValueError("unknown proof status")
            self._validate_result(result, row, latest, state=result["status"])
            row["state"] = str(result["status"])
            row["result"] = result
            row["updated_at"] = _utc_now()
            latest["lemmas"][index] = row
            latest["updated_at"] = _utc_now()
            latest = self._persist(path, latest)
            if result["status"] == "verified":
                cache = {
                    "schema_version": CACHE_SCHEMA_VERSION,
                    "proof_key": row["proof_key"],
                    "status": "verified",
                    "model_sha256": latest["model_sha256"],
                    "identity_sha256": latest["identity_sha256"],
                    "toolchain_sha256": latest["toolchain_sha256"],
                    "lemma": row["lemma"],
                    "trace_quantifier": row["trace_quantifier"],
                    "result": result,
                    "created_at": _utc_now(),
                }
                cache["cache_record_sha256"] = canonical_sha256(cache)
                cache["cache_authentication"] = self._tag(cache, CACHE_SCHEMA_VERSION)
                _atomic_json(cache_path, cache)
            manifest = latest
            if on_progress:
                on_progress(deepcopy(row))
            if result["status"] == "cancelled" or latest.get("cancel_requested"):
                if latest.get("pause_requested") and not latest.get("cancel_requested") and not (cancelled and cancelled()):
                    latest["state"] = "paused"
                    latest["lemmas"][index]["state"] = "interrupted"
                else:
                    latest["state"] = "cancelled"
                return self._persist(path, latest)

        self._assert_live_toolchain()
        manifest = self._read(run_id)
        if manifest.get("cancel_requested") or (cancelled is not None and cancelled()):
            manifest["state"] = "cancelled"
            return self._persist(path, manifest)
        if manifest.get("pause_requested"):
            manifest["state"] = "paused"
            return self._persist(path, manifest)
        states = [str(row["state"]) for row in manifest["lemmas"]]
        if all(state == "verified" for state in states):
            manifest["state"] = "verified"
        elif any(state == "running" for state in states):
            manifest["state"] = "interrupted"
        elif any(state == "timeout" for state in states):
            manifest["state"] = "timeout"
        elif any(state == "falsified" for state in states):
            manifest["state"] = "falsified"
        elif any(state in {"tool_error", "unknown", "interrupted"} for state in states):
            manifest["state"] = "incomplete"
        else:
            manifest["state"] = "pending"
        manifest["updated_at"] = _utc_now()
        return self._persist(path, manifest)


def proof_endpoint_from_queue(manifest: Mapping[str, Any], *, queue: ResumableProofQueue | None = None) -> dict[str, Any]:
    """An untrusted JSON manifest alone cannot establish a proof endpoint.

    Callers must supply the service-owned queue, never a root/key taken from
    that JSON. Validation rechecks the authenticated record and live model.
    """

    lemmas = [dict(row) for row in manifest.get("lemmas", []) if isinstance(row, Mapping)]
    executability = [row for row in lemmas if row.get("property_kind") == "exists_trace"]
    security = [row for row in lemmas if row.get("property_kind") != "exists_trace"]
    valid = queue is not None and queue.validate_evidence(manifest)
    available = valid and manifest.get("state") not in {"pausing", "paused", "cancelling", "cancelled"} and not (
        manifest.get("pause_requested") or manifest.get("cancel_requested"))
    body = {
        "executability_proved": available and bool(executability) and all(row.get("state") == "verified" for row in executability),
        "security_goal_proved": available and bool(security) and all(row.get("state") == "verified" for row in security),
        "evidence_validated": valid,
        "evidence_status": "validated" if valid else "needs_revalidation",
        "lemma_states": {str(row.get("lemma")): str(row.get("state")) for row in lemmas},
        "timeout_count": sum(row.get("state") == "timeout" for row in lemmas),
        "unknown_count": sum(row.get("state") in {"unknown", "tool_error", "interrupted"} for row in lemmas),
        "cache_hit_count": sum(row.get("cache_hit") is True for row in lemmas),
    }
    body["proof_endpoint_passed"] = body["executability_proved"] and body["security_goal_proved"]
    return body


__all__ = [
    "CACHE_SCHEMA_VERSION",
    "LEMMA_SCHEMA_VERSION",
    "QUEUE_SCHEMA_VERSION",
    "ResumableProofConfig",
    "ResumableProofQueue",
    "proof_endpoint_from_queue",
]
