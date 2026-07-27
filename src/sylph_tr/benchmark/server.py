"""HTTP bridge between the Benchmark Console and the local Tamarin runner.

The API deliberately exposes a very small surface:

* ``GET /api/health`` checks Sylph-TR, Tamarin, and the benchmark corpus.
* ``POST /api/runs`` starts a self-test against the server-configured corpus.
* ``POST /api/candidate-runs`` evaluates an uploaded candidate model.
* ``POST /api/checks`` checks an uploaded model without a benchmark oracle.
* ``GET /api/runs/<id>`` returns progress and, when complete, report data.

Callers cannot provide filesystem paths, commands, or arbitrary Tamarin
arguments.  This keeps the browser bridge useful without turning it into a
general-purpose remote execution service.
"""

from __future__ import annotations

import base64
import binascii
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from sylph_tr import __version__
from sylph_tr.benchmark.generic import run_generic_check
from sylph_tr.benchmark.preparation import CandidateSource
from sylph_tr.benchmark.schema import CaseValidationError, expand_case_variants, load_cases
from sylph_tr.verification.checker import get_tamarin_version, resolve_tamarin_binary


DEFAULT_ALLOWED_ORIGINS = (
    "https://sylph-tr-benchmark.leezx9006.chatgpt.site",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
)
MAX_CANDIDATE_BYTES = 5 * 1024 * 1024
MAX_CANDIDATE_REQUEST_BYTES = 8 * 1024 * 1024
MAX_ARCHIVE_FILES = 64
DERIVATION_CHECK_TIMEOUT_SECONDS = 30
WEB_TAMARIN_EXTRA_ARGS = (
    f"--derivcheck-timeout={DERIVATION_CHECK_TIMEOUT_SECONDS}",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _bounded_int(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("参数必须是整数")
    if not minimum <= value <= maximum:
        raise ValueError(f"参数必须在 {minimum} 到 {maximum} 之间")
    return value


@dataclass
class BenchmarkJob:
    job_id: str
    state: str
    created_at: str
    updated_at: str
    include_variants: bool
    timeout_seconds: int
    jobs: int
    mode: str = "self_test"
    case_id: str | None = None
    candidate_filename: str | None = None
    return_code: int | None = None
    error: str | None = None
    summary: dict[str, Any] | None = None
    results: list[dict[str, Any]] | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "job_id": self.job_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "mode": self.mode,
            "case_id": self.case_id,
            "candidate_filename": self.candidate_filename,
            "options": {
                "include_variants": self.include_variants,
                "timeout_seconds": self.timeout_seconds,
                "jobs": self.jobs,
            },
            "return_code": self.return_code,
            "error": self.error,
            "summary": self.summary,
            "results": self.results,
        }


@dataclass
class BenchmarkApiRuntime:
    repository_root: Path
    cases_path: Path
    artifacts_root: Path
    tamarin: str | None = None
    allowed_origins: frozenset[str] = field(
        default_factory=lambda: frozenset(DEFAULT_ALLOWED_ORIGINS)
    )
    _jobs: dict[str, BenchmarkJob] = field(default_factory=dict, init=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _run_lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def __post_init__(self) -> None:
        self.repository_root = self.repository_root.resolve()
        self.cases_path = self.cases_path.resolve()
        self.artifacts_root = self.artifacts_root.resolve()

    def health(self) -> tuple[HTTPStatus, dict[str, Any]]:
        checks: dict[str, dict[str, Any]] = {
            "api": {"ok": True, "message": "Benchmark API 正常响应"},
            "sylph_tr": {
                "ok": True,
                "version": __version__,
                "message": f"Sylph-TR {__version__}",
            },
        }

        try:
            tamarin_binary = resolve_tamarin_binary(self.tamarin)
            tamarin_version = get_tamarin_version(tamarin_binary)
            checks["tamarin"] = {
                "ok": True,
                "version": tamarin_version,
                "message": tamarin_version,
            }
        except (FileNotFoundError, OSError, subprocess.SubprocessError) as exc:
            checks["tamarin"] = {
                "ok": False,
                "message": f"Tamarin 不可用：{exc}",
            }

        try:
            definitions = load_cases([self.cases_path])
            expanded = expand_case_variants(definitions)
            checks["corpus"] = {
                "ok": True,
                "reference_cases": len(definitions),
                "total_with_variants": len(expanded),
                "message": f"{len(definitions)} 个参考案例，含变体共 {len(expanded)} 个",
            }
        except (CaseValidationError, OSError, ValueError) as exc:
            checks["corpus"] = {
                "ok": False,
                "message": f"Benchmark 语料不可用：{exc}",
            }

        ok = all(check["ok"] for check in checks.values())
        payload = {
            "schema_version": "1.0",
            "status": "ok" if ok else "degraded",
            "checked_at": _utc_now(),
            "checks": checks,
            "capabilities": {
                "run_benchmark": ok,
                "candidate_upload": ok,
                "generic_check": ok,
                "semantic_contract": ok,
                "benchmark_layers": 4,
                "include_variants": True,
                "live_progress": True,
                "candidate_extensions": [".spthy", ".zip"],
                "max_candidate_bytes": MAX_CANDIDATE_BYTES,
                "derivcheck_timeout_seconds": DERIVATION_CHECK_TIMEOUT_SECONDS,
            },
        }
        return (HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE), payload

    def _require_healthy(self) -> None:
        health_status, health = self.health()
        if health_status == HTTPStatus.OK:
            return
        failed = [
            item["message"]
            for item in health["checks"].values()
            if not item["ok"]
        ]
        raise RuntimeError("；".join(failed))

    def _queue_job(self, job: BenchmarkJob) -> BenchmarkJob:
        with self._lock:
            self._jobs[job.job_id] = job
        worker = threading.Thread(
            target=self._execute_run,
            args=(job.job_id,),
            name=f"benchmark-{job.job_id}",
            daemon=True,
        )
        worker.start()
        return job

    def start_run(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        include_variants = payload.get("include_variants", True)
        if not isinstance(include_variants, bool):
            raise ValueError("include_variants 必须是布尔值")
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"),
            default=180,
            minimum=10,
            maximum=900,
        )
        jobs = _bounded_int(payload.get("jobs"), default=1, minimum=1, maximum=4)

        self._require_healthy()

        now = _utc_now()
        job = BenchmarkJob(
            job_id=uuid.uuid4().hex[:16],
            state="queued",
            created_at=now,
            updated_at=now,
            include_variants=include_variants,
            timeout_seconds=timeout_seconds,
            jobs=jobs,
            mode="self_test",
        )
        return self._queue_job(job)

    def _decode_candidate(self, payload: Mapping[str, Any]) -> tuple[str, bytes]:
        candidate = payload.get("candidate")
        if not isinstance(candidate, dict):
            raise ValueError("缺少 candidate 文件")
        filename = candidate.get("name")
        encoded = candidate.get("content_base64")
        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("候选文件名无效")
        if not isinstance(encoded, str) or not encoded:
            raise ValueError("候选文件内容为空")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("候选文件不是有效的 Base64 数据") from exc
        if not data:
            raise ValueError("候选文件内容为空")
        if len(data) > MAX_CANDIDATE_BYTES:
            raise ValueError("候选文件不能超过 5 MiB")

        safe_filename = Path(filename).name
        suffix = Path(safe_filename).suffix.lower()
        if suffix not in {".spthy", ".zip"}:
            raise ValueError("只支持 .spthy 或 .zip 文件")
        return safe_filename, data

    def start_candidate_run(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        self._require_healthy()
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"),
            default=180,
            minimum=10,
            maximum=900,
        )
        jobs = _bounded_int(payload.get("jobs"), default=1, minimum=1, maximum=4)

        case_id = payload.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            raise ValueError("case_id 必须是非空字符串")
        definitions = load_cases([self.cases_path])
        known_cases = {case.case_id for case in definitions}
        if case_id not in known_cases:
            raise ValueError(f"未知 benchmark 案例：{case_id}")

        safe_filename, data = self._decode_candidate(payload)

        now = _utc_now()
        job = BenchmarkJob(
            job_id=uuid.uuid4().hex[:16],
            state="queued",
            created_at=now,
            updated_at=now,
            include_variants=False,
            timeout_seconds=timeout_seconds,
            jobs=jobs,
            mode="candidate",
            case_id=case_id,
            candidate_filename=safe_filename,
        )
        job_dir = (self.artifacts_root / job.job_id).resolve()
        expected_parent = self.artifacts_root.resolve()
        if job_dir.parent != expected_parent:
            raise RuntimeError("无法创建隔离任务目录")
        try:
            self._prepare_candidate(
                job_dir=job_dir,
                case_id=case_id,
                filename=safe_filename,
                data=data,
            )
        except Exception:
            if job_dir.is_dir() and job_dir.parent == expected_parent:
                shutil.rmtree(job_dir)
            raise
        return self._queue_job(job)

    def start_generic_check(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        self._require_healthy()
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"),
            default=180,
            minimum=10,
            maximum=900,
        )
        safe_filename, data = self._decode_candidate(payload)
        now = _utc_now()
        job = BenchmarkJob(
            job_id=uuid.uuid4().hex[:16],
            state="queued",
            created_at=now,
            updated_at=now,
            include_variants=False,
            timeout_seconds=timeout_seconds,
            jobs=1,
            mode="generic",
            candidate_filename=safe_filename,
        )
        job_dir = (self.artifacts_root / job.job_id).resolve()
        expected_parent = self.artifacts_root.resolve()
        if job_dir.parent != expected_parent:
            raise RuntimeError("无法创建隔离任务目录")
        try:
            self._prepare_candidate(
                job_dir=job_dir,
                case_id="generic_candidate",
                filename=safe_filename,
                data=data,
            )
        except Exception:
            if job_dir.is_dir() and job_dir.parent == expected_parent:
                shutil.rmtree(job_dir)
            raise
        return self._queue_job(job)

    def _prepare_candidate(
        self,
        *,
        job_dir: Path,
        case_id: str,
        filename: str,
        data: bytes,
    ) -> None:
        candidates_dir = job_dir / "candidates"
        suffix = Path(filename).suffix.lower()
        if suffix == ".spthy":
            candidates_dir.mkdir(parents=True)
            (candidates_dir / f"{case_id}.spthy").write_bytes(data)
            return

        project_dir = candidates_dir / case_id
        project_dir.mkdir(parents=True)
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise ValueError("ZIP 文件损坏或格式无效") from exc

        with archive:
            entries = [
                info
                for info in archive.infolist()
                if not info.is_dir()
                and not info.filename.replace("\\", "/").startswith("__MACOSX/")
            ]
            if not entries:
                raise ValueError("ZIP 中没有候选代码")
            if len(entries) > MAX_ARCHIVE_FILES:
                raise ValueError(f"ZIP 最多允许 {MAX_ARCHIVE_FILES} 个文件")
            if sum(info.file_size for info in entries) > MAX_CANDIDATE_BYTES:
                raise ValueError("ZIP 解压后的候选代码不能超过 5 MiB")

            parsed: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
            for info in entries:
                if info.flag_bits & 0x1:
                    raise ValueError("不允许加密 ZIP")
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise ValueError("ZIP 中不允许符号链接")
                raw_name = info.filename.replace("\\", "/")
                path = PurePosixPath(raw_name)
                if path.is_absolute() or ".." in path.parts or not path.parts:
                    raise ValueError("ZIP 中包含不安全路径")
                if path.suffix.lower() != ".spthy":
                    raise ValueError(f"ZIP 中只允许 .spthy 文件：{raw_name}")
                parsed.append((info, path))

            first_parts = {path.parts[0] for _, path in parsed if len(path.parts) > 1}
            has_root_file = any(len(path.parts) == 1 for _, path in parsed)
            strip_prefix = len(first_parts) == 1 and not has_root_file
            written: set[PurePosixPath] = set()
            for info, archive_path in parsed:
                relative = (
                    PurePosixPath(*archive_path.parts[1:])
                    if strip_prefix
                    else archive_path
                )
                if not relative.parts or relative in written:
                    raise ValueError("ZIP 中包含重复或无效路径")
                written.add(relative)
                target = (project_dir / Path(*relative.parts)).resolve()
                if project_dir.resolve() not in target.parents:
                    raise ValueError("ZIP 文件路径越出候选工程")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(info))

        main_path = project_dir / "main.spthy"
        if not main_path.is_file():
            files = list(project_dir.rglob("*.spthy"))
            if len(files) == 1:
                files[0].replace(main_path)
            else:
                raise ValueError("模块化 ZIP 根目录必须包含 main.spthy")

    def get_job(self, job_id: str) -> BenchmarkJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def _update_job(self, job_id: str, **changes: Any) -> None:
        with self._lock:
            job = self._jobs[job_id]
            for key, value in changes.items():
                setattr(job, key, value)
            job.updated_at = _utc_now()
            snapshot = job.public_dict()

        job_dir = self.artifacts_root / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        (job_dir / "job.json").write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _execute_run(self, job_id: str) -> None:
        with self._run_lock:
            job = self.get_job(job_id)
            if job is None:
                return
            self._update_job(job_id, state="running")

            job_dir = self.artifacts_root / job_id
            output_dir = job_dir / "report"
            if job.mode == "generic":
                try:
                    candidates_dir = job_dir / "candidates"
                    flat_entry = candidates_dir / "generic_candidate.spthy"
                    project_entry = (
                        candidates_dir / "generic_candidate" / "main.spthy"
                    )
                    entry_path = (
                        flat_entry if flat_entry.is_file() else project_entry
                    )
                    if not entry_path.is_file():
                        raise FileNotFoundError("通用检查任务缺少候选入口文件")
                    project_root = (
                        candidates_dir
                        if entry_path == flat_entry
                        else project_entry.parent
                    )
                    report = run_generic_check(
                        candidate=CandidateSource(
                            entry_path=entry_path,
                            project_root=project_root,
                        ),
                        display_name=job.candidate_filename or entry_path.name,
                        tamarin=str(resolve_tamarin_binary(self.tamarin)),
                        timeout_seconds=job.timeout_seconds,
                        extra_args=WEB_TAMARIN_EXTRA_ARGS,
                    )
                    output_dir.mkdir(parents=True, exist_ok=True)
                    (output_dir / "summary.json").write_text(
                        json.dumps(
                            report.summary_payload,
                            ensure_ascii=False,
                            indent=2,
                        ),
                        encoding="utf-8",
                    )
                    (output_dir / "per_case.jsonl").write_text(
                        "".join(
                            f"{json.dumps(result, ensure_ascii=False)}\n"
                            for result in report.results
                        ),
                        encoding="utf-8",
                    )
                    (job_dir / "stdout.log").write_text(
                        report.stdout,
                        encoding="utf-8",
                    )
                    (job_dir / "stderr.log").write_text(
                        report.stderr,
                        encoding="utf-8",
                    )
                    candidate_root = (job_dir / "candidates").resolve()
                    if (
                        candidate_root.parent == job_dir.resolve()
                        and candidate_root.is_dir()
                    ):
                        shutil.rmtree(candidate_root)
                    self._update_job(
                        job_id,
                        state="succeeded" if report.return_code == 0 else "failed",
                        return_code=report.return_code,
                        error=report.message,
                        summary=report.summary_payload,
                        results=report.results,
                    )
                except Exception as exc:
                    self._update_job(
                        job_id,
                        state="failed",
                        return_code=None,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                finally:
                    candidate_root = (job_dir / "candidates").resolve()
                    if (
                        candidate_root.parent == job_dir.resolve()
                        and candidate_root.is_dir()
                    ):
                        shutil.rmtree(candidate_root)
                return

            case_input = self.cases_path
            candidates_dir: Path | None = None
            if job.mode == "candidate":
                if not job.case_id:
                    self._update_job(job_id, state="failed", error="任务缺少 case_id")
                    return
                case_input = next(
                    case.root
                    for case in load_cases([self.cases_path])
                    if case.case_id == job.case_id
                )
                candidates_dir = job_dir / "candidates"
            command = [
                sys.executable,
                "-m",
                "sylph_tr",
                "benchmark",
                "run",
                str(case_input),
                "--tamarin",
                str(resolve_tamarin_binary(self.tamarin)),
                "--timeout",
                str(job.timeout_seconds),
                "--jobs",
                str(job.jobs),
                "--output-dir",
                str(output_dir),
                f"--extra-arg={WEB_TAMARIN_EXTRA_ARGS[0]}",
                "--fail-on-case-failure",
                "--fail-on-unknown",
            ]
            if candidates_dir is not None:
                command.extend(["--candidates", str(candidates_dir)])
            elif job.include_variants:
                command.append("--include-variants")

            try:
                completed = subprocess.run(
                    command,
                    cwd=self.repository_root,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                job_dir.mkdir(parents=True, exist_ok=True)
                (job_dir / "stdout.log").write_text(completed.stdout, encoding="utf-8")
                (job_dir / "stderr.log").write_text(completed.stderr, encoding="utf-8")

                summary_path = output_dir / "summary.json"
                results_path = output_dir / "per_case.jsonl"
                summary_payload = (
                    json.loads(summary_path.read_text(encoding="utf-8"))
                    if summary_path.is_file()
                    else None
                )
                results = (
                    [
                        json.loads(line)
                        for line in results_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    if results_path.is_file()
                    else None
                )
                error = None
                state = "succeeded"
                if completed.returncode != 0:
                    state = "failed"
                    diagnostic = completed.stderr.strip() or completed.stdout.strip()
                    error = diagnostic[-2000:] or f"benchmark 退出码 {completed.returncode}"
                if job.mode in {"candidate", "generic"}:
                    candidate_root = (job_dir / "candidates").resolve()
                    if (
                        candidate_root.parent == job_dir.resolve()
                        and candidate_root.is_dir()
                    ):
                        shutil.rmtree(candidate_root)
                self._update_job(
                    job_id,
                    state=state,
                    return_code=completed.returncode,
                    error=error,
                    summary=summary_payload,
                    results=results,
                )
            except Exception as exc:  # pragma: no cover - defensive service boundary
                self._update_job(
                    job_id,
                    state="failed",
                    return_code=None,
                    error=f"{type(exc).__name__}: {exc}",
                )
            finally:
                if job.mode in {"candidate", "generic"}:
                    candidate_root = (job_dir / "candidates").resolve()
                    if candidate_root.parent == job_dir.resolve() and candidate_root.is_dir():
                        shutil.rmtree(candidate_root)


class BenchmarkApiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        runtime: BenchmarkApiRuntime,
    ) -> None:
        super().__init__(server_address, BenchmarkApiHandler)
        self.runtime = runtime


class BenchmarkApiHandler(BaseHTTPRequestHandler):
    server: BenchmarkApiServer
    protocol_version = "HTTP/1.1"
    server_version = "SylphTRBenchmarkAPI/1.0"
    sys_version = ""

    def _origin(self) -> str | None:
        return self.headers.get("Origin")

    def _origin_allowed(self) -> bool:
        origin = self._origin()
        return origin is None or origin in self.server.runtime.allowed_origins

    def _cors_headers(self) -> dict[str, str]:
        origin = self._origin()
        headers = {
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, X-Sylph-TR-Client",
            "Access-Control-Max-Age": "600",
            "Access-Control-Allow-Private-Network": "true",
            "Vary": "Origin",
        }
        if origin and origin in self.server.runtime.allowed_origins:
            headers["Access-Control-Allow-Origin"] = origin
        return headers

    def _send_json(
        self,
        status: HTTPStatus,
        payload: Mapping[str, Any],
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in self._cors_headers().items():
            self.send_header(key, value)
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _reject_disallowed_origin(self) -> bool:
        if self._origin_allowed():
            return False
        self._send_json(
            HTTPStatus.FORBIDDEN,
            {"error": "origin_not_allowed", "message": "这个前端来源未获授权。"},
        )
        return True

    def do_OPTIONS(self) -> None:  # noqa: N802
        if self._reject_disallowed_origin():
            return
        self.close_connection = True
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        for key, value in self._cors_headers().items():
            self.send_header(key, value)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self._reject_disallowed_origin():
            return
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if path == "/api/health":
            status, payload = self.server.runtime.health()
            self._send_json(status, payload)
            return
        prefix = "/api/runs/"
        if path.startswith(prefix):
            job_id = path[len(prefix) :]
            if not job_id or "/" in job_id:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "任务不存在。"},
                )
                return
            job = self.server.runtime.get_job(job_id)
            if job is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "任务不存在。"},
                )
                return
            self._send_json(HTTPStatus.OK, job.public_dict())
            return
        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": "not_found", "message": "接口不存在。"},
        )

    def do_POST(self) -> None:  # noqa: N802
        if self._reject_disallowed_origin():
            return
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if path not in {"/api/runs", "/api/candidate-runs", "/api/checks"}:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "not_found", "message": "接口不存在。"},
            )
            return
        if self.headers.get("X-Sylph-TR-Client") != "benchmark-console":
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "client_header_required",
                    "message": "缺少 Benchmark Console 客户端标识。",
                },
            )
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = -1
        request_limit = (
            MAX_CANDIDATE_REQUEST_BYTES
            if path in {"/api/candidate-runs", "/api/checks"}
            else 16_384
        )
        if not 0 <= content_length <= request_limit:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "request_too_large", "message": "请求体过大。"},
            )
            return
        try:
            raw = self.rfile.read(content_length)
            payload = json.loads(raw.decode("utf-8") or "{}")
            if not isinstance(payload, dict):
                raise ValueError("请求体必须是 JSON object")
            if path == "/api/candidate-runs":
                job = self.server.runtime.start_candidate_run(payload)
            elif path == "/api/checks":
                job = self.server.runtime.start_generic_check(payload)
            else:
                job = self.server.runtime.start_run(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "invalid_request", "message": str(exc)},
            )
            return
        except RuntimeError as exc:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "backend_not_ready", "message": str(exc)},
            )
            return
        self._send_json(
            HTTPStatus.ACCEPTED,
            job.public_dict(),
            extra_headers={"Location": f"/api/runs/{job.job_id}"},
        )

    def log_message(self, format: str, *args: object) -> None:
        sys.stderr.write(
            f"{self.log_date_time_string()} {self.client_address[0]} "
            f"{format % args}\n"
        )


def serve_benchmark_api(
    *,
    host: str,
    port: int,
    repository_root: str | Path,
    cases_path: str | Path,
    artifacts_root: str | Path,
    tamarin: str | None,
    allowed_origins: Sequence[str],
) -> None:
    runtime = BenchmarkApiRuntime(
        repository_root=Path(repository_root),
        cases_path=Path(cases_path),
        artifacts_root=Path(artifacts_root),
        tamarin=tamarin,
        allowed_origins=frozenset(allowed_origins),
    )
    server = BenchmarkApiServer((host, port), runtime)
    print(f"Sylph-TR Benchmark API listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def allowed_origins_from_environment(extra: Sequence[str] = ()) -> tuple[str, ...]:
    configured = [
        origin.strip()
        for origin in os.environ.get("SYLPH_TR_ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    ]
    return tuple(dict.fromkeys((*DEFAULT_ALLOWED_ORIGINS, *configured, *extra)))
