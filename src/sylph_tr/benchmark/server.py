"""HTTP bridge between the Benchmark Console and the local Tamarin runner.

The API deliberately exposes a very small surface:

* ``GET /api/health`` checks Sylph-TR, Tamarin, and the benchmark corpus.
* ``POST /api/runs`` starts a run against the server-configured corpus.
* ``GET /api/runs/<id>`` returns progress and, when complete, report data.

Callers cannot provide filesystem paths, commands, or arbitrary Tamarin
arguments.  This keeps the browser bridge useful without turning it into a
general-purpose remote execution service.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from sylph_tr import __version__
from sylph_tr.benchmark.schema import CaseValidationError, expand_case_variants, load_cases
from sylph_tr.verification.checker import get_tamarin_version, resolve_tamarin_binary


DEFAULT_ALLOWED_ORIGINS = (
    "https://sylph-tr-benchmark.leezx9006.chatgpt.site",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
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
                "include_variants": True,
                "live_progress": True,
            },
        }
        return (HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE), payload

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

        health_status, health = self.health()
        if health_status != HTTPStatus.OK:
            failed = [
                item["message"]
                for item in health["checks"].values()
                if not item["ok"]
            ]
            raise RuntimeError("；".join(failed))

        now = _utc_now()
        job = BenchmarkJob(
            job_id=uuid.uuid4().hex[:16],
            state="queued",
            created_at=now,
            updated_at=now,
            include_variants=include_variants,
            timeout_seconds=timeout_seconds,
            jobs=jobs,
        )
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
            command = [
                sys.executable,
                "-m",
                "sylph_tr",
                "benchmark",
                "run",
                str(self.cases_path),
                "--tamarin",
                str(resolve_tamarin_binary(self.tamarin)),
                "--timeout",
                str(job.timeout_seconds),
                "--jobs",
                str(job.jobs),
                "--output-dir",
                str(output_dir),
                "--fail-on-case-failure",
                "--fail-on-unknown",
            ]
            if job.include_variants:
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
        if path != "/api/runs":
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
        if not 0 <= content_length <= 16_384:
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
