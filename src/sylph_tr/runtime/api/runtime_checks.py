"""Uploaded-model validation, benchmark jobs and cancellable checker execution.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import base64
import binascii
import io
import json
import shutil
import stat
import sys
import threading
import uuid
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Mapping
from sylph_tr.runtime.storage.workflow_models import BenchmarkJob


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    BenchmarkJob: Any
    CandidateSource: Any
    MAX_ARCHIVE_FILES: Any
    MAX_CANDIDATE_BYTES: Any
    TaskCancelledError: Any
    TaskQueueFullError: Any
    WEB_TAMARIN_EXTRA_ARGS: Any
    _atomic_write_json: Any
    _bounded_int: Any
    _run_cancellable_process: Any
    _utc_now: Any
    load_cases: Any
    resolve_tamarin_binary: Any
    run_generic_check: Any


def _queue_job(self, job: BenchmarkJob, *, _ports: Dependencies) -> BenchmarkJob:
    with self._lock:
        self._jobs[job.job_id] = job
    self._update_job(job.job_id)
    try:
        self._task_executor.submit(
            f"job:{job.job_id}",
            lambda cancel_event: self._execute_run(job.job_id, cancel_event),
        )
    except _ports.TaskQueueFullError as exc:
        self._update_job(
            job.job_id,
            state="failed",
            error="task queue is full",
        )
        raise _ports.TaskQueueFullError(
            "bounded task queue is full", task_id=job.job_id
        ) from exc
    return job


def start_run(self, payload: Mapping[str, Any], *, _ports: Dependencies) -> BenchmarkJob:
    include_variants = payload.get("include_variants", True)
    if not isinstance(include_variants, bool):
        raise ValueError("include_variants 必须是布尔值")
    timeout_seconds = _ports._bounded_int(
        payload.get("timeout_seconds"),
        default=180,
        minimum=10,
        maximum=900,
    )
    jobs = _ports._bounded_int(payload.get("jobs"), default=1, minimum=1, maximum=4)

    self._require_capability("run_benchmark")

    now = _ports._utc_now()
    job = _ports.BenchmarkJob(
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


def _decode_candidate(
    self,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> tuple[str, bytes]:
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
    if len(data) > _ports.MAX_CANDIDATE_BYTES:
        raise ValueError("候选文件不能超过 5 MiB")

    safe_filename = Path(filename).name
    suffix = Path(safe_filename).suffix.lower()
    if suffix not in {".spthy", ".zip"}:
        raise ValueError("只支持 .spthy 或 .zip 文件")
    return safe_filename, data


def start_candidate_run(self, payload: Mapping[str, Any], *, _ports: Dependencies) -> BenchmarkJob:
    self._require_capability("candidate_upload")
    timeout_seconds = _ports._bounded_int(
        payload.get("timeout_seconds"),
        default=180,
        minimum=10,
        maximum=900,
    )
    jobs = _ports._bounded_int(payload.get("jobs"), default=1, minimum=1, maximum=4)

    case_id = payload.get("case_id")
    if not isinstance(case_id, str) or not case_id:
        raise ValueError("case_id 必须是非空字符串")
    definitions = _ports.load_cases([self.cases_path])
    known_cases = {case.case_id for case in definitions}
    if case_id not in known_cases:
        raise ValueError(f"未知 benchmark 案例：{case_id}")

    safe_filename, data = self._decode_candidate(payload)

    now = _ports._utc_now()
    job = _ports.BenchmarkJob(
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


def start_generic_check(self, payload: Mapping[str, Any], *, _ports: Dependencies) -> BenchmarkJob:
    self._require_capability("generic_check")
    timeout_seconds = _ports._bounded_int(
        payload.get("timeout_seconds"),
        default=180,
        minimum=10,
        maximum=900,
    )
    safe_filename, data = self._decode_candidate(payload)
    now = _ports._utc_now()
    job = _ports.BenchmarkJob(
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
    _ports: Dependencies,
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
        if len(entries) > _ports.MAX_ARCHIVE_FILES:
            raise ValueError(f"ZIP 最多允许 {_ports.MAX_ARCHIVE_FILES} 个文件")
        if sum(info.file_size for info in entries) > _ports.MAX_CANDIDATE_BYTES:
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


def get_job(self, job_id: str, *, _ports: Dependencies) -> BenchmarkJob | None:
    with self._lock:
        return self._jobs.get(job_id)


def cancel_job(self, job_id: str, *, _ports: Dependencies) -> tuple[BenchmarkJob, bool]:
    job = self.get_job(job_id)
    if job is None:
        raise KeyError(job_id)
    if job.state in {"succeeded", "failed", "cancelled", "interrupted"}:
        return job, True
    outcome = self._task_executor.cancel(f"job:{job_id}")
    if outcome == "cancelled":
        self._update_job(job_id, state="cancelled", error=None)
    elif outcome == "cancelling":
        self._update_job(job_id, state="cancelling")
    refreshed = self.get_job(job_id)
    if refreshed is None:  # pragma: no cover - protected by runtime lock
        raise KeyError(job_id)
    return refreshed, False


def _update_job(self, job_id: str, *, _ports: Dependencies, **changes: Any) -> None:
    with self._lock:
        job = self._jobs[job_id]
        for key, value in changes.items():
            setattr(job, key, value)
        job.updated_at = _ports._utc_now()
        snapshot = job.public_dict()
        job_dir = self.artifacts_root / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        _ports._atomic_write_json(job_dir / "job.json", snapshot)


def _execute_run(self, job_id: str, cancel_event: threading.Event, *, _ports: Dependencies) -> None:
    with self._run_lock:
        job = self.get_job(job_id)
        if job is None:
            return
        if cancel_event.is_set():
            self._update_job(job_id, state="cancelled", error=None)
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
                report = _ports.run_generic_check(
                    candidate=_ports.CandidateSource(
                        entry_path=entry_path,
                        project_root=project_root,
                    ),
                    display_name=job.candidate_filename or entry_path.name,
                    tamarin=str(_ports.resolve_tamarin_binary(self.tamarin)),
                    timeout_seconds=job.timeout_seconds,
                    extra_args=_ports.WEB_TAMARIN_EXTRA_ARGS,
                )
                if cancel_event.is_set():
                    raise _ports.TaskCancelledError(
                        "task cancellation requested after Tamarin returned"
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
            except _ports.TaskCancelledError:
                self._update_job(
                    job_id,
                    state="cancelled",
                    return_code=None,
                    error=None,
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
                for case in _ports.load_cases([self.cases_path])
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
            str(_ports.resolve_tamarin_binary(self.tamarin)),
            "--timeout",
            str(job.timeout_seconds),
            "--jobs",
            str(job.jobs),
            "--output-dir",
            str(output_dir),
            f"--extra-arg={_ports.WEB_TAMARIN_EXTRA_ARGS[0]}",
            "--fail-on-case-failure",
            "--fail-on-unknown",
        ]
        if candidates_dir is not None:
            command.extend(["--candidates", str(candidates_dir)])
        elif job.include_variants:
            command.append("--include-variants")

        try:
            completed = _ports._run_cancellable_process(
                command,
                cwd=self.repository_root,
                cancel_event=cancel_event,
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
        except _ports.TaskCancelledError:
            self._update_job(
                job_id,
                state="cancelled",
                return_code=None,
                error=None,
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
