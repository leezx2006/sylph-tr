"""Explicit CPU/CUDA inference with file binding and owned cancellation."""
from __future__ import annotations
import importlib.metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.providers.cancellable_process import run_cancellable_process
from sylph_tr.execution.control import TaskCancelledError
from sylph_tr.execution.resident_worker import WorkerBusyError
from .release_artifacts import archive_path, sha256_file
from .v7 import ROOT, V7_SPEC, audit_candidate, load_release, prepare_candidate_input, verify_adapters

RUNTIME_VERSIONS = {"torch": "2.9.1+cu126", "transformers": "4.57.6", "peft": "0.18.1",
                    "accelerate": "1.15.0", "bitsandbytes": "0.49.2"}


def runtime_packages(*, execution_profile: str = "cuda_nf4_bf16", python_executable: Path | None = None) -> dict:
    if execution_profile not in {"cuda_nf4_bf16", "cpu_nf4"}:
        raise ValueError("v7.invalid_execution_profile")
    versions = {**RUNTIME_VERSIONS}
    if execution_profile == "cpu_nf4":
        versions["torch"] = "2.9.1+cpu"
    installed = None
    if python_executable is not None and Path(python_executable).resolve() != Path(sys.executable).resolve():
        # No torch import or model initialization in the HTTP/vector process.
        child = subprocess.run([str(python_executable), "-I", "-c",
            "import importlib.metadata as m,json; names=" + repr(list(versions)) +
            "; result={};\nfor n in names:\n try: result[n]=m.version(n)\n except m.PackageNotFoundError: result[n]=None\nprint(json.dumps(result))"],
            capture_output=True, text=True, encoding="utf-8", timeout=10)
        if child.returncode:
            raise ValueError("v7.runtime_metadata_probe_failed")
        installed = json.loads(child.stdout)
    observed = {}
    for name, expected in versions.items():
        try:
            actual = installed.get(name) if installed is not None else importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            actual = None
        observed[name] = {"expected": expected, "installed": actual, "matches": actual == expected}
    return {"packages": observed, "versions_match": all(x["matches"] for x in observed.values()),
            "execution_profile": execution_profile, "historical_execution_profile": execution_profile == "cuda_nf4_bf16",
            "models_initialized": False, "cuda_probed": False, "inference_verified": False}


def bind_local_base(directory: Path, revision: str, *, root: Path = ROOT) -> dict:
    """Bind a new local run; the unrecorded historical weights cannot be recovered."""
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("v7.explicit_immutable_base_revision_required")
    directory = directory.resolve()
    if not directory.is_dir():
        raise ValueError("v7.local_base_missing")
    config = load_release(root)
    rows = config["base_metadata_files"]
    expected = {Path(r["path"]).name: r for r in rows if Path(r["path"]).name not in {"README.md", "LICENSE"}}
    for name, row in expected.items():
        path = directory / name
        if not path.is_file() or path.is_symlink() or sha256_file(path) != row["sha256"]:
            raise ValueError("v7.base_metadata_mismatch: " + name)
    index = json.loads((directory / "model.safetensors.index.json").read_text(encoding="utf-8"))
    weight_map = index.get("weight_map")
    if not isinstance(weight_map, dict) or not weight_map:
        raise ValueError("v7.base_weight_index_invalid")
    shards = set(weight_map.values())
    for shard in shards:
        if not isinstance(shard, str) or archive_path(shard) != Path(shard).name or not shard.endswith(".safetensors"):
            raise ValueError("v7.base_weight_path_invalid")
    files = []
    for name in sorted(set(expected) | shards):
        path = directory / name
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(directory):
            raise ValueError("v7.base_file_missing_or_linked")
        files.append({"path": name, "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    return {"schema_version": "sylph-tr.local-base-identity/1", "model_id": config["model"]["id"],
            "operator_supplied_revision": revision, "revision_server_verification_performed": False,
            "files": files, "files_sha256": canonical_sha256(files), "historical_training_base_identity_proved": False}


def verify_local_base(directory: Path, manifest: dict) -> dict:
    if not isinstance(manifest, dict) or manifest.get("schema_version") != "sylph-tr.local-base-identity/1":
        raise ValueError("v7.invalid_base_identity")
    actual = bind_local_base(directory, manifest.get("operator_supplied_revision"))
    if actual != manifest:
        raise ValueError("v7.base_snapshot_changed")
    return actual


def _worker_usage(raw):
    """Only a complete worker JSON record supplies exact tokenizer counts."""
    try:
        reply = json.loads(raw or '{}')
    except (ValueError, TypeError, UnicodeError):
        return None
    usage = reply.get('usage') if isinstance(reply, dict) else None
    return usage if isinstance(usage, dict) and all(
        type(usage.get(k)) is int and usage[k] >= 0 for k in ('input_tokens','output_tokens')) else None


def run_local_candidate(payload, *, artifacts: Path, base_model: Path, base_manifest: dict,
                        output: Path, max_new_tokens: int = 8192, timeout: int = 300,
                        run_lean: bool = False, cancelled=None, execution_profile: str = "cuda_nf4_bf16",
                        python_executable: Path | None = None, cpu_threads: int = 8,
                        run_audit: bool = True, worker_executor=None, generation_context=None) -> dict:
    if type(max_new_tokens) is not int or not 1 <= max_new_tokens <= 8192:
        raise ValueError("v7.invalid_token_budget")
    if type(timeout) is not int or not 1 <= timeout <= 900:
        raise ValueError("v7.invalid_deadline")
    if output.exists():
        raise ValueError("v7.output_exists")
    if type(cpu_threads) is not int or not 1 <= cpu_threads <= 32:
        raise ValueError("v7.invalid_cpu_threads")
    if cancelled and cancelled():
        return {"status": "cancelled", "accepted": False, "fresh_inference_attempts": 0}
    prepared = prepare_candidate_input(payload, generation_context=generation_context)
    # These checks neither import torch nor deserialize model parameters.
    verify_adapters(artifacts)
    identity = verify_local_base(base_model, base_manifest)
    runtime = (runtime_packages() if execution_profile == "cuda_nf4_bf16" and python_executable is None
               else runtime_packages(execution_profile=execution_profile, python_executable=python_executable))
    if not runtime["versions_match"]:
        raise ValueError("v7.pinned_runtime_required: " + execution_profile)
    task = prepared["task"]
    adapter = artifacts / load_release()["adapters"][task + "_best"]["path"]
    output.mkdir(parents=True)
    result = {"schema_version": "sylph-tr.local-lora-run/1", "status": "failed", "accepted": False,
              "user_confirmed": False, "prepared_sha256": prepared["prepared_sha256"],
              "base_snapshot_sha256": identity["files_sha256"], "release_sha256": V7_SPEC.sha256,
              "adapter_task": task, "adapter_checkpoint": "best", "compiler_fallback_used": False,
              "provider_calls": 0, "tamarin_runs": 0, "fresh_inference_attempts": 0}
    result.update(execution_profile=execution_profile, adapter_loaded=False,
                  max_new_tokens=max_new_tokens, timeout_seconds=timeout, cpu_threads=cpu_threads,
                  historical_execution_profile=execution_profile == "cuda_nf4_bf16",
                  runtime=runtime, candidate_origin="v7_lora")
    packet = {"base_model": str(base_model.resolve()), "adapter": str(adapter.resolve()),
              "messages": prepared["messages"], "max_new_tokens": max_new_tokens,
              "execution_profile": execution_profile, "cpu_threads": cpu_threads}
    if generation_context is not None and task == 'generation':
        from .code_prompt import VERSION
        packet['prompt_contract'] = VERSION
    # Preserve the actual admitted input even when the worker times out before
    # returning stdout. These files remain local, alongside the execution result.
    for filename, data in (("request.json", payload), ("prepared-input.json", prepared),
                           ("worker-request.json", packet)):
        (output / filename).write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    environment = {**os.environ, "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "HF_DATASETS_OFFLINE": "1"}
    from sylph_tr.execution.budget import (
        reserve_execution_call, observe_execution_tokens, ExecutionBudgetExceeded,
    )
    reserved = False
    usage_recorded = False
    total_tokens = None
    failure = None
    try:
        if cancelled and cancelled():
            result["status"] = "cancelled"
        else:
            effective_timeout = reserve_execution_call("model", timeout)
            reserved = True
            result["fresh_inference_attempts"] = 1
            if worker_executor is None:
                child = run_cancellable_process(
                    [str(python_executable or sys.executable), "-I", str(Path(__file__).with_name("local_lora_worker.py"))],
                    input=json.dumps(packet), text=True, encoding="utf-8", errors="replace",
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=effective_timeout, cancelled=cancelled, env=environment)
            else:
                from sylph_tr.hashing import canonical_sha256
                worker_identity = canonical_sha256({'base': identity, 'adapter': str(adapter.resolve()),
                    'release': V7_SPEC.sha256, 'runtime': runtime, 'profile': execution_profile,
                    'cpu_threads': cpu_threads, 'worker_source': sha256_file(Path(__file__).with_name('local_lora_worker.py'))})
                child = worker_executor.run(packet, identity=worker_identity, timeout=effective_timeout,
                                            cancelled=cancelled, env=environment)
                result.update(worker_reused=child.worker_reused, worker_identity=worker_identity,
                              worker_transport='owned_resident', worker_resources=worker_executor.snapshot(),
                              stderr_capture={'limit_bytes': 65536, 'truncated': child.stderr_truncated})
            (output / "worker.stderr.log").write_text(child.stderr or "", encoding="utf-8")
            # Account before audit/next work, including a failing worker which
            # managed to report usage. Missing usage is never an exact zero.
            usage = _worker_usage(child.stdout)
            if usage is not None:
                result['usage'] = usage
                total_tokens = usage["input_tokens"] + usage["output_tokens"]
            usage_recorded = True
            observe_execution_tokens(total_tokens)
            if getattr(child, "cancelled", False):
                result["status"] = "cancelled"
            elif child.returncode:
                result["status"] = "tool_error"
            else:
                reply = json.loads(child.stdout)
                if 'prompt_delivery' in reply:
                    result['prompt_delivery'] = reply['prompt_delivery']
                    result['actual_messages'] = reply['actual_messages']
                    (output / 'actual-prompt.json').write_text(json.dumps({
                        'messages': reply['actual_messages'], 'delivery': reply['prompt_delivery']},
                        ensure_ascii=False, indent=2), encoding='utf-8')
                candidate = reply["candidate"]
                (output / "candidate.spthy").write_text(candidate, encoding="utf-8", newline="\n")
                result.update(usage=reply["usage"], status="candidate_generated_not_accepted",
                              adapter_loaded=reply.get("adapter_loaded") is True,
                              device=reply.get("device"), compute_dtype=reply.get("compute_dtype"),
                              load_seconds=reply.get("load_seconds"), candidate_path=str(output / "candidate.spthy"),
                              candidate_sha256=sha256_file(output / "candidate.spthy"))
                if reply["usage"]["hit_token_limit"]:
                    result["status"] = "token_budget_exhausted"
                elif cancelled and cancelled():
                    result["status"] = "cancelled"
                elif prepare_candidate_input(payload, generation_context=generation_context)["prepared_sha256"] != prepared["prepared_sha256"]:
                    result["status"] = "source_changed_during_inference"
                elif run_audit:
                    result["audit"] = audit_candidate(payload, candidate, run_lean=run_lean, cancelled=cancelled,
                                                      generation_context=generation_context)
                    if result["audit"]["prepared_sha256"] != prepared["prepared_sha256"]:
                        result["status"] = "source_changed_during_inference"
                    elif result["audit"]["status"] not in {"preflight_passed_not_accepted", "kernel_checked_not_accepted"}:
                        result["status"] = result["audit"]["status"]
                # A model read during execution must retain the bound identity.
                if verify_local_base(base_model, base_manifest) != identity:
                    raise ValueError("v7.base_snapshot_changed_during_inference")
                verify_adapters(artifacts)
    except ExecutionBudgetExceeded as exc:
        failure = exc
        result.update(status="budget_exhausted", error=str(exc))
        if worker_executor is not None and not usage_recorded and getattr(exc, 'request_dispatched', False) is False:
            result['fresh_inference_attempts'] = 0
            total_tokens = 0
    except subprocess.TimeoutExpired as exc:
        failure = exc
        result["status"] = "timeout"
        if worker_executor is not None and getattr(exc, 'request_dispatched', True) is False:
            result['fresh_inference_attempts'] = 0
            total_tokens = 0
        usage = _worker_usage(exc.stdout)
        if usage is not None:
            result['usage'] = usage
            total_tokens = usage['input_tokens'] + usage['output_tokens']
        if exc.stderr:
            error_text = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else exc.stderr
            (output / "worker.stderr.log").write_text(error_text, encoding="utf-8")
    except WorkerBusyError as exc:
        failure = exc
        result.update(status='resource_busy', error=str(exc), fresh_inference_attempts=0)
        total_tokens = 0
    except TaskCancelledError as exc:
        failure = exc
        result.update(status='cancelled', error=str(exc))
        if worker_executor is not None and getattr(exc, 'request_dispatched', True) is False:
            result['fresh_inference_attempts'] = 0
            total_tokens = 0
    except KeyboardInterrupt:
        result["status"] = "cancelled"
    except (ValueError, KeyError, TypeError, OSError) as exc:
        failure = exc
        result.update(status="tool_error", error=str(exc))
    finally:
        if worker_executor is not None and failure is not None:
            stderr = getattr(failure, 'stderr', None)
            if isinstance(stderr, str):
                (output / 'worker.stderr.log').write_text(stderr, encoding='utf-8')
            stdout = getattr(failure, 'stdout', None)
            if isinstance(stdout, bytes):
                (output / 'worker.stdout.bin').write_bytes(stdout)
                usage = _worker_usage(stdout)
                if usage is not None:
                    result['usage'] = usage
                    total_tokens = usage['input_tokens'] + usage['output_tokens']
            result['worker_failure'] = {'exit_code': getattr(failure, 'worker_exit_code', None),
                'terminated_by_host': getattr(failure, 'worker_terminated_by_host', False),
                'stderr_capture_limit_bytes': 65536,
                'stderr_truncated': getattr(failure, 'stderr_truncated', False)}
        if reserved and not usage_recorded:
            try:
                observe_execution_tokens(total_tokens)
            except ExecutionBudgetExceeded as exc:
                result.update(status="budget_exhausted", error=str(exc))
    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result
