"""V7 is a bounded model-code proposer downstream of frozen semantic plans.

No model imports here: the vector/API interpreter lends execution to the
explicitly configured existing inference interpreter. It owns no task pool,
trust root or acceptance authority.
"""
from __future__ import annotations
from copy import deepcopy
import json
import os
import subprocess
from pathlib import Path
import time
import uuid

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.training.local_candidate import run_local_candidate, runtime_packages, verify_local_base
from sylph_tr.training.v7 import prepare_candidate_input, verify_adapters
from sylph_tr.verification.model_call_evidence import build_model_call_record, persist_model_call_evidence


def candidate_options(value):
    if value is None:
        return {"provider": "compiler"}
    if not isinstance(value, dict):
        raise ValueError("candidate_generation must be an object")
    provider = value.get("provider")
    if provider == "compiler" and set(value) == {"provider"}:
        return dict(value)
    if provider != "v7_lora" or set(value) - {"provider", "max_new_tokens", "timeout_seconds", "max_repairs"}:
        raise ValueError("candidate_generation.provider must be compiler or v7_lora with known options")
    result = {"provider": provider}
    for key, default, low, high in (("max_new_tokens", 2048, 1, 8192),
                                  ("timeout_seconds", 900, 1, 900), ("max_repairs", 1, 0, 1)):
        actual = value.get(key, default)
        if type(actual) is not int or not low <= actual <= high:
            raise ValueError(f"candidate_generation.{key} must be an integer in [{low}, {high}]")
        result[key] = actual
    return result


def load_runtime_config(root: Path):
    path = Path(os.environ.get("SYLPH_TR_LORA_CONFIG") or root / ".local/lora/runtime.json").resolve()
    if not path.is_file():
        raise ValueError("lora.runtime_not_configured")
    if path.stat().st_size > 16384:
        raise ValueError("lora.runtime_configuration_too_large")
    data = json.loads(path.read_text(encoding="utf-8"))
    required = {"schema_version", "enabled", "python_executable", "base_model", "base_manifest", "artifacts", "execution_profile"}
    if (not isinstance(data, dict) or set(data) - required - {"cpu_threads", "worker_mode", "resident_worker"} or not required <= set(data)
            or data["schema_version"] != "sylph-tr.local-lora-runtime/1" or type(data["enabled"]) is not bool):
        raise ValueError("lora.invalid_runtime_configuration")
    if not data["enabled"]:
        raise ValueError("lora.runtime_disabled")
    if data["execution_profile"] not in {"cpu_nf4", "cuda_nf4_bf16"}:
        raise ValueError("lora.invalid_execution_profile")
    threads = data.get("cpu_threads", 8)
    if type(threads) is not int or not 1 <= threads <= 32:
        raise ValueError("lora.invalid_cpu_threads")
    mode = data.get('worker_mode', 'one_shot')
    if not isinstance(mode, str) or mode not in {'one_shot', 'resident'}:
        raise ValueError('lora.invalid_worker_mode')
    limits = data.get('resident_worker')
    if mode == 'resident':
        if data['execution_profile'] != 'cpu_nf4':
            raise ValueError('lora.resident_cuda_memory_budget_unsupported')
        bounds = {'memory_limit_mb': (1024, 65536), 'idle_seconds': (1, 900),
                  'max_pending': (0, 8), 'max_requests': (1, 1024)}
        if not isinstance(limits, dict) or set(limits) != set(bounds) or any(
                type(limits[k]) is not int or not lo <= limits[k] <= hi for k, (lo, hi) in bounds.items()):
            raise ValueError('lora.invalid_resident_worker_limits')
    elif limits is not None:
        raise ValueError('lora.resident_limits_require_resident_mode')
    result = {**data, "cpu_threads": threads, 'worker_mode': mode, "configuration_sha256": canonical_sha256(data)}
    for key in ("python_executable", "base_model", "base_manifest", "artifacts"):
        if not isinstance(data[key], str) or not Path(data[key]).is_absolute():
            raise ValueError("lora.absolute_host_paths_required")
        result[key] = Path(data[key]).resolve()
        if not result[key].exists():
            raise ValueError("lora.resource_missing: " + key)
    return result


def _resident_executor(host, cfg):
    """The existing runtime owns this lazy resource and its teardown barrier."""
    if cfg.get('worker_mode', 'one_shot') != 'resident':
        return None
    from sylph_tr.execution.resident_worker import ResidentWorker
    with host._lora_worker_lock:
        previous = host._lora_worker
        key = cfg['configuration_sha256']
        if previous is None or previous[0] != key:
            if previous is not None:
                previous[1].close()
            worker = ResidentWorker(cfg['python_executable'],
                Path(__file__).parents[2] / 'training/local_lora_worker.py', **cfg['resident_worker'])
            host._lora_worker = key, worker
        return host._lora_worker[1]


_STATUS_CACHE = {}


def runtime_status(root: Path):
    """Cheap deployment inventory, never a model load or a proof receipt."""
    base = {"supported": True, "configured": False, "available_for_attempt": False,
            "functionally_verified": False, "adapter_loaded": False, "inference_verified": False,
            "accepted": False, "model_id": "Qwen/Qwen2.5-Coder-7B-Instruct",
            "workflow_option": "candidate_generation.provider=v7_lora", "blockers": []}
    try:
        cfg = load_runtime_config(root)
        base.update(configured=True, execution_profile=cfg["execution_profile"], worker_mode=cfg['worker_mode'],
                    historical_execution_profile=cfg["execution_profile"] == "cuda_nf4_bf16")
        key = cfg["configuration_sha256"]
        cached = _STATUS_CACHE.get(key)
        if cached is None or time.monotonic() - cached[0] > 10:
            packages = runtime_packages(execution_profile=cfg["execution_profile"], python_executable=cfg["python_executable"])
            _STATUS_CACHE[key] = (time.monotonic(), packages)
        else:
            packages = cached[1]
        manifest = json.loads(cfg["base_manifest"].read_text(encoding="utf-8"))
        files = manifest.get("files")
        if not isinstance(files, list) or not files:
            raise ValueError("lora.invalid_base_manifest")
        for entry in files:
            path = cfg["base_model"] / entry["path"]
            if path.is_symlink() or not path.resolve().is_relative_to(cfg["base_model"]) or not path.is_file() or path.stat().st_size != entry["bytes"]:
                raise ValueError("lora.base_file_missing_or_size_changed")
        base.update(packages=packages, available_for_attempt=packages["versions_match"],
                    verification_scope="inventory_and_package_versions_only; hashes rechecked at execution")
        if not packages["versions_match"]:
            base["blockers"].append("lora.dependency_versions_mismatch")
    except (ValueError, OSError, KeyError, TypeError, TimeoutError, subprocess.SubprocessError) as exc:
        base["blockers"].append(str(exc))
    return base


def _candidate_text(raw):
    """Only remove one complete presentation fence; retain/hash raw output."""
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines[0] not in {"```", "```tamarin", "```spthy"} or lines[-1] != "```" or any("```" in line for line in lines[1:-1]):
            raise ValueError("lora.ambiguous_code_fence")
        return "\n".join(lines[1:-1]) + "\n"
    return raw


def _prepare_code_context(host, job, request, environment):
    from sylph_tr.training.code_prompt import query_from_plans, context_from_retrieval
    packet = host._build_workflow_retrieval(job, phase='initial',
        natural_language=query_from_plans(request['requirement_semantic_plan'], request['semantic_action_plan']),
        requirement_environment=environment, plan=request['semantic_action_plan'])
    context = host._workflow_retrieval_context(job, packet)
    return context_from_retrieval(context, host._rag_policy(job), request['requirement_semantic_plan'],
        request['semantic_action_plan'], environment)


def run_bound_lora_pipeline(host, job, *, pipeline_kwargs, evaluate_pipeline):
    options = candidate_options(job.candidate_generation)
    cfg = load_runtime_config(host.repository_root)
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    elaborated = elaborate_requirement_semantic_plan(job.candidate_requirement_plan, source_text=job.natural_language)
    if canonical_sha256(elaborated["requirement_environment"]) != canonical_sha256(pipeline_kwargs["requirement_environment"]):
        raise ValueError("lora.frozen_requirement_plan_mismatch: candidate cannot add or remove requirements")
    request = {"source_text": job.natural_language,
               "requirement_semantic_plan": deepcopy(job.candidate_requirement_plan),
               "semantic_action_plan": deepcopy(pipeline_kwargs["semantic_action_plan"])}
    code_context = _prepare_code_context(host, job, request, elaborated['requirement_environment'])
    prepared = prepare_candidate_input(request, generation_context=code_context)
    cancelled = pipeline_kwargs.get("cancelled")
    evidence = {"provider": "v7_lora", "configuration_sha256": cfg["configuration_sha256"],
                "prepared_sha256": prepared["prepared_sha256"], "attempts": [],
                "compiler_fallback_used": False, "accepted": False}
    # Proof resume must recheck the same actual model, never generate a new one.
    previous = (job.result or {}).get("lora_generation")
    if isinstance(previous, dict) and previous.get("selected_model_path"):
        if (previous.get("prepared_sha256") != prepared["prepared_sha256"] or
                previous.get("configuration_sha256") != cfg["configuration_sha256"]):
            raise ValueError("lora.stale_candidate_binding")
        path = Path(previous["selected_model_path"]).resolve()
        if not path.is_relative_to(host.artifacts_root.resolve()) or text_sha256(path.read_text(encoding="utf-8")) != previous.get("selected_model_sha256"):
            raise ValueError("lora.selected_candidate_changed")
        verify_adapters(cfg["artifacts"])
        verify_local_base(cfg["base_model"], json.loads(cfg["base_manifest"].read_text(encoding="utf-8")))
        selected_run_id = previous.get("selected_run_id")
        if selected_run_id not in {pipeline_kwargs["run_id"] + "-lora-0", pipeline_kwargs["run_id"] + "-lora-1"}:
            raise ValueError("lora.proof_resume_identity_mismatch")
        result = evaluate_pipeline(**{**pipeline_kwargs, "run_id": selected_run_id},
                                   candidate_model_spthy=path.read_text(encoding="utf-8"))
        return {**result, "lora_generation": deepcopy(previous)}
    result = None
    for attempt in range(options["max_repairs"] + 1):
        if cancelled and cancelled():
            return {"status": "cancelled", "accepted": False, "lora_generation": evidence}
        ledger = host._model_call_ledgers.setdefault(job.workflow_id, [])
        budget = min(7, host.security.max_model_calls_per_workflow)
        if sum(row.get("provider_called") is not False for row in ledger) >= budget:
            return {"status": "budget_exhausted", "accepted": False, "lora_generation": evidence,
                    "diagnostic": {"code": "lora.model_call_budget_exhausted"}}
        if attempt:
            request.update(task="repair", erroneous_model=raw, diagnostic=json.dumps(result.get("diagnostic", {"status": result["status"]}), ensure_ascii=False))
        call_id = uuid.uuid4().hex
        directory = host.artifacts_root / "lora-candidates" / job.workflow_id / call_id
        host._update_workflow_job(job.workflow_id, result={**dict(job.result or {}), "accepted": False,
            "current_node": "v7_lora_repair" if attempt else "v7_lora_generation", "lora_generation": evidence})
        started = time.monotonic()
        worker = _resident_executor(host, cfg)
        local = run_local_candidate(request, generation_context=code_context, artifacts=cfg["artifacts"], base_model=cfg["base_model"],
            base_manifest=json.loads(cfg["base_manifest"].read_text(encoding="utf-8")), output=directory,
            max_new_tokens=options["max_new_tokens"], timeout=options["timeout_seconds"], cancelled=cancelled,
            execution_profile=cfg["execution_profile"], python_executable=cfg["python_executable"],
            cpu_threads=cfg["cpu_threads"], run_audit=False,
            **({'worker_executor': worker} if worker is not None else {}))
        prepared_call = prepare_candidate_input(request, generation_context=code_context)
        usage = local.get("usage")
        counted_usage = ({"prompt_tokens": usage["input_tokens"], "completion_tokens": usage["output_tokens"],
                          "total_tokens": usage["input_tokens"] + usage["output_tokens"]}
                         if isinstance(usage, dict) and all(type(usage.get(k)) is int and usage[k] >= 0
                             for k in ('input_tokens', 'output_tokens')) else None)
        delivered_messages = local.get('actual_messages', prepared_call['messages'])
        request_payload = {"messages": delivered_messages, "max_new_tokens": options["max_new_tokens"],
                           "execution_profile": cfg["execution_profile"]}
        prompt_context = json.loads(delivered_messages[1]["content"])
        delivered_rag = prompt_context.get('rag_context', {})
        record = build_model_call_record(model_call_id=call_id, workflow_id=job.workflow_id,
            round_index=attempt, langgraph_node="v7_lora_repair" if attempt else "v7_lora_generation",
            purpose="repair_tamarin_candidate" if attempt else "generate_tamarin_candidate",
            model="Qwen2.5-Coder-7B-Instruct+V7", provider_attempt=attempt+1, request_payload=request_payload,
            context_payload=prompt_context, retrieval_payload=delivered_rag, response_payload=local, source_text=job.natural_language,
            provider_called=local.get("fresh_inference_attempts", 0) > 0,
            success=local["status"] == "candidate_generated_not_accepted", usage=counted_usage,
            extra={"provider": "local_adapter", "paid_provider_called": False,
                   "duration_seconds": time.monotonic()-started, "execution_profile": cfg["execution_profile"],
                   "token_counter": "local_tokenizer", "rag_delivery": (
                       'actual_worker_prompt' if delivered_rag and 'actual_messages' in local else
                       'prepared_not_attested' if delivered_rag else 'legacy_repair_prompt'),
                   "host_retrieval_packet_sha256": code_context.retrieval_sha256 if code_context is not None else None})
        ledger.append(persist_model_call_evidence(artifacts_root=host.artifacts_root, record=record,
            request_payload=request_payload, context_payload=prompt_context, retrieval_payload=delivered_rag, response_payload=local,
            source_text=job.natural_language))
        evidence["attempts"].append({"call_id": call_id, "task": "repair" if attempt else "generation", **local})
        host._update_workflow_job(job.workflow_id, result={**dict(job.result or {}), "accepted": False,
            "current_node": "v7_lora_verification", "lora_generation": deepcopy(evidence)})
        if local["status"] != "candidate_generated_not_accepted":
            return {"status": local["status"], "accepted": False, "lora_generation": evidence,
                    "diagnostic": {"code": "lora.inference_" + local["status"]}}
        raw = (directory / "candidate.spthy").read_text(encoding="utf-8")
        try:
            actual = _candidate_text(raw)
        except ValueError as exc:
            result = {"status": "compilation_evidence_rejected", "accepted": False,
                      "diagnostic": {"code": "lora.output_format", "message": str(exc)}}
            continue
        selected = directory / "selected.spthy"
        selected.write_text(actual, encoding="utf-8", newline="")
        # Distinct proof run IDs prevent a repair from reusing a prior model's queue.
        args = {**pipeline_kwargs, "run_id": pipeline_kwargs["run_id"] + f"-lora-{attempt}", "candidate_model_spthy": actual}
        result = evaluate_pipeline(**args)
        evidence.update(selected_model_path=str(selected), selected_model_sha256=text_sha256(actual),
                        raw_model_sha256=text_sha256(raw), execution_profile=cfg["execution_profile"],
                        selected_run_id=args["run_id"])
        evidence["attempts"][-1]["verification_status"] = result["status"]
        # Tool, proof, fidelity and support failures are not code-repair signals.
        if result["status"] not in {"compilation_evidence_rejected", "canonical_kernel_rejected", "static_rejected"}:
            break
    return {**result, "lora_generation": evidence, "candidate_origin": "v7_lora"}
