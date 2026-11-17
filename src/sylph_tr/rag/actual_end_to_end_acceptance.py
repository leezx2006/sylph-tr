"""Recheck an independently reviewed, real-workflow RAG comparison bundle.

This checks saved native bytes and experiment coverage. It cannot authenticate
the human reviewer or prove that a saved provider response came from a remote
model; those are host acceptance responsibilities outside this file.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.layer1_native_receipt import verify_layer1_submission
from sylph_tr.rag.evaluation_layer1_slot import verify_evaluation_layer1_slot
from sylph_tr.rag.evaluation_arm_receipt import verify_evaluation_arm_receipt
from sylph_tr.rag.native_proof_receipt import (
    NativeProofValidationBatch, verify_native_proof_queue,
)
from sylph_tr.requirements.layer2_input import validate_layer2_input
from sylph_tr.runtime.providers.call_evidence import (
    verify_model_call_directory, verify_native_retrieval_message,
)
from sylph_tr.verification.checker import CheckStatus, classify_result
from sylph_tr.verification.proofs import classify_proof_output


BUNDLE_SCHEMA = "sylph-tr.rag-actual-end-to-end-evidence/1.1"
SPEC_SCHEMA = "sylph-tr.rag-actual-end-to-end-run-spec/1.1"
RUNS_SCHEMA = "sylph-tr.rag-actual-end-to-end-runs/1.1"
REVIEW_SCHEMA = "sylph-tr.rag-actual-end-to-end-review/1.1"
HOST_MAX_MODEL_CALL_BUDGET = 7
HOST_TAMARIN_PROOF_ATTEMPT_BUDGET = 12
COMPARISON_CONFIG_FIELDS = (
    "schema_version", "release_path", "expected_release_sha256", "source_ledger_path",
    "expected_source_ledger_sha256", "revocations_path", "layer1_query_strategy",
    "layer1_query_revision", "query_analysis_revision", "document_analysis_revision",
    "candidate_limit", "delivery_token_budget", "knowledge_hierarchy_path",
    "expected_knowledge_hierarchy_sha256", "knowledge_hierarchy_revocations_path",
    "knowledge_hierarchy_routing", "forbidden_source_ids",
)
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_CALL_ID = re.compile(r"[0-9a-f]{24}\Z")
_ARMS = ("no_rag", "bm25", "selected")
_TERMINAL = {"succeeded", "rejected", "failed", "cancelled", "interrupted"}
_CODEX_STDIN_PREFIX = (
    "Act only as a JSON generation provider. Do not call or suggest any tool, "
    "command, browser, file operation, or network operation. Read the supplied "
    "conversation and return exactly the required JSON envelope.\n"
)


def _read_ref(ref: Any, label: str) -> Any:
    if (not isinstance(ref, Mapping) or set(ref) != {"path", "sha256"}
            or not isinstance(ref["path"], str)
            or not Path(ref["path"]).is_absolute()
            or not isinstance(ref["sha256"], str)
            or not _SHA256.fullmatch(ref["sha256"])):
        raise ValueError(f"end-to-end {label} file reference is invalid")
    path = Path(ref["path"])
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"end-to-end {label} file is missing or redirected")
    try:
        raw = path.read_bytes()
        value = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"end-to-end {label} JSON cannot be read") from exc
    if hashlib.sha256(raw).hexdigest() != ref["sha256"]:
        raise ValueError(f"end-to-end {label} file changed")
    return value


def _nonblank(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _verify_budget_denial(record: Any, *, workflow_id: str, model: str,
                          native_count: int, budget: int, provider: str) -> None:
    if (provider != "deepseek" or not isinstance(record, Mapping)
            or set(record) != {"call_id", "workflow_id", "node", "purpose",
                               "model", "provider_attempt", "started_at", "success",
                               "provider_called", "usage_missing", "error_type", "limit"}
            or not isinstance(record["call_id"], str)
            or not _CALL_ID.fullmatch(record["call_id"])
            or record["workflow_id"] != workflow_id
            or not _nonblank(record["node"])
            or not _nonblank(record["purpose"])
            or record["model"] != model
            or type(record["provider_attempt"]) is not int
            or not 1 <= record["provider_attempt"] <= 3
            or not _nonblank(record["started_at"])
            or record["success"] is not False
            or record["provider_called"] is not False
            or record["usage_missing"] is not True
            or record["error_type"] != "model_call_budget_exhausted"
            or type(record["limit"]) is not int
            or not 1 <= record["limit"] <= budget
            or native_count < record["limit"]):
        raise ValueError("end-to-end model-call budget denial differs from native host record")


def _verify_model_call(directory: str, *, workflow_id: str, provider: str,
                       model: str) -> tuple[dict[str, Any], int | None, bool]:
    if not isinstance(directory, str) or not Path(directory).is_absolute():
        raise ValueError("end-to-end model call directory must be absolute")
    path = Path(directory)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("end-to-end model call directory is missing or redirected")
    if provider == "deepseek":
        verification = verify_model_call_directory(path)
        if verification.get("passed") is not True:
            raise ValueError("end-to-end native model call evidence failed verification")
        record = json.loads((path / "evidence.json").read_text(encoding="utf-8"))
        if (record.get("workflow_id") != workflow_id
                or record.get("model") != model
                or record.get("provider_called") is not True
                or type(record.get("success")) is not bool):
            raise ValueError("end-to-end model call differs from workflow or model")
        succeeded = record["success"]
        response = json.loads((path / "response.json").read_text(encoding="utf-8"))
        if (succeeded and record.get("usage_missing") is not False
                or not succeeded and (record.get("usage_missing") is not True
                                      or not isinstance(response, Mapping)
                                      or not _nonblank(response.get("error_type")))):
            raise ValueError("end-to-end DeepSeek call outcome contradicts native response or usage")
        request = json.loads((path / "request.json").read_text(encoding="utf-8"))
        return record, request.get("seed") if isinstance(request, Mapping) else None, succeeded
    if provider == "codex_app_cli":
        names = ("call-record.json", "prompt.json", "retrieval.json",
                 "output-schema.json", "events.jsonl")
        if any(not (path / name).is_file() or (path / name).is_symlink()
               for name in names):
            raise ValueError("end-to-end Codex call lacks a native record")
        last_path = path / "last-message.json"
        rejection_path = path / "response-validation.json"
        if (last_path.is_symlink() or rejection_path.is_symlink()
                or last_path.exists() and not last_path.is_file()
                or rejection_path.exists() and not rejection_path.is_file()):
            raise ValueError("end-to-end Codex call artifact is redirected")
        try:
            record = json.loads((path / "call-record.json").read_text(encoding="utf-8"))
            prompt = json.loads((path / "prompt.json").read_text(encoding="utf-8"))
            retrieval = json.loads((path / "retrieval.json").read_text(encoding="utf-8"))
            schema = json.loads((path / "output-schema.json").read_text(encoding="utf-8"))
            last = (json.loads(last_path.read_text(encoding="utf-8"))
                    if last_path.exists() else None)
            events = [json.loads(line) for line in (path / "events.jsonl").read_text(
                encoding="utf-8").splitlines() if line.strip()]
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("end-to-end Codex native record cannot be read") from exc
        unsigned = {key: value for key, value in record.items() if key != "record_sha256"}
        stdin_bytes = (_CODEX_STDIN_PREFIX + json.dumps(
            prompt, ensure_ascii=False, sort_keys=True)).encode("utf-8")
        if (record.get("stdin_encoding") != "utf-8"
                or record.get("stdin_sha256") != hashlib.sha256(stdin_bytes).hexdigest()
                or record.get("stdin_utf8_bytes") != len(stdin_bytes)):
            raise ValueError("end-to-end Codex stdin transport differs from saved prompt")
        succeeded = (record.get("return_code") == 0
                     and record.get("timed_out") is False
                     and record.get("tool_call_count") == 0
                     and record.get("usage_missing") is False
                     and isinstance(last, Mapping)
                     and not rejection_path.exists()
                     and any(row.get("type") == "turn.completed" for row in events
                             if isinstance(row, Mapping)))
        failed = (record.get("timed_out") is True
                  or record.get("return_code") != 0
                  or type(record.get("tool_call_count")) is int
                  and record["tool_call_count"] > 0
                  or rejection_path.exists()
                  or any(row.get("type") == "turn.failed" for row in events
                         if isinstance(row, Mapping))
                  or last is None)
        if (record.get("schema_version") != "sylph-tr.codex-cli-call/1.0"
                or record.get("record_sha256") != canonical_sha256(unsigned)
                or record.get("workflow_id") != workflow_id
                or record.get("model") != model
                or record.get("provider_called") is not True
                or type(record.get("timed_out")) is not bool
                or type(record.get("tool_call_count")) is not int
                or type(record.get("usage_missing")) is not bool
                or not (succeeded or failed)
                or record.get("prompt_sha256") != canonical_sha256(prompt)
                or record.get("retrieval_sha256") != canonical_sha256(retrieval)
                or record.get("transport_schema_sha256") != canonical_sha256(schema)
                or last is not None and not isinstance(last, Mapping)):
            raise ValueError("end-to-end Codex native call contradicts its record")
        return record, record.get("sampling_seed"), succeeded
    raise ValueError("end-to-end model provider is unsupported")


def _verify_proof(job: Any, *, workflow_model_sha256: str | None) -> dict[str, str]:
    if not isinstance(job, Mapping) or set(job) != {"model", "result"}:
        raise ValueError("end-to-end proof job needs model and raw result")
    model_ref = job["model"]
    if (not isinstance(model_ref, Mapping) or set(model_ref) != {"path", "sha256"}
            or not isinstance(model_ref["path"], str)
            or not Path(model_ref["path"]).is_absolute()
            or not isinstance(model_ref["sha256"], str)
            or not _SHA256.fullmatch(model_ref["sha256"])):
        raise ValueError("end-to-end proof model reference is invalid")
    model_path = Path(model_ref["path"])
    if model_path.is_symlink() or not model_path.is_file():
        raise ValueError("end-to-end proof model file is missing or redirected")
    digest = hashlib.sha256(model_path.read_bytes()).hexdigest()
    if digest != model_ref["sha256"] or digest != workflow_model_sha256:
        raise ValueError("end-to-end proof model differs from the workflow")
    result = _read_ref(job["result"], "proof result")
    if (not isinstance(result, Mapping)
            or not _nonblank(result.get("lemma"))
            or result.get("trace_quantifier") not in {"all-traces", "exists-trace"}
            or result.get("status") not in {"verified", "falsified", "unknown",
                                            "timeout", "tool_error", "cancelled"}
            or result.get("return_code") is not None
            and type(result.get("return_code")) is not int
            or type(result.get("output_truncated")) is not bool
            or not isinstance(result.get("stdout"), str)
            or not isinstance(result.get("stderr"), str)
            or not isinstance(result.get("command"), list)
            or len(result["command"]) < 4
            or result["command"][1] != model_path.name
            or result["command"][2] != f"--prove={result['lemma']}"
            or result["command"][3] != "--quit-on-warning"
            or not isinstance(result.get("execution_command"), list)):
        raise ValueError("end-to-end proof result lacks a bound invocation")
    status = result["status"]
    return_code = result["return_code"]
    runtime_bound = (bool(result["execution_command"])
                     and isinstance(result.get("runtime_identity"), Mapping))
    if status in {"verified", "falsified", "unknown"}:
        if return_code != 0 or result["output_truncated"] or not runtime_bound:
            raise ValueError("end-to-end proof result lacks a bound conclusive invocation")
        parsed = classify_proof_output(result["lemma"], result["trace_quantifier"],
                                       0, result["stdout"], result["stderr"])[0].value
        static = classify_result(0, result["stdout"], result["stderr"])[0]
        if parsed != status or static != CheckStatus.PASSED:
            raise ValueError("end-to-end raw proof output contradicts its verdict")
    else:
        if not _nonblank(result.get("diagnostic")):
            raise ValueError("end-to-end inconclusive proof lacks a diagnostic")
        if (not runtime_bound
                and not (status == "tool_error" and return_code is None
                         and result["diagnostic"].startswith("无法启动 Tamarin"))):
            raise ValueError("end-to-end inconclusive proof lacks runtime evidence")
        if (status == "timeout" and "timeout" not in result["diagnostic"].lower()
                or status == "cancelled" and "cancelled" not in result["diagnostic"].lower()):
            raise ValueError("end-to-end inconclusive proof diagnostic contradicts status")
        if return_code == 0 and result["output_truncated"] is False:
            static = classify_result(0, result["stdout"], result["stderr"])[0]
            parsed = classify_proof_output(result["lemma"], result["trace_quantifier"],
                                           0, result["stdout"], result["stderr"])[0].value
            if static == CheckStatus.PASSED or parsed in {"verified", "falsified"}:
                raise ValueError("end-to-end raw proof output contradicts its failure verdict")
        elif classify_proof_output(result["lemma"], result["trace_quantifier"],
                                   0, result["stdout"], result["stderr"])[0].value in {
                                       "verified", "falsified"}:
            raise ValueError("end-to-end raw proof output contradicts its failure verdict")
    return {"lemma": result["lemma"], "trace_quantifier": result["trace_quantifier"],
            "status": status}


def _verify_delivery(delivery: Any, *, directories: list[str], workflow: Mapping[str, Any],
                     release_sha256: str, host_config_sha256: str,
                     require_rag: bool = True) -> None:
    if (not isinstance(delivery, Mapping)
            or set(delivery) != {"model_call_directory", "native_context"}
            or delivery["model_call_directory"] not in directories):
        raise ValueError("end-to-end RAG arm lacks a native model delivery call")
    context = _read_ref(delivery["native_context"], "native retrieval context")
    directory = Path(delivery["model_call_directory"])
    provider = workflow["options"]["provider"]
    request_file = "request.json" if provider == "deepseek" else "prompt.json"
    try:
        request = json.loads((directory / request_file).read_text(encoding="utf-8"))
        retrieval = json.loads((directory / "retrieval.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("end-to-end native delivery call cannot be read") from exc
    verification = verify_native_retrieval_message(context, request, retrieval)
    binding = context.get("binding") if isinstance(context, Mapping) else None
    if verification.get("passed") is not True or not isinstance(binding, Mapping):
        raise ValueError("end-to-end six-module model message differs from native retrieval")
    if require_rag:
        if (binding.get("rag_enabled") is not True
                or binding.get("reviewed_card_release_sha256") != release_sha256
                or binding.get("reviewed_card_config_sha256") != host_config_sha256):
            raise ValueError("end-to-end six-module model message differs from reviewed RAG pin")
    else:
        prompt = context.get("prompt_context")
        retrieval_context = context.get("retrieval")
        if (binding.get("rag_enabled") is not False
                or any(name in binding for name in (
                    "reviewed_card_release_sha256", "reviewed_card_config_sha256"))
                or not isinstance(prompt, Mapping)
                or not isinstance(retrieval_context, Mapping)
                or any(prompt.get(name, []) != [] for name in (
                    "retrieved_cross_family_semantics", "retrieved_executable_operators"))
                or retrieval_context.get("retrieved_units", []) != []
                or not isinstance(prompt.get("atomic_guidance", {}), Mapping)
                or prompt.get("atomic_guidance", {}).get("operators", []) != []):
            raise ValueError("end-to-end no-RAG model message contains public knowledge")
    packets = []
    for message in request.get("messages", []):
        if isinstance(message, Mapping) and isinstance(message.get("content"), str):
            try:
                value = json.loads(message["content"])
            except json.JSONDecodeError:
                continue
            if isinstance(value, Mapping) and str(value.get("schema_version", "")).startswith(
                "sylph-tr.layer2-input/"):
                packets.append(value)
    if len(packets) != 1:
        raise ValueError("end-to-end six-module handoff differs from the workflow")
    try:
        reconstructed_handoff = validate_layer2_input(dict(packets[0]))
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError("end-to-end six-module handoff cannot be reconstructed") from exc
    if workflow["input"].get("layer1_output") != reconstructed_handoff:
        raise ValueError("end-to-end six-module handoff differs from the workflow")


def validate_actual_end_to_end(path: Path, config: Mapping[str, Any]) -> dict[str, Any]:
    """Validate coverage, native model/proof artifacts and independent review."""
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("end-to-end evidence cannot be read") from exc
    backend = config.get("backend")
    if (not isinstance(bundle, Mapping)
            or set(bundle) != {"schema_version", "selected_backend", "files"}
            or bundle["schema_version"] != BUNDLE_SCHEMA
            or bundle["selected_backend"] != backend
            or not isinstance(bundle["files"], Mapping)
            or set(bundle["files"]) != {"run_spec", "runs", "review", "bm25_host_config"}):
        raise ValueError("end-to-end evidence bundle or selected backend is invalid")
    values = {name: _read_ref(ref, name) for name, ref in bundle["files"].items()}
    spec, runs, review = (values[name] for name in ("run_spec", "runs", "review"))
    bm25_config = values["bm25_host_config"]
    if (not isinstance(spec, Mapping)
            or set(spec) != {"schema_version", "release_sha256", "host_config_sha256",
                             "bm25_host_config_sha256", "selected_backend", "tasks",
                             "repetitions", "sampling_seed_control", "arms", "provider",
                             "model", "common_workflow_options", "model_call_budget",
                             "tamarin_call_budget", "host_contract_root",
                             "host_evidence_key_sha256"}
            or spec["schema_version"] != SPEC_SCHEMA
            or spec["release_sha256"] != config.get("expected_release_sha256")
            or spec["host_config_sha256"] != canonical_sha256(config)
            or not isinstance(bm25_config, Mapping)
            or spec["bm25_host_config_sha256"] != canonical_sha256(bm25_config)
            or bm25_config.get("backend") != "bm25"
            or any(bm25_config.get(key) != config.get(key)
                   for key in COMPARISON_CONFIG_FIELDS)
            or spec["selected_backend"] != backend
            or not isinstance(spec["host_contract_root"], str)
            or not Path(spec["host_contract_root"]).is_absolute()
            or not isinstance(spec["host_evidence_key_sha256"], str)
            or not _SHA256.fullmatch(spec["host_evidence_key_sha256"])
            or spec["arms"] != list(_ARMS)
            or spec["provider"] not in {"deepseek", "codex_app_cli"}
            or spec["sampling_seed_control"] not in {
                "provider_seed_verified", "provider_seed_unavailable_repeated_runs"}
            or not _nonblank(spec["model"])
            or not isinstance(spec["common_workflow_options"], Mapping)
            or spec["common_workflow_options"].get("provider") != spec["provider"]
            or spec["common_workflow_options"].get("model") != spec["model"]
            or type(spec["common_workflow_options"].get("model_call_budget")) is not int
            or type(spec["common_workflow_options"].get("tamarin_call_budget")) is not int
            or spec["common_workflow_options"].get("model_call_budget") !=
               spec["model_call_budget"]
            or spec["common_workflow_options"].get("tamarin_call_budget") !=
               spec["tamarin_call_budget"]
            or "text_rag_enabled" in spec["common_workflow_options"]
            or type(spec["model_call_budget"]) is not int
            or not 1 <= spec["model_call_budget"] <= HOST_MAX_MODEL_CALL_BUDGET
            or type(spec["tamarin_call_budget"]) is not int
            or spec["tamarin_call_budget"] != HOST_TAMARIN_PROOF_ATTEMPT_BUDGET):
        raise ValueError("end-to-end run spec differs from host pins or common budget")
    tasks = spec["tasks"]
    repetitions = spec["repetitions"]
    if (not isinstance(tasks, list) or not 12 <= len(tasks) <= 24
            or any(not isinstance(row, Mapping) or set(row) != {"task_id", "source_request_sha256"}
                   or not _nonblank(row["task_id"])
                   or not isinstance(row["source_request_sha256"], str)
                   or not _SHA256.fullmatch(row["source_request_sha256"]) for row in tasks)
            or len({row["task_id"] for row in tasks}) != len(tasks)
            or len({row["source_request_sha256"] for row in tasks}) != len(tasks)
            or not isinstance(repetitions, list) or len(repetitions) < 3
            or any(type(repetition) is not int or repetition < 0
                   for repetition in repetitions)
            or len(set(repetitions)) != len(repetitions)):
        raise ValueError("end-to-end task or repetition coverage is invalid")
    task_hashes = {row["task_id"]: row["source_request_sha256"] for row in tasks}
    expected = {(task_id, repetition, arm) for task_id in task_hashes
                 for repetition in repetitions for arm in _ARMS}
    if (not isinstance(runs, Mapping)
            or set(runs) != {"schema_version", "run_spec_sha256", "layer1_trials", "cells"}
            or runs["schema_version"] != RUNS_SCHEMA
            or runs["run_spec_sha256"] != bundle["files"]["run_spec"]["sha256"]
            or not isinstance(runs["layer1_trials"], list)
            or len(runs["layer1_trials"]) != len(tasks)
            or not isinstance(runs["cells"], list)
            or len(runs["cells"]) != len(expected)):
        raise ValueError("end-to-end run coverage, Layer1 trials or run-spec binding is incomplete")
    layer1_trials: dict[str, dict[str, Any]] = {}
    layer1_ids: set[tuple[str, str]] = set()
    layer1_outcomes = {name: 0 for name in ("ready", "failed", "interrupted", "not_ready")}
    for trial in runs["layer1_trials"]:
        if (not isinstance(trial, Mapping)
                or set(trial) != {"task_id", "host_contract_root", "clarification_id"}
                or trial["task_id"] not in task_hashes
                or trial["task_id"] in layer1_trials
                or not isinstance(trial["host_contract_root"], str)
                or trial["host_contract_root"] != spec["host_contract_root"]
                or not isinstance(trial["clarification_id"], str)):
            raise ValueError("end-to-end Layer1 native trial coverage is invalid")
        identity = (trial["host_contract_root"], trial["clarification_id"])
        if identity in layer1_ids:
            raise ValueError("end-to-end Layer1 native submission is reused across tasks")
        layer1_ids.add(identity)
        verified = verify_layer1_submission(
            Path(trial["host_contract_root"]), trial["clarification_id"],
            expected_request_sha256=task_hashes[trial["task_id"]])
        if (not isinstance(verified, Mapping)
                or verified.get("outcome") not in layer1_outcomes
                or verified.get("host_evidence_key_sha256") !=
                   spec["host_evidence_key_sha256"]):
            raise ValueError("end-to-end Layer1 native trial outcome is invalid")
        verify_evaluation_layer1_slot(
            Path(spec["host_contract_root"]), spec,
            bundle["files"]["run_spec"]["sha256"],
            task_id=trial["task_id"], clarification_id=trial["clarification_id"])
        layer1_trials[trial["task_id"]] = dict(verified)
        layer1_outcomes[verified["outcome"]] += 1
    if set(layer1_trials) != set(task_hashes):
        raise ValueError("end-to-end Layer1 native trial coverage is incomplete")
    seen: set[tuple[str, int, str]] = set()
    workflow_ids: set[str] = set()
    model_directories: set[str] = set()
    task_workflow_inputs: dict[str, str] = {}
    success: dict[str, int] = {arm: 0 for arm in _ARMS}
    model_output_cells: set[tuple[str, int, str]] = set()
    proof_count = 0
    no_model_call_cells = 0
    failed_native_call_cells = 0
    model_budget_denial_cells = 0
    layer1_unavailable_cells = 0
    proof_queue_batch = NativeProofValidationBatch()
    for row in runs["cells"]:
        if (not isinstance(row, Mapping)
                or set(row) != {"task_id", "repetition", "arm", "workflow", "model_calls",
                                   "proof_jobs", "delivery"}):
            raise ValueError("end-to-end run cell is incomplete")
        key = (row["task_id"], row["repetition"], row["arm"])
        if key not in expected or key in seen:
            raise ValueError("end-to-end run cell is duplicated or outside frozen coverage")
        seen.add(key)
        trial = layer1_trials[row["task_id"]]
        if trial["outcome"] != "ready":
            if (row["workflow"] is not None or row["model_calls"] != []
                    or row["proof_jobs"] != [] or row["delivery"] is not None):
                raise ValueError("end-to-end unavailable Layer1 task must retain an empty failure cell")
            layer1_unavailable_cells += 1
            continue
        workflow = _read_ref(row["workflow"], "workflow")
        if (not isinstance(workflow, Mapping)
                or workflow.get("schema_version") != "sylph-tr.semantic-action-workflow/1.0"
                or workflow.get("state") not in _TERMINAL
                or not _nonblank(workflow.get("workflow_id"))
                or workflow["workflow_id"] in workflow_ids
                or not isinstance(workflow.get("input"), Mapping)
                or not isinstance(workflow.get("options"), Mapping)
                or workflow["options"].get("provider") != spec["provider"]
                or workflow["options"].get("model") != spec["model"]
                or workflow["options"].get("text_rag_enabled") is not (row["arm"] != "no_rag")
                or not isinstance(workflow["input"].get("layer1_output"), Mapping)
                or not isinstance(row["model_calls"], list)
                or len(row["model_calls"]) > spec["model_call_budget"]
                or not isinstance(row["proof_jobs"], list)
                or len(row["proof_jobs"]) > spec["tamarin_call_budget"]):
            raise ValueError("end-to-end workflow, model or budget differs from frozen task")
        if (type(workflow["options"].get("model_call_budget")) is not int
                or workflow["options"]["model_call_budget"] != spec["model_call_budget"]):
            raise ValueError("native model-call budget differs from frozen run spec")
        if (type(workflow["options"].get("tamarin_call_budget")) is not int
                or workflow["options"]["tamarin_call_budget"] != spec["tamarin_call_budget"]):
            raise ValueError("native Tamarin proof-attempt budget differs from frozen run spec")
        generation_input = trial.get("generation_input")
        source_request = trial.get("request")
        if (not isinstance(generation_input, Mapping)
                or not isinstance(source_request, Mapping)
                or workflow["input"].get("clarification_id") != trial["clarification_id"]
                or workflow["input"].get("natural_language") != generation_input.get("natural_language")
                or workflow["input"].get("layer1_output") != trial.get("handoff")
                or workflow["input"].get("document_contract") != generation_input.get("document_contract")
                or workflow["options"].get("task_mode") != source_request.get("task_mode")):
            raise ValueError("end-to-end workflow differs from the native Layer1 reviewed handoff")
        verify_evaluation_arm_receipt(
            Path(spec["host_contract_root"]), workflow["workflow_id"], spec,
            bundle["files"]["run_spec"]["sha256"], arm=row["arm"],
            clarification_id=trial["clarification_id"],
            source_request_sha256=task_hashes[row["task_id"]],
            task_id=row["task_id"], repetition=row["repetition"])
        input_sha = canonical_sha256(workflow["input"])
        frozen_input_sha = task_workflow_inputs.setdefault(row["task_id"], input_sha)
        if input_sha != frozen_input_sha:
            raise ValueError("end-to-end workflow differs from the frozen task input")
        workflow_ids.add(workflow["workflow_id"])
        if not row["model_calls"]:
            if (workflow["state"] not in {"failed", "rejected", "cancelled", "interrupted"}
                    or workflow.get("accepted") is not False
                    or not (_nonblank(workflow.get("error"))
                            or isinstance(workflow.get("diagnostic"), Mapping)
                            and _nonblank(workflow["diagnostic"].get("code")))
                    or row["proof_jobs"]
                    or row["delivery"] is not None):
                raise ValueError("end-to-end zero-call workflow lacks a terminal failure")
            no_model_call_cells += 1
        common_options = {name: value for name, value in workflow["options"].items()
                          if name != "text_rag_enabled"}
        if common_options != spec["common_workflow_options"]:
            raise ValueError("end-to-end common workflow options or budget changed")
        native_records = []
        native_successes = []
        for directory in row["model_calls"]:
            if directory in model_directories:
                raise ValueError("end-to-end model call evidence is reused across cells")
            model_directories.add(directory)
            record, actual_seed, call_succeeded = _verify_model_call(
                directory, workflow_id=workflow["workflow_id"],
                provider=spec["provider"], model=spec["model"])
            if spec["sampling_seed_control"] == "provider_seed_verified":
                if type(actual_seed) is not int or actual_seed != row["repetition"]:
                    raise ValueError("end-to-end native model sampling seed is missing or changed")
            elif actual_seed is not None:
                raise ValueError("end-to-end model sampling seed contradicts uncontrolled repetitions")
            native_records.append(record)
            native_successes.append(call_succeeded)
        workflow_records = workflow.get("model_call_records")
        if not isinstance(workflow_records, list):
            raise ValueError("end-to-end workflow model-call records differ from native evidence")
        native_index = 0
        denial_count = 0
        for recorded in workflow_records:
            if isinstance(recorded, Mapping) and recorded.get("provider_called") is False:
                _verify_budget_denial(
                    recorded, workflow_id=workflow["workflow_id"], model=spec["model"],
                    native_count=native_index, budget=spec["model_call_budget"],
                    provider=spec["provider"])
                denial_count += 1
            elif (native_index >= len(native_records)
                  or recorded != native_records[native_index]
                  or denial_count):
                raise ValueError("end-to-end workflow model-call records differ from native evidence")
            else:
                native_index += 1
        if native_index != len(native_records):
            raise ValueError("end-to-end workflow model-call records differ from native evidence")
        if denial_count:
            model_budget_denial_cells += 1
        if row["model_calls"]:
            if (not isinstance(row["delivery"], Mapping)
                    or set(row["delivery"]) != {"model_call_directory", "native_context"}):
                raise ValueError("end-to-end native model delivery is missing")
            expected_config_sha = (spec["bm25_host_config_sha256"] if row["arm"] == "bm25"
                                   else spec["host_config_sha256"])
            strict_claim = all(workflow.get(name) is True for name in (
                "accepted", "executability_proved", "security_goal_proved",
                "semantic_fidelity_passed"))
            delivery_calls = ([directory for directory, succeeded in zip(
                row["model_calls"], native_successes) if succeeded]
                if strict_claim else row["model_calls"])
            _verify_delivery(row["delivery"], directories=delivery_calls,
                             workflow=workflow, release_sha256=spec["release_sha256"],
                             host_config_sha256=expected_config_sha,
                             require_rag=row["arm"] != "no_rag")
        if native_successes and not all(native_successes):
            failed_native_call_cells += 1
        if any(native_successes):
            model_output_cells.add(key)
        if workflow.get("model_calls", len(row["model_calls"])) != len(row["model_calls"]):
            raise ValueError("end-to-end workflow model-call count contradicts native evidence")
        model_sha = workflow.get("model_sha256")
        proof_states = []
        if row["proof_jobs"]:
            verify_native_proof_queue(
                workflow, row["proof_jobs"], Path(spec["host_contract_root"]),
                validation_batch=proof_queue_batch)
        for job in row["proof_jobs"]:
            proof_states.append(_verify_proof(job, workflow_model_sha256=model_sha))
            proof_count += 1
        workflow_proofs = workflow.get("proofs")
        if (not isinstance(workflow_proofs, list)
                or [
                    {name: item.get(name) for name in ("lemma", "trace_quantifier", "status")}
                    for item in workflow_proofs if isinstance(item, Mapping)
                ] != proof_states
                or len(workflow_proofs) != len(proof_states)):
            raise ValueError("end-to-end workflow proof records differ from raw Tamarin jobs")
        if (workflow.get("accepted") is True
                and workflow.get("executability_proved") is True
                and workflow.get("security_goal_proved") is True
                and workflow.get("semantic_fidelity_passed") is True):
            if (not any(native_successes)
                    or not proof_states
                    or any(state["status"] != "verified" for state in proof_states)):
                raise ValueError("end-to-end accepted workflow lacks successful model call or verified proof")
            success[row["arm"]] += 1
    if seen != expected or proof_count == 0:
        raise ValueError("end-to-end comparison lacks complete cells or real proof results")
    proof_queue_batch.finish()
    if (not isinstance(review, Mapping)
            or set(review) != {"schema_version", "run_spec_sha256", "runs_sha256",
                               "author_id", "reviewer_id", "cells", "decision"}
            or review["schema_version"] != REVIEW_SCHEMA
            or review["run_spec_sha256"] != bundle["files"]["run_spec"]["sha256"]
            or review["runs_sha256"] != bundle["files"]["runs"]["sha256"]
            or not _nonblank(review["author_id"])
            or not _nonblank(review["reviewer_id"])
            or review["author_id"].strip() == review["reviewer_id"].strip()
            or review["decision"] != "accepted_for_local_runtime"
            or not isinstance(review["cells"], list)
            or len(review["cells"]) != len(expected)):
        raise ValueError("end-to-end independent review is incomplete")
    reviewed: set[tuple[str, int, str]] = set()
    for row in review["cells"]:
        if (not isinstance(row, Mapping)
                or set(row) != {"task_id", "repetition", "arm", "source_fidelity",
                                    "semantic_fidelity", "notes"}
                or not _nonblank(row["notes"])):
            raise ValueError("end-to-end independent per-cell source review is incomplete")
        key = (row["task_id"], row["repetition"], row["arm"])
        if key not in expected or key in reviewed:
            raise ValueError("end-to-end independent per-cell source review is incomplete")
        outcome = layer1_trials[row["task_id"]]["outcome"]
        expected_fidelity = (
            "not_evaluable_layer1" if outcome != "ready" else
            "accepted" if key in model_output_cells else "not_evaluable_model"
        )
        if (row["source_fidelity"] != expected_fidelity
                or row["semantic_fidelity"] != expected_fidelity):
            raise ValueError("end-to-end independent per-cell source review is incomplete")
        reviewed.add(key)
    if reviewed != expected or success["selected"] == 0:
        raise ValueError("end-to-end selected algorithm has no accepted proved success")
    if success["selected"] < max(success["no_rag"], success["bm25"]):
        raise ValueError("end-to-end selected algorithm regresses against a control arm")
    return {"cells": len(expected), "tasks": len(tasks),
            "repetitions": len(repetitions),
            "sampling_seed_control": spec["sampling_seed_control"],
             "proof_jobs": proof_count, "no_model_call_cells": no_model_call_cells,
             "failed_native_call_cells": failed_native_call_cells,
             "model_budget_denial_cells": model_budget_denial_cells,
             "layer1_unavailable_cells": layer1_unavailable_cells,
             "layer1_outcomes_by_task": layer1_outcomes,
            "success_by_arm": success}


__all__ = ["validate_actual_end_to_end", "BUNDLE_SCHEMA", "SPEC_SCHEMA",
           "RUNS_SCHEMA", "REVIEW_SCHEMA"]
