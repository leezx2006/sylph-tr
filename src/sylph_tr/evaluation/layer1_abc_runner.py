"""Bounded offline A/B/C dispatch; model calls confer no review authority.

The caller supplies a host-owned transport adapter. This runner sends only the
already prepared public messages and records schema, mechanical and usage
outcomes separately. It does not submit a production workflow or prove fidelity.
"""
from copy import deepcopy
import json
import math
import time

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.evaluation.layer1_rag_comparison import ARMS, validate_abc_comparison
from sylph_tr.training.layer2 import validate_layer2_sample


def _usage(value):
    if (not isinstance(value, dict) or set(value) != {"prompt_tokens", "completion_tokens", "cached_tokens"}
            or any(type(number) is not int or number < 0 for number in value.values())
            or value["cached_tokens"] > value["prompt_tokens"]):
        return None
    return deepcopy(value)


def run_abc_comparison(comparison, *, call, repetitions=1, validation_row=None,
                       benchmark_policy=None, timeout_seconds=180):
    """Execute equal attempts per arm and retain the raw response for audit.

    `call` receives only messages, response_schema, model, temperature,
    max_tokens and timeout_seconds. It returns output, provider_reported_model,
    usage and optionally finish_reason. A durable caller saves reservations and responses around
    each invocation; this in-memory routine does not provide crash recovery.
    """
    validate_abc_comparison(comparison, benchmark_policy=benchmark_policy)
    if comparison["generation_scope"] != "new_protocol_only_not_runtime_authorization":
        raise ValueError("abc.run: existing protocols remain retrieval-only")
    if (type(repetitions) is not int or repetitions < 1
            or repetitions > comparison["budget"]["max_calls_per_arm"]):
        raise ValueError("abc.run: repetitions exceed the common per-arm call budget")
    if not callable(call) or type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("abc.run: callable transport and positive timeout required")
    if validation_row is not None:
        if (not isinstance(validation_row, dict) or validation_row.get("id") != comparison["case_id"]
                or validation_row.get("audit") != comparison["audit"]
                or validation_row.get("source", {}).get("sha256") != comparison["arms"]["A"]["input"]["layer1_output"]["binding"]["source_sha256"]):
            raise ValueError("abc.run: private validation row differs from the prepared case")
    trials = []
    totals = {arm: {"calls": 0, "completed": 0, "prompt_tokens": 0,
                    "completion_tokens": 0, "cached_tokens": 0, "usage_missing": 0,
                    "elapsed_seconds": 0.0} for arm in ARMS}
    for repeat in range(repetitions):
        # Rotate dispatch order so one arm never always receives the warm cache.
        offset = (int(canonical_sha256(comparison["case_id"])[:2], 16) + repeat) % len(ARMS)
        order = ARMS[offset:] + ARMS[:offset]
        for arm in order:
            record = comparison["arms"][arm]
            total = totals[arm]
            total["calls"] += 1
            trial = {"arm": arm, "repeat": repeat + 1,
                     "request_sha256": record["request_sha256"],
                     "status": "provider_error", "schema_valid": False,
                     "mechanical_status": "not_evaluated", "response": None,
                     "response_sha256": None, "usage": None,
                     "provider_reported_model": None, "budget_violation": False,
                     "wire_request_verified": False}
            started = time.perf_counter()
            try:
                response = call(messages=deepcopy(record["messages"]),
                                response_schema=deepcopy(record["input"]["operation_contract"]),
                                model=comparison["model_config"]["model"],
                                temperature=comparison["model_config"]["temperature"],
                                max_tokens=comparison["budget"]["max_output_tokens"],
                                timeout_seconds=timeout_seconds)
                if (not isinstance(response, dict)
                        or not {"output", "provider_reported_model", "usage"} <= set(response)
                        or set(response) - {"output", "provider_reported_model", "usage", "finish_reason",
                                            "wire_request_verified"}):
                    raise ValueError("transport must return output, provider_reported_model and usage")
                if type(response.get("wire_request_verified", False)) is not bool:
                    raise ValueError("transport wire evidence must be boolean")
                output = response["output"]
                if isinstance(output, str):
                    try:
                        output = json.loads(output)
                    except json.JSONDecodeError:
                        pass
                finish_reason = response.get("finish_reason", "stop")
                trial["status"] = "completed" if finish_reason == "stop" else "incomplete_response"
                trial["finish_reason"] = finish_reason
                trial["response"] = deepcopy(output)
                trial["response_sha256"] = canonical_sha256(output)
                trial["provider_reported_model"] = response["provider_reported_model"]
                trial["reported_model_matches_request"] = (
                    response["provider_reported_model"] == comparison["model_config"]["model"])
                trial["wire_request_verified"] = response.get("wire_request_verified", False)
                trial["usage"] = _usage(response["usage"])
                trial["budget_violation"] = (trial["usage"] is not None and
                    trial["usage"]["completion_tokens"] > comparison["budget"]["max_output_tokens"])
                trial["schema_valid"] = (finish_reason == "stop" and validate_json_schema(
                    output, record["input"]["operation_contract"])["passed"])
                if trial["schema_valid"] and validation_row is not None:
                    candidate = {**deepcopy(validation_row), "input": deepcopy(record["input"]),
                                 "output": deepcopy(output)}
                    if (candidate["task"] != "SemanticPlanClarify"
                            and "validation_environment" not in candidate["audit"]):
                        trial["mechanical_status"] = "not_evaluated_missing_environment"
                    else:
                        try:
                            validate_layer2_sample(candidate)
                            trial["mechanical_status"] = "passed"
                        except (ValueError, TypeError, KeyError) as exc:
                            trial["mechanical_status"] = "rejected"
                            trial["mechanical_diagnostic"] = str(exc)
            except Exception as exc:
                if trial["status"] in {"completed", "incomplete_response"}:
                    trial["status"] = "evaluation_error"
                trial["schema_valid"] = False
                trial["mechanical_status"] = "not_evaluated"
                trial["error_type"] = type(exc).__name__
                trial["error"] = str(exc)
            finally:
                duration = time.perf_counter() - started
                trial["elapsed_seconds"] = duration
                total["elapsed_seconds"] += duration
                total["completed"] += trial["status"] == "completed"
                if trial["usage"] is None:
                    total["usage_missing"] += 1
                else:
                    for key in ("prompt_tokens", "completion_tokens", "cached_tokens"):
                        total[key] += trial["usage"][key]
                trials.append(trial)
    body = {"schema_version": "sylph-tr.layer1-abc-run/1.0",
            "comparison_sha256": comparison["comparison_sha256"],
            "case_id": comparison["case_id"],
            "layer1_input_kind": comparison["audit"]["layer1_input_kind"],
            "task": validation_row.get("task") if validation_row else None,
            "dataset_split": validation_row.get("split") if validation_row else None,
            "protocol_family": validation_row.get("protocol_family") if validation_row else None,
            "repetitions": repetitions, "trials": trials, "by_arm": totals,
            "reported_model_consistent": all(
                trial.get("reported_model_matches_request") is True for trial in trials),
            "wire_requests_verified": all(trial["wire_request_verified"] for trial in trials),
            "semantic_fidelity_verified": False, "security_verified": False,
            "independent_quality_review": False, "stable_c_advantage_established": False,
            "runtime_admission_granted": False,
            "limitations": ["call_adapter_and_provider_identity_not_authenticated_by_this_report",
                            "mechanical_checks_do_not_establish_source_fidelity_or_protocol_security",
                            "in_memory_dispatch_needs_a_durable_host_journal_for_crash_recovery"]}
    return {**body, "run_sha256": canonical_sha256(body)}


def validate_abc_run(report, comparison, *, validation_row=None, benchmark_policy=None):
    """Recompute pairing, response schema and usage totals from a saved run."""
    validate_abc_comparison(comparison, benchmark_policy=benchmark_policy)
    if (not isinstance(report, dict) or report.get("schema_version") != "sylph-tr.layer1-abc-run/1.0"
            or report.get("run_sha256") != canonical_sha256({k: v for k, v in report.items()
                                                             if k != "run_sha256"})
            or report.get("comparison_sha256") != comparison["comparison_sha256"]
            or report.get("case_id") != comparison["case_id"]
            or report.get("layer1_input_kind") != comparison["audit"]["layer1_input_kind"]
            or any(report.get(key) is not False for key in (
                "semantic_fidelity_verified", "security_verified", "independent_quality_review",
                "stable_c_advantage_established", "runtime_admission_granted"))):
        raise ValueError("abc.run: result binding or authority differs")
    repetitions = report.get("repetitions")
    trials = report.get("trials")
    if (type(repetitions) is not int or not 1 <= repetitions <= comparison["budget"]["max_calls_per_arm"]
            or not isinstance(trials, list) or len(trials) != repetitions * len(ARMS)
            or report.get("task") != (validation_row.get("task") if validation_row else None)
            or report.get("dataset_split") != (validation_row.get("split") if validation_row else None)
            or report.get("protocol_family") != (validation_row.get("protocol_family") if validation_row else None)):
        raise ValueError("abc.run: complete paired trial count or task required")
    if validation_row is not None and (validation_row.get("id") != comparison["case_id"]
            or validation_row.get("audit") != comparison["audit"]
            or validation_row.get("source", {}).get("sha256") != comparison["arms"]["A"]["input"]["layer1_output"]["binding"]["source_sha256"]):
        raise ValueError("abc.run: private validation row differs")
    seen = set()
    totals = {arm: {"calls": 0, "completed": 0, "prompt_tokens": 0,
                    "completion_tokens": 0, "cached_tokens": 0, "usage_missing": 0,
                    "elapsed_seconds": 0.0} for arm in ARMS}
    for trial in trials:
        if not isinstance(trial, dict):
            raise ValueError("abc.run: malformed trial")
        arm, repeat = trial.get("arm"), trial.get("repeat")
        if (arm not in ARMS or type(repeat) is not int or not 1 <= repeat <= repetitions
                or (arm, repeat) in seen
                or trial.get("request_sha256") != comparison["arms"][arm]["request_sha256"]):
            raise ValueError("abc.run: trial differs from prepared arm")
        seen.add((arm, repeat))
        if type(trial.get("wire_request_verified")) is not bool:
            raise ValueError("abc.run: trial wire evidence differs")
        total = totals[arm]
        total["calls"] += 1
        elapsed = trial.get("elapsed_seconds")
        if type(elapsed) not in (int, float) or not math.isfinite(elapsed) or elapsed < 0:
            raise ValueError("abc.run: invalid trial elapsed time")
        total["elapsed_seconds"] += elapsed
        status = trial.get("status")
        if status in {"completed", "incomplete_response"}:
            output = trial.get("response")
            if trial.get("response_sha256") != canonical_sha256(output):
                raise ValueError("abc.run: trial response changed")
            if trial.get("reported_model_matches_request") != (
                    trial.get("provider_reported_model") == comparison["model_config"]["model"]):
                raise ValueError("abc.run: trial reported model differs")
            expected_schema = status == "completed" and validate_json_schema(
                output, comparison["arms"][arm]["input"]["operation_contract"])["passed"]
            if trial.get("schema_valid") != expected_schema:
                raise ValueError("abc.run: trial schema result differs")
            total["completed"] += status == "completed"
            usage = trial.get("usage")
            if usage is not None and _usage(usage) is None:
                raise ValueError("abc.run: invalid trial usage")
            if trial.get("budget_violation") != (usage is not None and
                    usage["completion_tokens"] > comparison["budget"]["max_output_tokens"]):
                raise ValueError("abc.run: trial budget result differs")
            if (trial.get("finish_reason") == "stop") != (status == "completed"):
                raise ValueError("abc.run: trial finish reason differs")
            if validation_row is not None and expected_schema:
                candidate = {**deepcopy(validation_row),
                             "input": deepcopy(comparison["arms"][arm]["input"]),
                             "output": deepcopy(output)}
                if candidate["task"] != "SemanticPlanClarify" and "validation_environment" not in candidate["audit"]:
                    mechanical = "not_evaluated_missing_environment"
                else:
                    try:
                        validate_layer2_sample(candidate)
                        mechanical = "passed"
                    except (ValueError, TypeError, KeyError):
                        mechanical = "rejected"
                if trial.get("mechanical_status") != mechanical:
                    raise ValueError("abc.run: trial mechanical result differs")
            elif trial.get("mechanical_status") != "not_evaluated":
                raise ValueError("abc.run: mechanical result lacks a valid response and host row")
        elif status in {"provider_error", "evaluation_error"}:
            if (trial.get("schema_valid") is not False
                    or trial.get("mechanical_status") != "not_evaluated"
                    or not isinstance(trial.get("error_type"), str)
                    or not isinstance(trial.get("error"), str)):
                raise ValueError("abc.run: error trial cannot claim schema or mechanical success")
            if status == "provider_error":
                if (trial.get("response") is not None or trial.get("response_sha256") is not None
                        or trial.get("provider_reported_model") is not None
                        or trial.get("reported_model_matches_request") is not None
                        or trial.get("finish_reason") is not None
                        or trial.get("budget_violation") is not False):
                    raise ValueError("abc.run: provider error has response-only evidence")
            elif (trial.get("response_sha256") is not None
                    and trial["response_sha256"] != canonical_sha256(trial.get("response"))):
                raise ValueError("abc.run: evaluation error response differs")
        else:
            raise ValueError("abc.run: unsupported trial status")
        usage = trial.get("usage")
        if usage is None:
            total["usage_missing"] += 1
        elif _usage(usage) is None:
            raise ValueError("abc.run: invalid trial usage")
        else:
            for key in ("prompt_tokens", "completion_tokens", "cached_tokens"):
                total[key] += usage[key]
    if seen != {(arm, n) for arm in ARMS for n in range(1, repetitions + 1)} or totals != report.get("by_arm"):
        raise ValueError("abc.run: trial totals or pairing differ")
    if report.get("reported_model_consistent") != all(
            trial.get("reported_model_matches_request") is True for trial in trials):
        raise ValueError("abc.run: reported model summary differs")
    if report.get("wire_requests_verified") != all(trial["wire_request_verified"] for trial in trials):
        raise ValueError("abc.run: wire evidence summary differs")
    return deepcopy(report)
