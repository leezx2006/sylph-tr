"""Run prepared new-protocol A/B/C calls with a persistent per-call audit trail.

This development entry never creates a production workflow, grants review, or
invokes a prover. Existing-protocol comparisons are retrieval-only and rejected.
"""
import argparse
from copy import deepcopy
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.server import BenchmarkApiRuntime
from sylph_tr.evaluation.layer1_abc_runner import run_abc_comparison, validate_abc_run
from sylph_tr.evaluation.layer1_rag_comparison import comparison_has_public_knowledge, validate_abc_comparison
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.knowledge_release import load_reviewed_public_release
from sylph_tr.runtime.providers.runtime_provider import OUTPUT_CONTRACT_INSTRUCTION


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf8"))


def _save(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def _validate_release_binding(binding, comparison, release, task_id):
    """Bind prepared requests to the host-pinned release before any model call."""
    expected = {
        "schema_version": "sylph-tr.abc-release-binding/1.0",
        "release_sha256": release.release_sha256,
        "manifest_sha256": canonical_sha256(release.manifest),
        "catalog_sha256": canonical_sha256(release.documents),
        "document_count": len(release.documents),
        "review_count": release.review_count,
        "task_id": task_id,
        "comparison_sha256": comparison["comparison_sha256"],
    }
    if (binding != expected
            or comparison.get("configured_catalog_sha256") != expected["catalog_sha256"]
            or comparison.get("configured_document_count") != expected["document_count"]):
        raise ValueError("abc.release binding: prepared comparison differs from reviewed public release")
    return expected


def _wire_matches(wire, *, messages, response_schema, model, temperature, max_tokens):
    if (not isinstance(wire, dict) or not isinstance(wire.get("messages"), list)
            or len(wire["messages"]) != len(messages) + 1
            or not isinstance(wire["messages"][0], dict)
            or wire["messages"][1:] != messages
            or wire.get("model") != model
            or wire.get("temperature") != temperature
            or wire.get("max_tokens") != max_tokens):
        return False
    expected_wrapper = json.dumps({
        "instruction": OUTPUT_CONTRACT_INSTRUCTION,
        "response_schema": response_schema}, ensure_ascii=False, sort_keys=True)
    return (wire["messages"][0].get("role") == "system"
            and wire["messages"][0].get("content") == expected_wrapper)


def verify_saved_run(directory, *, validation_row=None, benchmark_policy=None):
    """Recheck a completed run against its saved public request and wire files."""
    directory = Path(directory)
    comparison = _read(directory / "comparison.json")
    report = _read(directory / "report.json")
    state = _read(directory / "run-state.json")
    validate_abc_run(report, comparison, validation_row=validation_row,
                     benchmark_policy=benchmark_policy)
    if (state.get("status") != "completed"
            or state.get("comparison_sha256") != comparison["comparison_sha256"]
            or state.get("report_sha256") != report["run_sha256"]
            or state.get("repetitions") != report["repetitions"]
            or not isinstance(state.get("trials"), list)
            or len(state["trials"]) != len(report["trials"])):
        raise ValueError("abc.run: saved state differs from final report")
    runtime_root = (directory / "runtime").resolve()
    for sequence, (saved, trial) in enumerate(zip(state["trials"], report["trials"]), 1):
        arm = trial["arm"]
        prepared = comparison["arms"][arm]
        if (saved.get("sequence") != sequence
                or saved.get("scope") != "offline-abc-" + canonical_sha256({
                    "comparison": comparison["comparison_sha256"], "sequence": sequence})[:24]
                or saved.get("public_messages_sha256") != canonical_sha256(prepared["messages"])
                or saved.get("response_schema_sha256") != canonical_sha256(
                    prepared["input"]["operation_contract"])):
            raise ValueError("abc.run: saved request reservation differs")
        ledger = _read(directory / f"call-{sequence:04d}-ledger.json")
        if not isinstance(ledger, list):
            raise ValueError("abc.run: malformed saved call ledger")
        provider_calls = [entry for entry in ledger if isinstance(entry, dict)
                          and entry.get("provider_called") is True]
        if len(provider_calls) > 1:
            raise ValueError("abc.run: more than one provider call in a trial")
        if saved.get("status") != "response_received":
            if saved.get("status") != "tool_error" or trial["status"] not in {
                    "provider_error", "evaluation_error"}:
                raise ValueError("abc.run: saved call status differs")
            continue
        if len(provider_calls) != 1 or trial["status"] not in {"completed", "incomplete_response"}:
            raise ValueError("abc.run: completed trial lacks one provider call")
        raw = _read(directory / f"call-{sequence:04d}-response.json")
        if saved.get("response_sha256") != canonical_sha256(raw):
            raise ValueError("abc.run: saved raw response changed")
        choices = raw.get("choices") if isinstance(raw, dict) else None
        if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
            raise ValueError("abc.run: saved raw response malformed")
        output = choices[0].get("message", {}).get("content")
        if isinstance(output, str):
            try:
                output = json.loads(output)
            except json.JSONDecodeError:
                pass
        if (trial["response_sha256"] != canonical_sha256(output)
                or trial.get("finish_reason") != choices[0].get("finish_reason")
                or trial.get("provider_reported_model") != raw.get("model")):
            raise ValueError("abc.run: saved model response differs")
        evidence = provider_calls[0]
        usage = None if evidence.get("usage_missing") else {
            "prompt_tokens": evidence.get("prompt_tokens"),
            "completion_tokens": evidence.get("completion_tokens"),
            "cached_tokens": evidence.get("cached_tokens") or 0}
        if trial.get("usage") != usage:
            raise ValueError("abc.run: saved provider usage differs")
        location = evidence.get("artifact_directory")
        if not isinstance(location, str) or not location:
            raise ValueError("abc.run: wire request location missing")
        wire_path = (runtime_root / location / "request.json").resolve()
        if runtime_root not in wire_path.parents:
            raise ValueError("abc.run: wire request path escapes run directory")
        wire = _read(wire_path)
        if (saved.get("wire_request_sha256") != canonical_sha256(wire)
                or not _wire_matches(wire, messages=prepared["messages"],
                                     response_schema=prepared["input"]["operation_contract"],
                                     model=comparison["model_config"]["model"],
                                     temperature=comparison["model_config"]["temperature"],
                                     max_tokens=comparison["budget"]["max_output_tokens"])
                or saved.get("wire_request_verified") is not True
                or trial.get("wire_request_verified") is not True):
            raise ValueError("abc.run: saved wire request differs from prepared public call")
    return {"passed": True, "run_sha256": report["run_sha256"], "calls": len(report["trials"])}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--comparison", type=Path)
    mode.add_argument("--verify-output", type=Path,
                      help="recheck an existing completed run and its saved wire requests")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--validation-row", type=Path,
                        help="host-only sample row for mechanical checks; never sent to the model")
    parser.add_argument("--host-manifest", type=Path,
                        help="pinned public-knowledge manifest used during request preparation")
    parser.add_argument("--public-release", type=Path,
                        help="host-owned reviewed public release used for nonempty model calls")
    parser.add_argument("--expected-release-sha256",
                        help="release digest pinned independently by the host")
    parser.add_argument("--revoked-release-sha256", action="append", default=[],
                        help="host-revoked release digest; may be repeated")
    parser.add_argument("--task-id", help="benchmark task identity for protocol-family isolation")
    parser.add_argument("--repetitions", type=int, default=1)
    parser.add_argument("--timeout-seconds", type=float, default=180)
    args = parser.parse_args(argv)
    if bool(args.public_release) != bool(args.expected_release_sha256):
        parser.error("public-release and expected-release-sha256 must be supplied together")
    if args.revoked_release_sha256 and not args.public_release:
        parser.error("release revocations require a host-pinned public release")
    if args.task_id and not (args.host_manifest or args.public_release):
        parser.error("task-id requires a host manifest or reviewed public release")
    if args.host_manifest and not args.task_id:
        parser.error("host-manifest requires task-id")
    comparison_path = args.comparison or args.verify_output / "comparison.json"
    comparison = _read(comparison_path)
    release_binding = None
    if comparison_has_public_knowledge(comparison):
        if not args.public_release or not args.task_id:
            parser.error("nonempty public knowledge requires a host-pinned reviewed public release and task-id")
        release = load_reviewed_public_release(
            args.public_release, expected_release_sha256=args.expected_release_sha256,
            revoked_release_sha256=args.revoked_release_sha256)
        manifest = release.manifest
        if args.host_manifest and canonical_sha256(_read(args.host_manifest)) != canonical_sha256(manifest):
            raise ValueError("abc.release binding: host manifest differs from reviewed public release")
        binding_path = comparison_path.parent / "release-binding.json"
        release_binding = _validate_release_binding(
            _read(binding_path), comparison, release, args.task_id)
        policy = resolve_benchmark_rag_policy(args.task_id, host_manifest=manifest)
    else:
        if args.public_release:
            parser.error("reviewed public release requires a nonempty prepared catalog")
        policy = (resolve_benchmark_rag_policy(args.task_id, host_manifest=_read(args.host_manifest))
                  if args.host_manifest else None)
    validation_row = _read(args.validation_row) if args.validation_row else None
    if args.verify_output:
        if args.output:
            parser.error("--output is only valid for a new comparison run")
        print(json.dumps(verify_saved_run(args.verify_output, validation_row=validation_row,
                                          benchmark_policy=policy), ensure_ascii=False))
        return
    if args.output is None:
        parser.error("--output is required for a new comparison run")
    if args.output.exists():
        parser.error("output directory already exists; inspect the partial record before any new run")
    validate_abc_comparison(comparison, benchmark_policy=policy)
    if comparison["generation_scope"] != "new_protocol_only_not_runtime_authorization":
        parser.error("existing protocols are retrieval-only; generation comparison is not admitted")
    if (args.repetitions < 1 or args.repetitions > comparison["budget"]["max_calls_per_arm"]
            or not math.isfinite(args.timeout_seconds) or args.timeout_seconds <= 0):
        parser.error("repetitions or timeout exceed the prepared common budget")
    provider = comparison["model_config"]["provider"]
    if provider != "deepseek":
        parser.error("offline A/B/C execution requires a provider that enforces the prepared output-token budget")
    args.output.mkdir(parents=True, exist_ok=False)
    _save(args.output / "comparison.json", comparison)
    if release_binding is not None:
        _save(args.output / "release-binding.json", release_binding)
    state = {"comparison_sha256": comparison["comparison_sha256"], "status": "started",
             "repetitions": args.repetitions, "trials": [], "runtime_admission_granted": False}
    _save(args.output / "run-state.json", state)
    runtime = BenchmarkApiRuntime(
        repository_root=ROOT,
        cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
        artifacts_root=args.output / "runtime", max_model_calls_per_workflow=1,
        host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
        benchmark_rag_manifest={}, public_rag_manifest={}, trusted_public_rag_catalog=[])
    try:
        def call(*, messages, response_schema, model, temperature, max_tokens, timeout_seconds):
            sequence = len(state["trials"]) + 1
            scope = "offline-abc-" + canonical_sha256({"comparison": comparison["comparison_sha256"],
                                                        "sequence": sequence})[:24]
            packet = json.loads(messages[-1]["content"])
            source = next(row["text"] for row in packet["source_context"]["documents"]
                          if row["id"] == "original")
            trial = {"sequence": sequence, "scope": scope, "status": "reserved",
                     "public_messages_sha256": canonical_sha256(messages),
                     "response_schema_sha256": canonical_sha256(response_schema)}
            state["trials"].append(trial)
            _save(args.output / "run-state.json", state)
            old_context = dict(vars(runtime._model_call_context))
            try:
                vars(runtime._model_call_context).clear()
                vars(runtime._model_call_context).update(
                    workflow_id=scope, provider=provider, model_call_budget=1,
                    node="offline_layer1_abc_comparison",
                    purpose="development_only_no_runtime_admission", round_index=0,
                    source_text=source, retrieval_payload=packet["retrieval_context"])
                trial["status"] = "dispatching"
                _save(args.output / "run-state.json", state)
                raw = runtime._call_generation_chat(
                    messages=deepcopy(messages), model=model, temperature=temperature,
                    max_tokens=max_tokens, timeout_seconds=timeout_seconds,
                    response_schema=deepcopy(response_schema), schema_name="layer1_abc_comparison")
                _save(args.output / f"call-{sequence:04d}-response.json", raw)
                choices = raw.get("choices", [])
                if len(choices) != 1:
                    raise ValueError("provider returned an unexpected number of choices")
                ledger = runtime._model_call_ledgers.get(scope, [])
                provider_calls = [row for row in ledger if row.get("provider_called")]
                if len(provider_calls) != 1:
                    raise ValueError("one provider call per reserved trial required")
                evidence = provider_calls[0]
                wire_verified = False
                directory = evidence.get("artifact_directory")
                if isinstance(directory, str) and directory:
                    wire_path = args.output / "runtime" / directory / "request.json"
                    if wire_path.is_file():
                        try:
                            wire = _read(wire_path)
                            trial["wire_request_sha256"] = canonical_sha256(wire)
                            wire_verified = _wire_matches(
                                wire, messages=messages, response_schema=response_schema,
                                model=model, temperature=temperature, max_tokens=max_tokens)
                        except (ValueError, TypeError, KeyError, IndexError):
                            trial["wire_request_error"] = "malformed_recorded_request"
                usage = None if evidence.get("usage_missing") else {
                    "prompt_tokens": evidence.get("prompt_tokens"),
                    "completion_tokens": evidence.get("completion_tokens"),
                    "cached_tokens": evidence.get("cached_tokens") or 0}
                trial["status"] = "response_received"
                trial["response_sha256"] = canonical_sha256(raw)
                trial["wire_request_verified"] = wire_verified
                return {"output": choices[0].get("message", {}).get("content"),
                        "finish_reason": choices[0].get("finish_reason"),
                        "provider_reported_model": raw.get("model"), "usage": usage,
                        "wire_request_verified": wire_verified}
            except Exception as exc:
                trial.update(status="tool_error", error_type=type(exc).__name__, error=str(exc))
                raise
            finally:
                _save(args.output / f"call-{sequence:04d}-ledger.json",
                      runtime._model_call_ledgers.get(scope, []))
                _save(args.output / "run-state.json", state)
                vars(runtime._model_call_context).clear()
                vars(runtime._model_call_context).update(old_context)

        result = run_abc_comparison(comparison, call=call, repetitions=args.repetitions,
                                    validation_row=validation_row, benchmark_policy=policy,
                                    timeout_seconds=args.timeout_seconds)
        validate_abc_run(result, comparison, validation_row=validation_row,
                         benchmark_policy=policy)
        _save(args.output / "report.json", result)
        state["status"] = "completed"
        state["report_sha256"] = result["run_sha256"]
        _save(args.output / "run-state.json", state)
        print(json.dumps({"run_sha256": result["run_sha256"], "calls": len(result["trials"]),
                          "by_arm": result["by_arm"], "independent_quality_review": False},
                         ensure_ascii=False))
    finally:
        runtime.close()


if __name__ == "__main__":
    main()
