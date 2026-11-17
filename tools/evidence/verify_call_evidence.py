"""Independently recompute persisted DeepSeek and Codex CLI call evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.benchmark.call_evidence import (  # noqa: E402
    derive_prompt_context,
    model_call_evidence_root,
    verify_model_call_directory,
    verify_native_retrieval_message,
)
from sylph_tr.hashing import canonical_sha256  # noqa: E402


def _verify_codex_cli_call_directory(directory: Path, expected_record: dict[str, object]) -> dict[str, object]:
    """Check the distinct Codex CLI artifact layout before receipt projection."""
    names = ("call-record.json", "prompt.json", "retrieval.json", "output-schema.json",
             "events.jsonl", "stderr.log", "last-message.json")
    paths = {name: directory / name for name in names}
    try:
        record = json.loads(paths["call-record.json"].read_text(encoding="utf-8"))
        prompt = json.loads(paths["prompt.json"].read_text(encoding="utf-8"))
        retrieval = json.loads(paths["retrieval.json"].read_text(encoding="utf-8"))
        schema = json.loads(paths["output-schema.json"].read_text(encoding="utf-8"))
        events_bytes = paths["events.jsonl"].read_bytes()
        stderr_bytes = paths["stderr.log"].read_bytes()
        response_bytes = paths["last-message.json"].read_bytes()
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return {"passed": False, "call_id": expected_record.get("call_id"),
                "error": f"Codex CLI call artifact missing or unreadable: {type(exc).__name__}: {exc}"}
    messages = prompt.get("messages") if isinstance(prompt, dict) else None
    stdin_fields = ("stdin_encoding", "stdin_sha256", "stdin_utf8_bytes")
    stdin_recorded = any(field in record for field in stdin_fields) if isinstance(record, dict) else False
    expected_stdin = (
        "Act only as a JSON generation provider. Do not call or suggest any tool, "
        "command, browser, file operation, or network operation. Read the supplied "
        "conversation and return exactly the required JSON envelope.\n"
        + json.dumps(prompt, ensure_ascii=False, sort_keys=True)
    ).encode("utf-8")
    checks = {
        "record_schema": isinstance(record, dict) and record.get("schema_version") == "sylph-tr.codex-cli-call/1.0",
        "record_sha256": isinstance(record, dict) and record.get("record_sha256") == canonical_sha256({
            key: value for key, value in record.items() if key != "record_sha256"}),
        "workflow_ledger_record": record == expected_record,
        "prompt_shape": (isinstance(messages, list) and bool(messages)
                         and all(isinstance(row, dict) and isinstance(row.get("role"), str)
                                 and isinstance(row.get("content"), str) for row in messages)),
        "prompt_sha256": isinstance(prompt, dict) and prompt.get("provider_contract") is not None
                         and expected_record.get("prompt_sha256") == canonical_sha256(prompt),
        "stdin_encoding": not stdin_recorded or record.get("stdin_encoding") == "utf-8",
        "stdin_sha256": not stdin_recorded or record.get("stdin_sha256") == hashlib.sha256(expected_stdin).hexdigest(),
        "stdin_utf8_bytes": not stdin_recorded or record.get("stdin_utf8_bytes") == len(expected_stdin),
        "retrieval_sha256": isinstance(retrieval, dict)
                            and expected_record.get("retrieval_sha256") == canonical_sha256(retrieval),
        "transport_schema_sha256": isinstance(schema, dict)
                                   and expected_record.get("transport_schema_sha256") == canonical_sha256(schema),
        "event_and_response_files": bool(response_bytes) and isinstance(events_bytes, bytes)
                                    and isinstance(stderr_bytes, bytes),
    }
    return {
        "schema_version": "sylph-tr.codex-cli-call-verification/1.0",
        "passed": all(checks.values()),
        "call_id": expected_record.get("call_id"),
        "checks": checks,
        "stdin_binding_status": ("verified" if stdin_recorded and all(checks[key] for key in stdin_fields)
                                 else "failed" if stdin_recorded else "legacy_unavailable"),
        "artifact_bytes_sha256": {name: hashlib.sha256(path.read_bytes()).hexdigest()
                                  for name, path in paths.items()},
        "directory": str(directory),
    }


def verify_workflow(artifacts_root: Path, workflow_id: str) -> dict[str, object]:
    if (not isinstance(workflow_id, str) or not workflow_id or workflow_id in {".", ".."}
            or "/" in workflow_id or "\\" in workflow_id):
        raise ValueError("workflow_id must name one workflow directory")
    artifacts_root = artifacts_root.resolve()
    workflow_path = artifacts_root / "generation-workflows" / workflow_id / "workflow.json"
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    snapshot = workflow.get("_semantic_action_result")
    if isinstance(snapshot, dict):
        raw_result = snapshot.get("result", {})
        result = raw_result if isinstance(raw_result, dict) else {}
        snapshot_checks = {
            "snapshot_result_shape": isinstance(raw_result, dict),
            "snapshot_schema": snapshot.get("schema_version") == "sylph-tr.semantic-action-result-snapshot/1.0",
            "snapshot_sha256": snapshot.get("sha256") == canonical_sha256(result),
            "result_sha256": result.get("result_sha256") == canonical_sha256({
                key: value for key, value in result.items() if key != "result_sha256"
            }),
            "public_result_sha256": workflow.get("result_sha256") == result.get("result_sha256"),
            "public_model_call_records": workflow.get("model_call_records") == result.get("model_call_records"),
            "workflow_id": workflow.get("workflow_id") == workflow_id,
        }
    else:
        result = workflow.get("result", {})
        snapshot_checks = {}
    if not isinstance(result, dict):
        result = {}
    records = result.get("model_call_records", []) if isinstance(result, dict) else []
    native_contexts = result.get("retrieval_search_audit", []) if isinstance(result, dict) else []
    records_shape = isinstance(records, list)
    records = records if records_shape else []
    native_contexts = native_contexts if isinstance(native_contexts, list) else []
    reports = []
    delivery_reports = []
    structured_layer2_calls = 0
    for record in records:
        if not isinstance(record, dict) or record.get("provider_called") is False:
            continue
        codex_cli = record.get("schema_version") == "sylph-tr.codex-cli-call/1.0"
        call_identifier = record.get("call_id") if codex_cli else record.get("model_call_id")
        if codex_cli:
            relative = record.get("artifact_dir")
            call_id = record.get("call_id")
            expected_name = f"call-{len(reports) + 1:02d}-{call_id}"
            expected = (artifacts_root / "generation-model-calls" / workflow_id / expected_name).resolve()
            directory = ((artifacts_root / "generation-model-calls" / relative).resolve()
                         if isinstance(relative, str) else None)
            identity_ok = (directory == expected and record.get("workflow_id") == workflow_id
                           and record.get("provider") == "codex_app_cli"
                           and isinstance(call_id, str) and bool(call_id))
        else:
            relative = record.get("artifact_directory")
            expected = (artifacts_root / "model-calls" / str(record.get("workflow_id"))
                        / str(record.get("model_call_id"))).resolve()
            directory = ((artifacts_root / relative).resolve() if isinstance(relative, str) else None)
            identity_ok = (directory == expected
                           and expected.parent == (artifacts_root / "model-calls" / workflow_id).resolve()
                           and record.get("workflow_id") == workflow_id)
        if not identity_ok or directory is None:
            reports.append({"passed": False, "model_call_id": call_identifier,
                            "error": "artifact directory differs from the workflow call identity"})
            continue
        if codex_cli:
            reports.append(_verify_codex_cli_call_directory(directory, record))
        else:
            reports.append(verify_model_call_directory(directory, expected_record=record))
        if reports[-1].get("passed") is not True:
            continue
        if codex_cli:
            prompt = json.loads((directory / "prompt.json").read_text(encoding="utf-8"))
            request = {"messages": prompt["messages"]}
        else:
            request = json.loads((directory / "request.json").read_text(encoding="utf-8"))
        retrieval = json.loads((directory / "retrieval.json").read_text(encoding="utf-8"))
        messages = request.get("messages", []) if isinstance(request, dict) else []
        structured_layer2 = False
        for message in messages if isinstance(messages, list) else []:
            if not isinstance(message, dict) or message.get("role") != "user":
                continue
            try:
                payload = json.loads(message.get("content", ""))
            except (TypeError, json.JSONDecodeError):
                continue
            if isinstance(payload, dict) and str(payload.get("schema_version", "")).startswith("sylph-tr.layer2-input/"):
                structured_layer2 = True
        if not structured_layer2:
            continue
        structured_layer2_calls += 1
        wire_context = derive_prompt_context(messages if isinstance(messages, list) else [])
        wire_binding = (wire_context.get("retrieval_search_binding")
                        if isinstance(wire_context, dict) else None)
        if not isinstance(wire_binding, dict):
            delivery_reports.append({"passed": False, "model_call_id": call_identifier,
                                     "error": "structured Layer2 call lost its native retrieval binding"})
            continue
        candidate_id = wire_binding.get("candidate_id")
        matches = [context for context in native_contexts
                   if isinstance(context, dict)
                   and context.get("schema_version") == "sylph-tr.retrieval-search-context/1.0"
                   and isinstance(context.get("binding"), dict)
                   and context["binding"].get("candidate_id") == candidate_id]
        if len(matches) != 1:
            delivery_reports.append({"passed": False, "model_call_id": call_identifier,
                                     "candidate_id": candidate_id,
                                     "error": "no unique native retrieval context for the wire candidate"})
            continue
        delivery_reports.append({
            "model_call_id": call_identifier,
            **verify_native_retrieval_message(matches[0], request, retrieval),
        })
    computed_root = model_call_evidence_root(
        [row for row in records if isinstance(row, dict) and row.get("provider_called") is not False]
    )
    bindings = result.get("artifact_bindings", {}) if isinstance(result, dict) else {}
    chain = result.get("certificate_evidence_chain", {}) if isinstance(result, dict) else {}
    certificate_required = bool(result.get("accepted") or workflow.get("accepted"))
    bindings_declared = ("artifact_bindings" in result or "artifact_bindings_sha256" in result)
    chain_declared = ("certificate_evidence_chain" in result or "certificate_evidence_chain_sha256" in result)
    chain_checks = {
        "model_call_records_shape": records_shape,
        "result_root": result.get("model_call_evidence_root_sha256") == computed_root,
        "certificate_binding_root": (not certificate_required and not bindings_declared or
            isinstance(bindings, dict) and bindings.get("model_call_evidence_root_sha256") == computed_root),
        "artifact_bindings_sha256": (not certificate_required and not bindings_declared or
            isinstance(bindings, dict) and result.get("artifact_bindings_sha256") == canonical_sha256(bindings)),
        "certificate_chain_sha256": (not certificate_required and not chain_declared or
            isinstance(chain, dict) and result.get("certificate_evidence_chain_sha256") == canonical_sha256(chain)),
        **snapshot_checks,
    }
    return {
        "schema_version": "sylph-tr.independent-call-evidence-verification/1.2",
        "workflow_id": workflow_id,
        "passed": (bool(reports) and all(row.get("passed") is True for row in reports)
                   and len(delivery_reports) == structured_layer2_calls
                   and all(row.get("passed") is True for row in delivery_reports)
                   and all(chain_checks.values())),
        "model_call_count": len(reports),
        "structured_layer2_call_count": structured_layer2_calls,
        "retrieval_delivery_check_count": len(delivery_reports),
        "retrieval_delivery_status": (
            "verified_for_observed_structured_calls"
            if structured_layer2_calls and len(delivery_reports) == structured_layer2_calls
               and all(row.get("passed") is True for row in delivery_reports)
            else "not_applicable_no_structured_calls" if not structured_layer2_calls
            else "failed_or_incomplete"
        ),
        "model_call_evidence_root_sha256": computed_root,
        "call_reports": reports,
        "retrieval_delivery_reports": delivery_reports,
        "certificate_checks": chain_checks,
        "workflow_artifact_sha256": canonical_sha256(workflow),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("workflow_id")
    parser.add_argument("--artifacts-root", type=Path, default=ROOT / "artifacts")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = verify_workflow(args.artifacts_root.resolve(), args.workflow_id)
    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
