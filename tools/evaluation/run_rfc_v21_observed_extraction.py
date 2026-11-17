"""Run one bounded, unconfirmed RFC extraction through the production entry."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import time
from threading import Lock
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema, source_catalog
from sylph_tr.requirements.requirement_outline import validate_outline_request


INPUT_DIR = ROOT / "artifacts/layer1-handoff-20260923"
CASES = ("rfc6238_fragment", "rfc9449_fragment")


class BoundedProviderAttempts:
    """Cap actual HTTP attempts across all Layer 1 workflow IDs in one case."""

    def __init__(self, transport, *, limit):
        if type(limit) is not int or limit < 1:
            raise ValueError('case provider-attempt limit must be positive')
        self._transport = transport
        self._limit = limit
        self._lock = Lock()
        self.attempts = 0
        self.blocked_attempts = 0

    def __call__(self, request, *, timeout):
        with self._lock:
            if self.attempts >= self._limit:
                self.blocked_attempts += 1
                raise RuntimeError('case provider-attempt limit exhausted')
            self.attempts += 1
        return self._transport(request, timeout=timeout)


def classify_failure_status(status, attempts, ledgers):
    """Keep transport failure separate from a rejected model candidate."""
    if (status == 'extraction_rejected' and not attempts
            and any(row.get('provider_called') is True and row.get('success') is False
                    for rows in ledgers.values() for row in rows)):
        return 'provider_call_failed'
    return status


def structure_observation_metrics(attempts):
    """Keep an unobserved provider response out of structural failure rates."""
    first = next((row for row in attempts if row.get('role') == 'first_pass'
                  and row.get('round_index') == 0), None)
    first_observed = bool(first and first.get('original_response_sha256'))
    repairs = [row for row in attempts if row.get('role') == 'automatic_repair'
               and row.get('round_index', 0) > 0]
    observed_repairs = [row for row in repairs
                        if row.get('raw_patch_response_sha256')
                        or row.get('decision') is not None]

    def structurally_passed(row):
        return bool(row['schema_passed'] and row['structural_conflicts'] == 0
                    and not row['source_or_outline_error'])

    return {
        'first_pass_observed': first_observed,
        'first_pass_structure_passed': (structurally_passed(first)
                                        if first_observed else None),
        'first_pass_draft_created': (bool(first['draft_created'])
                                     if first_observed else None),
        'automatic_repair_attempted': bool(repairs),
        'repair_response_observed': bool(observed_repairs),
        'repair_after_structure_passed': (any(structurally_passed(row)
                                               for row in observed_repairs)
                                          if observed_repairs else None),
    }


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf8")


def prepare(case_id, *, outline_format="structured_v2_1"):
    if case_id not in CASES:
        raise ValueError("unknown frozen RFC source case")
    if outline_format not in ("structured_v2_1", "structured_v2_2", "structured_v2_3"):
        raise ValueError("unsupported RFC extraction format")
    source_report = read(INPUT_DIR / "rfc-v12-source-verification-v1.json")
    if source_report["report_sha256"] != canonical_sha256({
            key: value for key, value in source_report.items() if key != "report_sha256"}):
        raise ValueError("v12 source verification report changed")
    original = read(INPUT_DIR / "real-source-review-v12" / f"{case_id}-request.json")
    if text_sha256(original["natural_language"]) != source_report["cases"][case_id]["source_sha256"]:
        raise ValueError("RFC source excerpt differs from v12 verification")
    if original["task_mode"] != "model_existing" or original["provider"] != "deepseek":
        raise ValueError("the v12 case cannot be reclassified as a new design")
    request = {**original, "outline_format": outline_format}
    revision = {"structured_v2_1": "2.1", "structured_v2_2": "2.2",
                "structured_v2_3": "2.3"}[outline_format]
    schema = anchored_extraction_schema(request["natural_language"], revision=revision)
    catalog = source_catalog(request["natural_language"],
                             granularity="sentence" if revision in {"2.2", "2.3"} else "paragraph")
    return request, schema, catalog, source_report


def prepare_request_file(path, *, expected_source_sha256, outline_format="structured_v2_3"):
    """Prepare an explicitly pinned English source outside the frozen RFC pair."""
    if (not isinstance(expected_source_sha256, str)
            or len(expected_source_sha256) != 64
            or any(c not in '0123456789abcdef' for c in expected_source_sha256)):
        raise ValueError('external source requires a lowercase SHA-256 pin')
    raw_request = path.read_bytes()
    original = json.loads(raw_request.decode('utf8'))
    if (not isinstance(original, dict)
            or original.get('outline_format', outline_format) != outline_format
            or original.get('provider') != 'deepseek'
            or original.get('task_mode') != 'model_existing'
            or 'source_agreement_gate' in original
            or 'object_registry_gate' in original):
        raise ValueError('external case must be an unchanged DeepSeek existing-protocol request')
    request = {**original, 'outline_format': outline_format}
    validate_outline_request(request)
    if text_sha256(request['natural_language']) != expected_source_sha256:
        raise ValueError('external source differs from caller-pinned SHA-256')
    revision = {'structured_v2_1': '2.1', 'structured_v2_2': '2.2',
                'structured_v2_3': '2.3'}[outline_format]
    schema = anchored_extraction_schema(request['natural_language'], revision=revision)
    catalog = source_catalog(request['natural_language'],
                             granularity='sentence' if revision in {'2.2', '2.3'}
                             else 'paragraph')
    return request, schema, catalog, hashlib.sha256(raw_request).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source_choice = parser.add_mutually_exclusive_group(required=True)
    source_choice.add_argument("--case", choices=CASES)
    source_choice.add_argument("--request-file", type=Path,
                               help="pinned English existing-protocol request JSON")
    parser.add_argument('--expected-source-sha256',
                        help='required for --request-file; computed outside this run')
    parser.add_argument("--outline-format", choices=("structured_v2_1", "structured_v2_2", "structured_v2_3"),
                        default=None)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--execute", action="store_true", help="make bounded real provider calls")
    parser.add_argument("--source-agreement-gate", action="store_true",
                        help="screen facts into a pending source review; findings do not authorize edits")
    parser.add_argument('--object-registry-gate', action='store_true',
                        help='allocate host object IDs before the six-module fact generation')
    args = parser.parse_args()
    if args.request_file is not None:
        args.outline_format = args.outline_format or 'structured_v2_3'
        if args.expected_source_sha256 is None:
            parser.error('--request-file requires --expected-source-sha256')
        request, schema, catalog, request_file_sha256 = prepare_request_file(
            args.request_file, expected_source_sha256=args.expected_source_sha256,
            outline_format=args.outline_format)
        source_report = None
        case_id = request['protocol_id']
    else:
        args.outline_format = args.outline_format or 'structured_v2_1'
        if args.expected_source_sha256 is not None:
            parser.error('--expected-source-sha256 applies only to --request-file')
        request, schema, catalog, source_report = prepare(
            args.case, outline_format=args.outline_format)
        case_id = args.case
    if args.source_agreement_gate and args.outline_format != "structured_v2_3":
        parser.error("--source-agreement-gate requires structured_v2_3")
    if args.object_registry_gate and args.outline_format != 'structured_v2_3':
        parser.error('--object-registry-gate requires structured_v2_3')
    if args.source_agreement_gate:
        request["source_agreement_gate"] = True
    if args.object_registry_gate:
        request['object_registry_gate'] = True
    args.output_dir.mkdir(parents=True, exist_ok=False)
    save(args.output_dir / "request.json", request)
    save(args.output_dir / "output-schema.json", schema)
    save(args.output_dir / "source-catalog.json", catalog)
    report = {"schema_version": {
                  "structured_v2_1": "sylph-tr.rfc-v21-observed-extraction/1.0",
                  "structured_v2_2": "sylph-tr.rfc-v22-observed-extraction/1.0",
                  "structured_v2_3": "sylph-tr.rfc-v23-observed-extraction/1.0",
              }[args.outline_format],
              "status": "running" if args.execute else "preflight_only",
              "case_id": case_id, "task_mode": "model_existing",
              "source_sha256": text_sha256(request["natural_language"]),
              **({'v12_source_report_sha256': source_report['report_sha256'],
                  'source_verification': 'frozen_v12_source_report'}
                 if source_report is not None else {
                  'request_file_sha256': request_file_sha256,
                  'source_verification': 'caller_pinned_hash_not_independent_review'}),
              "request_sha256": canonical_sha256(request),
              "output_schema_sha256": canonical_sha256(schema),
              "source_catalog_sha256": catalog["catalog_sha256"],
              "provider": request["provider"], "model": request["model"],
              "source_agreement_gate": args.source_agreement_gate,
              'object_registry_gate': args.object_registry_gate,
              "call_limit": (6 if args.source_agreement_gate else
                             3 if args.outline_format == "structured_v2_3" else 1) + int(args.object_registry_gate),
              "timeout_seconds": 180,
              "model_calls": 0, "prover_calls": 0,
              "human_confirmation": False, "second_layer_calls": 0,
              "correct_layer1_label_issued": False,
              "source_code_sha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                                     for name in ("src/sylph_tr/requirements/layer1_extraction.py",
                                                  "src/sylph_tr/requirements/layer1_source_repair.py",
                                                  "src/sylph_tr/requirements/source_agreement.py",
                                                  'src/sylph_tr/requirements/source_review.py',
                                                  'src/sylph_tr/requirements/object_registry.py',
                                                  'src/sylph_tr/requirements/layer1_dependencies.py',
                                                  'src/sylph_tr/requirements/layer1_statement_generation.py',
                                                  'src/sylph_tr/requirements/layer1_review_items.py',
                                                  "src/sylph_tr/requirements/requirement_outline.py",
                                                  "src/sylph_tr/runtime/api/runtime_clarification.py",
                                                  'src/sylph_tr/runtime/api/layer1_statement_runtime.py',
                                                  'src/sylph_tr/runtime/api/layer1_experiment_workflow.py',
                                                  'src/sylph_tr/runtime/api/layer1_workflow.py',
                                                  "src/sylph_tr/runtime/providers/runtime_provider.py",
                                                  "src/sylph_tr/acceptance/host_contracts.py")}}
    from sylph_tr.requirements.layer1_checks import structure_checker_sha256, structure_checker_manifest
    report['layer1_checker_sha256'] = structure_checker_sha256()
    report['layer1_checker_manifest'] = structure_checker_manifest()
    statement_mode = os.environ.get('SYLPH_TR_LAYER1_STATEMENT_GENERATION_MODE', 'on').strip().lower()
    if statement_mode not in {'off', 'on'}:
        raise ValueError('layer1.statement_generation.mode: expected off or on')
    report['statement_generation'] = {'mode': statement_mode if args.outline_format == 'structured_v2_3' else 'legacy',
        'new_model_effect': 'not_measured'}
    if args.outline_format == 'structured_v2_3' and statement_mode == 'on':
        from sylph_tr.requirements.layer1_statement_generation import (
            build_statement_generation_plan, statement_generation_schema,
        )
        plan = build_statement_generation_plan(request['natural_language'])
        envelope_schema = statement_generation_schema(schema, plan)
        save(args.output_dir/'statement-generation-plan.json', plan)
        save(args.output_dir/'statement-generation-response-schema.json', envelope_schema)
        report['statement_generation'].update(plan_sha256=plan['plan_sha256'],
            response_schema_sha256=canonical_sha256(envelope_schema),
            schema_binding_stage='before_object_registry' if args.object_registry_gate else 'ready_for_generation',
            note='The runtime freezes the final object-constrained plan and schema before its provider request.')
    save(args.output_dir / "report.json", report)
    if not args.execute:
        print(json.dumps({"case_id": case_id, "status": report["status"],
                          "model_calls": 0, "output": str(args.output_dir)}, ensure_ascii=False))
        return
    from sylph_tr.benchmark.server import BenchmarkApiRuntime

    runtime = None
    bounded_transport = None
    started = time.perf_counter()
    try:
        runtime = BenchmarkApiRuntime(
            repository_root=ROOT,
            cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
            artifacts_root=args.output_dir / "runtime",
            max_model_calls_per_workflow=report["call_limit"],
            host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
            benchmark_rag_manifest={}, public_rag_manifest={}, trusted_public_rag_catalog=[])
        if not runtime.deepseek_api_key:
            raise RuntimeError("the configured DeepSeek transport is unavailable")
        from sylph_tr.runtime.api import server as api_server
        bounded_transport = BoundedProviderAttempts(
            api_server.urlopen, limit=report['call_limit'])
        with patch.object(api_server, 'urlopen', bounded_transport):
            draft = runtime.prepare_requirement_clarification(request)
        save(args.output_dir / "observed-draft.json", draft)
        report.update(status="draft_created_unconfirmed", draft_sha256=draft["draft_sha256"],
                      source_review=draft.get('source_review'),
                      consistency=draft.get("consistency"),
                      transport=draft.get("extraction", {}).get("transport"))
    except Exception as exc:
        report.update(status="extraction_rejected", error_type=type(exc).__name__,
                      diagnostic=str(exc))
    finally:
        if bounded_transport is not None:
            report['provider_transport_attempts'] = bounded_transport.attempts
            report['provider_transport_attempts_blocked'] = (
                bounded_transport.blocked_attempts)
        report["elapsed_seconds"] = time.perf_counter() - started
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        if runtime is not None:
            ledgers = runtime._model_call_ledgers
            report["model_calls"] = sum(bool(row.get("provider_called")) for rows in ledgers.values() for row in rows)
            report["ledger_rows"] = sum(len(rows) for rows in ledgers.values())
            save(args.output_dir / "call-ledger.json", ledgers)
            attempts_root = runtime._contract_store.root / "clarifications"
            attempts = []
            if attempts_root.exists():
                for folder in attempts_root.iterdir():
                    for round_index in (0, 1, 2):
                        row = runtime._contract_store.load_extraction_attempt(folder.name, round_index)
                        if row is not None:
                            attempts.append({"clarification_id": folder.name,
                                "round_index": round_index, "role": row["role"],
                                "attempt_sha256": row["attempt_sha256"],
                                "original_response_sha256": row["original_response_sha256"],
                                "raw_patch_response_sha256": (canonical_sha256(
                                    row['raw_patch_response'])
                                    if row.get('raw_patch_response') is not None else None),
                                "candidate_sha256": row["candidate_sha256"],
                                "schema_passed": row["inspection"]["schema_passed"],
                                "json_passed": row["inspection"].get("json_passed"),
                                "structural_conflicts": len(row["inspection"]["structural_conflicts"]),
                                "source_or_outline_error": row["inspection"].get("source_or_outline_error"),
                                "source_agreement_findings": len((row.get("source_agreement") or {}).get("findings", [])),
                                "source_agreement_error": row.get("source_agreement_error"),
                                "source_agreement_sha256": (row.get("source_agreement") or {}).get("agreement_sha256"),
                                "nonlocal_error_paths": row["inspection"].get("nonlocal_error_paths", []),
                                "unmapped_statements": row["inspection"]["unmapped_statements"],
                                "unresolved_statements": row["inspection"]["unresolved_statements"],
                                "unclassified_source_segments": len(
                                    row["inspection"].get("unclassified_source_segment_ids", [])),
                                "draft_created": row["draft_created"],
                                "decision": row.get("decision"), "error": row.get("error"),
                                "structured_output_mode": row["structured_output_mode"]})
            report["attempts"] = attempts
            report['status'] = classify_failure_status(report['status'], attempts, ledgers)
            report['schema_version'] = report['schema_version'].replace('/1.0', '/1.1')
            report.update(structure_observation_metrics(attempts))
            report["over_scope_patches"] = sum("layer1.repair.scope" in (row.get("error") or "")
                                                for row in attempts[1:])
            report["rejected_patches"] = sum(bool(row.get("error")) for row in attempts[1:])
            report["unmapped_source_statements"] = attempts[-1]["unmapped_statements"] if attempts else None
            runtime.close()
        save(args.output_dir / "report.json", report)
    print(json.dumps({"case_id": case_id, "status": report["status"],
                      "model_calls": report["model_calls"],
                      "elapsed_seconds": report["elapsed_seconds"],
                      "output": str(args.output_dir)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
