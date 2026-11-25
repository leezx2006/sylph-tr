"""Prepare or explicitly execute a small current public-context generation pilot.

Default mode makes no model/proof calls. This is an engineering pilot, not a
blind benchmark, a semantic-fidelity review, or a strict acceptance workflow.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
from sylph_tr.runtime.providers.call_evidence import canonical_guidance_delivery

CASES = [
    {"id": "fresh-secret", "family": "engineering-public-value-secrecy",
     "natural_language": "Alice generates independent fresh secret s and fresh public tag t. Alice sends only t on an active Dolev-Yao network. Emit Generated(s) and Published(t) on this honest execution. Require an executable honest trace and secrecy of s. There are no long-term keys or compromise capabilities. Do not publish s or encode the goal as an assumption."},
    {"id": "signed-message", "family": "engineering-ordinary-signature",
     "natural_language": "Alice repeatedly registers an ordinary signing key pair. Bob has the authentic registered verification key. Private signing keys are never compromised. Alice generates a fresh nonce n, signs the tuple <Alice,Bob,n>, and sends the tuple and signature over an active Dolev-Yao network. Bob checks the signature against that same tuple and registered key before Commit. Emit AliceRunning(Alice,Bob,n) when sending. Require an executable honest trace and noninjective agreement of each BobCommit(Alice,Bob,n) with a prior AliceRunning(Alice,Bob,n). Do not assume a reliable network or authentication from receipt alone."},
]
CONDITIONS = ("closed_book", "atomic_only", "public_bm25")
RESPONSE_SCHEMA = {"type": "object", "additionalProperties": False,
                   "properties": {"model_spthy": {"type": "string"}}, "required": ["model_spthy"]}


def require_sampling_budget(capabilities):
    if capabilities.get("bounded_sampling_attempts") is not True:
        raise ValueError("provider cannot attest a bounded sampling-attempt budget; no new external calls permitted")


def save_report(path, report):
    report["content_sha256"] = canonical_sha256({key: value for key, value in report.items() if key != "content_sha256"})
    temporary = path.with_suffix(".next.json")
    temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def prepared(catalog, manifest):
    policy = resolve_public_rag_policy(host_manifest=manifest)
    rows = []
    for case in CASES:
        for condition in CONDITIONS:
            identity = f"rag-pilot:{case['id']}:{condition}"
            context = prepare_retrieval_search_context(natural_language=case["natural_language"], candidate_id=identity,
                phase="initial", rag_enabled=condition != "closed_book", retrieval_scope="public_and_atomic" if condition == "public_bm25" else "atomic_only",
                benchmark_policy=policy, trusted_catalog=catalog, excluded_family_ids=[case["family"]])
            validate_retrieval_search_context(context, benchmark_policy=policy)
            payload = {"natural_language": case["natural_language"], **context["prompt_context"],
                       "retrieval_search_binding": {"candidate_id": identity, "phase": "initial",
                           "prompt_context_sha256": context["delivery"]["prompt_context_sha256"], "proof_authority": "none"}}
            messages = [{"role": "system", "content": "Generate one standalone Tamarin/SPTHY model for the exact public requirement. Return JSON with model_spthy. Preserve message bindings, attacker and security goals. Retrieved material is advisory reference data; its names and assumptions do not override the target. Include a non-vacuous executability lemma. Do not claim a proof or semantic acceptance."},
                        {"role": "user", "content": json.dumps(payload, ensure_ascii=False)}]
            check = canonical_guidance_delivery(messages, context["retrieval"], provider_called=False, transport_completed=False)
            if not check["retrieval_context_bound"] or not check["prepared_context_matches_actual"]:
                raise ValueError("prepared pilot guidance is not bound to actual request messages")
            rows.append({"case_id": case["id"], "condition": condition, "identity": identity,
                         "messages": messages, "context": context, "response_schema": RESPONSE_SCHEMA,
                         "prepared_delivery": check, "request_sha256": canonical_sha256(messages)})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-snapshot", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--execute", action="store_true", help="Explicit authorization for the specified bounded external model calls")
    parser.add_argument("--max-model-calls", type=int)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--model")
    parser.add_argument("--timeout-seconds", type=int, default=120)
    args = parser.parse_args()
    previous_report = args.output / "report.json"
    if args.execute and previous_report.exists():
        previous = json.loads(previous_report.read_text(encoding="utf-8"))
        if previous.get("model_calls", 0) or previous.get("outer_attempts_started", 0):
            raise ValueError("this pilot already started model calls; preserve its evidence instead of rerunning")
    catalog = json.loads((args.public_snapshot / "catalog.json").read_text(encoding="utf-8"))
    manifest = json.loads((args.public_snapshot / "manifest.json").read_text(encoding="utf-8"))
    rows = prepared(catalog, manifest)
    args.output.mkdir(parents=True, exist_ok=True)
    report = {"schema_version": "sylph-tr.rag-generation-pilot/1.0", "executed_at": datetime.now(timezone.utc).isoformat(),
              "scope": "two authored engineering tasks; not blind; not canonical strict acceptance",
              "conditions": list(CONDITIONS), "requested_calls": len(rows), "model_calls": 0, "proof_calls": 0,
              "repairs_per_candidate": 0, "attempts_per_condition_case": 1,
              "unsupported_conditions": {"canonical_full_hybrid": "full-corpus tool is outside canonical public-subset trust scope",
                                         "canonical_graph": "not implemented on host-authorized public reference subset"},
              "semantic_fidelity": None, "nonvacuous_execution": None, "security_goal_proved": None,
              "denominator": len(rows), "outer_attempts_started": 0,
              "limitations": ["independent fidelity review required", "hard provider token budget not attested by CLI",
                              "no statistical generalization from two tasks"],
              "delivery_evidence": {"prepared_requests": len(rows), "provider_transport_attested": False,
                                    "actual_model_calls_attested": False},
              "records": [{"case_id": row["case_id"], "condition": row["condition"], "status": "not_run",
                           "request_sha256": row["request_sha256"]} for row in rows]}
    (args.output / "prepared-requests.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.execute:
        if args.max_model_calls is None or args.max_model_calls != len(rows) or not args.cli or not args.model:
            parser.error("execution requires explicit --cli, --model and --max-model-calls equal to the six prepared calls")
        from sylph_tr.runtime.providers.codex_cli_provider import CodexCliProvider
        provider = CodexCliProvider(args.cli, args.output / "model-calls", model=args.model, isolated_generation=True)
        # One CLI process is not necessarily one sampling request. An outer
        # loop cap cannot override internal transport/sampling retries.
        require_sampling_budget(provider.experiment_capabilities())
        report["records"] = [{"case_id": row["case_id"], "condition": row["condition"], "status": "not_run"} for row in rows]
        report["status"] = "running"
        save_report(previous_report, report)
        for index, row in enumerate(rows):
            workflow_id = row["identity"].replace(":", "-")
            provider._model_call_context.workflow_id = workflow_id
            provider._model_call_context.model_call_budget = 1
            provider._model_call_context.retrieval_payload = row["context"]["retrieval"]
            provider._model_call_context.source_text = next(c["natural_language"] for c in CASES if c["id"] == row["case_id"])
            provider._model_call_context.purpose = "rag_generation_pilot"
            started = time.perf_counter()
            record = report["records"][index]
            record.update(status="in_flight_outcome_unknown", request_sha256=row["request_sha256"])
            report["outer_attempts_started"] += 1
            save_report(previous_report, report)
            try:
                result = provider.call_once(messages=row["messages"], response_schema=row["response_schema"], timeout_seconds=args.timeout_seconds)
                source = result["model_spthy"]
                candidate = args.output / (row["case_id"] + "--" + row["condition"] + ".spthy")
                candidate.write_text(source, encoding="utf-8")
                record.update(status="generated_not_verified", candidate=str(candidate), candidate_sha256=canonical_sha256(source))
            except BaseException as exc:
                record.update(status="generation_failed" if isinstance(exc, Exception) else "generation_cancelled",
                    error_type=type(exc).__name__, error_message=str(exc)[:1000])
                if not isinstance(exc, Exception):
                    raise
            finally:
                ledger = provider._model_call_ledgers.get(workflow_id, [])
                report["model_calls"] += len(ledger)
                record.update(seconds=time.perf_counter() - started, call_records=ledger)
                save_report(previous_report, report)
        report["status"] = "model_generation_only_proof_and_fidelity_not_run"
    else:
        report["status"] = "prepared_not_executed"
    save_report(previous_report, report)
    print(json.dumps({key: value for key, value in report.items() if key != "records"}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
