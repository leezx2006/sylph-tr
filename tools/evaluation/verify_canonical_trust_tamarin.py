"""Isolated real canonical-workflow integration; never calls an LLM or oracle.

Uses hand-authored development fixtures, not a protocol-generation benchmark.
The temporary Ed25519 reviewer tests production authorization and binding, not
independent expert review. The output contains deliberately invalid drift data
and private local host/queue keys: do not publish the complete runtime store.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(1, str(ROOT / "tests"))


def digest_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def prepare_fixtures(timeout: int, *, authentication_evidence: bool = False) -> tuple[dict, dict]:
    """Freeze both tasks before Runtime sees either candidate.

    The security contract is compiled from the independently fixed positive
    fixture exactly once, then reused unchanged by the vulnerable task. It is
    never reconstructed from an observed candidate's output or proof success.
    """
    if type(timeout) is not int or not 10 <= timeout <= 86400:
        raise ValueError("timeout must be an integer between 10 and 86400")
    from unit.test_semantic_action_plan import base_environment, base_plan
    from current_requirements import current_import_fixture
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
    from sylph_tr.generation.protocol_document_contract import DOCUMENT_CONTRACT_VERSION, frozen_document_model_admission
    from sylph_tr.hashing import text_sha256

    raw, plan = base_environment(), base_plan()
    if authentication_evidence:
        from unit.test_authentication_evidence import semantic_evidence_fixture
        extra, _ = semantic_evidence_fixture()
        raw["security_goals"].extend(extra["security_goals"])
    fixed_properties = deepcopy(compile_semantic_action_plan(plan, raw)["compiled_protocol"]["property_ast"])
    fixtures, tasks = {}, {}
    for name, replay in (("positive", False), ("replay_negative", True)):
        environment, candidate = deepcopy(raw), deepcopy(plan)
        if replay:
            environment["states"][0]["persistent"] = True
            candidate["steps"][2]["operations"][0]["kind"] = "read_persistent_state"
        environment = dict(validate_requirement_environment(environment).normalized)
        source = (
            "Development protocol model: Bob freshly generates a challenge and stores it. "
            "Alice signs the tuple of Alice identity, Bob identity and the challenge, "
            "then emits AliceRunning and sends the signature. Bob verifies the signature "
            "against the registered Alice public key before emitting BobCommit. "
            + ("Bob's stored challenge is persistent and may be read repeatedly. " if replay
               else "Bob consumes the stored challenge exactly once. ")
            + "Check honest executability and injective agreement under uncompromised signing keys "
            "and a Dolev-Yao-controlled network. Alice key registration is repeatable. "
            "Do not repair or redesign this fixed model."
        )
        environment = dict(validate_requirement_environment(current_import_fixture(environment, source,
            state_access='read_persistent_state' if replay else 'consume_state')).normalized)
        environment['source_semantics']['task_mode'] = 'model_existing'
        document = {
            "schema_version": DOCUMENT_CONTRACT_VERSION, "protocol_id": environment["protocol_id"],
            "task_mode": "model_existing",
            "source": {"id": f"canonical-trust-development-{name}", "revision": "1", "sha256": text_sha256(source)},
            "obligations": [{"id": artifact, "category": "cryptographic_structure",
                "source_spans": [{"start": 0, "end": len(source), "quote": source}],
                "target": {"artifact": artifact, "pointer": ""}, "expected": deepcopy(value)}
                for artifact, value in (("requirement_environment", environment), ("semantic_action_plan", candidate))],
            "holes": [], "ambiguities": [], "unsupported_requirements": [],
            "assumptions": [{"id": "bounded_development_abstraction", "origin": "modeling", "source_spans": [],
                "description": "Fixed two-role symbolic signature fixture; public fixed identities; no key compromise. Test review only, not standards or implementation certification."}],
        }
        payload = {"host_task_id": name, "natural_language": source, "requirement_environment": environment,
            "fixed_semantic_action_plan": candidate, "document_contract": document, "task_mode": "model_existing",
            "executable_operator_mode": False, "operator_cegis_enabled": False, "text_rag_enabled": False,
            "proof_timeout_seconds": timeout, "static_timeout_seconds": timeout, "rule_seal_timeout_seconds": timeout,
            "benchmark_mode": False}
        admission = frozen_document_model_admission(source_text=source, task_mode="model_existing",
            document_contract=document, requirement_environment=environment, semantic_action_plan=candidate)
        if not admission["allowed_to_model"]:
            raise ValueError(f"fixture {name} was not admitted as a fixed model")
        # This comparison is only a preflight rejection guard, never a method
        # for replacing frozen targets with candidate-selected targets.
        if compile_semantic_action_plan(candidate, environment)["compiled_protocol"]["property_ast"] != fixed_properties:
            raise ValueError("development mutation changed the frozen Property AST")
        tasks[name] = {"natural_language": source, "requirement_environment": deepcopy(environment),
            "task_mode": "model_existing", "document_contract": deepcopy(document),
            "threat_model": {"network": "Dolev-Yao adversary", "signing_keys": "uncompromised",
                "identities": "fixed public constants", "sessions": "unbounded symbolic sessions"},
            "property_ast": deepcopy(fixed_properties), "review_scope": ["exact development source and root-bound ASTs",
                "candidate and proof identity only; temporary test reviewer is not independent expert review"],
            "interpretation_status": "needs_review", "benchmark_mode": False}
        fixtures[name] = payload
    return fixtures, {"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": tasks}


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def _forbid_oracle(event: str, arguments: tuple) -> None:
    if event == "open" and arguments and isinstance(arguments[0], (str, bytes, os.PathLike)):
        path = os.fsdecode(arguments[0]).replace("\\", "/").lower()
        if path.rsplit("/", 1)[-1] == "blind-oracle.json":
            raise PermissionError("real integration forbids even hashing or opening blind-oracle.json")


def _save_tool_records(folder: Path, value: Any) -> list[dict]:
    """Export complete tool records with raw stream hashes; never invent results."""
    records: list[dict] = []

    def visit(node: Any, location: str) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("command"), list) and "return_code" in node:
                number = len(records) + 1
                artifact = {**node, "source_location": location}
                for key in ("stdout", "stderr"):
                    if isinstance(node.get(key), str):
                        data = node[key].encode("utf-8")
                        filename = f"tool-{number:03d}.{key}.txt"
                        (folder / filename).write_bytes(data)
                        artifact[f"{key}_sha256"] = digest_bytes(data)
                        artifact[f"{key}_path"] = filename
                _write_json(folder / f"tool-{number:03d}.json", artifact)
                records.append({"path": f"tool-{number:03d}.json", "source_location": location,
                    "command": node["command"], "return_code": node["return_code"], "status": node.get("status"),
                    "lemma": node.get("lemma"), "trace_quantifier": node.get("trace_quantifier")})
            for key, child in node.items():
                visit(child, location + "/" + str(key))
        elif isinstance(node, list):
            for index, child in enumerate(node):
                visit(child, location + "/" + str(index))

    folder.mkdir(parents=True, exist_ok=True)
    visit(value, "")
    _write_json(folder / "index.json", records)
    return records


def _source_identity() -> dict:
    paths = [Path(__file__), *sorted((ROOT / "src/sylph_tr").rglob("*.py")),
             ROOT / "tests/unit/test_semantic_action_plan.py", ROOT / "tests/unit/test_authentication_evidence.py"]
    return {str(path.relative_to(ROOT)): digest_bytes(path.read_bytes()) for path in paths}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="a new, independent output directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare-only", action="store_true")
    mode.add_argument("--execute", action="store_true")
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--wall-timeout", type=int, default=900)
    parser.add_argument("--authentication-evidence", action="store_true", help="add a frozen v1 evidence obligation; keep old injective goal")
    args = parser.parse_args()
    if args.wall_timeout < args.timeout or args.wall_timeout > 7200:
        parser.error("wall-timeout must bound a lemma budget and be at most 7200 seconds")
    sys.addaudithook(_forbid_oracle)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    summary: dict[str, Any] = {"schema_version": "sylph-tr.canonical-trust-real-integration/1.0",
        "development_only": True, "is_protocol_generation_experiment": False,
        "contains_intentionally_invalid_evidence": True, "real_validation_completed": False,
        "paid_model_calls": 0, "model_calls": 0, "proof_call_counts": {}, "checks": [],
        "source_root": str(ROOT), "python_executable": sys.executable,
        "timeout_seconds": args.timeout, "wall_timeout_seconds": args.wall_timeout,
        "review_authority": "temporary test-only allowlisted Ed25519 reviewer; not independent expert certification",
        "restart_scope": "close and reinstantiate real Runtime in the same Python process; not an OS crash or live service restart",
        "transport_scope": "real Runtime methods and artifact bytes; HTTP authentication and browser integration are separate checks",
        "key_warning": "Do not publish .host-evidence-key or .proof-evidence-key. They are fresh local test keys, not release signers.",
        "reproduce": "python -B tools/evaluation/verify_canonical_trust_tamarin.py --execute --timeout 60 --output <new-directory>"}
    summary["git_head"] = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    summary["git_status_before"] = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT,
        text=True, encoding="utf-8", errors="replace")
    summary["source_sha256_before"] = _source_identity()
    runtime = None

    def record(name: str, passed: bool, **details: Any) -> None:
        row = {"name": name, "passed": bool(passed), **details}
        summary["checks"].append(row)
        _write_json(output / "summary.json", summary)
        print(json.dumps(row, ensure_ascii=False), flush=True)
        if not passed:
            raise AssertionError(name)

    try:
        fixtures, registry = prepare_fixtures(args.timeout, authentication_evidence=args.authentication_evidence)
        _write_json(output / "host-task-registry.json", registry)
        for name, payload in fixtures.items():
            _write_json(output / f"{name}-request.json", payload)
        _write_json(output / "typed-mutation.json", {"category": "replay_via_state_lifetime", "changes": [
            {"artifact": "requirement_environment", "pointer": "/states/0/persistent", "before": False, "after": True},
            {"artifact": "semantic_action_plan", "pointer": "/steps/2/operations/0/kind",
                "before": "consume_state", "after": "read_persistent_state"}],
            "security_property_changed": False, "signature_verification_removed": False})
        summary["authentication_evidence"] = args.authentication_evidence
        record("fixed_fixture_preflight", True, tasks=list(fixtures), frozen_targets=[
            "HostDerivedExecutability (exists-trace)", "InjectiveAgreement (all-traces)"]
            + (["CompleteEvidence (all-traces)"] if args.authentication_evidence else []))
        if args.prepare_only:
            summary["prepared_only"] = True
            return 0

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from sylph_tr.benchmark.server import BenchmarkApiRuntime
        from sylph_tr.benchmark.paper_b_security_endpoint import SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA, semantic_fidelity_key_id
        from sylph_tr.benchmark.semantic_action_pipeline import (REQUIRED_SEMANTIC_FIDELITY_CHECKS,
            make_semantic_action_fidelity_evidence, semantic_action_fidelity_binding_for_candidate)
        from sylph_tr.benchmark.strict_verdict import strict_review_binding
        from sylph_tr.hashing import canonical_sha256
        from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
        from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue, proof_endpoint_from_queue

        launcher = str(ROOT / "tools/environment/tamarin-wsl.cmd")
        toolchain = collect_proof_toolchain_fingerprint(launcher)
        _write_json(output / "toolchain.json", toolchain)
        record("locked_real_toolchain", toolchain.get("verified_identity") is True
            and toolchain.get("runtime", {}).get("tamarin_version") == "1.12.0"
            and toolchain.get("runtime", {}).get("maude_version") == "3.2.1")
        private = Ed25519PrivateKey.generate()
        public = private.public_key()
        reviewer = "canonical-trust-test-reviewer"
        pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
        trust_path = output / "test-reviewer-public-trust.json"
        _write_json(trust_path, {"schema_version": SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA, "evaluators": [
            {"evaluator": reviewer, "public_key_pem": pem, "key_id": semantic_fidelity_key_id(public)}]})
        # Only this isolated Python process receives this temporary configuration.
        os.environ["SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE"] = str(trust_path)
        runtime_kwargs = {"repository_root": ROOT,
            "cases_path": ROOT / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
            "artifacts_root": output / "test-runtime", "tamarin": launcher,
            "host_task_registry": registry, "benchmark_rag_manifest": {},
            "deepseek_api_key": "DISABLED_DEVELOPMENT_NO_LLM",
            "codex_cli_path": str(output / "LLM_EXECUTION_IS_DISABLED.exe"),
            "executable_operator_mode_default": False, "task_queue_capacity": 4}

        def make_runtime():
            instance = BenchmarkApiRuntime(**runtime_kwargs)
            def forbidden_model_call(*_arguments, **_keywords):
                raise AssertionError("fixed-model integration attempted a forbidden LLM call")
            # A fail-fast guard on the external model boundary, not a mocked
            # compiler, checker, queue, reviewer validator or Tamarin process.
            instance._call_generation_chat = forbidden_model_call
            return instance

        def wait_for_job(identifier):
            deadline, previous, last_report = time.monotonic() + args.wall_timeout, None, 0.0
            while time.monotonic() < deadline:
                job = runtime.get_generation_workflow(identifier)
                if job is None:
                    raise AssertionError("submitted job disappeared")
                state = (job.state, (job.result or {}).get("current_node"))
                if state != previous or time.monotonic() - last_report >= 30:
                    print(json.dumps({"workflow_id": identifier, "state": state}, ensure_ascii=False), flush=True)
                    previous, last_report = state, time.monotonic()
                if job.state not in {"queued", "running", "submitting", "cancelling"}:
                    return job
                time.sleep(0.25)
            runtime.cancel_generation_workflow(identifier)
            raise TimeoutError("integration wall budget exhausted; cancellation requested; not a proof success")

        def snapshot_job(name, job):
            _write_json(output / f"{name}-result.json", job.result)
            view = job.public_dict()
            _write_json(output / f"{name}-public.json", view)
            _save_tool_records(output / f"{name}-tool-evidence", {
                "rule_seal_report": (job.result or {}).get("rule_seal_report"),
                "static_check": (job.result or {}).get("static_check"),
                "proofs": (job.result or {}).get("proofs")})
            return view

        runtime = make_runtime()
        record("workspace_import_identity", Path(sys.modules[BenchmarkApiRuntime.__module__].__file__).resolve().is_relative_to(ROOT / "src"))
        identifiers, completed = {}, {}
        for name, payload in fixtures.items():
            started = runtime.start_semantic_action_workflow(deepcopy(payload))
            identifiers[name] = started.workflow_id
            _write_json(output / "workflow-identifiers.json", identifiers)
            done = wait_for_job(started.workflow_id)
            completed[name] = done
            view = snapshot_job(name, done)
            result = done.result or {}
            summary["proof_call_counts"][name] = result.get("proof_execution_counts", {})
            record(f"{name}_no_model_or_repair", result.get("model_call_records") == []
                and result.get("semantic_action_repairs") == []
                and result.get("semantic_action_plan") == payload["fixed_semantic_action_plan"])
            actual = {row["lemma"]: row["state"] for row in result.get("proof_queue", {}).get("lemmas", [])}
            expected = {"HostDerivedExecutability": "verified", "InjectiveAgreement": "falsified" if name == "replay_negative" else "verified"}
            if args.authentication_evidence:
                expected["CompleteEvidence"] = "verified"
            record(f"{name}_real_proof_vector", actual == expected, actual=actual, expected=expected,
                verdict=view.get("unified_verdict"), diagnostic=result.get("diagnostic"), terminal=result.get("terminal_reason"))
            record(f"{name}_real_static_and_rule_seal", result.get("static_check", {}).get("status") == "passed"
                and result["static_check"].get("return_code") == 0 and result.get("rule_seal_report", {}).get("passed") is True)
            record(f"{name}_pre_review_never_accepted", view.get("accepted") is False)
            try:
                runtime.download_generation_model(done.workflow_id)
            except ValueError as exc:
                record(f"{name}_pre_review_download_denied", True, diagnostic=str(exc))
            else:
                record(f"{name}_pre_review_download_denied", False)

        positive = completed["positive"]
        payload = fixtures["positive"]
        contract = runtime._contract_store.load(positive.workflow_id)
        review = strict_review_binding(contract, positive.result)
        binding = semantic_action_fidelity_binding_for_candidate(requirement_environment=payload["requirement_environment"],
            semantic_action_plan=payload["fixed_semantic_action_plan"], document_contract=payload["document_contract"],
            source_text=payload["natural_language"])
        evidence = make_semantic_action_fidelity_evidence(binding,
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator=reviewer,
            signing_private_key=private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()), evaluation_report_sha256=canonical_sha256(review))
        _write_json(output / "test-only-review-submission.json", {"review": review, "evidence": evidence})
        reviewed = runtime.submit_semantic_action_fidelity(positive.workflow_id, {"review": review, "evidence": evidence})
        view = snapshot_job("positive-reviewed", reviewed)
        record("production_strict_positive", view.get("unified_verdict", {}).get("status") == "accepted"
            and view.get("accepted") is True, verdict=view.get("unified_verdict"))
        downloaded = runtime.download_generation_model(positive.workflow_id)
        (output / "positive-strict-download.spthy").write_bytes(downloaded)
        record("download_matches_proved_bytes", digest_bytes(downloaded) == reviewed.result["model_sha256"])
        history = runtime.history_payload(limit=25)
        _write_json(output / "history-before-restart.json", history)
        indexed_history = {row["id"]: row for row in history["items"]}
        record("history_matches_detail", indexed_history[positive.workflow_id].get("unified_verdict") == view["unified_verdict"])

        original_result = deepcopy(reviewed.result)
        runtime.close()
        runtime = make_runtime()
        restored = runtime.get_generation_workflow(positive.workflow_id)
        restored_view = snapshot_job("positive-restored", restored)
        record("restart_retains_valid_bound_proof", restored_view.get("accepted") is True,
            verdict=restored_view.get("unified_verdict"))
        record("restart_download_bytes_unchanged", runtime.download_generation_model(positive.workflow_id) == downloaded)

        manifest = original_result["proof_queue"]
        parameters = manifest["proof_parameters"]
        queue = ResumableProofQueue(ResumableProofConfig(tamarin=launcher,
            store_dir=Path(original_result["proof_queue_store_dir"]), timeout_seconds=args.timeout,
            extra_args=tuple(parameters["extra_args"]), max_output_chars=parameters["max_output_chars"],
            max_attempts_per_lemma=parameters["max_attempts_per_lemma"]))
        queue.create_or_load(run_id="independent-cache-reuse", model_source=downloaded.decode("utf-8"), properties=manifest["properties"])
        cached = queue.resume("independent-cache-reuse", retry_timeouts=False)
        _write_json(output / "cache-reuse-manifest.json", cached)
        record("valid_cached_proofs_reused", proof_endpoint_from_queue(cached, queue=queue)["proof_endpoint_passed"]
            and all(row["cache_hit"] is True and row["attempt_count"] == 0 for row in cached["lemmas"]))
        retained = queue.resume("independent-cache-reuse", retry_timeouts=False)
        _write_json(output / "retained-resume-manifest.json", retained)
        record("unchanged_terminal_proofs_not_rerun", proof_endpoint_from_queue(retained, queue=queue)["proof_endpoint_passed"]
            and all(row["attempt_count"] == 0 for row in retained["lemmas"]))
        summary["proof_call_counts"]["valid_cache_reuse"] = {"new_proof_calls": 0,
            "cache_reuses": len(cached["lemmas"]), "retained_proofs": 0, "old_output_reparses": 0}
        summary["proof_call_counts"]["unchanged_resume"] = {"new_proof_calls": 0,
            "cache_reuses": 0, "retained_proofs": len(retained["lemmas"]), "old_output_reparses": 0}
        # Only these freshly created test artifacts are deliberately changed.
        queue_model = queue.jobs_dir / "independent-cache-reuse/model.spthy"
        if not queue_model.resolve().is_relative_to(output):
            raise ValueError("refusing to mutate an artifact outside this fresh test directory")
        queue_model.write_bytes(downloaded + b"\n// deliberate queue identity drift\n")
        record("changed_queue_cannot_retain_success", not proof_endpoint_from_queue(retained, queue=queue)["proof_endpoint_passed"])
        try:
            queue.resume("independent-cache-reuse", retry_timeouts=False)
        except ValueError as exc:
            record("resume_rejects_changed_model", True, diagnostic=str(exc))
        else:
            record("resume_rejects_changed_model", False)

        published = Path(original_result["model_path"])
        if not published.resolve().is_relative_to(output):
            raise ValueError("refusing to mutate an existing user model")
        published.write_bytes(downloaded + b"\n// deliberate publication drift after proof\n")
        changed = runtime.get_generation_workflow(positive.workflow_id).public_dict()
        _write_json(output / "positive-after-model-drift.json", changed)
        record("public_verdict_revoked_after_model_drift", changed.get("accepted") is False,
            verdict=changed.get("unified_verdict"))
        try:
            runtime.download_generation_model(positive.workflow_id)
        except ValueError as exc:
            record("strict_download_rejects_model_drift", True, diagnostic=str(exc))
        else:
            record("strict_download_rejects_model_drift", False)
        drift_history = runtime.history_payload(limit=25)
        _write_json(output / "history-after-model-drift.json", drift_history)
        matching = [row for row in drift_history["items"] if row["id"] == positive.workflow_id]
        record("history_revokes_same_drifted_success", len(matching) == 1
            and matching[0].get("accepted") is False and matching[0].get("unified_verdict") == changed["unified_verdict"])
        summary["source_sha256_after"] = _source_identity()
        record("source_unchanged_during_real_run", summary["source_sha256_before"] == summary["source_sha256_after"])
        summary["real_validation_completed"] = True
        summary["passed"] = True
        return 0
    except Exception as exc:
        summary["passed"] = False
        summary["failure"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
        print(json.dumps(summary["failure"], ensure_ascii=False), flush=True)
        return 1
    finally:
        if runtime is not None:
            runtime.close()
        summary["artifact_sha256"] = {str(path.relative_to(output)): digest_bytes(path.read_bytes())
            for path in output.rglob("*") if path.is_file() and path.name not in {
                "summary.json", ".proof-evidence-key", ".host-evidence-key", ".proof-run.lock"}}
        _write_json(output / "summary.json", summary)
        print(json.dumps({"output": str(output), "real_validation_completed": summary["real_validation_completed"],
                          "passed": summary.get("passed", False)}, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
