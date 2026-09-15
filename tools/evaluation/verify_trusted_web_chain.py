"""Authenticated real frontend -> backend -> Tamarin; fixed provider response, not an LLM evaluation."""
from __future__ import annotations
import argparse
from copy import deepcopy
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
from urllib.request import Request, build_opener, HTTPCookieProcessor
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "src"), str(ROOT), str(ROOT / "tests")]
from tools.evaluation.verify_canonical_trust_tamarin import prepare_fixtures, _forbid_oracle, _save_tool_records, _source_identity
sys.addaudithook(_forbid_oracle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--web-port", type=int, default=3000)
    parser.add_argument("--backend-port", type=int, default=8788)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    for port in (args.web_port, args.backend_port):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))  # fail without touching an existing service
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sylph_tr.benchmark.server import BenchmarkApiRuntime, BenchmarkApiServer
    from sylph_tr.benchmark.paper_b_security_endpoint import SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA, semantic_fidelity_key_id
    from sylph_tr.benchmark.semantic_action_pipeline import REQUIRED_SEMANTIC_FIDELITY_CHECKS, make_semantic_action_fidelity_evidence, semantic_action_fidelity_binding_for_candidate
    from sylph_tr.benchmark.strict_verdict import strict_review_binding
    from sylph_tr.hashing import canonical_sha256
    fixtures, registry = prepare_fixtures(60)
    # The positive tests generation of a new development protocol, not the
    # deliberately non-generative fixed-document route used by the negative.
    source = "Design a two-role protocol: Bob creates a fresh challenge and consumes its pending state once; Alice signs Alice identity, Bob identity and the challenge; Bob verifies the registered Alice signature before committing. Require honest executability and injective agreement with uncompromised signing keys on an adversarial network."
    fixtures["positive"].update(natural_language=source, task_mode="synthesize_new", document_contract=None)
    registry["tasks"]["positive"]["natural_language"] = source
    for task in registry["tasks"].values():
        task["requirement_version"] = "development-v1"
    reviewer = "isolated-transport-test-reviewer"
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    trust = {"schema_version": SEMANTIC_FIDELITY_TRUST_STORE_SCHEMA, "evaluators": [{"evaluator": reviewer,
        "public_key_pem": public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
        "key_id": semantic_fidelity_key_id(public)}]}
    def write(name, value):
        (out / name).write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    write("test-only-review-trust.json", trust)
    write("test-only-registry.json", registry)
    os.environ["SYLPH_TR_ENV_FILE"] = ""
    os.environ["SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE"] = str(out / "test-only-review-trust.json")
    token, session = secrets.token_hex(32), secrets.token_hex(32)
    source_identity = _source_identity()
    report = {"checks": [], "paid_llm_calls": 0, "real_llm_calls": 0, "provider_stub_calls": 0,
        "review_scope": "Independent of provider; ephemeral test reviewer, not independent expert certification",
        "source_before": source_identity, "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "ports": [args.web_port, args.backend_port], "proof_counts": {}}
    def check(name, condition, **evidence):
        report["checks"].append({"name": name, "passed": bool(condition), **evidence})
        write("report.json", report)
        print(json.dumps(report["checks"][-1], ensure_ascii=False), flush=True)
        if not condition:
            raise AssertionError(name)
    runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
        artifacts_root=out / "runtime", tamarin=str(ROOT / "tools/environment/tamarin-wsl.cmd"),
        console_token=token, host_task_registry=registry, benchmark_rag_manifest={}, trusted_public_rag_catalog=[],
        executable_operator_mode_default=False)
    server = BenchmarkApiServer(("127.0.0.1", args.backend_port), runtime)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    frontend = None
    log = (out / "frontend.log").open("w", encoding="utf-8")
    base = f"http://127.0.0.1:{args.web_port}"
    client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def request(path, payload=None, *, login=False):
        target = base + ("/api/sylph/local-session" if login else "/api/sylph" + path)
        data = json.dumps(payload).encode() if payload is not None else None
        headers = {"Content-Type": "application/json", "Origin": base}
        try:
            response = client.open(Request(target, data=data, headers=headers), timeout=120)
        except HTTPError as error:
            response = error
        raw = response.read()
        result = json.loads(raw) if "json" in response.headers.get("content-type", "") else raw
        return response.status, result
    def wait_job(identifier):
        deadline = time.monotonic() + 900
        while time.monotonic() < deadline:
            code, view = request("/api/generation-workflows/" + identifier)
            if code != 200:
                raise AssertionError((code, view))
            if view["state"] not in {"queued", "running", "pausing", "cancelling"}:
                return view
            time.sleep(1)
        raise TimeoutError("isolated HTTP workflow wall budget exceeded")
    try:
        env = {**os.environ, "SYLPH_TR_CONSOLE_TOKEN": token, "SYLPH_TR_LOCAL_SESSION_TOKEN": session,
            "SYLPH_TR_BACKEND_URL": f"http://127.0.0.1:{args.backend_port}", "SYLPH_TR_PROXY_ALLOW_ANONYMOUS": "0"}
        frontend = subprocess.Popen([args.node, "node_modules/vinext/dist/cli.js", "start", "--hostname", "127.0.0.1", "--port", str(args.web_port)],
            cwd=ROOT / "apps/benchmark-web", env=env, stdout=log, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        deadline = time.monotonic() + 90
        while True:
            try:
                with client.open(base, timeout=5) as response:
                    if response.status == 200:
                        break
            except (OSError, URLError):
                pass
            if time.monotonic() > deadline or frontend.poll() is not None:
                raise RuntimeError("frontend startup failed; inspect frontend.log")
            time.sleep(0.5)
        code, _ = request("/api/runtime-identity")
        check("proxy_denies_without_login", code == 401, http_status=code)
        code, _ = request("", {"token": session}, login=True)
        check("local_session_authenticated", code == 200)
        code, identity = request("/api/runtime-identity")
        write("runtime-identity.json", identity)
        check("proxy_reaches_current_backend", code == 200 and identity["source"]["matches_repository"])
        stub_payloads = []
        def provider(**kwargs):
            stub_payloads.append(deepcopy(kwargs))
            report["provider_stub_calls"] += 1
            return deepcopy(fixtures["positive"]["fixed_semantic_action_plan"])
        runtime._call_generation_chat = provider
        runtime._codex_app_readiness = lambda: {"ready": True, "scope": "isolated fixed response adapter"}
        positive_request = {k: deepcopy(v) for k,v in fixtures["positive"].items() if k not in {"requirement_environment", "fixed_semantic_action_plan"}}
        positive_request.update(workflow_kind="semantic_action", protocol_id="SignedChallenge", requirement_version="development-v1")
        write("positive-request.json", positive_request)
        code, started = request("/api/generation-workflows", positive_request)
        check("registered_natural_language_submitted", code == 202, http_status=code)
        identifier = started["workflow_id"]
        view = wait_job(identifier)
        job = runtime.get_generation_workflow(identifier)
        write("positive-public.json", view)
        write("positive-result.json", job.result)
        _save_tool_records(out / "positive-tools", job.result)
        report["proof_counts"]["positive"] = job.result.get("proof_execution_counts")
        check("real_proofs_then_pending_review", view["state"] == "awaiting_fidelity" and not view["accepted"]
              and job.result.get("executability_proved") and job.result.get("security_goal_proved"), state=view["state"], error=job.error)
        check("no_hidden_material_in_provider_request", len(stub_payloads) == 1 and all(
            word not in json.dumps(stub_payloads) for word in ("formula_ast", "review_scope", "property_ast_sha256", "required_lemmas")))
        write("fixed-provider-inputs.json", stub_payloads)
        code, _ = request(f"/api/generation-workflows/{identifier}/model")
        check("pre_review_download_denied", code == 409)
        contract = runtime._contract_store.load(identifier)
        review = strict_review_binding(contract, job.result)
        # The provider receives no key and cannot reach this separate test reviewer.
        check("test_reviewer_exact_candidate", job.result["semantic_action_plan"] == fixtures["positive"]["fixed_semantic_action_plan"])
        binding = semantic_action_fidelity_binding_for_candidate(requirement_environment=job.requirement_environment,
            semantic_action_plan=job.result["semantic_action_plan"], document_contract=job.document_contract, source_text=job.natural_language)
        evidence = make_semantic_action_fidelity_evidence(binding, checks={n: True for n in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator=reviewer,
            signing_private_key=private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            evaluation_report_sha256=canonical_sha256(review))
        code, accepted = request(f"/api/generation-workflows/{identifier}/semantic-fidelity", {"review": review, "evidence": evidence})
        write("review-submission.json", {"review": review, "evidence": evidence})
        write("reviewed-public.json", accepted)
        check("strict_acceptance_through_proxy", code == 200 and accepted["accepted"])
        code, data = request(f"/api/generation-workflows/{identifier}/model")
        check("download_bound_bytes", code == 200 and hashlib.sha256(data).hexdigest() == job.result["model_sha256"])
        (out / "download.spthy").write_bytes(data)
        negative = {**deepcopy(fixtures["replay_negative"]), "workflow_kind": "semantic_action"}
        code, failed_start = request("/api/generation-workflows", negative)
        check("negative_submitted", code == 202)
        negative_id = failed_start["workflow_id"]
        failed = wait_job(negative_id)
        negative_job = runtime.get_generation_workflow(negative_id)
        write("negative-result.json", negative_job.result)
        _save_tool_records(out / "negative-tools", negative_job.result)
        check("replay_attack_not_success", not failed["accepted"] and any(p["status"] == "falsified" for p in negative_job.result.get("proofs", [])))
        code, retry_start = request(f"/api/generation-workflows/{negative_id}/retry", {})
        check("retry_submitted", code == 202)
        retry_id = retry_start["workflow_id"]
        retried = wait_job(retry_id)
        retry_result = deepcopy(runtime.get_generation_workflow(retry_id).result)
        write("retry-result.json", retry_result)
        report["proof_counts"]["retry"] = retry_result.get("proof_execution_counts")
        inherited = runtime._contract_store.load(retry_id)
        check("retry_preserves_contract", inherited["parent_workflow_id"] == negative_id and inherited["property_ast"] == runtime._contract_store.load(negative_id)["property_ast"] and not retried["accepted"])
        code, resumed = request(f"/api/generation-workflows/{retry_id}/resume", {})
        check("resume_submitted", code == 202, detail=resumed.get("message"))
        resumed = wait_job(retry_id)
        write("resumed-public.json", resumed)
        check("resume_does_not_erase_attack", not resumed["accepted"])
        report["proof_counts"]["negative"] = negative_job.result.get("proof_execution_counts")
        report["proof_counts"]["retry_resume"] = runtime.get_generation_workflow(retry_id).result.get("proof_execution_counts")
        check("source_unchanged_during_e2e", source_identity == _source_identity())
        report["passed"] = True
        return 0
    except Exception:
        report["passed"] = False
        report["error"] = traceback.format_exc()
        print(report["error"], flush=True)
        return 1
    finally:
        if frontend is not None and frontend.poll() is None:
            frontend.terminate()
            frontend.wait(timeout=15)
        server.shutdown()
        server.server_close()
        runtime.close()
        log.close()
        report["services_stopped"] = True
        write("report.json", report)


if __name__ == "__main__":
    raise SystemExit(main())
