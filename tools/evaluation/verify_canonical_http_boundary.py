"""Real isolated HTTP server smoke; no LLM calls and no fake proof successes."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import threading
from urllib.request import Request, urlopen
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def forbid_oracle(event, args):
    if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
        if os.fsdecode(args[0]).replace("\\", "/").rsplit("/", 1)[-1].lower() == "blind-oracle.json":
            raise RuntimeError("hidden oracle reads are forbidden")


sys.addaudithook(forbid_oracle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    from sylph_tr.benchmark.server import BenchmarkApiRuntime, BenchmarkApiServer, TypedDslWorkflowPayload, CanonicalWorkflowJob
    token = secrets.token_urlsafe(32)
    runtime = BenchmarkApiRuntime(repository_root=ROOT,
        cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
        artifacts_root=output / "runtime", tamarin=str(ROOT / "tools/environment/tamarin-wsl.cmd"),
        console_token=token, host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
        benchmark_rag_manifest={}, trusted_public_rag_catalog=[])
    identifier = "a" * 24
    row = TypedDslWorkflowPayload(workflow_id=identifier, state="succeeded", created_at="2026-09-05T00:00:00Z",
        updated_at="2026-09-05T00:00:00Z", input_packet={}, max_rounds=1, timeout_seconds=60,
        model="disabled", reasoning_mode="low", extra_instruction="", result={"accepted": True,
            "semantic_fidelity_passed": False, "executability_proved": False, "security_goal_proved": False,
            "verification": {"status": "tool_error"}})
    runtime._workflow_jobs[identifier] = CanonicalWorkflowJob("typed_dsl", row)
    runtime._update_workflow_job(identifier)
    server = BenchmarkApiServer(("127.0.0.1", 0), runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    report = {"base_url": base, "real_http_server": True, "llm_calls": 0, "checks": []}
    def request(path, *, authenticated=True, payload=None):
        headers = {"X-Sylph-TR-Client": "benchmark-console"}
        if authenticated:
            headers["Authorization"] = "Bearer " + token
        data = json.dumps(payload).encode() if payload is not None else None
        headers["Content-Type"] = "application/json"
        try:
            response = urlopen(Request(base + path, headers=headers, data=data), timeout=60)
        except HTTPError as exc:
            response = exc
        return response.status, json.loads(response.read())
    def check(name, passed, **evidence):
        report["checks"].append({"name": name, "passed": bool(passed), **evidence})
        if not passed:
            raise AssertionError(name)
    try:
        code, _ = request("/api/runtime-identity", authenticated=False)
        check("unauthenticated_identity_rejected", code == 401, status=code)
        code, identity = request("/api/runtime-identity")
        report["identity"] = identity
        check("isolated_runtime_current_source", code == 200 and identity["source"]["matches_repository"], status=code)
        check("locked_toolchain_identity", identity["toolchain"]["verified_identity"] is True
              and identity["toolchain"]["runtime"]["tamarin_version"] == "1.12.0"
              and identity["toolchain"]["runtime"]["maude_version"] == "3.2.1")
        code, detail = request(f"/api/generation-workflows/{identifier}")
        check("detail_rejects_forged_success", code == 200 and not detail["accepted"]
              and detail["execution_state"] == "succeeded" and detail["unified_verdict"]["status"] == "needs_revalidation")
        code, history = request("/api/history?limit=10")
        check("history_matches_detail", code == 200 and history["items"][0]["unified_verdict"] == detail["unified_verdict"])
        code, _ = request(f"/api/generation-workflows/{identifier}/model")
        check("unverified_model_download_refused", code == 409, status=code)
        code, _ = request("/api/generation-workflows", payload={"workflow_kind": "semantic_action", "trust_store": {"attacker": "key"}})
        check("candidate_authority_rejected_before_work", code == 400, status=code)
        check("no_background_work_dispatched", runtime._task_executor.stats()["tracked"] == 0)
        report["passed"] = True
    finally:
        server.shutdown()
        thread.join(timeout=10)
        server.server_close()
        runtime.close()
        (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"passed": report["passed"], "checks": len(report["checks"]), "output": str(output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
