#!/usr/bin/env python3
"""Exercise hybrid retrieval -> generation prompt -> DeepSeek -> real Tamarin API."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import time
import urllib.request


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "knowledge_base" / "hybrid_retrieval" / "live_backend_smoke.json"
BASE_URL = "http://127.0.0.1:8788"


def request(path: str, payload: dict | None = None, timeout: int = 240) -> dict:
    headers = {"Accept": "application/json", "X-Sylph-TR-Client": "benchmark-console"}
    body = None
    method = "GET"
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
        method = "POST"
    with urllib.request.urlopen(
        urllib.request.Request(BASE_URL + path, data=body, headers=headers, method=method),
        timeout=timeout,
    ) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> int:
    health = request("/api/health", timeout=30)
    generation = request(
        "/api/generation-requests",
        {
            "natural_language": (
                "Create a minimal Tamarin protocol in which Alice generates a fresh nonce, "
                "sends it on the public network, and Bob records receipt of that same nonce."
            ),
            "threat_model": "Active Dolev-Yao network attacker.",
            "security_goals": [
                "At least one complete honest trace reaches Bob's receipt event."
            ],
            "modeling_notes": (
                "Use explicit Generated, Sent, and Received action facts. "
                "Include an exists-trace executability lemma."
            ),
        },
    )
    context = generation["prompt_bundle"]["retrieval_context"]
    generated = request(
        f"/api/generation-requests/{generation['request_id']}/deepseek-run",
        {"temperature": 0.0, "max_tokens": 5000, "timeout_seconds": 120},
        timeout=180,
    )
    model = generated["agent_result"]["model_spthy"]
    check = request(
        "/api/checks",
        {
            "candidate": {
                "name": "hybrid-live-smoke.spthy",
                "content_base64": base64.b64encode(model.encode("utf-8")).decode("ascii"),
            },
            "timeout_seconds": 120,
        },
    )
    deadline = time.monotonic() + 240
    while check["state"] not in {"succeeded", "failed"}:
        if time.monotonic() > deadline:
            raise TimeoutError(f"Tamarin job {check['job_id']} timed out")
        time.sleep(0.5)
        check = request(f"/api/runs/{check['job_id']}", timeout=30)
    stages = check.get("results", [{}])[0].get("stages", [])
    first = stages[0].get("details", {}) if stages else {}
    obligations = [item for stage in stages for item in stage.get("details", {}).get("obligations", [])]
    report = {
        "schema_version": "1.0",
        "tested_at": datetime.now(timezone.utc).isoformat(),
        "backend_url": BASE_URL,
        "health": {
            "status": health["status"],
            "retriever": health["capabilities"]["rag_retriever"],
            "vector_encoder": health["capabilities"].get("rag_vector_encoder"),
            "neural_vector_store": health["capabilities"].get("rag_neural_vector_store"),
            "neural_vector_model": health["capabilities"].get("rag_neural_vector_model"),
            "neural_vector_documents": health["capabilities"].get("rag_neural_vector_documents"),
            "tamarin_version": health["checks"]["tamarin"].get("version"),
        },
        "generation_request": {
            "request_id": generation["request_id"],
            "retrieval_binding": generation["prompt_bundle"]["retrieval_binding"],
            "context_types": sorted({hit.get("context_type") for hit in context["hits"]}),
            "channels": context["channels"],
            "generated_model_sha256": generated["agent_result"]["model_sha256"],
            "received_via": generated["agent_result"]["received_via"],
            "generation_pipeline": generated["agent_result"].get("generation_pipeline"),
            "ir_validation": generated["agent_result"].get("ir_validation"),
        },
        "tamarin_check": {
            "job_id": check["job_id"],
            "state": check["state"],
            "syntax_ok": bool(first.get("syntax_ok")),
            "wellformed_ok": bool(first.get("wellformed_ok")),
            "obligations": [
                {key: item.get(key) for key in ("lemma", "category", "observed", "diagnostic")}
                for item in obligations
            ],
        },
    }
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    passed = (
        report["health"]["retriever"] == "hybrid-tamarin-rag-v3-model-first"
        and report["health"]["neural_vector_store"] is True
        and report["health"]["neural_vector_documents"] == 27016
        and report["generation_request"]["channels"].get("model_first", 0) > 0
        and report["generation_request"]["channels"].get("neural_vector", 0) > 0
        and {"property_template", "code_example"}.issubset(report["generation_request"]["context_types"])
        and report["generation_request"]["received_via"] == "deepseek_two_stage"
        and report["generation_request"]["ir_validation"].get("passed") is True
        and report["generation_request"]["generation_pipeline"].get("mode") == "two_stage"
        and report["tamarin_check"]["state"] == "succeeded"
        and report["tamarin_check"]["syntax_ok"]
        and report["tamarin_check"]["wellformed_ok"]
    )
    return 0 if passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
