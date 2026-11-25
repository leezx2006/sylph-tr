"""Explicit inspection-only HTTP policy for an offline competition console.

This is an application dispatch boundary, not an operating-system network
sandbox. Existing compiler preparation and historical views retain their own
validation; this module never supplies confirmations or proof credentials.
"""
from __future__ import annotations

from datetime import datetime, timezone
from http import HTTPStatus
import re


def request_allowed(path: str, method: str, query: dict[str, list[str]]) -> bool:
    if method == "GET":
        if path == "/api/health":
            return not query or query == {"probe": ["liveness"]}
        # runtime-identity probes external tool binaries; it is not a pure view.
        return path in {"/api/history", "/api/protocol-sketches"}
    if method == "POST":
        # Pure preparation uses the production compiler and independent checks.
        # Keep cancellation available, but never retry or resume dispatch.
        return path == "/api/lora/v7/prepare" or bool(re.fullmatch(
            r"/api/(?:generation-workflows|direct-generation-workflows|requirement-clarifications)/[0-9a-f]{24}/cancel"
            r"|/api/runs/[0-9a-f]{16}/cancel", path))
    return False


def health(runtime, source_identity):
    disabled = {"ok": False, "ready": False, "configured": False,
        "disabled": True, "probe_performed": False,
        "message": "离线展示模式未探测或启动该资源；配置状态未知，不代表依赖缺失。"}
    checks = {name: dict(disabled) for name in
        ("tamarin", "rag", "codex_app", "deepseek", "lean_kernel", "agent_callback")}
    checks.update(api={"ok": True, "ready": True, "message": "本机 API 正常响应"},
        sylph_tr={"ok": True, "ready": True, "source_identity": source_identity,
                  "message": "源码身份已核对；不是协议安全证明"},
        offline_console={"ok": True, "ready": True,
            "message": "离线展示模式：只开放公开编译准备、历史摘要和取消；模型、检索初始化及证明任务均禁用。"})
    security = runtime.security.public_dict()
    return HTTPStatus.SERVICE_UNAVAILABLE, {
        "schema_version": "2.5", "status": "degraded", "accepted": False,
        "checked_at": datetime.now(timezone.utc).isoformat(), "checks": checks,
        "execution_mode": "offline_inspection", "proof_authority": "none",
        "capabilities": {"direct_generation_providers": [], "run_benchmark": False,
            "candidate_upload": False, "generic_check": False, "status_matrix": {},
            "readiness": {}, "offline_preparation_endpoint": "/api/lora/v7/prepare"},
        "security_mode": security["mode"], "security": security,
        "release": runtime._release.public_dict(),
        "generation_provider": {"active": "disabled", "available": [],
            "adapter_loaded": False, "local_adapter": "disabled_by_offline_profile"},
        "task_runtime": {**runtime._task_executor.stats(),
            "execution_policy": "offline_inspection_no_dispatch",
            "restart_policy": "persist_as_interrupted_then_explicit_retry"},
        "recovery": {"diagnostic_count": len(runtime._recovery_diagnostics),
                     "diagnostics": list(runtime._recovery_diagnostics)},
    }
