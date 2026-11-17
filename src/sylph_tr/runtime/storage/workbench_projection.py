"""Read-only, versioned presentation contract for all canonical workflow lanes.

An available artifact is not a completed or verified stage. No acceptance claim
is made here; the public strict verdict remains owned by its existing authority.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

SCHEMA = "sylph-tr.workbench/1.0"
STAGES = (
    ("input", "协议输入", "保存需求与本次任务的约束。", ("input",)),
    ("requirements", "需求理解", "整理角色、消息与安全目标，检查需求解释。", (
        "signature_goal", "requirement_semantic_plan", "requirement_analysis", "requirement_elaboration",
        "requirement_stage", "protocol_intent", "layer1_output_alignment")),
    ("retrieval", "查找参考知识", "检索可用知识并记录来源；实际使用情况以调用绑定为准。", ("retrieval",)),
    ("sketch", "草图与动作计划", "组织角色、消息、状态和协议动作。", (
        "semantic_action_plan", "protocol_dsl", "sketch", "operator_composition", "trace")),
    ("compile", "构建验证模型", "检查类型、作用域与来源，构建可验证的模型。", (
        "typed_action_ir", "scoped_ir", "knowledge_flow", "state_lifecycle", "compiler_report", "model_spthy")),
    ("verification", "验证协议", "检查可执行性与安全性质，保留证明、反例和修复记录。", (
        "rule_seal_report", "static_check", "proofs", "verification", "security_endpoint")),
    ("result", "结论与证据", "结合验证与独立审核，说明结论和下一步。", (
        "unified_verdict", "semantic_fidelity", "certificate_semantics", "certification_blockers")),
)
NODE_GROUPS = (
    ("requirements", r"requirement|signature_goal|protocol_intent|layer1_output|source_admission"),
    ("sketch", r"repair|regenerat|operator.*search|operator.*composition|semantic_action_plan|protocol_dsl|protocol_sketch|sketch_instance|instantiate_sketch|completion"),
    ("verification", r"host_elaboration_and_tamarin|tamarin|proof|seal|static_check|verification"),
    ("retrieval", r"retriev|rag"),
    ("compile", r"compil|typed|dsl_constraint|source_constraint|knowledge|scoped"),
    ("input", r"intake|admission|input|initialize"),
    ("result", r"terminal|complete|accepted|fidelity|audit|closure|verified"),
)
STOPPED = {"failed", "rejected", "cancelled", "interrupted", "timeout", "budget_exhausted"}
FINISHED = STOPPED | {"succeeded", "completed", "accepted", "awaiting_fidelity", "needs_revalidation"}
STATE_TITLES = {
    "queued": "任务已提交，正在排队", "submitting": "正在提交任务",
    "cancelling": "正在停止任务", "cancelled": "任务已取消",
    "failed": "任务执行失败", "rejected": "本次任务未通过",
    "interrupted": "任务已中断", "timeout": "本次执行已超时",
    "budget_exhausted": "本次运行预算已用尽", "awaiting_fidelity": "等待独立保真审核",
    "needs_revalidation": "现有证据需要重新核验", "succeeded": "执行已结束，请查看判定",
    "completed": "执行已结束，请查看判定", "accepted": "执行已结束，请查看判定",
}
ACTIVITY_TITLES = {
    "input": "正在准备协议输入", "requirements": "正在理解协议需求",
    "retrieval": "正在检索参考知识", "sketch": "正在构造协议草图",
    "compile": "正在构建验证模型", "verification": "正在验证协议",
    "result": "正在整理结论与证据",
}


def _present(value: Any) -> bool:
    return bool(value) if isinstance(value, (Mapping, list, str)) else value is not None


def project_workbench(body: Mapping[str, Any]) -> dict[str, Any]:
    """Project only already-public data. Never load files, providers or proofs."""
    state = str(body.get("execution_state") or body.get("state") or "idle")
    pipeline = body.get("pipeline") if isinstance(body.get("pipeline"), Mapping) else {}
    node = str(body.get("current_node") or pipeline.get("current_stage") or "")
    current = next((stage for stage, pattern in NODE_GROUPS if re.search(pattern, node)), None)
    if state in {"awaiting_fidelity", "needs_revalidation", "succeeded", "completed", "accepted"}:
        current = "result"
    if state == "idle":
        current = "input"
    options = body.get("options") if isinstance(body.get("options"), Mapping) else {}
    inputs = body.get("input") if isinstance(body.get("input"), Mapping) else {}
    no_rag = (body.get("workflow_kind") == "sketch"
              or options.get("text_rag_enabled") is False or options.get("rag_enabled") is False
              or options.get("model_output_authority") == "none_frozen_model"
              or _present(inputs.get("fixed_semantic_action_plan")))
    live = state == "running" and current is not None
    stages = []
    def artifact_value(key: str) -> Any:
        if key == "signature_goal":
            return inputs.get(key)
        if key == "semantic_action_plan":
            return body.get(key) if body.get(key) is not None else inputs.get("fixed_semantic_action_plan")
        if key == "model_spthy" and body.get(key) is None:
            rendered = body.get("rendered")
            return rendered.get("source") if isinstance(rendered, Mapping) else None
        return body.get(key)

    for stage_id, title, description, keys in STAGES:
        artifacts = [key for key in keys if _present(artifact_value(key))]
        status = ("skipped" if stage_id == "retrieval" and no_rag else
                  "stopped" if stage_id == current and state in STOPPED else
                  "active" if stage_id == current and live else
                  "available" if artifacts else "pending")
        stages.append({"id": stage_id, "title": title, "description": description,
                       "status": status, "artifact_keys": artifacts})
    step = next((row for row in stages if row["id"] == current), None)
    title = STATE_TITLES.get(state) or (ACTIVITY_TITLES[current] if live and step else
                                      "等待后端进度" if state == "running" else "准备开始新任务")
    description = step["description"] if step else "后端尚未返回可识别的阶段，已有产物仍可查看。"
    if state == "awaiting_fidelity":
        description = "请核对需求与候选模型，并提交独立审核证据。执行结束不代表严格验收通过。"
    elif state in FINISHED:
        description = "已有产物已保留。请查看本次判定与验证记录，确定下一步。"
    elif state == "queued":
        description = "任务尚未开始执行，无需重复提交。"
    elif live and node == "host_elaboration_and_tamarin":
        title = "正在构建并验证协议"
        description = "检查协议结构，构建验证模型，并运行可执行性与安全性质检查。"
    return {"schema_version": SCHEMA, "workflow_id": str(body.get("workflow_id") or ""),
            "updated_at": body.get("updated_at"),
            "activity": {"stage_id": current, "node": node, "state": state,
                         "title": title, "description": description, "live": live},
            "stages": stages}
