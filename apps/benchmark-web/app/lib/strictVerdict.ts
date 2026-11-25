/** Display-only transport guard. The backend owns evidence verification.
 * This function never synthesizes acceptance from the legacy fields. */
export type UnifiedVerdict = {
  schema_version: "sylph-tr.strict-verdict/1.0";
  status: "accepted" | "awaiting_fidelity" | "needs_revalidation" | "rejected" | "pending";
  accepted: boolean;
  proof_status: string;
  semantic_fidelity_passed: boolean;
  executability_proved: boolean;
  security_goal_proved: boolean;
  reason: string;
  scope: string;
  modeling_accepted?: boolean;
  modeling_status?: string;
  modeling_reason?: string;
  analysis_complete?: boolean;
  attack_found?: boolean;
};

export type StrictVerdictCarrier = {
  unified_verdict?: UnifiedVerdict | null;
  execution_state?: string;
};

const labels: Record<UnifiedVerdict["status"], string> = {
  accepted: "严格验收通过",
  awaiting_fidelity: "证明完成，等待保真审核",
  needs_revalidation: "历史或失效证据，待重验",
  rejected: "严格验收未通过",
  pending: "等待严格验收",
};

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function workflowResultDisplay(payload: unknown) {
  const outer = object(payload) ? payload : {};
  const raw = outer.unified_verdict;
  const endpoints = ["semantic_fidelity_passed", "executability_proved", "security_goal_proved"] as const;
  const valid = object(raw)
    && raw.schema_version === "sylph-tr.strict-verdict/1.0"
    && typeof raw.status === "string"
    && Object.hasOwn(labels, raw.status)
    && typeof raw.accepted === "boolean"
    && typeof raw.proof_status === "string"
    && typeof raw.reason === "string"
    && typeof raw.scope === "string"
    && endpoints.every((name) => typeof raw[name] === "boolean")
    && raw.accepted === (raw.status === "accepted")
    // A malformed transport cannot paint a green certificate. This is a shape
    // consistency check, not a replacement for backend evidence validation.
    && (raw.status !== "accepted" || (raw.proof_status === "verified" && endpoints.every((name) => raw[name] === true)));
  const verdict = valid ? raw as UnifiedVerdict : null;
  const status = verdict?.status ?? (payload == null ? "pending" : "needs_revalidation");
  const modelingLabels: Record<string, string> = {
    accepted_with_attack: "忠实建模验收通过，发现目标攻击（非安全认证）",
    accepted_no_target_attack: "忠实建模验收通过，未发现目标攻击",
    awaiting_fidelity: "分析已有结论，等待独立保真审核",
    analysis_incomplete: "分析未完成，不能授予建模验收",
    executability_failed: "所需执行见证未成立",
    unsupported: "表示或证据不受支持，尚未验收",
    needs_revalidation: "建模证据缺失或失效，待重验",
  };
  const modelingShape = verdict && typeof verdict.modeling_status === "string"
    && Object.hasOwn(modelingLabels, verdict.modeling_status)
    && typeof verdict.modeling_accepted === "boolean"
    && typeof verdict.analysis_complete === "boolean" && typeof verdict.attack_found === "boolean";
  const modelingAccepted = Boolean(modelingShape && verdict.modeling_accepted === true
    && verdict.analysis_complete === true && verdict.semantic_fidelity_passed === true
    && verdict.executability_proved === true
    && ((verdict.modeling_status === "accepted_with_attack" && verdict.attack_found === true && verdict.security_goal_proved === false && verdict.proof_status === "falsified")
      || (verdict.modeling_status === "accepted_no_target_attack" && verdict.attack_found === false && verdict.security_goal_proved === true && verdict.proof_status === "verified")));
  const modelingStatus = modelingShape && (verdict.modeling_accepted === false || modelingAccepted)
    ? verdict.modeling_status! : "needs_revalidation";
  return {
    status,
    label: status === "needs_revalidation" && verdict?.reason === "legacy_unverified or unregistered task; host contract required"
      ? "缺少正式任务或当前验收证据" : labels[status],
    accepted: verdict?.accepted === true,
    proof_status: verdict?.proof_status ?? "unverified",
    reason: verdict?.reason ?? (payload == null ? "尚无服务端验收结果。" : "缺少可识别的服务端严格判定；旧 accepted 和端点字段不作为证明。"),
    scope: verdict?.scope ?? "unverified",
    semantic_fidelity_passed: verdict?.semantic_fidelity_passed,
    executability_proved: verdict?.executability_proved,
    security_goal_proved: verdict?.security_goal_proved,
    modeling_accepted: modelingAccepted,
    modeling_status: modelingStatus,
    modeling_label: modelingLabels[modelingStatus],
    analysis_complete: modelingShape ? verdict.analysis_complete === true : false,
    attack_found: modelingShape ? verdict.attack_found === true : false,
  };
}

/** The process can complete while the security verdict remains rejected. */
export function executionResultDisplay(state: unknown) {
  if (state === "pausing") return {state, label: "正在暂停，等待后端确认"};
  if (state === "paused") return {state, label: "已暂停，尚未完成验证"};
  if (state === "budget_exhausted") {
    return { state, label: "搜索预算已用尽（未得出结论）" };
  }
  if (state === "succeeded" || state === "completed" || state === "accepted") {
    return { state: "completed", label: "执行完成（非安全判定）" };
  }
  return { state: typeof state === "string" ? state : "unknown", label: null };
}

/** User-facing explanation of the guarded server verdict. No new authority. */
export function workflowResultExplanation(payload: unknown, state: string) {
  const verdict = workflowResultDisplay(payload);
  const current = verdict.status !== "needs_revalidation";
  const missingHostEvidence = !current && verdict.reason === "legacy_unverified or unregistered task; host contract required";
  const confirmed = current ? [
    verdict.executability_proved === true ? "所需的协议执行见证已通过检查。" : "",
    verdict.security_goal_proved === true ? "本次模型的所需安全目标已获证明。" : "",
    verdict.semantic_fidelity_passed === true ? "独立保真审核已通过。" : "",
    verdict.modeling_accepted && verdict.attack_found ? "忠实建模验收通过，并发现目标攻击；安全目标未成立。" : "",
  ].filter(Boolean) : [];
  const missing = [
    !current ? (missingHostEvidence ? "当前记录缺少正式任务绑定或有效的验收证据；工具输出仍可查看。" : "历史证据或当前判定缺失、失效，需要服务端重新验证。") : "",
    current && verdict.executability_proved !== true ? "所需的协议执行见证尚未确认。" : "",
    current && verdict.security_goal_proved !== true ? (verdict.modeling_accepted && verdict.attack_found ? "存在目标攻击，不能作为安全协议验收。" : "所需安全目标尚未全部证明。") : "",
    current && verdict.semantic_fidelity_passed !== true ? "需求与模型的一致性仍需独立保真审核。" : "",
    !verdict.accepted && current ? "严格验收尚未通过；完整阻断原因见审计记录。" : "",
  ].filter(Boolean);
  let title = verdict.modeling_accepted ? verdict.modeling_label : verdict.label;
  let nextStep = "查看验证记录中的阻断原因；修正模型须依据原文或已确认需求，修改协议设计须另行授权。";
  if (verdict.accepted) nextStep = "可以下载已验收模型，或展开审计记录核对证据与适用范围。";
  else if (verdict.modeling_accepted && verdict.attack_found) nextStep = "查看目标攻击与验证记录。保留原协议的分析结论；修改协议设计需要显式授权的新合同与新候选。";
  else if (!current) nextStep = missingHostEvidence
    ? "演示可查看下方工具输出。正式验收需绑定受信任务、补齐独立保真与编译器证明要求，并由服务端重新核验。"
    : "从后端重新读取记录并检查证据版本；历史记录需重新验证，不能沿用旧的通过结论。";
  else if (verdict.modeling_status === "unsupported") {
    title = "当前能力尚不支持，未完成验收";
    nextStep = "查看不支持的表示或证据要求，保留原需求；补齐实现或明确新的任务范围后再验证。";
  } else if (verdict.proof_status === "timeout" || state === "timeout") {
    title = "验证超时，尚无完整结论";
    nextStep = "查看已完成和超时的目标，核对工具与预算后再显式重试；超时不能当作安全或攻击结论。";
  } else if (verdict.proof_status === "tool_error") {
    title = "验证工具出错，尚无完整结论";
    nextStep = "查看工具错误并修复运行环境，再显式重试验证。";
  } else if (verdict.status === "awaiting_fidelity") {
    title = "等待独立保真审核";
    nextStep = "请独立审核者核对原文、冻结需求和本次模型，并提交绑定该版本的审核证据。";
  } else if (state === "budget_exhausted") {
    title = "搜索预算已用尽，尚无完整结论";
    nextStep = "查看当前候选与未完成目标，明确预算后再决定是否继续。";
  }
  const running = ["running", "queued", "submitting", "pausing", "cancelling"].includes(state);
  const ended = ["succeeded", "completed", "accepted", "rejected", "failed", "cancelled", "interrupted", "budget_exhausted", "needs_revalidation"].includes(state);
  return {title, confirmed, missing, nextStep: running && !verdict.accepted ? "任务仍在处理，可查看进度；无需重复提交。" : nextStep,
    activity: running ? ({queued: "任务排队中", submitting: "正在提交任务", pausing: "正在等待后端暂停确认", cancelling: "正在停止任务", running: "正在分析与验证"}[state])
      : state === "paused" ? "任务已暂停，尚未完成验证" : state === "awaiting_fidelity" ? "验证已有结果，正在等待独立保真审核" : state === "timeout" ? "本次验证因超时结束" : ended ? "本次执行已结束" : "尚未确认执行状态，请刷新记录", verdict};
}

/** Browser storage is a locator, never a current server proof source. */
export function invalidateCachedVerdict<T extends object>(item: T): T & { unified_verdict: undefined } {
  return { ...item, unified_verdict: undefined };
}
