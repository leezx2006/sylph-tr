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
    label: labels[status],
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
  if (state === "budget_exhausted") {
    return { state, label: "搜索预算已用尽（未得出结论）" };
  }
  if (state === "succeeded" || state === "completed" || state === "accepted") {
    return { state: "completed", label: "执行完成（非安全判定）" };
  }
  return { state: typeof state === "string" ? state : "unknown", label: null };
}

/** Browser storage is a locator, never a current server proof source. */
export function invalidateCachedVerdict<T extends object>(item: T): T & { unified_verdict: undefined } {
  return { ...item, unified_verdict: undefined };
}
