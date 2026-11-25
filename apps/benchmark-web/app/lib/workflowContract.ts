/** Execution progress and transport receipts carry no acceptance authority. */
export function workflowReasonLabel(value: string) {
  const labels: Record<string, string> = {
    timeout: "验证超时，尚无完整结论",
    tool_error: "验证工具出错，尚无完整结论",
    cancelled: "任务已取消，保留已有记录",
    unsupported: "当前能力尚不支持，未完成验收",
    budget_exhausted: "搜索预算已用尽，尚无完整结论",
    needs_revalidation: "历史证据缺失或失效，需要重新验证",
    semantic_fidelity_required: "等待独立保真审核",
  };
  return labels[value] ?? value;
}

export function retrievalDeliveryLabel(state: unknown) {
  switch (state) {
    case "sent_to_provider": return "已发送至提供方（不代表模型采用）";
    case "request_attempted": return "已尝试请求，未确认传输完成";
    case "not_sent": return "未发送，仅准备了检索上下文";
    case "binding_mismatch": return "请求与检索上下文绑定不一致";
    default: return "发送状态未知，尚未确认";
  }
}

export const repairLevelLabels = {
  template_applicable: "修复模板适用",
  delta_compliant: "改动符合约束",
  full_elaboration_succeeded: "完整模型构建通过",
  revalidation_completed: "重新验证完成",
  task_accepted: "该次任务验收通过",
} as const;

/** Validate only the envelope; signatures and exact review binding belong to the backend. */
export function parseFidelityEnvelope(source: string): Record<string, unknown> {
  let value: unknown;
  try { value = JSON.parse(source); }
  catch { throw new Error("审核材料不是有效 JSON，请修正后重新提交；原输入已保留。"); }
  const object = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === "object" && !Array.isArray(v));
  if (!object(value) || !object(value.review) || !object(value.evidence)) {
    throw new Error("审核材料须包含 review 和 evidence 两个对象；请使用独立审核者提供的完整材料。");
  }
  return value;
}
