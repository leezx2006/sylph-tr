import type { ClarificationRecord } from "./requirementClarification";

export type FrozenDocumentModel = {
  task_mode: "model_existing";
  natural_language: string;
  requirement_environment: Record<string, unknown>;
  fixed_semantic_action_plan: Record<string, unknown>;
  document_contract: Record<string, unknown>;
};

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Transport validation only. The backend rechecks hashes, source spans,
 * frozen roots, supported semantics and every proof obligation. */
export function parseFrozenDocumentModel(value: unknown): FrozenDocumentModel {
  const fields = ["task_mode", "natural_language", "requirement_environment", "fixed_semantic_action_plan", "document_contract"];
  if (!object(value) || Object.keys(value).length !== fields.length || fields.some((field) => !(field in value))
      || value.task_mode !== "model_existing" || typeof value.natural_language !== "string" || !value.natural_language.trim()
      || !object(value.requirement_environment) || !object(value.fixed_semantic_action_plan) || !object(value.document_contract)) {
    throw new Error("固定模型文件必须只包含 task_mode=model_existing、natural_language、requirement_environment、fixed_semantic_action_plan 和 document_contract。");
  }
  const protocol = value.requirement_environment.protocol_id;
  if (typeof protocol !== "string" || value.fixed_semantic_action_plan.protocol_id !== protocol
      || value.document_contract.protocol_id !== protocol || value.document_contract.task_mode !== "model_existing") {
    throw new Error("固定模型、动作计划与来源合同的协议 ID 和模式必须一致。");
  }
  return structuredClone(value) as FrozenDocumentModel;
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

export function frozenDocumentModelRequest(value: FrozenDocumentModel, proofTimeout: number, review?: ClarificationRecord | null): Record<string, unknown> {
  if (!Number.isInteger(proofTimeout) || proofTimeout < 10 || proofTimeout > 86400) {
    throw new Error("单引理时限必须是 10–86400 秒的整数。");
  }
  const frozen = parseFrozenDocumentModel(value);
  if (review && (review.schema_version !== "sylph-tr.requirement-clarification/1.0" || review.review_kind !== "protocol_requirement_outline"
      || review.status !== "resolved_requires_fidelity_review" || !/^[0-9a-f]{24}$/.test(review.clarification_id)
      || review.original_source !== frozen.natural_language || review.generation_input?.protocol_id !== frozen.requirement_environment.protocol_id
      || Object.entries(frozen).some(([key, expected]) => canonical((review.generation_input as unknown as Record<string, unknown>)?.[key]) !== canonical(expected)))) {
    throw new Error("需求审核尚未完成或属于另一份原文、固定模型或来源合同，请重新核对。");
  }
  return {
    ...frozen,
    ...(review ? {clarification_id: review.clarification_id} : {}),
    executable_operator_mode: false,
    operator_cegis_enabled: false,
    text_rag_enabled: false,
    proof_timeout_seconds: proofTimeout,
    rule_seal_timeout_seconds: Math.min(proofTimeout, 600),
    static_timeout_seconds: Math.min(proofTimeout, 600),
  };
}
