export type ClarificationQuestion = {
  id: string; question: string; source_spans: Array<{ quote: string }>;
  target?: Record<string, unknown>;
  options: Array<{ id: string; label: string; value: unknown }>;
};
export type ClarificationRecord = {
  schema_version: string; clarification_id: string; draft_sha256: string;
  status: string; ready_to_resolve?: boolean; accepted: false; semantic_fidelity_passed: false;
  review_kind?: string;
  original_source?: string;
  input?: { natural_language: string; protocol_id: string; task_mode: string };
  sections?: Record<string, {text: string; status: string; question: string; source_spans: Array<{quote: string}>}>;
  reviewed_sections?: Record<string, {text: string; retain_unknown: boolean; origin: string}>;
  fixed_requirements?: Array<{ id: string; expected: unknown }>;
  host_determined?: Array<{ id: string; basis: string; value: unknown }>;
  blockers?: Array<{ id: string; reason?: string; description?: string }>;
  questions?: ClarificationQuestion[];
  generation_input?: {
    natural_language: string; protocol_id: string; task_mode: string;
    document_contract: Record<string, unknown> | null;
  };
};

export function clarificationResponse(draft: ClarificationRecord, choices: Record<string, string>, confirmed: boolean) {
  const questions = draft.questions ?? [];
  if (draft.schema_version !== "sylph-tr.requirement-clarification/1.0" || !draft.ready_to_resolve
      || (draft.blockers?.length ?? 0) > 0 || !confirmed
      || questions.length !== Object.keys(choices).length
      || questions.some(q => !q.options.some(o => o.id === choices[q.id]))) {
    throw new Error("请逐项选择并明确确认；未映射的歧义和不支持的要求不能直接放行。");
  }
  return { draft_sha256: draft.draft_sha256, confirmed: true,
    answers: questions.map(q => ({ question_id: q.id, option_id: choices[q.id] })) };
}

/** Browser transport guard only. The backend authenticates the stored receipt. */
export function clarifiedWorkflowInput(record: ClarificationRecord, source: string, hostTaskId: string) {
  const input = record.generation_input;
  if (record.schema_version !== "sylph-tr.requirement-clarification/1.0"
      || record.status !== "resolved_requires_fidelity_review" || !input
      || !/^[0-9a-f]{24}$/.test(record.clarification_id)
      || source !== (record.review_kind === "protocol_requirement_outline" ? record.original_source : input.natural_language) || hostTaskId.trim()) {
    throw new Error("澄清尚未完成、原文已改变或任务已注册；请重新确认，不得修改冻结任务。");
  }
  return { ...structuredClone(input), clarification_id: record.clarification_id };
}

export const outlineLabels: Record<string, string> = {
  participants: "参与方与职责", cryptography: "密码技术与绑定内容", initial_trust: "初始信任与密钥归属",
  interaction: "消息交互与接收条件", state_and_threat: "状态与威胁模型", goals: "功能与安全目标",
};
export type OutlineAnswers = Record<string, {text: string; retain_unknown: boolean}>;

export function outlineResponse(draft: ClarificationRecord, answers: OutlineAnswers, confirmed: boolean, source: string) {
  if (draft.schema_version !== "sylph-tr.requirement-clarification/1.0" || draft.review_kind !== "protocol_requirement_outline"
      || draft.status !== "needs_outline_confirmation" || source !== draft.input?.natural_language || !confirmed
      || Object.keys(answers).length !== 6 || Object.keys(outlineLabels).some(key => {
        const row = answers[key];
        return !row || typeof row.text !== "string" || row.text.length > 3000 || typeof row.retain_unknown !== "boolean"
          || (!row.text.trim() && !row.retain_unknown)
          || (draft.sections?.[key]?.question && row.text === draft.sections[key].text && !row.retain_unknown);
      })) throw new Error("请检查全部六类需求：补充待澄清项或明确保留未知，再确认当前原文。未知不代表设计许可。");
  return {draft_sha256: draft.draft_sha256, confirmed: true, sections: structuredClone(answers)};
}

/** Default NL generation must pass review; registered/imported contracts keep their own admission. */
export function reviewedNaturalLanguageInput(record: ClarificationRecord | null, source: string, hostTaskId: string, mode: string, protocolId: string) {
  if (hostTaskId.trim() || mode === "import" || mode === "frozen") return {};
  if (!record) throw new Error("请先提取六类需求草案，检查并确认，再开始生成。");
  const input = clarifiedWorkflowInput(record, source, hostTaskId);
  if (input.protocol_id !== protocolId) throw new Error("协议 ID 已改变，请重新提取并确认需求。");
  return input;
}
