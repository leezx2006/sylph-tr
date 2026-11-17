export type ClarificationQuestion = {
  id: string; question: string; source_spans: Array<{ quote: string }>;
  target?: Record<string, unknown>;
  options: Array<{ id: string; label: string; value: unknown }>;
};
export type SourceReview = {
  review_sha256: string; revision: number; handoff_ready: boolean; source_assessment: string;
  source_segments?: Record<string,string | {text: string; document_id: string; source_kind: string}>;
  findings: Array<{id: string; state: 'pending_review' | 'confirmed_error' | 'dismissed' | 'inconclusive';
    finding: {fact_id?: string; path?: string; source_segment_id?: string; candidate_gap?: string;
      reason: string; candidate_interpretation?: string;
      source_interpretation: string; source_segment_ids?: string[]}}>;
};
export type ClarificationRecord = {
  schema_version: string; clarification_id: string; draft_sha256: string | null;
  status: string; ready_to_resolve?: boolean; accepted: false; semantic_fidelity_passed: false;
  review_kind?: string;
  source_review?: SourceReview;
  source_review_current?: SourceReview;
  revision_editor?: {candidate: Record<string, unknown>; candidate_sha256: string;
    source_segments: Array<{id: string; text: string}>};
  manual_revision_child_id?: string;
  inspection?: {diagnostics: Array<{code: string; path?: string; reason?: string}>};
  execution?: {status: string; error?: string | null};
  original_source?: string;
  input?: { natural_language: string; protocol_id: string; task_mode: string; outline_format?: string };
  sections?: Record<string, {text: string; status: string; question: string; source_spans: Array<{quote: string}>}>;
  reviewed_sections?: Record<string, {text: string; retain_unknown: boolean; origin: string}>;
  structure?: Layer1Structure;
  structure_fields?: Record<string, Record<string, string>>;
  consistency?: {diagnostics: Array<{code: string; fact_ids: string[]; path: string; status: string}>};
  fixed_requirements?: Array<{ id: string; expected: unknown }>;
  host_determined?: Array<{ id: string; basis: string; value: unknown }>;
  blockers?: Array<{ id: string; reason?: string; description?: string }>;
  questions?: ClarificationQuestion[];
  generation_input?: {
    natural_language: string; protocol_id: string; task_mode: string;
    document_contract: Record<string, unknown> | null;
    layer1_output?: Record<string, unknown>;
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

export type RequirementCell = {status: string; value: string | string[] | boolean | null; question: string; cause?: string};
export type RequirementFact = {id: string; kind: string; fields: Record<string, RequirementCell>;
  source: {kind: string; document_id: string; spans: Array<{start: number; end: number; quote: string}>}};
export type Layer1Structure = {schema_version: string;
  objects: Array<{id: string; kind: string; name: string; aliases: string[]; scope: RequirementCell;
    source?: {kind: string; document_id: string; spans: Array<{start: number; end: number; quote: string}>}}>;
  modules: Record<string, Record<string, RequirementFact[]>>;
  relations: Array<{id: string; kind: string; from_id: string; to_id: string}>;
  logic_groups?: Array<{id: string; operator: "at_least_one" | "exactly_one"; statement_ids: string[];
    alternatives: Array<{id: string; text: string; object_ids: string[]}>;
    source: {kind: string; document_id: string; spans: Array<{start: number; end: number; quote: string}>}}>};
export type StructureAnswers = Record<string, {decision: "confirm" | "retain" | "answer"; value?: string | string[] | boolean | null}>;

/** Field answers are separate user-authored source documents, never original quotes. */
export function structureReviewResponse(draft: ClarificationRecord, answers: StructureAnswers) {
  const decisions: Array<Record<string, unknown>> = [];
  const supplements: Array<{id: string; kind: string; text: string}> = [];
  const decisionFor = (id: string, field: string, cell: RequirementCell) => {
    const answer = answers[`${id}/${field}`] ?? {decision: ["specified", "not_applicable"].includes(cell.status) ? "confirm" : "retain"};
    const row: Record<string, unknown> = {fact_id: id, field, decision: answer.decision};
    if (answer.decision === "answer") {
      const value = answer.value;
      if (value == null || (typeof value === "string" && !value.trim())) throw new Error("请明确填写字段回答，或选择保留未知。");
      const text = `${id} / ${field}: ${JSON.stringify(value)}`;
      const supplementId = `answer_${supplements.length + 1}`;
      supplements.push({id: supplementId, kind: "user_supplement", text});
      row.value = value;
      row.source = {document_id: supplementId, kind: "user_supplement", spans: [{start: 0, end: Array.from(text).length, quote: text}]};
    }
    decisions.push(row);
  };
  for (const buckets of Object.values(draft.structure?.modules ?? {})) {
    for (const facts of Object.values(buckets)) for (const fact of facts) {
      for (const [field, cell] of Object.entries(fact.fields)) decisionFor(fact.id, field, cell);
    }
  }
  for (const object of draft.structure?.objects ?? []) decisionFor(object.id, "scope", object.scope);
  return {decisions, supplements};
}

export function outlineResponse(draft: ClarificationRecord, answers: OutlineAnswers, confirmed: boolean, source: string, structureAnswers: StructureAnswers = {}) {
  const sourceReview = draft.source_review_current ?? draft.source_review;
  if (sourceReview && !sourceReview.handoff_ready) throw new Error('来源疑点尚未复核完毕；可以保存草稿，暂不能交接。');
  if (draft.schema_version !== "sylph-tr.requirement-clarification/1.0" || draft.review_kind !== "protocol_requirement_outline"
      || draft.status !== "needs_outline_confirmation" || source !== draft.input?.natural_language || !confirmed
      || Object.keys(answers).length !== 6 || Object.keys(outlineLabels).some(key => {
        const row = answers[key];
        return !row || typeof row.text !== "string" || row.text.length > 3000 || typeof row.retain_unknown !== "boolean"
          || (!row.text.trim() && !row.retain_unknown)
          || (draft.sections?.[key]?.question && row.text === draft.sections[key].text && !row.retain_unknown);
      })) throw new Error("请检查全部六类需求：补充待澄清项或明确保留未知，再确认当前原文。未知不代表设计许可。");
  return {draft_sha256: draft.draft_sha256, confirmed: true, sections: structuredClone(answers),
    ...(draft.structure ? {structure_review: structureReviewResponse(draft, structureAnswers)} : {})};
}

/** Default NL generation must pass review; registered/imported contracts keep their own admission. */
export function unselectedSourceAlternatives(record: ClarificationRecord | null, mode: string) {
  return mode !== "import" && mode !== "frozen" && Boolean(record?.structure?.logic_groups?.length);
}

export function reviewedNaturalLanguageInput(record: ClarificationRecord | null, source: string, hostTaskId: string, mode: string, protocolId: string) {
  if (hostTaskId.trim() || mode === "import" || mode === "frozen") return {};
  if (!record) throw new Error("请先提取六类需求草案，检查并确认，再开始生成。");
  const input = clarifiedWorkflowInput(record, source, hostTaskId);
  if (input.protocol_id !== protocolId) throw new Error("协议 ID 已改变，请重新提取并确认需求。");
  if (unselectedSourceAlternatives(record, mode))
    throw new Error("原文备选条件尚未选择，当前不能直接生成；请先完成来源审核和建模处理。");
  return input;
}
