export type ClarificationQuestion = {
  id: string; question: string; source_spans: Array<{ quote: string }>;
  target?: Record<string, unknown>;
  options: Array<{ id: string; label: string; value: unknown }>;
};
export type ReviewIssue = {target: string; kind: string; question: string; blocking: boolean;
  authority?: string; reported_kind?: string; issue_id?: string;
  code?: string; path?: string; recovery?: string; failure_category?: string};
export type ReviewRelation = {id: string; value: unknown; origin?: string; review_status?: string; status?: string;
  diagnostics?: ReviewIssue[]; source_spans?: Array<{quote: string}>;
  supplement_spans?: Array<{quote: string}>; supplement_sha256?: string};
export type ClarificationRecord = {
  schema_version: string; clarification_id: string; draft_sha256: string;
  status: string; ready_to_resolve?: boolean; accepted: false; semantic_fidelity_passed: false;
  review_kind?: string;
  review_version?: string;
  diagnostic_policy_version?: string;
  semantic_plan?: Record<string, unknown>;
  semantic_plan_sha256?: string;
  editable_fields?: ReviewField[];
  correction_fields?: CorrectionField[];
  issues?: ReviewIssue[];
  issue_decisions?: Array<{issue_id: string; decision: string; reason: string}>;
  edits?: Array<{target: string; value: unknown}>;
  resolution_sha256?: string;
  correction_audit?: Array<{target: string; before_value: unknown; value: unknown; origin: string}>;
  parent_clarification_id?: string;
  parent_draft_sha256?: string;
  recovery?: {can_retry_parent?: boolean; action?: string};
  failed_patch?: unknown;
  original_source?: string;
  input?: { natural_language: string; protocol_id: string; task_mode: string };
  sections?: Record<string, {text: string; status: string; question: string; source_spans: Array<{quote: string}>;
    rows?: ReviewRelation[]}>;
  reviewed_sections?: Record<string, {text: string; retain_unknown: boolean; origin: string;
    question?: string; clarification_answer?: string; question_status?: string}>;
  open_questions?: Array<{section: string; question: string; status: "pending"}>;
  fixed_requirements?: Array<{ id: string; expected: unknown }>;
  host_determined?: Array<{ id: string; basis: string; value: unknown }>;
  blockers?: Array<{ id: string; reason?: string; description?: string }>;
  questions?: ClarificationQuestion[];
  generation_input?: {
    natural_language: string; protocol_id: string; task_mode: string;
    document_contract: Record<string, unknown> | null;
    requirement_environment?: Record<string, unknown>;
    signature_goal_mode?: boolean;
    signature_goal?: null;
    executable_operator_mode?: boolean;
  } | null;
};

export const structuredReviewVersion = 'sylph-tr.structured-requirement-review/1.0';

type ReviewStorage = {getItem(key: string): string | null; setItem(key: string, value: string): void};
type ReviewReader = {baseUrl: string; getRequirementClarification(id: string): Promise<ClarificationRecord>};

async function reviewPointerKey(api: string, source: string, protocolId: string) {
  const bytes = new TextEncoder().encode(JSON.stringify([api, source, protocolId, 'synthesize_new']));
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return 'sylphtr.review-pointer.v1.' + Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('');
}

export function assertRequirementReviewBinding(record: ClarificationRecord, source: string, protocolId: string) {
  const boundSource = record.original_source ?? record.input?.natural_language;
  const boundProtocol = record.generation_input?.protocol_id ?? record.input?.protocol_id;
  if (record.schema_version !== 'sylph-tr.requirement-clarification/1.0'
      || record.review_kind !== 'protocol_requirement_outline' || !/^[0-9a-f]{24}$/.test(record.clarification_id)
      || source !== boundSource || protocolId !== boundProtocol || record.input?.task_mode !== 'synthesize_new')
    throw new Error('记录不属于当前原文和协议 ID，不能应用。');
}

/** Only a locator is persisted. Neither browser content nor a pointer grants acceptance. */
export async function rememberRequirementReview(storage: Pick<ReviewStorage, 'setItem'>, api: string, record: ClarificationRecord) {
  try {
    const source = record.original_source ?? record.input?.natural_language;
    const protocol = record.generation_input?.protocol_id ?? record.input?.protocol_id;
    if (!source || !protocol) return false;
    assertRequirementReviewBinding(record, source, protocol);
    storage.setItem(await reviewPointerKey(api, source, protocol), record.clarification_id);
    return true;
  } catch { return false; } // Storage restrictions must not discard the live result.
}

export async function restoreRequirementReview(storage: Pick<ReviewStorage, 'getItem'>, api: ReviewReader, source: string, protocolId: string) {
  let id: string | null;
  try { id = storage.getItem(await reviewPointerKey(api.baseUrl, source, protocolId)); }
  catch { return null; }
  if (!id || !/^[0-9a-f]{24}$/.test(id)) return null;
  const record = await api.getRequirementClarification(id);
  if (record.clarification_id !== id) throw new Error('恢复记录编号不一致，不能应用。');
  assertRequirementReviewBinding(record, source, protocolId);
  return record;
}

export type ReviewField = {target: string; value: unknown; before_sha256: string; section: string;
  allowed_values: unknown[] | null; format: 'json' | 'scalar'};

export type CorrectionField = {target: string; value: unknown; before_sha256: string; section: string;
  format: string; operation: string; description: string};

/** UI capability only: the host still validates scope, provenance and the stored parent. */
export function availableRequirementCorrections(draft: ClarificationRecord): CorrectionField[] {
  if (draft.review_version !== structuredReviewVersion || draft.resolution_sha256 || draft.recovery?.can_retry_parent
      || draft.failed_patch !== undefined || !['needs_outline_confirmation', 'extraction_invalid'].includes(draft.status)
      || !/^[0-9a-f]{64}$/.test(draft.draft_sha256)) return [];
  return draft.correction_fields ?? [];
}

export function requirementCorrectionRequest(draft: ClarificationRecord, targets: string[], options: {
  source: string; protocolId: string; provider: string; model: string; reasoning: string; authorize: boolean; supplement?: string;
}) {
  assertRequirementReviewBinding(draft, options.source, options.protocolId);
  if (!options.authorize) throw new Error('模型辅助修改需要单独授权。');
  if (!/^[0-9a-f]{64}$/.test(draft.draft_sha256)) throw new Error('父草案摘要缺失，无法绑定修改。');
  const fields = availableRequirementCorrections(draft);
  if (!fields.length) throw new Error('此记录不可直接修改；失败记录请回到父草案，已固定或历史记录请创建可审核的新版本。');
  const allowed = new Set(fields.map(field => field.target));
  if (!targets.length || new Set(targets).size !== targets.length || targets.some(target => !allowed.has(target)))
    throw new Error('修改目标为空、重复或超出主机允许范围。');
  const supplement = options.supplement?.trim() ?? '';
  if (supplement.length > 4000) throw new Error('补充说明不能超过 4000 个字符。');
  return {intent: 'extract_protocol_requirements', natural_language: options.source, protocol_id: options.protocolId,
    task_mode: 'synthesize_new', provider: options.provider, model: options.model, reasoning_effort: options.reasoning,
    confirm_model_calls: true, correction_of: draft.clarification_id, correction_draft_sha256: draft.draft_sha256,
    correction_targets: [...targets], ...(supplement ? {supplement} : {})};
}

export async function restoreRequirementReviewParent(api: Pick<ReviewReader, 'getRequirementClarification'>,
  child: ClarificationRecord, source: string, protocolId: string) {
  assertRequirementReviewBinding(child, source, protocolId);
  if (!child.recovery?.can_retry_parent || !/^[0-9a-f]{24}$/.test(child.parent_clarification_id ?? '')
      || !/^[0-9a-f]{64}$/.test(child.parent_draft_sha256 ?? ''))
    throw new Error('记录缺少可恢复的父草案绑定，不能使用本地内容替代。');
  const parent = await api.getRequirementClarification(child.parent_clarification_id!);
  if (parent.clarification_id !== child.parent_clarification_id || parent.draft_sha256 !== child.parent_draft_sha256)
    throw new Error('父草案编号或摘要不匹配，不能恢复。');
  assertRequirementReviewBinding(parent, source, protocolId);
  return parent;
}

export function structuredReviewResponse(draft: ClarificationRecord, edits: Record<string, unknown>, confirmed: boolean, source: string,
  issueReasons: Record<string, string> = {}) {
  if (draft.review_version !== structuredReviewVersion || draft.status !== 'needs_outline_confirmation'
      || !draft.ready_to_resolve || draft.recovery?.can_retry_parent || draft.failed_patch !== undefined
      || !confirmed || draft.input?.natural_language !== source)
    throw new Error('请先检查并确认结构化需求；原文变化或提取错误需要重新审核。');
  const fields = new Map((draft.editable_fields ?? []).map(row => [row.target, row]));
  const patches = Object.entries(edits).map(([target, value]) => {
    const field = fields.get(target);
    if (!field) throw new Error('修改超出允许的字段范围。');
    return {target, before_sha256: field.before_sha256, value};
  });
  const issue_decisions = Object.entries(issueReasons).filter(([, reason]) => reason.trim()).map(([issue_id, reason]) => {
    if (!draft.issues?.some(issue => issue.issue_id === issue_id && issue.authority === 'model_proposal') || reason.length > 2000)
      throw new Error('只能对模型提出的具体问题记录误报理由，不能覆盖主机检查。');
    return {issue_id, decision: 'dismiss_as_model_error', reason};
  });
  return {draft_sha256: draft.draft_sha256, confirmed: true, patches,
    ...(issue_decisions.length ? {issue_decisions} : {})};
}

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
  if (record.review_kind === 'protocol_requirement_outline' && record.review_version !== structuredReviewVersion)
    throw new Error('历史文本审核仅供查看；请重新提取并确认结构化需求。');
  const input = record.generation_input;
  if (record.schema_version !== "sylph-tr.requirement-clarification/1.0"
      || record.status !== "resolved_requires_fidelity_review" || !input
      || record.recovery?.can_retry_parent || record.failed_patch !== undefined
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
export type OutlineAnswer = {text: string; clarification_answer: string};
export type OutlineAnswers = Record<string, OutlineAnswer>;
type LegacyOutlineAnswers = Record<string, {text: string; retain_unknown: boolean}>;

export function outlineResponse(draft: ClarificationRecord, answers: OutlineAnswers | LegacyOutlineAnswers, confirmed: boolean, source: string) {
  const separateAnswers = Object.values(answers).every(row => row && "clarification_answer" in row);
  if (draft.schema_version !== "sylph-tr.requirement-clarification/1.0" || draft.review_kind !== "protocol_requirement_outline"
      || draft.status !== "needs_outline_confirmation" || source !== draft.input?.natural_language || !confirmed
      || Object.keys(answers).length !== 6 || Object.keys(outlineLabels).some(key => {
        const row = answers[key];
        if (!row || typeof row.text !== "string" || row.text.length > 3000 || Object.keys(row).length !== 2) return true;
        if (separateAnswers) return !("clarification_answer" in row)
          || typeof row.clarification_answer !== "string" || row.clarification_answer.length > 3000;
        return !("retain_unknown" in row) || typeof row.retain_unknown !== "boolean"
          || (!row.text.trim() && !row.retain_unknown)
          || (Boolean(draft.sections?.[key]?.question.trim()) && row.text === draft.sections?.[key]?.text && !row.retain_unknown);
      })) throw new Error("请确认当前原文及六类已知内容；未回答的问题会继续保留，不必逐类勾选。");
  if (separateAnswers) {
    const rows = answers as OutlineAnswers;
    return {draft_sha256: draft.draft_sha256, confirmed: true,
      sections: Object.fromEntries(Object.entries(rows).map(([key, row]) => [key, {
        text: row.text,
        retain_unknown: !row.clarification_answer.trim() && (Boolean(draft.sections?.[key]?.question.trim()) || !row.text.trim()),
      }])),
      question_answers: Object.fromEntries(Object.entries(rows).map(([key, row]) => [key, row.clarification_answer])),
    };
  }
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
