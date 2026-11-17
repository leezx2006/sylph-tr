export type ClarificationQuestion = {
  id: string; question: string; source_spans: Array<{ quote: string }>;
  target?: Record<string, unknown>;
  options: Array<{ id: string; label: string; value: unknown }>;
};
export type ReviewIssue = {target: string; kind: string; question: string; blocking: boolean;
  authority?: string; reported_kind?: string; issue_id?: string;
  diagnostic_id?: string;
  relation_context?: {binding: {source_sha256: string; semantic_plan_sha256: string};
    focus: string[]; backward_inputs: string[]; forward_impact: string[]; complete: boolean;
    source_spans?: Array<{quote: string}>};
  code?: string; path?: string; recovery?: string; failure_category?: string};
export type RelationContext = {producer_role: string; verifier_role: string; kind: string; message_ref: string; state_id: string};
export type VerificationCandidate = Omit<RelationContext, 'state_id'> & {verified_ref: string; authentication_id: string;
  state_ids: string[]; label: string; status: string; structurally_compatible: boolean; reasons: string[]; binding_fields: string[]};
export type ReviewItem = {item_id: string; target: string; issue_id?: string; question: string; diagnostics: ReviewIssue[];
  control?: string; proposal?: unknown; effective_value?: unknown; options?: string[]; candidates?: VerificationCandidate[]};
export type ReviewRelation = {id: string; value: unknown; origin?: string; review_status?: string; status?: string;
  display_only?: boolean;
  diagnostics?: ReviewIssue[]; source_spans?: Array<{quote: string}>;
  supplement_spans?: Array<{quote: string}>; supplement_sha256?: string};
export type ClarificationRecord = {
  schema_version: string; clarification_id: string; draft_sha256: string;
  status: string; ready_to_resolve?: boolean; accepted: false; semantic_fidelity_passed: false;
  source_sha256?: string;
  import_audit?: {authority: string; wire_sha256?: string};
  review_kind?: string;
  review_version?: string;
  diagnostic_policy_version?: string;
  semantic_plan?: Record<string, unknown>;
  semantic_plan_sha256?: string;
  editable_fields?: ReviewField[];
  correction_fields?: CorrectionField[];
  summary?: {objects: number; direct_errors: number; unknowns: number; model_questions: number};
  host_issue_resolutions?: Array<{issue_id: string; target: string; basis: string; symbol: string}>;
  issues?: ReviewIssue[];
  review_items?: ReviewItem[];
  issue_decisions?: Array<{issue_id: string; decision: string; reason: string}>;
  edits?: Array<{target: string; value: unknown}>;
  resolution_sha256?: string;
  correction_audit?: Array<{target: string; before_value: unknown; value: unknown; origin: string}>;
  parent_clarification_id?: string;
  parent_draft_sha256?: string;
  recovery?: {can_retry_parent?: boolean; action?: string};
  failed_patch?: unknown;
  untrusted_raw_output?: {text: string; sha256: string; truncated: boolean};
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
    operator_cegis_enabled?: boolean;
    synthesis_constraints?: Record<string, unknown>;
    fixed_semantic_action_plan?: null;
  } | null;
};

export const structuredReviewVersion = 'sylph-tr.structured-requirement-review/1.0';
export type ReviewTaskMode = 'model_existing' | 'synthesize_new';
export function requireReviewTaskMode(value: unknown): ReviewTaskMode {
  if (value !== 'model_existing' && value !== 'synthesize_new') throw new Error('请明确选择建模既有协议或设计新协议。');
  return value;
}
export function requirementExtractionRequest(options: {
  source: string; protocolId: string; taskMode: string; provider: string; model: string; reasoning: string; authorize: boolean;
}) {
  const mode = requireReviewTaskMode(options.taskMode);
  if (!options.authorize) throw new Error('提取草案需要单独授权模型调用。');
  return {intent:'extract_protocol_requirements',outline_format:'semantic_plan_review',natural_language:options.source,protocol_id:options.protocolId,
    task_mode:mode,provider:options.provider,model:options.model,reasoning_effort:options.reasoning,confirm_model_calls:true};
}

/** Import only source-quoted wire data; host resolves identity and all authority. */
export function reviewImportRequest(parent: ClarificationRecord, text: string, source: string, protocolId: string, taskMode?: string) {
  if (taskMode !== undefined && parent.input?.task_mode !== requireReviewTaskMode(taskMode))
    throw new Error('导入父草案与当前选择的任务模式不一致。');
  if (parent.review_version !== structuredReviewVersion || parent.resolution_sha256
      || !['extraction_invalid', 'provider_error', 'needs_outline_confirmation'].includes(parent.status)
      || parent.input?.natural_language !== source || parent.input?.protocol_id !== protocolId
      || !['model_existing', 'synthesize_new'].includes(parent.input?.task_mode ?? '')
      || !/^[0-9a-f]{24}$/.test(parent.clarification_id)
      || !/^[0-9a-f]{64}$/.test(parent.draft_sha256) || !/^[0-9a-f]{64}$/.test(parent.source_sha256 ?? ''))
    throw new Error('父草案不匹配当前原文，或已经确认；请先读取正确的未确认记录。');
  if (new TextEncoder().encode(text).length > 256000) throw new Error('导入文件不能超过 256000 字节。');
  const wire = JSON.parse(text);
  const keys = ['review_version', 'semantic_plan', 'issues', 'assumption_quotes'];
  if (!wire || Array.isArray(wire) || Object.keys(wire).length !== keys.length
      || keys.some(key => !(key in wire)) || wire.review_version !== structuredReviewVersion
      || wire.semantic_plan?.protocol_id !== protocolId)
    throw new Error('请选择带 source_quotes 的 wire-proposal JSON，不接受审核结果、确认凭证或完整报告。');
  return {intent: 'import_structured_review', clarification_id: parent.clarification_id,
    draft_sha256: parent.draft_sha256, source_sha256: parent.source_sha256, wire_proposal: wire};
}

export function assertImportedReview(child: ClarificationRecord, parent: ClarificationRecord) {
  if (child.parent_clarification_id !== parent.clarification_id || child.parent_draft_sha256 !== parent.draft_sha256
      || child.input?.natural_language !== parent.input?.natural_language
      || child.input?.protocol_id !== parent.input?.protocol_id || child.input?.task_mode !== parent.input?.task_mode
      || child.accepted !== false || child.semantic_fidelity_passed !== false || child.resolution_sha256
      || child.generation_input || child.import_audit?.authority !== 'untrusted_import_not_confirmation')
    throw new Error('导入返回的父版本或权限状态不一致，不能应用；请保留记录并检查后端。');
}

/** Local request ownership; old responses cannot publish over a newer source. */
export class ReviewRequestGate {
  private serial = 0;
  private active = false;
  begin(): number | null {
    if (this.active) return null;
    this.active = true;
    return ++this.serial;
  }
  invalidate() { this.serial++; this.active = false; }
  isCurrent(token: number) { return this.active && token === this.serial; }
  finish(token: number) { if (this.isCurrent(token)) this.active = false; }
}

type ReviewStorage = {getItem(key: string): string | null; setItem(key: string, value: string): void};
type ReviewReader = {baseUrl: string; getRequirementClarification(id: string): Promise<ClarificationRecord>};

async function reviewPointerKey(api: string, source: string, protocolId: string, taskMode: string) {
  const bytes = new TextEncoder().encode(JSON.stringify([api, source, protocolId, requireReviewTaskMode(taskMode)]));
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return 'sylphtr.review-pointer.v1.' + Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('');
}

export function assertRequirementReviewBinding(record: ClarificationRecord, source: string, protocolId: string,
  taskMode: string = 'synthesize_new') {
  const mode = requireReviewTaskMode(taskMode);
  const boundSource = record.original_source ?? record.input?.natural_language;
  const boundProtocol = record.generation_input?.protocol_id ?? record.input?.protocol_id;
  if (record.schema_version !== 'sylph-tr.requirement-clarification/1.0'
      || record.review_kind !== 'protocol_requirement_outline' || !/^[0-9a-f]{24}$/.test(record.clarification_id)
      || source !== boundSource || protocolId !== boundProtocol || record.input?.task_mode !== mode)
    throw new Error('记录不属于当前原文和协议 ID，不能应用。');
}

/** Only a locator is persisted. Neither browser content nor a pointer grants acceptance. */
export async function rememberRequirementReview(storage: Pick<ReviewStorage, 'setItem'>, api: string, record: ClarificationRecord) {
  try {
    const source = record.original_source ?? record.input?.natural_language;
    const protocol = record.generation_input?.protocol_id ?? record.input?.protocol_id;
    if (!source || !protocol) return false;
    const mode = requireReviewTaskMode(record.input?.task_mode);
    assertRequirementReviewBinding(record, source, protocol, mode);
    storage.setItem(await reviewPointerKey(api, source, protocol, mode), record.clarification_id);
    return true;
  } catch { return false; } // Storage restrictions must not discard the live result.
}

export async function restoreRequirementReview(storage: Pick<ReviewStorage, 'getItem'>, api: ReviewReader, source: string, protocolId: string,
  taskMode: string = 'synthesize_new') {
  let id: string | null;
  try { id = storage.getItem(await reviewPointerKey(api.baseUrl, source, protocolId, taskMode)); }
  catch { return null; }
  if (!id || !/^[0-9a-f]{24}$/.test(id)) return null;
  const record = await api.getRequirementClarification(id);
  if (record.clarification_id !== id) throw new Error('恢复记录编号不一致，不能应用。');
  assertRequirementReviewBinding(record, source, protocolId, taskMode);
  return record;
}

export type ReviewField = {target: string; value: unknown; proposed_value?: unknown; effective_value?: unknown; before_sha256: string; section: string;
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
  source: string; protocolId: string; provider: string; model: string; reasoning: string; authorize: boolean; supplement?: string; taskMode?: string;
}) {
  const mode = requireReviewTaskMode(options.taskMode ?? draft.input?.task_mode);
  assertRequirementReviewBinding(draft, options.source, options.protocolId, mode);
  if (!options.authorize) throw new Error('模型辅助修改需要单独授权。');
  if (!/^[0-9a-f]{64}$/.test(draft.draft_sha256)) throw new Error('父草案摘要缺失，无法绑定修改。');
  const fields = availableRequirementCorrections(draft);
  if (!fields.length) throw new Error('此记录不可直接修改；失败记录请回到父草案，已固定或历史记录请创建可审核的新版本。');
  const allowed = new Set(fields.map(field => field.target));
  if (!targets.length || new Set(targets).size !== targets.length || targets.some(target => !allowed.has(target)))
    throw new Error('修改目标为空、重复或超出主机允许范围。');
  const supplement = options.supplement?.trim() ?? '';
  if (supplement.length > 4000) throw new Error('补充说明不能超过 4000 个字符。');
  return {intent: 'extract_protocol_requirements', outline_format: 'semantic_plan_review', natural_language: options.source, protocol_id: options.protocolId,
    task_mode: mode, provider: options.provider, model: options.model, reasoning_effort: options.reasoning,
    confirm_model_calls: true, correction_of: draft.clarification_id, correction_draft_sha256: draft.draft_sha256,
    correction_targets: [...targets], ...(supplement ? {supplement} : {})};
}

/** Save a proposed edit, without confirming it or calling a model. */
export function requirementLocalPatchRequest(draft: ClarificationRecord, edits: Record<string, unknown>,
  source: string, protocolId: string, sourceQuote: string, supplement: string, taskMode?: string) {
  assertRequirementReviewBinding(draft, source, protocolId, taskMode ?? requireReviewTaskMode(draft.input?.task_mode));
  const allowed = new Set(availableRequirementCorrections(draft).filter(f => f.operation === 'replace').map(f => f.target));
  const entries = Object.entries(edits);
  if (!entries.length || entries.length > 16 || entries.some(([target]) => !allowed.has(target)))
    throw new Error('仅可保存主机允许的局部字段；已确认条目需显式修订。');
  const quote = sourceQuote.trim(), extra = supplement.trim();
  if ((!quote && !extra) || (quote && !source.includes(quote)) || extra.length > 4000)
    throw new Error('请提供原文中的精确依据或待确认的补充说明，不能编造引用。');
  return {intent: 'patch_structured_review', clarification_id: draft.clarification_id, draft_sha256: draft.draft_sha256,
    patches: entries.map(([target, value]) => ({target, value, source_quotes: quote ? [quote] : [], supplement_quotes: extra ? [extra] : []})),
    ...(extra ? {supplement: extra} : {})};
}

export function requirementChoiceRequest(draft: ClarificationRecord, item: ReviewItem, value: string, reason: string,
  relationContext?: RelationContext) {
  const current = draft.review_items?.find(row => row.item_id === item.item_id && row.target === item.target);
  if (!current || !draft.input || !reason.trim() || reason.length > 2000) throw new Error('请选择当前事项并提供明确的用户答复。');
  if (current.control === 'authentication_strength') {
    if (!current.options?.includes(value) || !current.issue_id) throw new Error('认证强度尚未明确选择。');
  } else if (current.control === 'verification_relation') {
    if (!relationContext || !current.candidates?.some(c => c.verified_ref === value && c.structurally_compatible
      && c.state_ids.includes(relationContext.state_id)
      && ['producer_role','verifier_role','kind','message_ref'].every(k => c[k as keyof VerificationCandidate] === relationContext[k as keyof RelationContext])))
      throw new Error('请先明确目标参与者、验证内容和会话，再选择相容关系；主机仍会重新检查。');
  } else throw new Error('此事项请使用补充说明或修正流程。');
  const request = requirementLocalPatchRequest(draft, {[item.target]:value},draft.input.natural_language,
    draft.input.protocol_id,'',reason,draft.input.task_mode);
  return {...request, issue_decisions:[{issue_id:current.issue_id ?? `relation:${current.target}`,
    decision:'confirm_choice',target:current.target,value,reason:reason.trim(),
    ...(current.control === 'verification_relation' ? {relation_context:relationContext} : {})}]};
}

export async function restoreRequirementReviewParent(api: Pick<ReviewReader, 'getRequirementClarification'>,
  child: ClarificationRecord, source: string, protocolId: string, taskMode?: string) {
  const mode = requireReviewTaskMode(taskMode ?? child.input?.task_mode);
  assertRequirementReviewBinding(child, source, protocolId, mode);
  if (!child.recovery?.can_retry_parent || !/^[0-9a-f]{24}$/.test(child.parent_clarification_id ?? '')
      || !/^[0-9a-f]{64}$/.test(child.parent_draft_sha256 ?? ''))
    throw new Error('记录缺少可恢复的父草案绑定，不能使用本地内容替代。');
  const parent = await api.getRequirementClarification(child.parent_clarification_id!);
  if (parent.clarification_id !== child.parent_clarification_id || parent.draft_sha256 !== child.parent_draft_sha256)
    throw new Error('父草案编号或摘要不匹配，不能恢复。');
  assertRequirementReviewBinding(parent, source, protocolId, mode);
  return parent;
}

export function structuredReviewResponse(draft: ClarificationRecord, edits: Record<string, unknown>, confirmed: boolean, source: string,
  issueReasons: Record<string, string> = {}) {
  if (draft.review_version !== structuredReviewVersion || draft.status !== 'needs_outline_confirmation'
      || !draft.ready_to_resolve || draft.recovery?.can_retry_parent || draft.failed_patch !== undefined
      || !confirmed || draft.input?.natural_language !== source)
    throw new Error('请先检查并确认结构化需求；原文变化或提取错误需要重新审核。');
  if (draft.review_items?.some(item => item.control)) throw new Error('请先明确处理认证强度与验证依据事项，并等待主机重新检查。');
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
