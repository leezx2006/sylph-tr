"use client";

import { useEffect, useReducer, useRef, useState } from "react";
import {RequirementDraftImport} from './RequirementDraftImport';
import {useProtocolWorkbench, WorkbenchPane, WorkbenchGo} from './ProtocolWorkbench';
import {emptyReviewEdits, reduceReviewEdits, reviewEditingStatus, requireSavedReviewEdits,
  storeReviewInput, restoreReviewInput, clearReviewInput, type ReviewInput} from '../lib/reviewEditState';
import {JsonViewer} from './Primitives';
import type { SylphApi } from "../lib/api";
import { outlineLabels, outlineResponse, structuredReviewVersion, structuredReviewResponse, rememberRequirementReview,
  restoreRequirementReview, assertRequirementReviewBinding, availableRequirementCorrections, requirementCorrectionRequest,
  restoreRequirementReviewParent, requirementLocalPatchRequest, requirementExtractionRequest, requirementChoiceRequest,
  ReviewRequestGate, type ReviewItem, type RelationContext, type ClarificationRecord, type OutlineAnswer, type OutlineAnswers } from "../lib/requirementClarification";
import {StructuredRequirementFields, RequirementRelationEvidence, RequirementNotationReview} from './StructuredRequirementFields';
import {RequirementSourceGaps} from './RequirementSourceGaps';
import {SourceInterpretation} from './SourceInterpretation';
import {RequirementAutoRepair} from './RequirementAutoRepair';
import {requirementAutoRepairRequest, requirementRepairResumeRequest, assertRepairJobBinding, repairRecoveryKey, bindRepairContinuation,
  type AutoRepairRecord, type RepairLimits} from '../lib/requirementAutoRepair';
import {requirementGapReviewRequest, requirementGapAnswerRequest, currentSourceGaps, currentRecoveryProjection,
  reviewRecoveryVersion, type SourceGapItem} from '../lib/requirementClarification';

export function RequirementRecoveryStatus({draft}: {draft: ClarificationRecord}) {
  const projection = currentRecoveryProjection(draft);
  const response = draft.response_recovery;
  const currentResponse = response?.policy_version === reviewRecoveryVersion
    && response.raw_sha256 === draft.untrusted_raw_output?.sha256 && response.grants_confirmation === false;
  if (!projection && !response && !draft.recovery_projection) return null;
  return <section aria-label="初稿恢复状态">
    <h4>初稿恢复与保留片段</h4>
    {projection ? <>
      <p>可唯一定位 {Object.keys(projection.locations).length} 个对象。可在原有编辑区修正已开放字段；
        {projection.blocked_fragments.length} 个问题片段保持原样，仍阻断确认和生成。</p>
      <ul>{projection.blocked_fragments.map(fragment => <li key={fragment.path}>
        {fragment.path}：{({ambiguous_identity:'身份重复，不能自动选择或合并',
          invalid_identity:'缺少可用身份，不能猜测引用',collection_type:'集合结构错误，保留原始内容'} as Record<string,string>)[fragment.reason] ?? fragment.reason}
      </li>)}</ul>
    </> : draft.recovery_projection && <p>历史恢复投影仅供查看，请先重新检查当前草案。</p>}
    {response && <details><summary>失败响应中保留的完整片段（{response.fragments.length}）</summary>
      <p>{currentResponse ? '以下是原始响应的物理位置，不代表协议身份或已验证需求。' : '此恢复记录与当前策略或响应不匹配，仅供历史查看。'}
        截断部分不会自动补齐；完整封装恢复后仍须经过现有完整审核。</p>
      {response.parse_error && <p>解析位置：第 {response.parse_error.line} 行，第 {response.parse_error.column} 列。</p>}
      <ul>{response.fragments.map(fragment => <li key={`${fragment.path}:${fragment.start}`}>
        {fragment.path || '/'}：字符 {fragment.start}–{fragment.end}
      </li>)}</ul>
      {response.inspection_limited && <p>已达到本次片段检查限额，完整原始响应仍保留。</p>}
    </details>}
    <p>恢复或修正得到的内容仍是待审草案，不获得用户确认、独立保真或安全证明资格。</p>
  </section>;
}

function RequirementDecisionItem({draft, item, disabled, onSubmit}: {
  draft: ClarificationRecord; item: ReviewItem; disabled: boolean;
  onSubmit: (item: ReviewItem, value: string, reason: string, context?: RelationContext) => void;
}) {
  const [value, setValue] = useState('');
  const [reason, setReason] = useState('');
  const extractionGap = currentSourceGaps(draft)?.items.some(row => row.classification === 'extraction_omission'
    && (row.target === item.target || row.target.startsWith(item.target + '/') || item.target.startsWith(row.target + '/')));
  const [context, setContext] = useState<RelationContext>({producer_role:'',verifier_role:'',kind:'',message_ref:'',state_id:''});
  const plan = draft.semantic_plan ?? {};
  const rows = (name:string): Record<string,unknown>[] => Array.isArray(plan[name]) ? plan[name] as Record<string,unknown>[] : [];
  const roles = rows('roles').map(r=>String(r.role_id));
  const goal = rows('security_intents').find(row => item.target.startsWith(`security_intents/${row.goal_id}/`));
  const parties = goal?.verifier_role && goal?.claimant_role ? `${goal.verifier_role} 接受，${goal.claimant_role} 参与；会话：${goal.session_ref ?? '待明确'}` : '目标主体与会话范围待明确';
  const fits = (c: NonNullable<ReviewItem['candidates']>[number]) => c.structurally_compatible
    && c.producer_role === context.producer_role && c.verifier_role === context.verifier_role
    && c.kind === context.kind && c.message_ref === context.message_ref && c.state_ids.includes(context.state_id);
  const selectable = item.control === 'authentication_strength' ? item.options?.includes(value)
    : item.candidates?.some(c=>c.verified_ref===value && fits(c));
  const targetRow = Object.values(draft.sections ?? {}).flatMap(s=>s.rows ?? []).find(r=>item.target.startsWith(r.id+'/'));
  return <fieldset disabled={disabled} className="review-object"><legend>{item.question}</legend>
    {extractionGap && <p>本项已有来源依据，应补正提取并核对现有含义；此处登记当前绑定，不要求重新设计协议选择。</p>}
    {item.control === 'authentication_strength' ? <>
      <p>当前草案中的关系：{parties}。这不是自动确定目标主体；这里只选择认证强度，验证依据须单独确认。</p>
      <p>模型建议：{String(item.proposal)}；尚未确定，不会自动采用。</p>
      <label>认证强度<select aria-label="认证强度" value={value} onChange={e=>setValue(e.target.value)}>
        <option value="">尚未选择</option>
        <option value="noninjective_agreement">参与对应：每次接受都存在对应参与</option>
        <option value="injective_agreement">一一对应：不同接受必须对应不同参与</option>
      </select></label>
    </> : <>
      <p>先核对独立声明的目标主体、会话范围和接受条件，再关联验证。选择依据不会改变目标含义。</p>
      {(['verifier_role','producer_role','kind','message_ref','state_id'] as const).map(key=>{
        const labels = {verifier_role:'目标验证方',producer_role:'目标被认证方',kind:'验证种类',message_ref:'目标验证内容',state_id:'目标会话状态'};
        const options = key.endsWith('_role') ? roles : key==='kind' ? ['signature','mac'] : key==='message_ref'
          ? [...rows('base_values').map(r=>String(r.value_id)),...rows('transcripts').map(r=>String(r.transcript_id))]
          : rows('states').map(r=>String(r.state_id));
        return <label key={key}>{labels[key]}<select aria-label={labels[key]} value={context[key]} onChange={e=>{setContext(old=>({...old,[key]:e.target.value}));setValue('');}}>
          <option value="">需要明确</option>{options.map(o=><option key={o} value={o}>{o}</option>)}
        </select></label>;
      })}
      {!item.candidates?.length && <p>没有可用认证关系。请补充认证关系或修正目标，不会创建虚假验证证据。</p>}
      {item.candidates?.map(c=><label key={`${c.authentication_id}:${c.verified_ref}`}>
        <input type="radio" name={item.item_id} disabled={disabled || !fits(c)} checked={value===c.verified_ref} onChange={()=>setValue(c.verified_ref)} />
        {c.label}<small>会话状态：{c.state_ids.join('、') || '未知'}；{c.reasons.join('；')}</small>
        <details><summary>内部关联与审计信息</summary><code>{c.verified_ref}</code><small>仅检查结构相容，不代表原文保真或安全证明。</small></details>
      </label>)}
    </>}
    {targetRow && <details><summary>目标的原文与补充依据</summary><RequirementRelationEvidence row={targetRow}/></details>}
    <label>我的明确答复／依据（记录为用户选择，不冒充原文）<textarea aria-label="明确答复" maxLength={2000} value={reason} onChange={e=>setReason(e.target.value)}/></label>
    <button type="button" disabled={disabled || !selectable || !reason.trim()} onClick={()=>onSubmit(item,value,reason,item.control==='verification_relation'?context:undefined)}>确认本项并重新检查</button>
    <details><summary>{item.diagnostics.length} 条原始诊断</summary>{item.diagnostics.map((i,n)=><p key={n}>{i.question}<small>{i.authority} · {i.code}</small></p>)}</details>
  </fieldset>;
}

export function RequirementDecisionControls({draft, disabled, onSubmit}: {
  draft: ClarificationRecord; disabled: boolean;
  onSubmit: (item: ReviewItem, value: string, reason: string, context?: RelationContext) => void;
}) {
  return <div>{draft.review_items?.filter(item=>item.control).map(item=><RequirementDecisionItem
    key={`${draft.clarification_id}:${item.item_id}`} draft={draft} item={item} disabled={disabled} onSubmit={onSubmit}/>)}</div>;
}

export function OutlineFields({draft, answers, disabled, onChange}: {
  draft: ClarificationRecord; answers: OutlineAnswers; disabled: boolean;
  onChange: (key: string, value: OutlineAnswer) => void;
}) {
  return <div>
    <p>先核对已知内容；具体缺口在下方单独列出，未回答时自动保留未知。这不是证明结论，确认后仍需独立保真审核。</p>
    {Object.entries(outlineLabels).map(([key, label]) => {
      const section = draft.sections?.[key];
      const answer = answers[key] ?? {text: section?.text ?? "", clarification_answer: ""};
      return <fieldset key={key} disabled={disabled}>
        <legend>{label} · {section?.status === "unknown" ? "原文未明确" : "待检查的提取结果"}</legend>
        <label>已知内容<textarea aria-label={`${label}：已知内容`} rows={3} maxLength={3000} value={answer.text}
          onChange={event => onChange(key, {...answer, text: event.target.value})} /></label>
        {section?.source_spans?.length ? <details><summary>对应原文</summary>
          {section.source_spans.map((span, index) => <blockquote key={index}>{span.quote}</blockquote>)}
        </details> : <small>没有原文依据。填写内容将记录为用户补充，不冒充原文提取。</small>}
      </fieldset>;
    })}
  </div>;
}

export function OutlineQuestions({draft, answers, disabled, onChange}: {
  draft: ClarificationRecord; answers: OutlineAnswers; disabled: boolean;
  onChange: (key: string, value: OutlineAnswer) => void;
}) {
  const questions = Object.entries(outlineLabels).filter(([key]) =>
    draft.sections?.[key]?.question.trim() || !(answers[key]?.text ?? draft.sections?.[key]?.text ?? "").trim());
  if (!questions.length) return null;
  return <details><summary>待澄清问题与补充回答（{questions.length} 类）</summary>
    <p>可以先确认已知内容。以下问题未回答时自动保留，不会当作已解决，也不授权模型补造。是否影响生成仍由后续检查决定。</p>
    {questions.map(([key, label]) => {
      const answer = answers[key] ?? {text: draft.sections?.[key]?.text ?? "", clarification_answer: ""};
      return <fieldset key={key} disabled={disabled}><legend>{label}</legend>
        <p>{draft.sections?.[key]?.question.trim() || `原文未明确${label}，可在这里补充。`}</p>
        <label>补充回答（可留空）<textarea aria-label={`${label}：补充回答`} rows={2} maxLength={3000}
          value={answer.clarification_answer} onChange={event => onChange(key, {...answer, clarification_answer: event.target.value})} /></label>
        <small>{answer.clarification_answer.trim() ? "记录为你的补充回答，尚未独立核验。" : "仍待澄清；无需勾选。"}</small>
      </fieldset>;
    })}
  </details>;
}

export function RequirementReviewStatus({draft}: {draft: ClarificationRecord}) {
  const invalid = ['extraction_invalid', 'provider_error', 'internal_error'].includes(draft.status);
  const unresolved = Boolean(draft.issues?.some(issue => issue.blocking));
  const labels: Record<string, [string, string]> = {
    extraction_invalid: draft.summary?.objects ? ['部分草案已保留 · 需要局部修正', '可查看已有内容并修正具体字段；有阻塞错误时不能固定需求。这不是协议安全性失败，尚未生成协议或运行 Tamarin。'] : ['提取结果未通过校验', '没有可确认的完整草案。请查看保存的输出及具体诊断。尚未生成协议，未运行 Tamarin。'],
    provider_error: ['模型请求未成功完成', '没有可确认的新草案。请检查模型连接；系统不会自动重试或重复计费。尚未生成协议。'],
    internal_error: ['需求处理遇到系统错误', '请保留记录编号用于排查，不需要通过补写需求来绕过系统错误。尚未生成协议。'],
    request_error: ['请求需要重新绑定', '请返回父草案并重新读取，核对修正范围后再提交；本次没有取得生成或确认资格。'],
    cancelled: ['需求提取已取消', '后端调用已停止；没有可以确认的新草案。可重新授权提取，或读取此前保留的草案。'],
    interrupted: ['需求提取已中断', '服务重启或执行异常留下了请求记录；没有可以确认的草案。请重新授权提取，系统不会自动调用模型。'],
    extracting: ['需求提取进行中', '任务使用后端共享容量与调用预算，可取消后端提取。'],
    needs_revalidation: ['历史草案需要重新检查', '可以保留原文和现有内容，由当前检查器创建新的待审核草案。不调用模型，不覆盖旧记录，也不是重新认证。'],
    needs_outline_confirmation: [unresolved ? '草案已提取 · 需要补充或处理' : '草案已提取 · 等待你的确认', '请核对原文依据和提取内容。确认固定的是需求版本，不是安全证明；必要信息未解决时仍不能开始生成。'],
    needs_clarification: ['需求已保存 · 仍需补充', '必要信息尚未完整。创建新需求版本后继续补充，无需重新解释已确认内容。'],
    requirement_conflict: ['需求中存在冲突', '请明确冲突内容，确认勾选不会自动消除冲突。'],
    unsupported_semantics: ['包含当前尚不支持的语义', '需要调整支持范围或补齐实现，不能将不支持的行为默默删掉。'],
    resolved_requires_fidelity_review: ['需求版本已固定', '可以进入生成与验证。尚未获得安全证明或独立保真审核。'],
  };
  const [title, message] = labels[draft.status] ?? ['历史或未知审核状态', '仅供查看，不自动获得当前生成或严格验收资格。'];
  return <div className={`review-status ${invalid ? 'review-status-error' : 'review-status-info'}`} role={invalid ? 'alert' : 'status'}>
    <strong>{title}</strong><p>{message}</p>
    {draft.summary && <p>已提取 {draft.summary.objects} 个对象；{draft.summary.direct_errors} 个直接错误、{draft.summary.unknowns} 个未知项、{draft.summary.model_questions} 个模型追问。数量不代表语义正确率。</p>}
    {draft.review_items && <p>{draft.review_items.length} 项待处理 · {draft.issues?.length ?? 0} 条原始诊断</p>}
    {draft.diagnostic_summary && <div aria-label="分层诊断摘要">
      {Object.entries(draft.diagnostic_summary.categories).filter(([,v]) => v.count > 0).map(([key,v]) => <p key={key}>
        {{structure_error:'结构错误',requirement_conflict:'需求冲突',unsupported_semantics:'不支持语义',necessary_clarification:'必要澄清',review_hint:'依据需要核对',execution_failure:'执行故障',request_error:'请求错误'}[key] ?? key}：{v.count}（阻断 {v.blocking}）</p>)}
      <p>已有草案：{draft.diagnostic_summary.draft_available ? '是' : '否'} · 可以审核：{draft.diagnostic_summary.can_review ? '是' : '否'} · 可以生成：{draft.diagnostic_summary.can_generate ? '是' : '否'} · 严格接受：否</p>
      <small>依据提示不等于模型非法；用户确认解释不等于独立保真或安全证明。</small>
    </div>}
    {draft.question_ledger && draft.question_ledger.total > 64 && <p>已保留 {draft.question_ledger.total} 条追问，分为 {draft.question_ledger.pages.length} 批；每次提供器响应最多 {draft.question_ledger.wire_limit} 条。历史追问不会因导入而删除。</p>}
    {draft.diagnostic_groups?.some(g => g.uses.length > 1) && <details><summary>共同引用及受影响位置（静态分组）</summary>
      {draft.diagnostic_groups.filter(g => g.uses.length > 1).map(g => <div key={g.group_id}><code>{JSON.stringify(g.cause)}</code>
        <ul>{g.uses.map((use,i) => <li key={i}>{use.target} · {use.code}</li>)}</ul></div>)}
      <small>分组保留所有使用位置，不是已证明的运行时根因。</small></details>}
    {Boolean(draft.issues?.length) && <details><summary>{`查看全部原始诊断（${draft.issues!.length}）`}</summary>
      <ul>{draft.issues!.map((issue, i) => <li key={i}><small>{issue.authority === 'model_proposal'
        ? '模型提出 · 待人工核查' : issue.authority === 'host_diagnostic' ? '主机检查结果' : '历史信息 · 来源待核查'}</small>
        <span>{issue.question}</span><small>{issue.path ?? issue.target}</small>
        {issue.code && <code>{issue.code}</code>}
        {issue.schema_reason_code && <small>结构原因：{issue.schema_reason_code}</small>}
        {issue.schema_reason_code && <small>期望：{JSON.stringify(issue.expected_type)} · 实际：{JSON.stringify(issue.actual)}
          {Boolean(issue.allowed_values?.length) && <> · 允许值：{JSON.stringify(issue.allowed_values)}</>}</small>}
        {issue.source_path && <small>原始坐标：{issue.source_path} · {issue.location_status ?? '待定位'}</small>}
        {issue.failure_category && <small>诊断类别：{issue.failure_category}</small>}
        {issue.recovery && <small>建议处理：{{correct_reference: '修正对象引用', provide_source_evidence: '补充或修正原文依据',
          correct_structure: '修正草案结构', clarify_requirement: '澄清未知需求', review_model_question: '核对模型提出的问题',
          review_support_boundary: '保留原声明并核对支持边界；请勿改写为其他行为以取得通过',
          report_host_error: '保留记录并报告主机错误'}[issue.recovery] ?? issue.recovery}</small>}
      </li>)}</ul>
    </details>}
  </div>;
}

export function RequirementCorrectionControls({draft, targets, supplement, authorized, disabled, onTargets, onSupplement, onSubmit}: {
  draft: ClarificationRecord; targets: string[]; supplement: string; authorized: boolean; disabled: boolean;
  onTargets: (targets: string[]) => void; onSupplement: (value: string) => void; onSubmit: () => void;
}) {
  const fields = availableRequirementCorrections(draft);
  if (!fields.length) return null;
  const validSelection = targets.length > 0 && new Set(targets).size === targets.length
    && targets.every(target => fields.some(field => field.target === target));
  return <details className="review-assisted-panel"><summary>模型辅助的局部修改提议（可选，需单独授权）</summary><fieldset disabled={disabled}>
    <legend>只修改主机允许的所选范围；补正引用和来源也需要重新检查</legend>
    <p>已选择 {targets.length} 项。手动修改不需要调用模型；仅在需要模型协助时使用这里。</p>
    {!authorized && <p>请先在页首勾选模型调用授权，再提交本次辅助修改。</p>}
    {Array.from(new Set(fields.map(field => field.section))).map(section => <details key={section} className="review-correction-category">
      <summary>{outlineLabels[section] ?? section ?? '其他可修改项'} · {fields.filter(field => field.section === section).length} 项</summary>
    {fields.filter(field => field.section === section).map(field => <label key={field.target}><input type="checkbox" checked={targets.includes(field.target)}
      onChange={event => onTargets(event.target.checked ? [...targets, field.target] : targets.filter(target => target !== field.target))} />
      {field.description || field.target}<small>{field.target} · {field.operation}</small></label>)}</details>)}
    <label>补充说明（可留空，不自动成为已确认需求）<textarea maxLength={4000} value={supplement}
      onChange={event => onSupplement(event.target.value)} /></label>
    <button type="button" disabled={disabled || !authorized || !validSelection} onClick={onSubmit}>授权再调用一次模型，只提议所选范围的修改</button>
  </fieldset></details>;
}

export function RequirementPartialContent({draft}: {draft: ClarificationRecord}) {
  const statusLabels: Record<string, string> = {invalid: '有错误 · 不可确认', unknown: '仍未知', proposed: '待确认的提取内容'};
  return <details open><summary>已保存的部分草案（只读，不可确认）</summary>
    <p>局部内容可查看不代表检查通过；请先处理诊断或回到父草案修改。</p>
    {Object.entries(outlineLabels).map(([key, label]) => {
      const rows = draft.sections?.[key]?.rows ?? [];
      return rows.length > 0 && <section key={key}><h4>{label}</h4>{rows.map(row => <details key={row.id}>
        <summary>{row.id} · {statusLabels[row.status ?? ''] ?? '状态未确认'}</summary>
        <pre>{JSON.stringify(row.value, null, 2)}</pre>
        <RequirementRelationEvidence row={row} />
      </details>)}</section>;
    })}
    <details><summary>查看完整保存内容</summary><pre>{JSON.stringify(draft.semantic_plan ?? {}, null, 2)}</pre></details>
  </details>;
}

export function RequirementRecoveryControls({draft, disabled, onParent, onRecheck}: {
  draft: ClarificationRecord; disabled: boolean; onParent: () => void; onRecheck: () => void;
}) {
  const canReturn = draft.recovery?.can_retry_parent && /^[0-9a-f]{24}$/.test(draft.parent_clarification_id ?? '')
    && /^[0-9a-f]{64}$/.test(draft.parent_draft_sha256 ?? '');
  return <>
    {canReturn && <div role="status"><p>本次修改未通过，父草案没有被覆盖。请读取原草案后重新选择修正范围。</p>
      <p>父记录：<code>{draft.parent_clarification_id}</code></p>
      <button type="button" disabled={disabled} onClick={onParent}>回到父草案（不调用模型）</button>
      {draft.failed_patch !== undefined && <details><summary>查看本次失败补丁（仅供诊断）</summary><pre>{JSON.stringify(draft.failed_patch, null, 2)}</pre></details>}
    </div>}
    {draft.status === 'needs_revalidation' && !canReturn && <button type="button" disabled={disabled} onClick={onRecheck}>
      用当前检查器重新检查并创建待审核版本（不调用模型）
    </button>}
  </>;
}

export function ProtocolRequirementReview({api, source, protocolId, provider, model, reasoning, disabled, onApply, onInvalidate}: {
  api: SylphApi; source: string; protocolId: string; provider: string; model: string; reasoning: string;
  disabled: boolean; onApply: (record: ClarificationRecord) => void; onInvalidate: () => void;
}) {
  const [draft, setDraft] = useState<ClarificationRecord | null>(null);
  const workbench = useProtocolWorkbench();
  const reportReview = workbench?.reportReview;
  const [taskMode, setTaskMode] = useState('');
  const [answers, setAnswers] = useState<OutlineAnswers>({});
  const [editState, dispatchEdit] = useReducer(reduceReviewEdits, undefined, emptyReviewEdits);
  const {edits, buffers} = editState;
  const editing = reviewEditingStatus(editState, draft);
  const localFields = draft?.editable_fields?.filter(field => availableRequirementCorrections(draft)
    .some(correction => correction.operation === 'replace' && correction.target === field.target)) ?? [];
  const [issueReasons, setIssueReasons] = useState<Record<string, string>>({});
  const [correctionTargets, setCorrectionTargets] = useState<string[]>([]);
  const [supplement, setSupplement] = useState('');
  const [sourceQuote, setSourceQuote] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [authorize, setAuthorize] = useState(false);
  const [busy, setBusy] = useState(false);
  const [activeExtraction, setActiveExtraction] = useState<ClarificationRecord | null>(null);
  const [repairJob, setRepairJob] = useState<AutoRepairRecord | null>(null);
  const [repairRestoreId, setRepairRestoreId] = useState('');
  const [error, setError] = useState("");
  const [restoreId, setRestoreId] = useState("");
  const [restored, setRestored] = useState(false);
  const [storageWarning, setStorageWarning] = useState('');
  const [recoverableInput, setRecoverableInput] = useState<ReviewInput | null>(null);
  const [failedSave, setFailedSave] = useState<ClarificationRecord | null>(null);
  const unsaved = editing.dirty || Boolean(sourceQuote || supplement || Object.values(issueReasons).some(Boolean));
  useEffect(() => {reportReview?.({draft, dirty: unsaved});}, [reportReview, draft, unsaved]);
  useEffect(() => () => {reportReview?.({draft: null, dirty: false});}, [reportReview]);
  const errorFocus = useRef<HTMLDivElement>(null);
  const requestIdentity = JSON.stringify([api.baseUrl, source, protocolId, taskMode, disabled]);
  const [previousRequestIdentity, setPreviousRequestIdentity] = useState(requestIdentity);
  if (requestIdentity !== previousRequestIdentity) {
    // Adjust request-only UI state before rendering a changed binding. Keep
    // unsaved edits and the draft so a source change cannot silently erase them.
    setPreviousRequestIdentity(requestIdentity);
    setActiveExtraction(null);
    setRepairJob(null);
    setBusy(!disabled && Boolean(taskMode) && !unsaved);
    if (unsaved) setError('保留了未保存修改；请先恢复对应原文并保存，或明确撤销修改，再切换需求记录。');
  }
  const alive = useRef(true);
  const callbacks = useRef({onApply, onInvalidate});
  callbacks.current = {onApply, onInvalidate};
  const requestSerial = useRef(new ReviewRequestGate());
  const extractionPollController = useRef<AbortController | null>(null);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => {
    if (!unsaved) return;
    const warnUnsaved = (event: BeforeUnloadEvent) => {
      if (draft) {try {storeReviewInput(window.sessionStorage, api.baseUrl, draft, {editState, sourceQuote, supplement, issueReasons});} catch { /* Download remains available. */ }}
      event.preventDefault(); event.returnValue = '';
    };
    window.addEventListener('beforeunload', warnUnsaved);
    return () => window.removeEventListener('beforeunload', warnUnsaved);
  }, [unsaved, api.baseUrl, draft, editState, sourceQuote, supplement, issueReasons]);
  useEffect(() => {if (error) errorFocus.current?.focus();}, [error]);
  useEffect(() => {
    if (!draft || !unsaved || draft.input?.natural_language !== source || draft.input?.task_mode !== taskMode) return;
    const timer = window.setTimeout(() => {
      let stored = false;
      try {stored = storeReviewInput(window.sessionStorage, api.baseUrl, draft, {editState, sourceQuote, supplement, issueReasons});} catch { /* Storage may be disabled. */ }
      if (!stored) setStorageWarning('浏览器无法保留本页输入，请在离开前下载未保存输入副本。');
    }, 100);
    return () => window.clearTimeout(timer);
  }, [api.baseUrl, draft, unsaved, editState, sourceQuote, supplement, issueReasons, source, taskMode]);

  function clearRecovery() {
    if (draft) {try {clearReviewInput(window.sessionStorage, api.baseUrl, draft);} catch { /* Live state is retained. */ }}
    setRecoverableInput(null);
  }

  function display(record: ClarificationRecord, wasRestored = false) {
    if (workbench?.stage === 'input') workbench.navigate('review');
    try {setRecoverableInput(restoreReviewInput(window.sessionStorage, api.baseUrl, record));} catch {setRecoverableInput(null);}
    setFailedSave(null);
    setDraft(record); setRestored(wasRestored); setRestoreId(record.clarification_id);
    try {setRepairRestoreId(window.localStorage.getItem(repairRecoveryKey(api.baseUrl,record.source_sha256 ?? '',protocolId,taskMode)) ?? '');} catch { /* Manual repair recovery by ID remains available. */ }
    setConfirmed(false); setAuthorize(false); dispatchEdit({type: 'reset'}); setCorrectionTargets([]); setSupplement(''); setSourceQuote('');
    setIssueReasons({});
    setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(key => [key, {text: record.sections?.[key]?.text ?? '', clarification_answer: ''}])));
    if (record.status === 'resolved_requires_fidelity_review' && record.review_version === structuredReviewVersion
        && !record.recovery?.can_retry_parent && record.failed_patch === undefined) callbacks.current.onApply(record);
    else callbacks.current.onInvalidate();
  }

  function stageField(target: string, value: unknown) {
    const field = localFields.find(field => field.target === target);
    if (!field || busy || disabled) return;
    dispatchEdit({type: 'stage', target, value, original: field.value});
    setConfirmed(false); onInvalidate();
  }

  function editBuffer(target: string, text: string | null) {
    if (busy || disabled || !localFields.some(field => field.target === target)) return;
    dispatchEdit({type: 'buffer', target, text});
    setConfirmed(false); onInvalidate();
  }

  function ensureSaved(allowIssueReasons = false, submittingCorrection = false) {
    try {
      requireSavedReviewEdits(editState);
      if (sourceQuote || (!submittingCorrection && supplement) || (!allowIssueReasons && Object.values(issueReasons).some(Boolean)))
        throw new Error('还有未提交的依据或补充说明，请先随字段保存，或下载副本后明确撤销。');
      return true;
    }
    catch (cause) {setError((cause as Error).message); return false;}
  }

  async function remember(record: ClarificationRecord) {
    let saved = false;
    try { saved = await rememberRequirementReview(window.localStorage, api.baseUrl, record); } catch { /* Browser may disable storage entirely. */ }
    if (alive.current) setStorageWarning(saved ? '' : '浏览器无法保存恢复索引，请记下记录编号。结果仍已保存在后端。');
  }

  useEffect(() => {
    requestSerial.current.invalidate();
    extractionPollController.current?.abort();
    if (disabled || !taskMode || unsaved) return;
    let cancelled = false;
    const serial = requestSerial.current.begin()!;
    const recover = async () => {
      try {
        const result = await restoreRequirementReview(window.localStorage, api, source, protocolId, taskMode);
        if (!cancelled && requestSerial.current.isCurrent(serial) && result) {
          const final = await followExtraction(result, serial);
          if (!cancelled && requestSerial.current.isCurrent(serial)) display(final, true);
        }
      } catch (cause) {
        if (!cancelled && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '读取上次审核记录失败，可按编号恢复。');
      } finally {
        if (!cancelled && requestSerial.current.isCurrent(serial)) setBusy(false);
        requestSerial.current.finish(serial);
      }
    };
    void recover();
    return () => { cancelled = true; extractionPollController.current?.abort(); };
    // Parent callbacks and api objects may be recreated on unrelated form renders.
    // Recovery is scoped to the actual backend/source identity, never each render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api.baseUrl, source, protocolId, taskMode, disabled]);

  async function followExtraction(record: ClarificationRecord, serial: number) {
    if (!alive.current || !requestSerial.current.isCurrent(serial)) throw new DOMException('Review request cancelled', 'AbortError');
    if (!['queued', 'running', 'cancelling'].includes(record.state ?? '')) return record;
    extractionPollController.current?.abort();
    const controller = new AbortController();
    extractionPollController.current = controller;
    if (alive.current && requestSerial.current.isCurrent(serial)) setActiveExtraction(record);
    try {
      return await api.waitRequirementExtraction(record, value => {
        if (alive.current && requestSerial.current.isCurrent(serial)) setActiveExtraction(value);
      }, controller.signal);
    } finally {
      if (alive.current && requestSerial.current.isCurrent(serial)) setActiveExtraction(null);
    }
  }

  async function extract(correction = false) {
    if (!ensureSaved(false, correction)) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    onInvalidate();
    setBusy(true); setError(""); setConfirmed(false);
    try {
      if (correction && !draft) throw new Error('请先读取需要修正的父草案。');
      const body = correction ? requirementCorrectionRequest(draft!, correctionTargets,
        {source, protocolId, taskMode, provider, model, reasoning, authorize, supplement}) : requirementExtractionRequest({
          source, protocolId, taskMode, provider, model, reasoning, authorize});
      const receipt = await api.startRequirementExtraction(body);
      if (alive.current && requestSerial.current.isCurrent(serial)) setActiveExtraction(receipt);
      await remember(receipt);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      const result = await followExtraction(receipt, serial);
      assertRequirementReviewBinding(result, source, protocolId, taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      display(result);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : "提取失败；原有草案仍保留。"); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) {setBusy(false); setActiveExtraction(null);} requestSerial.current.finish(serial); }
  }

  async function cancelExtraction() {
    if (!activeExtraction) return;
    const identity = activeExtraction.clarification_id;
    try {
      const result = await api.cancelRequirementExtraction(identity);
      if (alive.current) setActiveExtraction(current => current?.clarification_id === identity ? result : current);
    } catch (cause) {if (alive.current) setError(cause instanceof Error ? cause.message : '取消需求提取失败');}
  }

  async function runAutoRepair(limits: RepairLimits | null, restoring = false, continuing = false) {
    if (!draft || !ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    onInvalidate(); setBusy(true); setError(''); setConfirmed(false);
    const controller = new AbortController();
    extractionPollController.current?.abort(); extractionPollController.current = controller;
    try {
      let body = limits ? requirementAutoRepairRequest(draft, correctionTargets, {...limits,
        requestId:crypto.randomUUID().replaceAll('-','').slice(0,24), authorize, source, protocolId, taskMode, provider, model, reasoning})
        : !restoring && repairJob ? requirementRepairResumeRequest(repairJob, draft, authorize) : null;
      if (continuing && limits && body && repairJob && 'request_id' in body)
        body = bindRepairContinuation(body, repairJob, draft);
      if (body && 'request_id' in body && typeof body.request_id === 'string') {
        setRepairRestoreId(body.request_id);
        try {window.localStorage.setItem(repairRecoveryKey(api.baseUrl,draft.source_sha256 ?? '',protocolId,taskMode),body.request_id);} catch { /* Visible transaction ID also supports uncertain-response recovery. */ }
      }
      let job = body ? await api.startRequirementAutoRepair(body) : await api.getRequirementAutoRepair(repairRestoreId, controller.signal);
      assertRepairJobBinding(job, draft);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      setRepairJob(job); setRepairRestoreId(job.clarification_id);
      try {window.localStorage.setItem(repairRecoveryKey(api.baseUrl, draft.source_sha256 ?? '',protocolId,taskMode), job.clarification_id);} catch { /* Host receipt and visible ID remain available. */ }
      job = await api.waitRequirementAutoRepair(job.clarification_id, value=>{
        assertRepairJobBinding(value, draft);
        if (alive.current && requestSerial.current.isCurrent(serial)) setRepairJob(value);
      }, controller.signal);
      assertRepairJobBinding(job, draft);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      setRepairJob(job);
      if (!job.read_only && job.current_clarification_id !== draft.clarification_id) {
        const child = await api.getRequirementClarification(job.current_clarification_id, controller.signal);
        assertRequirementReviewBinding(child, source, protocolId, taskMode);
        if (child.draft_sha256 !== job.current_draft_sha256 || child.resolution_sha256)
          throw new Error('自动修复候选已变化，请重新读取。');
        if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
        await remember(child);
        if (alive.current && requestSerial.current.isCurrent(serial)) display(child);
      }
    } catch (cause) {if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '自动修复未完成，原草案保留。');}
    finally {if (alive.current && requestSerial.current.isCurrent(serial)) {setBusy(false); setAuthorize(false);} requestSerial.current.finish(serial);}
  }

  async function cancelAutoRepair() {
    if (!repairJob) return;
    try {const job=await api.cancelRequirementAutoRepair(repairJob.clarification_id); if (alive.current) setRepairJob(job);}
    catch (cause) {if (alive.current) setError(cause instanceof Error ? cause.message : '取消修复失败，请按编号检查任务状态。');}
  }

  async function returnRepairParent() {
    if (!repairJob || !ensureSaved()) return;
    const serial=requestSerial.current.begin(); if (serial===null) return;
    setBusy(true); setError(''); onInvalidate();
    try {
      const parent=await api.getRequirementClarification(repairJob.parent_clarification_id);
      assertRequirementReviewBinding(parent,source,protocolId,taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(parent);
      if (alive.current && requestSerial.current.isCurrent(serial)) display(parent,true);
    } catch (cause) {if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '读取父草案失败。');}
    finally {if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial);}
  }

  async function confirm() {
    if (!draft || !ensureSaved(true)) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError("");
    try {
      const result = await api.resolveRequirementClarification(draft.clarification_id,
        draft.review_version === structuredReviewVersion ? structuredReviewResponse(draft, edits, confirmed, source, issueReasons) : outlineResponse(draft, answers, confirmed, source));
      assertRequirementReviewBinding(result, source, protocolId, taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      clearRecovery();
      display(result);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : "确认失败"); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
  }

  async function restore() {
    if (!ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError("");
    try {
      const receipt = await api.getRequirementClarification(restoreId);
      assertRequirementReviewBinding(receipt, source, protocolId, taskMode);
      const result = await followExtraction(receipt, serial);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      display(result, true);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : "恢复失败"); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
  }

  async function revise() {
    if (!draft || !ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError(''); onInvalidate();
    try {
      const result = await api.prepareRequirementClarification({intent: 'revise_structured_review', clarification_id: draft.clarification_id});
      assertRequirementReviewBinding(result, source, protocolId, taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      display(result);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '创建新版本失败'); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
  }

  async function saveLocal() {
    if (!draft || busy) return;
    if (editing.bufferCount) {setError('请先应用或撤销正在编辑的字段，不能只保存部分可见修改。'); return;}
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError(''); setConfirmed(false); onInvalidate();
    try {
      const result = await api.prepareRequirementClarification(requirementLocalPatchRequest(draft, edits, source, protocolId, sourceQuote, supplement, taskMode));
      assertRequirementReviewBinding(result, source, protocolId, taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      if (result.parent_clarification_id !== draft.clarification_id || result.parent_draft_sha256 !== draft.draft_sha256)
        throw new Error('保存结果不属于当前父草案，未应用；输入仍保留。');
      if (result.failed_patch !== undefined || result.recovery?.can_retry_parent) {
        setFailedSave(result);
        setError('保存未通过校验，输入与修改依据已保留。请修正后再次保存；此失败记录不授予确认资格。');
        return;
      }
      await remember(result);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      clearRecovery();
      display(result);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '保存失败，原草案仍保留'); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
  }

  async function reviewSourceGap(item: SourceGapItem, classification: string, reason: string, quote: string, evidenceSource: string) {
    if (!draft || !ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError(''); setConfirmed(false); onInvalidate();
    try {
      const request = classification === 'answer_current_value' ? requirementGapAnswerRequest(draft,item,reason)
        : requirementGapReviewRequest(draft,item,classification,reason,quote,evidenceSource);
      const result = await api.prepareRequirementClarification(request);
      assertRequirementReviewBinding(result,source,protocolId,taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      if (result.parent_clarification_id !== draft.clarification_id || result.parent_draft_sha256 !== draft.draft_sha256)
        throw new Error('来源判断结果不属于当前草案，请重新读取。');
      await remember(result);
      if (alive.current && requestSerial.current.isCurrent(serial)) display(result);
    } catch (cause) {if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '来源判断保存失败');}
    finally {if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false);requestSerial.current.finish(serial);}
  }

  async function confirmItem(item: ReviewItem, value: string, reason: string, context?: RelationContext) {
    if (!draft || !ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError(''); setConfirmed(false); onInvalidate();
    try {
      const result = await api.prepareRequirementClarification(requirementChoiceRequest(draft,item,value,reason,context));
      assertRequirementReviewBinding(result,source,protocolId,taskMode);
      if (result.parent_clarification_id !== draft.clarification_id || result.parent_draft_sha256 !== draft.draft_sha256)
        throw new Error('返回结果不属于当前父草案。');
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (alive.current && requestSerial.current.isCurrent(serial)) display(result);
    } catch(cause) {if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '确认失败，父草案仍保留');}
    finally {if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false);requestSerial.current.finish(serial);}
  }

  async function recoverParent() {
    if (!draft || !ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError(''); onInvalidate();
    try {
      const result = await restoreRequirementReviewParent(api, draft, source, protocolId, taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (alive.current && requestSerial.current.isCurrent(serial)) display(result, true);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '读取父草案失败，当前失败记录仍保留。'); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
  }

  async function recheck() {
    if (!draft || draft.status !== 'needs_revalidation' || !ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    setBusy(true); setError(''); onInvalidate();
    try {
      const result = await api.prepareRequirementClarification({intent: 'revalidate_structured_review', clarification_id: draft.clarification_id});
      assertRequirementReviewBinding(result, source, protocolId, taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (alive.current && requestSerial.current.isCurrent(serial)) display(result);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '重新检查失败，历史记录仍保留。'); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
  }

  return <section className="requirement-clarification protocol-review" aria-label="六类需求审核" aria-busy={busy}>
    <WorkbenchPane stages={['input']} className="workbench-extraction">
    <h3>{workbench ? '提取需求草案' : '先整理需求，再生成协议'}</h3>
    {!workbench && <p>核对已整理的需求，补全缺口并固定版本，再开始生成与验证。</p>}
    <details><summary>任务范围与确认边界</summary><p>先明确任务模式。既有协议可以提取、修正和审阅；后续生成仍需文档合同与固定模型路径，不能降级为新协议设计。</p></details>
    {disabled ? <p>已注册任务、导入环境或固定模型沿用原有需求绑定；运行中不能更改需求。</p> : <>
      <label>任务模式<select aria-label="任务模式" value={taskMode} disabled={busy || unsaved}
        onChange={event => {
          requestSerial.current.invalidate(); setTaskMode(event.target.value); setDraft(null); setRestoreId('');
          setConfirmed(false); setAuthorize(false); setError(''); dispatchEdit({type:'reset'}); onInvalidate();
        }}>
        <option value="">请选择，不自动推断</option>
        <option value="model_existing">建模既有协议（保留原协议行为）</option>
        <option value="synthesize_new">设计新协议（在明确约束内生成）</option>
      </select></label>
      <small>切换模式会开始新的审阅上下文，不修改已有记录。恢复或导入时必须选择原记录的模式。</small>
      <label><input type="checkbox" checked={authorize} disabled={busy}
        onChange={event => setAuthorize(event.target.checked)} />允许调用当前模型提取一次草案（{provider === "deepseek" ? "DeepSeek API 会计费" : "使用已配置的 App 模型"}）；此操作不生成协议、不运行证明。</label>
      <button type="button" disabled={busy || unsaved || !taskMode || !authorize || !source.trim() || source !== source.trim()} onClick={() => void extract()}>
        {busy ? "正在处理，请勿重复提交…" : draft ? "重新提取草案（需重新授权）" : "1. 提取六类需求草案"}</button>
      {activeExtraction && <><span>需求提取：{activeExtraction.state ?? activeExtraction.status} · {activeExtraction.clarification_id}</span>
        <button type="button" disabled={!['queued', 'running'].includes(activeExtraction.state ?? '')} onClick={() => void cancelExtraction()}>取消后端需求提取</button></>}
      <small className="review-persistence-note">已返回的记录会自动找回；重新提取需单独授权，不会自动再次调用模型。</small>
      <details><summary>恢复已有需求审核记录</summary>
        <input aria-label="需求审核记录 ID" value={restoreId} onChange={event => setRestoreId(event.target.value)} />
        <button type="button" disabled={busy || unsaved || !taskMode || !/^[0-9a-f]{24}$/.test(restoreId)} onClick={() => void restore()}>读取并核对原文</button>
      </details>
      <RequirementDraftImport api={api} source={source} protocolId={protocolId} parentId={draft?.clarification_id}
        requestGate={requestSerial.current}
        taskMode={taskMode} disabled={disabled || busy || unsaved || !taskMode} onImported={record => {
          onInvalidate();
          display(record); void remember(record);
        }} />
    </>}
    </WorkbenchPane>
    {error && <div role="alert" ref={errorFocus} tabIndex={-1}>{error}</div>}
    {failedSave && <details><summary>本次保存失败的审计记录</summary><RequirementReviewStatus draft={failedSave}/><JsonViewer value={failedSave} label="保存失败原始响应"/></details>}
    {storageWarning && <p role="status">{storageWarning}</p>}
    {!draft && <WorkbenchPane stages={['review', 'confirm']}><div className="workbench-empty"><h2>还没有需求草案</h2><p>先输入协议并提取草案，或载入已有审核记录。</p><WorkbenchGo stage="input" primary>返回协议输入</WorkbenchGo></div></WorkbenchPane>}
    {draft && <><WorkbenchPane stages={['review', 'confirm']}><div className="review-version-strip"><span>{editing.dirty ? '修改尚未保存' : draft.resolution_sha256 ? '需求已确认 · 非安全结论' : '待审核草案'}</span><code>{draft.clarification_id.slice(0, 12)}</code></div></WorkbenchPane>
    <WorkbenchPane stages={['review']} category="overview"><details className="review-record"><summary>{restored ? '已从后端恢复记录 · 查看审计标识' : '需求记录 · 查看审计标识'}</summary><code>{draft.clarification_id}</code><p>草案摘要：{draft.draft_sha256}</p></details>
      {recoverableInput && !unsaved && <div role="status"><p>本页保留了同一后端、记录与版本的未保存输入。恢复后仍须保存检查并重新确认。</p>
        <button type="button" disabled={busy || disabled} onClick={()=>{
          dispatchEdit({type:'restore',state:recoverableInput.editState}); setSourceQuote(recoverableInput.sourceQuote);
          setSupplement(recoverableInput.supplement);setIssueReasons(recoverableInput.issueReasons);
          setRecoverableInput(null);setConfirmed(false);setAuthorize(false);onInvalidate();
        }}>恢复本页未保存输入（需重新检查）</button></div>}
    </WorkbenchPane>
      {draft.review_version !== structuredReviewVersion ? <>
        <p role="status">历史文本审核：仅供查看，需重新提取结构化需求，不会自动升级或继承旧证明。</p>
        <pre>{JSON.stringify(draft.reviewed_sections ?? draft.sections, null, 2)}</pre>
      </> : <>
      <WorkbenchPane stages={['review']} category="overview" className="workbench-review-overview">
      <RequirementReviewStatus draft={draft} />
      <div className={`review-edit-state review-edit-state-${editing.phase}`} role="status">
        <strong>{{editing: '正在编辑 · 尚未应用', pending_save: '待保存 · 尚未重新检查', saved: '草案已保存 · 尚未确认', confirmed: '需求已确认 · 尚非安全认证'}[editing.phase]}</strong>
        <p>{editing.dirty ? `${editing.bufferCount} 项正在编辑，${editing.editCount} 项待保存。请先应用字段修改，再保存检查，最后确认。`
          : editing.phase === 'confirmed' ? '确认绑定当前需求版本，不代表通过独立保真审核或安全证明。'
          : '当前显示的是后端保存的草案；是否可以确认仍由检查结果决定。'}</p>
        {unsaved && !editing.dirty && <p>本页有未提交的依据或补充说明。请随字段保存，或下载副本后明确撤销；误报依据会随需求确认提交。</p>}
        {unsaved && <p>输入副本仅暂存在此标签页；刷新后需读取同一记录并显式恢复，仍须保存检查。也可下载副本留存。</p>}
        {unsaved && <JsonViewer value={{editState, sourceQuote, supplement, issueReasons}} label="未保存输入副本（不含确认资格）"/>}
        {unsaved && <button type="button" disabled={busy || disabled} onClick={() => {
          clearRecovery();dispatchEdit({type:'reset'});setSourceQuote('');setSupplement('');setIssueReasons({});
          setConfirmed(false); setError('');setFailedSave(null); onInvalidate();
        }}>撤销全部未保存修改</button>}
      </div>
      <RequirementRecoveryStatus draft={draft}/>
      <RequirementNotationReview draft={draft}/>
      <SourceInterpretation draft={draft}/>
      {draft.untrusted_raw_output && <details><summary>未通过检查的原始输出（仅供诊断，不能用于生成）</summary>
        <pre>{draft.untrusted_raw_output.text.slice(0,100000)}</pre>
        {(draft.untrusted_raw_output.truncated || draft.untrusted_raw_output.text.length > 100000) &&
          <p>{draft.untrusted_raw_output.truncated ? '历史记录的文本已截断，仅保留完整输出摘要。' : '本页仅显示前 100000 字符；完整原始响应已保存在草案记录中。'}</p>}
      </details>}
      {Boolean(draft.host_issue_resolutions?.length) && <details><summary>主机已处理的内部命名问题（不代表语义审核）</summary>
        {draft.host_issue_resolutions!.map(row => <p key={row.issue_id}>{row.target} → {row.symbol} · {row.basis}</p>)}
      </details>}
      <RequirementRecoveryControls draft={draft} disabled={busy || disabled || editing.dirty} onParent={() => void recoverParent()} onRecheck={() => void recheck()} />
      <RequirementSourceGaps key={draft.clarification_id} draft={draft} disabled={busy || disabled || unsaved}
        onReview={(item,classification,reason,quote,evidenceSource)=>void reviewSourceGap(item,classification,reason,quote,evidenceSource)}/>
      {Boolean(draft.issue_decisions?.length) && <details><summary>人工处理记录（不是保真认证）</summary>
        <ul>{draft.issue_decisions!.map(row => <li key={row.issue_id}>{row.reason}<small>{row.issue_id}</small></li>)}</ul>
      </details>}
      {draft.resolution_sha256 && <button type="button" disabled={busy || disabled} onClick={() => void revise()}>继续补充：创建新需求版本（不调用模型，不覆盖旧记录）</button>}
      {Boolean(draft.correction_audit?.length) && <details><summary>查看本版本的局部修改记录（尚未固定）</summary>
        {draft.correction_audit!.map(row => <div key={row.target}><p>{row.target}</p><pre>{JSON.stringify(row.before_value)} → {JSON.stringify(row.value)}</pre></div>)}
      </details>}
      {draft.status === 'needs_outline_confirmation' && draft.ready_to_resolve
        && !draft.resolution_sha256 && !draft.recovery?.can_retry_parent && <RequirementDecisionControls
          draft={draft} disabled={disabled || busy || editing.dirty} onSubmit={(item,value,reason,context)=>void confirmItem(item,value,reason,context)}/>}
      <div className="workbench-next-action"><WorkbenchGo stage="review" category="participants" primary>开始逐类审核</WorkbenchGo><WorkbenchGo stage="confirm">保存与确认</WorkbenchGo></div>
      </WorkbenchPane>
      <WorkbenchPane stages={['review']}>
      {draft.status === 'needs_outline_confirmation' && draft.ready_to_resolve
        && !draft.recovery?.can_retry_parent && draft.failed_patch === undefined &&
        <StructuredRequirementFields draft={{...draft, editable_fields: localFields}} edits={edits} buffers={buffers} disabled={disabled || busy}
          onBufferChange={editBuffer} onChange={stageField} />}
        {draft.status === 'extraction_invalid' && availableRequirementCorrections(draft).some(f => f.operation === 'replace') && <StructuredRequirementFields draft={{...draft, editable_fields: localFields}}
          edits={edits} buffers={buffers} disabled={busy || disabled} onBufferChange={editBuffer} onChange={stageField} />}
        {workbench && draft.status === 'resolved_requires_fidelity_review' && <StructuredRequirementFields draft={draft} edits={{}} buffers={{}} disabled onBufferChange={editBuffer} onChange={stageField} />}
        {workbench && !(draft.status === 'needs_outline_confirmation' && draft.ready_to_resolve && !draft.recovery?.can_retry_parent && draft.failed_patch === undefined)
          && !(draft.status === 'extraction_invalid' && availableRequirementCorrections(draft).some(field => field.operation === 'replace'))
          && draft.status !== 'resolved_requires_fidelity_review' && <><p role="status">当前记录仅供核对，不能直接编辑或确认。请在审核概览查看阻断原因与恢复操作。</p>
            <StructuredRequirementFields draft={draft} edits={{}} buffers={{}} disabled onBufferChange={editBuffer} onChange={stageField}/></>}
      </WorkbenchPane>
      <WorkbenchPane stages={['confirm']} className="workbench-save-sheet">
      {workbench && Object.keys(edits).length > 0 && <details className="review-pending-diff"><summary>本次待保存的修改 · {Object.keys(edits).length} 项</summary>
        {Object.entries(edits).map(([target, value]) => <div key={target}><code>{target}</code><p>修改前</p><pre>{JSON.stringify(draft.editable_fields?.find(field => field.target === target)?.value)}</pre><p>修改后</p><pre>{JSON.stringify(value)}</pre></div>)}
      </details>}
      {availableRequirementCorrections(draft).some(f => f.operation === 'replace') && <>
        <details className="review-save-panel" open={Object.keys(edits).length > 0}><summary>保存修改 · 重新检查</summary>
          <p>不调用模型，也不会在这一步确认需求。请为本次修改提供依据。</p>
          <label>本次修改的原文精确依据<textarea aria-label="本次修改的原文精确依据" disabled={busy || disabled} value={sourceQuote} maxLength={16000}
            onChange={event => setSourceQuote(event.target.value)} /></label>
          <label>或提供待确认的补充说明<textarea aria-label="或提供待确认的补充说明" disabled={busy || disabled} value={supplement} maxLength={4000}
            onChange={event => setSupplement(event.target.value)} /></label>
          <p>一条依据必须支持本次每个修改；互不相关的修改请分次保存。原文引用只证明位置，不证明含义。</p>
          {editing.bufferCount > 0 && <p role="status">仍有字段输入未应用，暂不能保存或确认。</p>}
          <button type="button" disabled={busy || disabled || editing.bufferCount > 0 || !Object.keys(edits).length || (!sourceQuote.trim() && !supplement.trim())}
            onClick={() => void saveLocal()}>保存为新草案并重新检查</button>
        </details>
      </>}
      </WorkbenchPane>
      <WorkbenchPane stages={['review']} category="overview" className="workbench-repair-tools">
      {workbench && <details><summary>模型辅助修改的调用授权</summary><label><input type="checkbox" checked={authorize} disabled={busy || disabled} onChange={event => setAuthorize(event.target.checked)} />允许按所选范围和预算调用当前模型提出修改（可能计费）；仍需保存检查并确认。</label></details>}
      <RequirementCorrectionControls draft={draft} targets={correctionTargets} supplement={supplement} authorized={authorize}
        disabled={busy || disabled || editing.dirty} onTargets={setCorrectionTargets} onSupplement={setSupplement} onSubmit={() => void extract(true)} />
      <RequirementAutoRepair job={repairJob} disabled={busy || disabled || unsaved} authorized={authorize} scope={correctionTargets}
        restoreId={repairRestoreId} onRestoreId={setRepairRestoreId} onStart={limits=>void runAutoRepair(limits)}
        onCancel={()=>void cancelAutoRepair()} onRestore={()=>void runAutoRepair(null,true)}
        onResume={()=>void runAutoRepair(null)} onParent={()=>void returnRepairParent()}
        onContinue={limits=>void runAutoRepair(limits,false,true)}/>
      </WorkbenchPane>
      <WorkbenchPane stages={['confirm']} className="workbench-confirm-sheet">
      {workbench && !draft.resolution_sha256 && !(draft.status === 'needs_outline_confirmation' && draft.ready_to_resolve
        && !draft.recovery?.can_retry_parent && draft.failed_patch === undefined) && <div className="review-confirm-panel" role="status">
        <h4>当前草案还不能确认</h4>
        <p>保存成功只表示新版本已留存。请返回审核概览，处理阻断问题并重新检查。</p>
        {draft.summary && <p>当前仍有 {draft.summary.direct_errors ?? 0} 个直接错误、{draft.summary.unknowns ?? 0} 个未知项；具体是否阻断以审核诊断为准。</p>}
      </div>}
      {draft.status === "resolved_requires_fidelity_review" ? <>
        <p role="status">已知需求已确认并绑定。尚未证明安全，尚未通过保真审核。可提交生成，未解决的必要条件仍可能阻止生成。</p>
        {Boolean(draft.open_questions?.length) && <details><summary>仍待澄清：{draft.open_questions!.length} 类</summary>
          <ul>{draft.open_questions!.map(row => <li key={row.section}>{outlineLabels[row.section] ?? row.section}：{row.question}</li>)}</ul>
          <p>这些问题随需求一起保留，没有被本次确认消除。</p>
        </details>}
        <details><summary>查看固定的六类需求及实际生成输入</summary>
          <pre>{JSON.stringify(draft.semantic_plan, null, 2)}</pre><pre>{JSON.stringify(draft.generation_input, null, 2)}</pre>
        </details>
      </> : draft.status === 'needs_outline_confirmation' && draft.ready_to_resolve
        && !draft.recovery?.can_retry_parent && draft.failed_patch === undefined ? <>
        {draft.issues?.some(issue => issue.authority === 'model_proposal' && issue.issue_id) &&
          <details className="review-model-questions"><summary>处理模型追问（仅在判断为误报时填写依据）</summary>
        {draft.issues?.filter(issue => issue.authority === 'model_proposal' && issue.issue_id).map(issue =>
          <label key={issue.issue_id}>若你判断这是模型误报，请填写具体依据；留空则继续待审核：{issue.question}
            <textarea aria-label={`误报依据 ${issue.target}`} disabled={disabled || busy} maxLength={2000}
              value={issueReasons[issue.issue_id!] ?? ''} onChange={event => {
                setIssueReasons(old => ({...old, [issue.issue_id!]: event.target.value})); setConfirmed(false); onInvalidate();
              }} />
          </label>)}</details>}
        <div className="review-confirm-panel"><h4>完成核对后，确认需求</h4>
        {draft.review_items?.some(item=>item.control) && <p>请先完成上方认证强度／验证依据事项，并等待主机重新检查。</p>}
        {editing.dirty && <p>先保存修改并等待检查返回，再核对新版本并确认。</p>}
        <label><input type="checkbox" checked={confirmed} disabled={disabled || busy || editing.dirty}
          onChange={event => setConfirmed(event.target.checked)} />我确认上述已知内容；未回答问题继续保留未知，不授权模型自行补造。这不代表协议正确或安全。</label>
        <button type="button" disabled={disabled || busy || editing.dirty || !confirmed || draft.status !== 'needs_outline_confirmation' || draft.review_items?.some(item=>item.control)} onClick={() => void confirm()}>2. 确认并固定需求（不立即生成）</button>
        </div>
      </> : !(draft.status === 'extraction_invalid' && availableRequirementCorrections(draft).some(f => f.operation === 'replace')) && <RequirementPartialContent draft={draft} />}
      <div className="workbench-next-action"><WorkbenchGo stage="review">返回审核概览</WorkbenchGo><WorkbenchGo stage="configure">前往生成设置</WorkbenchGo></div>
      </WorkbenchPane>
      </>}
    </>}
  </section>;
}
