"use client";

import { useEffect, useReducer, useRef, useState } from "react";
import {RequirementDraftImport} from './RequirementDraftImport';
import {emptyReviewEdits, reduceReviewEdits, reviewEditingStatus, requireSavedReviewEdits} from '../lib/reviewEditState';
import type { SylphApi } from "../lib/api";
import { outlineLabels, outlineResponse, structuredReviewVersion, structuredReviewResponse, rememberRequirementReview,
  restoreRequirementReview, assertRequirementReviewBinding, availableRequirementCorrections, requirementCorrectionRequest,
  restoreRequirementReviewParent, requirementLocalPatchRequest, requirementExtractionRequest, requirementChoiceRequest,
  ReviewRequestGate, type ReviewItem, type RelationContext, type ClarificationRecord, type OutlineAnswer, type OutlineAnswers } from "../lib/structuredRequirementClarification";
import {StructuredRequirementFields, RequirementRelationEvidence} from './StructuredRequirementFields';

function RequirementDecisionItem({draft, item, disabled, onSubmit}: {
  draft: ClarificationRecord; item: ReviewItem; disabled: boolean;
  onSubmit: (item: ReviewItem, value: string, reason: string, context?: RelationContext) => void;
}) {
  const [value, setValue] = useState('');
  const [reason, setReason] = useState('');
  const [context, setContext] = useState<RelationContext>({producer_role:'',verifier_role:'',kind:'',message_ref:'',state_id:''});
  const plan = draft.semantic_plan ?? {};
  const rows = (name:string): Record<string,unknown>[] => Array.isArray(plan[name]) ? plan[name] as Record<string,unknown>[] : [];
  const roles = rows('roles').map(r=>String(r.role_id));
  const auths = rows('authentications');
  const parties = auths.length === 1 ? `${auths[0].verifier_role} 接受，${auths[0].producer_role} 参与` : '目标验证方接受，被认证方参与（具体关系须另行确认）';
  const fits = (c: NonNullable<ReviewItem['candidates']>[number]) => c.structurally_compatible
    && c.producer_role === context.producer_role && c.verifier_role === context.verifier_role
    && c.kind === context.kind && c.message_ref === context.message_ref && c.state_ids.includes(context.state_id);
  const selectable = item.control === 'authentication_strength' ? item.options?.includes(value)
    : item.candidates?.some(c=>c.verified_ref===value && fits(c));
  const targetRow = Object.values(draft.sections ?? {}).flatMap(s=>s.rows ?? []).find(r=>item.target.startsWith(r.id+'/'));
  return <fieldset disabled={disabled} className="review-object"><legend>{item.question}</legend>
    {item.control === 'authentication_strength' ? <>
      <p>当前草案中的关系：{parties}。这不是自动确定目标主体；这里只选择认证强度，验证依据须单独确认。</p>
      <p>模型建议：{String(item.proposal)}；尚未确定，不会自动采用。</p>
      <label>认证强度<select aria-label="认证强度" value={value} onChange={e=>setValue(e.target.value)}>
        <option value="">尚未选择</option>
        <option value="noninjective_agreement">参与对应：每次接受都存在对应参与</option>
        <option value="injective_agreement">一一对应：不同接受必须对应不同参与</option>
      </select></label>
    </> : <>
      <p>先独立明确目标含义，再关联验证。候选存在不等于它符合原文；当前表示未单独记录目标参与者和会话。</p>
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
    {Boolean(draft.issues?.length) && <details><summary>{`查看全部原始诊断（${draft.issues!.length}）`}</summary>
      <ul>{draft.issues!.map((issue, i) => <li key={i}><small>{issue.authority === 'model_proposal'
        ? '模型提出 · 待人工核查' : issue.authority === 'host_diagnostic' ? '主机检查结果' : '历史信息 · 来源待核查'}</small>
        <span>{issue.question}</span><small>{issue.path ?? issue.target}</small>
        {issue.code && <code>{issue.code}</code>}
        {issue.failure_category && <small>诊断类别：{issue.failure_category}</small>}
        {issue.recovery && <small>建议处理：{{correct_reference: '修正对象引用', provide_source_evidence: '补充或修正原文依据',
          correct_structure: '修正草案结构', clarify_requirement: '澄清未知需求', review_model_question: '核对模型提出的问题',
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
  api: SylphApi<ClarificationRecord>; source: string; protocolId: string; provider: string; model: string; reasoning: string;
  disabled: boolean; onApply: (record: ClarificationRecord) => void; onInvalidate: () => void;
}) {
  const [draft, setDraft] = useState<ClarificationRecord | null>(null);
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
  const [error, setError] = useState("");
  const [restoreId, setRestoreId] = useState("");
  const [restored, setRestored] = useState(false);
  const [storageWarning, setStorageWarning] = useState('');
  const alive = useRef(true);
  const callbacks = useRef({onApply, onInvalidate});
  callbacks.current = {onApply, onInvalidate};
  const requestSerial = useRef(new ReviewRequestGate());
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  useEffect(() => {
    if (!editing.dirty) return;
    const warnUnsaved = (event: BeforeUnloadEvent) => {event.preventDefault(); event.returnValue = '';};
    window.addEventListener('beforeunload', warnUnsaved);
    return () => window.removeEventListener('beforeunload', warnUnsaved);
  }, [editing.dirty]);

  function display(record: ClarificationRecord, wasRestored = false) {
    setDraft(record); setRestored(wasRestored); setRestoreId(record.clarification_id);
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

  function ensureSaved() {
    try {requireSavedReviewEdits(editState); return true;}
    catch (cause) {setError((cause as Error).message); return false;}
  }

  async function remember(record: ClarificationRecord) {
    let saved = false;
    try { saved = await rememberRequirementReview(window.localStorage, api.baseUrl, record); } catch { /* Browser may disable storage entirely. */ }
    if (alive.current) setStorageWarning(saved ? '' : '浏览器无法保存恢复索引，请记下记录编号。结果仍已保存在后端。');
  }

  useEffect(() => {
    requestSerial.current.invalidate();
    if (disabled || !taskMode) { setBusy(false); return; }
    if (editing.dirty) {
      setBusy(false); setError('保留了未保存修改；请先恢复对应原文并保存，或明确撤销修改，再切换需求记录。');
      return;
    }
    let cancelled = false;
    const serial = requestSerial.current.begin()!;
    setBusy(true);
    const recover = async () => {
      try {
        const result = await restoreRequirementReview(window.localStorage, api, source, protocolId, taskMode);
        if (!cancelled && requestSerial.current.isCurrent(serial) && result) display(result, true);
      } catch (cause) {
        if (!cancelled && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '读取上次审核记录失败，可按编号恢复。');
      } finally {
        if (!cancelled && requestSerial.current.isCurrent(serial)) setBusy(false);
        requestSerial.current.finish(serial);
      }
    };
    void recover();
    return () => { cancelled = true; };
    // Parent callbacks and api objects may be recreated on unrelated form renders.
    // Recovery is scoped to the actual backend/source identity, never each render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api.baseUrl, source, protocolId, taskMode, disabled]);

  async function extract(correction = false) {
    if (!ensureSaved()) return;
    const serial = requestSerial.current.begin();
    if (serial === null) return;
    onInvalidate();
    setBusy(true); setError(""); setConfirmed(false);
    try {
      if (correction && !draft) throw new Error('请先读取需要修正的父草案。');
      const body = correction ? requirementCorrectionRequest(draft!, correctionTargets,
        {source, protocolId, taskMode, provider, model, reasoning, authorize, supplement}) : requirementExtractionRequest({
          source, protocolId, taskMode, provider, model, reasoning, authorize});
      const result = await api.prepareRequirementClarification(body);
      assertRequirementReviewBinding(result, source, protocolId, taskMode);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      await remember(result);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      display(result);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : "提取失败；原有草案仍保留。"); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
  }

  async function confirm() {
    if (!draft || !ensureSaved()) return;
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
      const result = await api.getRequirementClarification(restoreId);
      assertRequirementReviewBinding(result, source, protocolId, taskMode);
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
      await remember(result);
      if (!alive.current || !requestSerial.current.isCurrent(serial)) return;
      display(result);
    } catch (cause) { if (alive.current && requestSerial.current.isCurrent(serial)) setError(cause instanceof Error ? cause.message : '保存失败，原草案仍保留'); }
    finally { if (alive.current && requestSerial.current.isCurrent(serial)) setBusy(false); requestSerial.current.finish(serial); }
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
    <h3>先整理需求，再生成协议</h3>
    <p>原文 → 结构化关系草案 → 六类视图审核 → 确定性转换 → 生成与验证。</p>
    <p>先明确任务模式。既有协议可以提取、修正和审阅；后续生成仍需文档合同与固定模型路径，不能降级为新协议设计。</p>
    {disabled ? <p>已注册任务、导入环境或固定模型沿用原有需求绑定；运行中不能更改需求。</p> : <>
      <label>任务模式<select aria-label="任务模式" value={taskMode} disabled={busy || editing.dirty}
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
      <button type="button" disabled={busy || editing.dirty || !taskMode || !authorize || !source.trim()} onClick={() => void extract()}>
        {busy ? "正在处理，请勿重复提交…" : draft ? "重新提取草案（需重新授权）" : "1. 提取六类需求草案"}</button>
      <small className="review-persistence-note">已返回的记录会自动找回；重新提取需单独授权，不会自动再次调用模型。</small>
      <details><summary>恢复已有需求审核记录</summary>
        <input aria-label="需求审核记录 ID" value={restoreId} onChange={event => setRestoreId(event.target.value)} />
        <button type="button" disabled={busy || editing.dirty || !taskMode || !/^[0-9a-f]{24}$/.test(restoreId)} onClick={() => void restore()}>读取并核对原文</button>
      </details>
      <RequirementDraftImport api={api} source={source} protocolId={protocolId} parentId={draft?.clarification_id}
        requestGate={requestSerial.current}
        taskMode={taskMode} disabled={disabled || busy || editing.dirty || !taskMode} onImported={record => {
          onInvalidate();
          display(record); void remember(record);
        }} />
    </>}
    {error && <p role="alert">{error}</p>}
    {storageWarning && <p role="status">{storageWarning}</p>}
    {draft && <><p className="review-record">{restored ? '已从后端恢复记录' : '需求记录'} <code>{draft.clarification_id}</code></p>
      {draft.review_version !== structuredReviewVersion ? <>
        <p role="status">历史文本审核：仅供查看，需重新提取结构化需求，不会自动升级或继承旧证明。</p>
        <pre>{JSON.stringify(draft.reviewed_sections ?? draft.sections, null, 2)}</pre>
      </> : <>
      <RequirementReviewStatus draft={draft} />
      <div className={`review-edit-state review-edit-state-${editing.phase}`} role="status">
        <strong>{{editing: '正在编辑 · 尚未应用', pending_save: '待保存 · 尚未重新检查', saved: '草案已保存 · 尚未确认', confirmed: '需求已确认 · 尚非安全认证'}[editing.phase]}</strong>
        <p>{editing.dirty ? `${editing.bufferCount} 项正在编辑，${editing.editCount} 项待保存。请先应用字段修改，再保存检查，最后确认。`
          : editing.phase === 'confirmed' ? '确认绑定当前需求版本，不代表通过独立保真审核或安全证明。'
          : '当前显示的是后端保存的草案；是否可以确认仍由检查结果决定。'}</p>
        {editing.dirty && <button type="button" disabled={busy || disabled} onClick={() => {
          dispatchEdit({type:'reset'}); setConfirmed(false); setError(''); onInvalidate();
        }}>撤销全部未保存修改</button>}
      </div>
      {draft.untrusted_raw_output && <details><summary>未通过检查的原始输出（仅供诊断，不能用于生成）</summary>
        <pre>{draft.untrusted_raw_output.text}</pre>
        {draft.untrusted_raw_output.truncated && <p>显示已截断；摘要绑定原始完整输出。</p>}
      </details>}
      {Boolean(draft.host_issue_resolutions?.length) && <details><summary>主机已处理的内部命名问题（不代表语义审核）</summary>
        {draft.host_issue_resolutions!.map(row => <p key={row.issue_id}>{row.target} → {row.symbol} · {row.basis}</p>)}
      </details>}
      <RequirementRecoveryControls draft={draft} disabled={busy || disabled || editing.dirty} onParent={() => void recoverParent()} onRecheck={() => void recheck()} />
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
      {draft.status === 'needs_outline_confirmation' && draft.ready_to_resolve
        && !draft.recovery?.can_retry_parent && draft.failed_patch === undefined &&
        <StructuredRequirementFields draft={{...draft, editable_fields: localFields}} edits={edits} buffers={buffers} disabled={disabled || busy}
          onBufferChange={editBuffer} onChange={stageField} />}
      {availableRequirementCorrections(draft).some(f => f.operation === 'replace') && <>
        {draft.status === 'extraction_invalid' && <StructuredRequirementFields draft={{...draft, editable_fields: localFields}}
          edits={edits} buffers={buffers} disabled={busy || disabled} onBufferChange={editBuffer} onChange={stageField} />}
        <details className="review-save-panel" open={Object.keys(edits).length > 0}><summary>保存修改 · 重新检查</summary>
          <p>不调用模型，也不会在这一步确认需求。请为本次修改提供依据。</p>
          <label>本次修改的原文精确依据<textarea disabled={busy || disabled} value={sourceQuote} maxLength={16000}
            onChange={event => setSourceQuote(event.target.value)} /></label>
          <label>或提供待确认的补充说明<textarea disabled={busy || disabled} value={supplement} maxLength={4000}
            onChange={event => setSupplement(event.target.value)} /></label>
          <p>一条依据必须支持本次每个修改；互不相关的修改请分次保存。原文引用只证明位置，不证明含义。</p>
          {editing.bufferCount > 0 && <p role="status">仍有字段输入未应用，暂不能保存或确认。</p>}
          <button type="button" disabled={busy || disabled || editing.bufferCount > 0 || !Object.keys(edits).length || (!sourceQuote.trim() && !supplement.trim())}
            onClick={() => void saveLocal()}>保存为新草案并重新检查</button>
        </details>
      </>}
      <RequirementCorrectionControls draft={draft} targets={correctionTargets} supplement={supplement} authorized={authorize}
        disabled={busy || disabled || editing.dirty} onTargets={setCorrectionTargets} onSupplement={setSupplement} onSubmit={() => void extract(true)} />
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
      </>}
    </>}
  </section>;
}
