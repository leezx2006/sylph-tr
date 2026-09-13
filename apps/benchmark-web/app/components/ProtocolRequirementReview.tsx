"use client";

import { useEffect, useRef, useState } from "react";
import type { SylphApi } from "../lib/api";
import { outlineLabels, outlineResponse, structuredReviewVersion, structuredReviewResponse, rememberRequirementReview,
  restoreRequirementReview, assertRequirementReviewBinding, availableRequirementCorrections, requirementCorrectionRequest,
  restoreRequirementReviewParent, type ClarificationRecord, type OutlineAnswer, type OutlineAnswers } from "../lib/requirementClarification";
import {StructuredRequirementFields, RequirementRelationEvidence} from './StructuredRequirementFields';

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
    extraction_invalid: ['提取结果未通过校验', '模型已返回，但格式、引用或关系未满足要求。这不是协议安全性失败，也不是少勾选确认框。尚未生成协议，未运行 Tamarin。'],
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
    {Boolean(draft.issues?.length) && <details open={!invalid}><summary>{invalid ? '查看具体诊断' : `查看待处理项（${draft.issues!.length}）`}</summary>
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
  return <details><summary>模型辅助的局部修改提议（可选，需单独授权）</summary><fieldset disabled={disabled}>
    <legend>只修改主机允许的所选范围；补正引用和来源也需要重新检查</legend>
    {fields.map(field => <label key={field.target}><input type="checkbox" checked={targets.includes(field.target)}
      onChange={event => onTargets(event.target.checked ? [...targets, field.target] : targets.filter(target => target !== field.target))} />
      {field.description || field.target}<small>{field.target} · {field.operation}</small></label>)}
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
  const [answers, setAnswers] = useState<OutlineAnswers>({});
  const [edits, setEdits] = useState<Record<string, unknown>>({});
  const [issueReasons, setIssueReasons] = useState<Record<string, string>>({});
  const [correctionTargets, setCorrectionTargets] = useState<string[]>([]);
  const [supplement, setSupplement] = useState('');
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
  const requestSerial = useRef(0);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  function display(record: ClarificationRecord, wasRestored = false) {
    setDraft(record); setRestored(wasRestored); setRestoreId(record.clarification_id);
    setConfirmed(false); setAuthorize(false); setEdits({}); setCorrectionTargets([]); setSupplement('');
    setIssueReasons({});
    setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(key => [key, {text: record.sections?.[key]?.text ?? '', clarification_answer: ''}])));
    if (record.status === 'resolved_requires_fidelity_review' && record.review_version === structuredReviewVersion
        && !record.recovery?.can_retry_parent && record.failed_patch === undefined) callbacks.current.onApply(record);
    else callbacks.current.onInvalidate();
  }

  async function remember(record: ClarificationRecord) {
    let saved = false;
    try { saved = await rememberRequirementReview(window.localStorage, api.baseUrl, record); } catch { /* Browser may disable storage entirely. */ }
    if (alive.current) setStorageWarning(saved ? '' : '浏览器无法保存恢复索引，请记下记录编号。结果仍已保存在后端。');
  }

  useEffect(() => {
    if (disabled) return;
    let cancelled = false;
    const serial = ++requestSerial.current;
    setBusy(true);
    const recover = async () => {
      try {
        const result = await restoreRequirementReview(window.localStorage, api, source, protocolId);
        if (!cancelled && serial === requestSerial.current && result) display(result, true);
      } catch (cause) {
        if (!cancelled && serial === requestSerial.current) setError(cause instanceof Error ? cause.message : '读取上次审核记录失败，可按编号恢复。');
      } finally {
        if (!cancelled && serial === requestSerial.current) setBusy(false);
      }
    };
    void recover();
    return () => { cancelled = true; };
    // Parent callbacks and api objects may be recreated on unrelated form renders.
    // Recovery is scoped to the actual backend/source identity, never each render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [api.baseUrl, source, protocolId, disabled]);

  async function extract(correction = false) {
    const serial = ++requestSerial.current;
    onInvalidate();
    setBusy(true); setError(""); setConfirmed(false);
    try {
      if (correction && !draft) throw new Error('请先读取需要修正的父草案。');
      const body = correction ? requirementCorrectionRequest(draft!, correctionTargets,
        {source, protocolId, provider, model, reasoning, authorize, supplement}) : {intent: "extract_protocol_requirements", natural_language: source,
        protocol_id: protocolId, task_mode: "synthesize_new", provider, model, reasoning_effort: reasoning, confirm_model_calls: authorize,
      };
      const result = await api.prepareRequirementClarification(body);
      assertRequirementReviewBinding(result, source, protocolId);
      await remember(result);
      if (!alive.current || serial !== requestSerial.current) return;
      display(result);
    } catch (cause) { if (alive.current && serial === requestSerial.current) setError(cause instanceof Error ? cause.message : "提取失败；原有草案仍保留。"); }
    finally { if (alive.current && serial === requestSerial.current) setBusy(false); }
  }

  async function confirm() {
    if (!draft) return;
    setBusy(true); setError("");
    try {
      const result = await api.resolveRequirementClarification(draft.clarification_id,
        draft.review_version === structuredReviewVersion ? structuredReviewResponse(draft, edits, confirmed, source, issueReasons) : outlineResponse(draft, answers, confirmed, source));
      await remember(result);
      if (!alive.current) return;
      display(result);
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "确认失败"); }
    finally { if (alive.current) setBusy(false); }
  }

  async function restore() {
    ++requestSerial.current;
    setBusy(true); setError("");
    try {
      const result = await api.getRequirementClarification(restoreId);
      assertRequirementReviewBinding(result, source, protocolId);
      await remember(result);
      if (!alive.current) return;
      display(result, true);
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "恢复失败"); }
    finally { if (alive.current) setBusy(false); }
  }

  async function revise() {
    if (!draft) return;
    setBusy(true); setError(''); onInvalidate();
    try {
      const result = await api.prepareRequirementClarification({intent: 'revise_structured_review', clarification_id: draft.clarification_id});
      await remember(result);
      if (!alive.current) return;
      display(result);
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : '创建新版本失败'); }
    finally { if (alive.current) setBusy(false); }
  }

  async function recoverParent() {
    if (!draft) return;
    const serial = ++requestSerial.current;
    setBusy(true); setError(''); onInvalidate();
    try {
      const result = await restoreRequirementReviewParent(api, draft, source, protocolId);
      if (!alive.current || serial !== requestSerial.current) return;
      await remember(result); display(result, true);
    } catch (cause) { if (alive.current && serial === requestSerial.current) setError(cause instanceof Error ? cause.message : '读取父草案失败，当前失败记录仍保留。'); }
    finally { if (alive.current && serial === requestSerial.current) setBusy(false); }
  }

  async function recheck() {
    if (!draft || draft.status !== 'needs_revalidation') return;
    const serial = ++requestSerial.current;
    setBusy(true); setError(''); onInvalidate();
    try {
      const result = await api.prepareRequirementClarification({intent: 'revalidate_structured_review', clarification_id: draft.clarification_id});
      assertRequirementReviewBinding(result, source, protocolId);
      if (!alive.current || serial !== requestSerial.current) return;
      await remember(result); display(result);
    } catch (cause) { if (alive.current && serial === requestSerial.current) setError(cause instanceof Error ? cause.message : '重新检查失败，历史记录仍保留。'); }
    finally { if (alive.current && serial === requestSerial.current) setBusy(false); }
  }

  return <section className="requirement-clarification protocol-review" aria-label="六类需求审核" aria-busy={busy}>
    <h3>先整理需求，再生成协议</h3>
    <p>原文 → 结构化关系草案 → 六类视图审核 → 确定性转换 → 生成与验证。</p>
    <p>本入口用于设计新协议；忠实建模已有协议请使用高级输入中的固定模型路径，不会自动改写为设计任务。</p>
    {disabled ? <p>已注册任务、导入环境或固定模型沿用原有需求绑定；运行中不能更改需求。</p> : <>
      <label><input type="checkbox" checked={authorize} disabled={busy}
        onChange={event => setAuthorize(event.target.checked)} />允许调用当前模型提取一次草案（{provider === "deepseek" ? "DeepSeek API 会计费" : "使用已配置的 App 模型"}）；此操作不生成协议、不运行证明。</label>
      <button type="button" disabled={busy || !authorize || !source.trim()} onClick={() => void extract()}>
        {busy ? "正在处理，请勿重复提交…" : draft ? "重新提取草案（需重新授权）" : "1. 提取六类需求草案"}</button>
      <small className="review-persistence-note">已返回的记录会自动找回；重新提取需单独授权，不会自动再次调用模型。</small>
      <details><summary>恢复已有需求审核记录</summary>
        <input aria-label="需求审核记录 ID" value={restoreId} onChange={event => setRestoreId(event.target.value)} />
        <button type="button" disabled={busy || !/^[0-9a-f]{24}$/.test(restoreId)} onClick={() => void restore()}>读取并核对原文</button>
      </details>
    </>}
    {error && <p role="alert">{error}</p>}
    {storageWarning && <p role="status">{storageWarning}</p>}
    {draft && <><p className="review-record">{restored ? '已从后端恢复记录' : '需求记录'} <code>{draft.clarification_id}</code></p>
      {draft.review_version !== structuredReviewVersion ? <>
        <p role="status">历史文本审核：仅供查看，需重新提取结构化需求，不会自动升级或继承旧证明。</p>
        <pre>{JSON.stringify(draft.reviewed_sections ?? draft.sections, null, 2)}</pre>
      </> : <>
      <RequirementReviewStatus draft={draft} />
      <RequirementRecoveryControls draft={draft} disabled={busy || disabled} onParent={() => void recoverParent()} onRecheck={() => void recheck()} />
      {Boolean(draft.issue_decisions?.length) && <details><summary>人工处理记录（不是保真认证）</summary>
        <ul>{draft.issue_decisions!.map(row => <li key={row.issue_id}>{row.reason}<small>{row.issue_id}</small></li>)}</ul>
      </details>}
      {draft.resolution_sha256 && <button type="button" disabled={busy || disabled} onClick={() => void revise()}>继续补充：创建新需求版本（不调用模型，不覆盖旧记录）</button>}
      <RequirementCorrectionControls draft={draft} targets={correctionTargets} supplement={supplement} authorized={authorize}
        disabled={busy || disabled} onTargets={setCorrectionTargets} onSupplement={setSupplement} onSubmit={() => void extract(true)} />
      {Boolean(draft.correction_audit?.length) && <details open><summary>待确认的局部差异（尚未固定）</summary>
        {draft.correction_audit!.map(row => <div key={row.target}><p>{row.target}</p><pre>{JSON.stringify(row.before_value)} → {JSON.stringify(row.value)}</pre></div>)}
      </details>}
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
        {draft.issues?.filter(issue => issue.authority === 'model_proposal' && issue.issue_id).map(issue =>
          <label key={issue.issue_id}>若你判断这是模型误报，请填写具体依据；留空则继续待审核：{issue.question}
            <textarea aria-label={`误报依据 ${issue.target}`} disabled={disabled || busy} maxLength={2000}
              value={issueReasons[issue.issue_id!] ?? ''} onChange={event => {
                setIssueReasons(old => ({...old, [issue.issue_id!]: event.target.value})); setConfirmed(false); onInvalidate();
              }} />
          </label>)}
        <StructuredRequirementFields draft={draft} edits={edits} disabled={disabled || busy || draft.status !== 'needs_outline_confirmation'}
          onChange={(target, value) => {setEdits(previous => ({...previous, [target]: value})); setConfirmed(false); onInvalidate();}} />
        <label><input type="checkbox" checked={confirmed} disabled={disabled || busy}
          onChange={event => setConfirmed(event.target.checked)} />我确认上述已知内容；未回答问题继续保留未知，不授权模型自行补造。这不代表协议正确或安全。</label>
        <button type="button" disabled={disabled || busy || !confirmed || draft.status !== 'needs_outline_confirmation'} onClick={() => void confirm()}>2. 确认并固定需求（不立即生成）</button>
      </> : <RequirementPartialContent draft={draft} />}
      </>}
    </>}
  </section>;
}
