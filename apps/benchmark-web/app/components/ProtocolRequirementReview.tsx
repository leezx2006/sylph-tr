"use client";

import { useEffect, useRef, useState } from "react";
import type { SylphApi } from "../lib/api";
import { outlineLabels, outlineResponse, type ClarificationRecord, type OutlineAnswers } from "../lib/requirementClarification";

export function OutlineFields({draft, answers, disabled, onChange}: {
  draft: ClarificationRecord; answers: OutlineAnswers; disabled: boolean;
  onChange: (key: string, value: {text: string; retain_unknown: boolean}) => void;
}) {
  return <div>
    <p>这是可编辑的需求解释，不是证明结论。引文只核对原文位置；确认后仍需独立保真审核。</p>
    {Object.entries(outlineLabels).map(([key, label]) => {
      const section = draft.sections?.[key];
      const answer = answers[key] ?? {text: section?.text ?? "", retain_unknown: false};
      return <fieldset key={key} disabled={disabled}>
        <legend>{label} · {section?.status === "unknown" ? "原文未明确" : "待检查的提取结果"}</legend>
        <label>需求内容<textarea rows={3} maxLength={3000} value={answer.text}
          onChange={event => onChange(key, {...answer, text: event.target.value})} /></label>
        {section?.question && <p>待澄清：{section.question}</p>}
        {section?.source_spans?.length ? <details><summary>对应原文</summary>
          {section.source_spans.map((span, index) => <blockquote key={index}>{span.quote}</blockquote>)}
        </details> : <small>没有原文依据。填写内容将记录为用户补充，不冒充原文提取。</small>}
        <label><input type="checkbox" checked={answer.retain_unknown}
          onChange={event => onChange(key, {...answer, retain_unknown: event.target.checked})} />此项尚不完整，明确保留未知（不授权模型自行补造）</label>
      </fieldset>;
    })}
  </div>;
}

export function ProtocolRequirementReview({api, source, protocolId, provider, model, reasoning, disabled, onApply, onInvalidate}: {
  api: SylphApi; source: string; protocolId: string; provider: string; model: string; reasoning: string;
  disabled: boolean; onApply: (record: ClarificationRecord) => void; onInvalidate: () => void;
}) {
  const [draft, setDraft] = useState<ClarificationRecord | null>(null);
  const [answers, setAnswers] = useState<OutlineAnswers>({});
  const [confirmed, setConfirmed] = useState(false);
  const [authorize, setAuthorize] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [restoreId, setRestoreId] = useState("");
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  async function extract() {
    onInvalidate(); setDraft(null); setAnswers({});
    setBusy(true); setError(""); setConfirmed(false);
    try {
      const result = await api.prepareRequirementClarification({intent: "extract_protocol_requirements", natural_language: source,
        protocol_id: protocolId, task_mode: "synthesize_new", provider, model, reasoning_effort: reasoning, confirm_model_calls: authorize});
      if (!alive.current) return;
      setDraft(result);
      setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(key => [key, {text: result.sections?.[key]?.text ?? "", retain_unknown: false}])));
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "提取失败"); }
    finally { if (alive.current) setBusy(false); }
  }

  async function confirm() {
    if (!draft) return;
    setBusy(true); setError("");
    try {
      const result = await api.resolveRequirementClarification(draft.clarification_id, outlineResponse(draft, answers, confirmed, source));
      if (!alive.current) return;
      setDraft(result); onApply(result);
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "确认失败"); }
    finally { if (alive.current) setBusy(false); }
  }

  async function restore() {
    setBusy(true); setError("");
    try {
      const result = await api.getRequirementClarification(restoreId);
      const boundSource = result.status === "resolved_requires_fidelity_review" ? result.original_source : result.input?.natural_language;
      const boundProtocol = result.generation_input?.protocol_id ?? result.input?.protocol_id;
      if (result.review_kind !== "protocol_requirement_outline" || boundSource !== source || boundProtocol !== protocolId)
        throw new Error("记录不属于当前原文和协议 ID，不能应用。");
      if (!alive.current) return;
      onInvalidate();
      setDraft(result); setConfirmed(false);
      setAnswers(Object.fromEntries(Object.keys(outlineLabels).map(key => [key, {text: result.sections?.[key]?.text ?? "", retain_unknown: false}])));
      if (result.status === "resolved_requires_fidelity_review") onApply(result);
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : "恢复失败"); }
    finally { if (alive.current) setBusy(false); }
  }

  return <section className="requirement-clarification" aria-label="六类需求审核">
    <h3>先整理需求，再生成协议</h3>
    <p>原文 → 自动提取六类草案 → 你确认或补充 → 固定需求版本 → 生成与验证。</p>
    <p>本入口用于设计新协议；忠实建模已有协议请使用高级输入中的固定模型路径，不会自动改写为设计任务。</p>
    {disabled ? <p>已注册任务、导入环境或固定模型沿用原有需求绑定；运行中不能更改需求。</p> : <>
      <label><input type="checkbox" checked={authorize} disabled={busy}
        onChange={event => setAuthorize(event.target.checked)} />允许调用当前模型提取一次草案（{provider === "deepseek" ? "DeepSeek API 会计费" : "使用已配置的 App 模型"}）；此操作不生成协议、不运行证明。</label>
      <button type="button" disabled={busy || !authorize || !source.trim()} onClick={() => void extract()}>
        {busy ? "正在处理…" : "1. 提取六类需求草案"}</button>
      <details><summary>恢复已有需求审核记录</summary>
        <input aria-label="需求审核记录 ID" value={restoreId} onChange={event => setRestoreId(event.target.value)} />
        <button type="button" disabled={busy || !/^[0-9a-f]{24}$/.test(restoreId)} onClick={() => void restore()}>读取并核对原文</button>
      </details>
    </>}
    {error && <p role="alert">{error}</p>}
    {draft && <><p>需求记录：{draft.clarification_id}</p>
      {draft.status === "resolved_requires_fidelity_review" ? <>
        <p role="status">需求已确认并绑定。尚未证明安全，尚未通过保真审核。可使用下方按钮开始生成。</p>
        <details><summary>查看固定的六类需求及实际生成输入</summary>
          <pre>{JSON.stringify(draft.reviewed_sections, null, 2)}</pre><pre>{draft.generation_input?.natural_language}</pre>
        </details>
      </> : <>
        <OutlineFields draft={draft} answers={answers} disabled={disabled || busy}
          onChange={(key, value) => {setAnswers(previous => ({...previous, [key]: value})); setConfirmed(false);}} />
        <label><input type="checkbox" checked={confirmed} disabled={disabled || busy}
          onChange={event => setConfirmed(event.target.checked)} />我已检查这六类解释及未知项，确认作为本次需求版本；这不代表协议正确或安全。</label>
        <button type="button" disabled={disabled || busy || !confirmed} onClick={() => void confirm()}>2. 确认并固定需求（不立即生成）</button>
      </>}
    </>}
  </section>;
}
