"use client";

import { useRef, useState } from "react";
import type { SylphApi } from "../lib/api";
import { clarificationResponse, type ClarificationRecord } from "../lib/requirementClarification";

export function ClarificationQuestions({ draft, choices, onChoice, disabled }: {
  draft: ClarificationRecord; choices: Record<string, string>;
  onChoice: (id: string, option: string) => void; disabled: boolean;
}) {
  return <div>
    <p>选项是待确认的解释，不是安全建议；确认后仍需独立保真审核。</p>
    <details><summary>已声明的固定要求（此处不可修改）</summary>
      <ul>{draft.fixed_requirements?.map(row => <li key={row.id}>{row.id}：{JSON.stringify(row.expected)}</li>)}</ul>
    </details>
    {(draft.host_determined?.length ?? 0) > 0 && <details><summary>已由声明约束确定</summary>
      <p>仅指有限域中只有一个选项，不表示系统已理解完整协议。</p>
      <ul>{draft.host_determined?.map(row => <li key={row.id}>{row.id}：{JSON.stringify(row.value)}</li>)}</ul>
    </details>}
    {draft.questions?.map(q => <fieldset key={q.id} disabled={disabled}>
      <legend>{q.question}</legend>
      <p>原文：{q.source_spans.map(s => s.quote).join(" / ")}</p>
      <small>绑定位置：{JSON.stringify(q.target)}</small>
      {q.options.map(option => <label key={option.id}>
        <input type="radio" name={`clarification-${q.id}`} value={option.id} checked={choices[q.id] === option.id}
          onChange={() => onChoice(q.id, option.id)} />{option.label}
        <small>实际约束值：{JSON.stringify(option.value)}</small>
      </label>)}
    </fieldset>)}
    {(draft.blockers?.length ?? 0) > 0 && <div role="alert">
      <p>仍需需求分析，不能通过确认消除以下缺口：</p>
      <ul>{draft.blockers?.map(row => <li key={row.id}>{row.id}：{row.description ?? row.reason}</li>)}</ul>
    </div>}
  </div>;
}

export function RequirementClarification({ api, source, disabled, onApply }: {
  api: SylphApi; source: string; disabled: boolean; onApply: (record: ClarificationRecord) => void;
}) {
  const [draft, setDraft] = useState<ClarificationRecord | null>(null);
  const [choices, setChoices] = useState<Record<string, string>>({});
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [restoreId, setRestoreId] = useState("");
  const requestSerial = useRef(0);

  async function run(action: () => Promise<ClarificationRecord>) {
    const serial = ++requestSerial.current;
    setBusy(true); setError("");
    try {
      const result = await action();
      if (serial === requestSerial.current) { setDraft(result); setChoices({}); setConfirmed(false); }
    } catch (cause) {
      if (serial === requestSerial.current) setError(cause instanceof Error ? cause.message : "澄清失败");
    } finally { if (serial === requestSerial.current) setBusy(false); }
  }

  return <details className="requirement-clarification">
    <summary>先澄清草图中的待决策项（不调用模型）</summary>
    <p>导入已有文档合同及候选解释，逐项确认后生成新的需求版本。不会猜测任意原文中未标注的歧义，也不会自动注册任务。</p>
    {disabled && <p role="status">已注册任务、固定模型或运行中的任务不可在这里改变需求。请先准备独立的新任务。</p>}
    <label>来源合同与解释选项 JSON<input type="file" accept=".json,application/json" disabled={disabled || busy}
      onChange={event => {
        const file = event.target.files?.[0];
        if (file) void run(async () => {
          if (file.size > 2_000_000) throw new Error("澄清文件过大。");
          const input: unknown = JSON.parse(await file.text());
          if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("需要来源绑定的 JSON 对象。");
          return api.prepareRequirementClarification(input as Record<string, unknown>);
        });
      }} /></label>
    <button type="button" disabled={disabled || busy || !source.trim()}
      onClick={() => void run(() => api.prepareRequirementClarification({ natural_language: source }))}>
      检查当前原文是否已有可澄清合同
    </button>
    <small>仅有原文时会返回“需要需求分析”，不会宣称没有歧义。</small>
    <label>恢复澄清记录<input value={restoreId} onChange={event => setRestoreId(event.target.value)} placeholder="24 位记录 ID" /></label>
    <button type="button" disabled={busy || !/^[0-9a-f]{24}$/.test(restoreId)}
      onClick={() => void run(() => api.getRequirementClarification(restoreId))}>读取记录</button>
    {error && <p role="alert">{error}</p>}
    {draft && <>
      <p>记录 ID：{draft.clarification_id}</p>
      {draft.status === "resolved_requires_fidelity_review" ? <>
        <p>用户已确认，尚未通过保真审核，也尚未执行协议证明。</p>
        <details><summary>查看确认后的完整需求</summary><pre>{draft.generation_input?.natural_language}</pre></details>
        <button type="button" disabled={disabled || busy || draft.generation_input?.task_mode !== "synthesize_new"}
          onClick={() => onApply(draft)}>应用到当前生成表单（不立即运行）</button>
        {draft.generation_input?.task_mode === "model_existing" && <p>已有协议仍需绑定完整环境和固定动作计划；澄清不能启用设计搜索。</p>}
      </> : <>
        <ClarificationQuestions draft={draft} choices={choices} disabled={disabled || busy}
          onChoice={(id, value) => { setChoices(previous => ({ ...previous, [id]: value })); setConfirmed(false); }} />
        <label><input type="checkbox" checked={confirmed} disabled={disabled || busy || !draft.ready_to_resolve}
          onChange={event => setConfirmed(event.target.checked)} />我确认这些解释作为新的需求补充；这不代表协议已被证明安全。</label>
        <button type="button" disabled={disabled || busy || !confirmed || !draft.ready_to_resolve
          || (draft.questions ?? []).some(q => !choices[q.id])}
          onClick={() => void run(() => api.resolveRequirementClarification(draft.clarification_id, clarificationResponse(draft, choices, confirmed)))}>确认并绑定需求版本</button>
      </>}
    </>}
  </details>;
}
