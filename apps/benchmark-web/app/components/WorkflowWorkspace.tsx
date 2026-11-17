"use client";

import { useState, type KeyboardEvent } from "react";
import { buildWorkspace, record, rows, text, type Artifact } from "../lib/workflowWorkspace";
import { executionResultDisplay, workflowResultDisplay } from "../lib/strictVerdict";
import { GraphPathList } from "./WorkflowPipeline";
import type { RagGraphPath } from "../types";

const statusLabels: Record<string, string> = { active: "正在执行", stopped: "已停止", available: "可查看产物", pending: "尚无产物", skipped: "未启用" };
const executionLabels: Record<string, string> = { idle: "等待提交", queued: "排队中", running: "执行中", submitting: "提交中", cancelling: "正在取消", cancelled: "已取消", failed: "执行失败", rejected: "已拒绝", timeout: "已超时", interrupted: "已中断", awaiting_fidelity: "等待保真审核" };
const content = (value: unknown) => typeof value === "string" ? value : JSON.stringify(value, null, 2);

function RequirementAlignment({ value }: { value: unknown }) {
  const report = record(value);
  if (!Object.keys(report).length) return null;
  const coverage = record(report.coverage), statements = rows(coverage.statements), gaps = rows(coverage.unclassified_spans);
  const labels: Record<string, string> = { conflict: "存在冲突", mismatch: "存在冲突", needs_review: "待审核", pending: "待审核", unmapped: "未映射", not_aligned: "尚未对照", explicit_fields_match: "已检查的显式字段相符", matched: "已检查的显式字段相符" };
  return <section className="workspace-artifact" aria-label="需求与输出对照">
    <header><h3>需求与输出对照</h3><strong>{labels[text(report.status)] ?? "待审核"}</strong></header>
    <p>这里只核对能够明确比较的字段，不能据此认定语义保真或协议安全。</p>
    {rows(report.diagnostics).map((item, index) => <article key={`diagnostic-${index}`}>
      <strong>存在冲突 · {Array.isArray(item.fact_ids) ? item.fact_ids.join("、") : ""} · {text(item.field)}</strong>
      {rows(record(item.source).spans).map((span, i) => <blockquote key={i}>{text(span.quote)}</blockquote>)}
    </article>)}
    <details><summary>查看原文与输出的对应情况（{statements.length} 项）</summary>
      {statements.map((item, index) => <article key={text(item.statement_id) || index}>
        <strong>{labels[text(item.output_status)] ?? "待审核"}</strong>
        {rows(record(item.source).spans).map((span, i) => <blockquote key={i}>{text(span.quote)}</blockquote>)}
        <p>关联事实：{Array.isArray(item.fact_ids) && item.fact_ids.length ? item.fact_ids.join("、") : "尚无映射"}</p>
        {rows(item.output_locations).length ? <details><summary>查看对应输出位置</summary>{rows(item.output_locations).map((location, i) => <p key={i}><code>{text(location.artifact)} {text(location.pointer)}</code></p>)}</details> : <p>尚无可定位的输出。</p>}
      </article>)}
    </details>
    {gaps.length > 0 && <p>尚有 {gaps.length} 处原文未归类，请在需求审核中核对。</p>}
  </section>;
}

function SketchFlow({ value }: { value: unknown }) {
  const plan = record(value);
  const steps = rows(plan.steps ?? plan.transitions);
  const skeleton = record(plan.frozen_skeleton);
  const messages = Array.isArray(skeleton.message_flow) ? skeleton.message_flow : [];
  if (!steps.length && !messages.length) return null;
  const actionLabels: Record<string, string> = { fresh: "生成新鲜值", receive: "接收消息", send: "发送消息", sign: "签名", verify: "验证签名", verify_signature: "验证签名", build_message: "构造消息", build_tuple: "构造元组", build_transcript: "构造会话记录", emit_event: "记录事件", emit: "记录事件", create_state: "保存状态", consume_state: "消费状态", read_state: "读取状态", bind_identity: "绑定身份", bind_context: "绑定上下文" };
  return <ol className="artifact-flow" aria-label="协议草图步骤">{(steps.length ? steps : messages).map((item, index) => {
    const step = record(item);
    const actions = rows(step.actions ?? step.operations);
    if (!actions.length && Object.keys(record(step.action)).length) actions.push(record(step.action));
    return <li key={index}><span>{String(index + 1).padStart(2, "0")}</span><div><strong>{text(step.role ?? step.actor ?? step.sender) || "协议步骤"}{text(step.receiver) && <span className="sketch-receiver"> → {text(step.receiver)}</span>}</strong><p>{typeof item === "string" ? item : text(step.step_id ?? step.id) || `步骤 ${index + 1}`}</p>
      {actions.length ? <div className="sketch-actions">{actions.map((action, i) => <span key={i}><b>{actionLabels[text(action.kind)] ?? (text(action.kind) || "协议动作")}</b><code>{text(action.message_id ?? action.event_id ?? action.state_id ?? action.value_id ?? action.result ?? action.output)}</code></span>)}</div> : <code>{typeof step.action === "string" ? actionLabels[step.action] ?? step.action : text(step.kind ?? step.operation) || content(step)}</code>}
    </div></li>;
  })}</ol>;
}

function ArtifactCard({ artifact }: { artifact: Artifact }) {
  const extension = artifact.key === "model_spthy" ? "spthy" : typeof artifact.value === "string" ? "txt" : "json";
  return <article className="workspace-artifact" id={`workflow-artifact-${artifact.key}`}>
    <header><div><small>{artifact.owner}</small><h4>{artifact.title}</h4></div><a download={`${artifact.key}.${extension}`} href={`data:text/plain;charset=utf-8,${encodeURIComponent(content(artifact.value))}`}>下载产物</a></header>
    {["semantic_action_plan", "protocol_dsl", "sketch"].includes(artifact.key) ? <SketchFlow value={artifact.value} /> : null}
    {["signature_goal", "requirement_semantic_plan", "requirement_analysis", "protocol_intent"].includes(artifact.key) ? <CandidateSummary value={artifact.value} /> : null}
    {artifact.key === "proofs" ? <ProofSummary value={artifact.value} /> : null}
    <details><summary>查看完整内容</summary><pre>{content(artifact.value)}</pre></details>
  </article>;
}

function CandidateSummary({ value }: { value: unknown }) {
  const plan = record(value);
  const readable = (value: unknown): string => typeof value === "string" ? value : text(record(value).name ?? record(value).role_id ?? record(value).id ?? record(value).kind);
  const roles = Array.isArray(plan.roles) ? plan.roles.map(readable).filter(Boolean) : [plan.signer, plan.verifier].map(readable).filter(Boolean);
  const goals = Array.isArray(plan.security_goals) ? plan.security_goals.map(readable).filter(Boolean) : [];
  const labels: Record<string, string> = { exists_trace: "协议可执行", secrecy: "保密性", injective_agreement: "注入式一致性", noninjective_agreement: "非注入式一致性", authentication_evidence: "认证证据", session_key_consistency: "会话密钥一致性" };
  const summaries = [["协议", text(plan.protocol_id ?? plan.protocol_name)], ["参与角色", roles.join(" · ")], ["安全目标", goals.map(goal => labels[goal] ?? goal).join(" · ")]].filter(([, value]) => value);
  if (!summaries.length) return null;
  return <dl className="candidate-summary" aria-label="候选需求摘要">{summaries.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>;
}

function ProofSummary({ value }: { value: unknown }) {
  const proofs = rows(value);
  if (!proofs.length) return null;
  const labels: Record<string, string> = { verified: "已证明", falsified: "发现反例", timeout: "验证超时", unknown: "尚无结论", tool_error: "验证器异常", pending: "等待验证", running: "正在验证", cancelled: "已取消" };
  return <div className="proof-summary" aria-label="逐项性质观察结果">{proofs.map((proof, index) => <div key={text(proof.lemma) || index}><strong>{text(proof.lemma) || `性质 ${index + 1}`}</strong><span data-outcome={text(proof.status)}>{labels[text(proof.status)] ?? (text(proof.status) || "尚无结论")}</span></div>)}<p>这里展示各项性质的观察结果，最终验收以任务判定为准。</p></div>;
}

type WorkspaceData = ReturnType<typeof buildWorkspace>;

export function WorkflowDetail({ data, panel, lane = "semantic_action", onNavigate }: {
  data: WorkspaceData; panel: string; lane?: string; onNavigate?: (panel: string) => void;
}) {
  const step = data.steps.find(item => item.id === panel);
  const verdict = workflowResultDisplay(data.workflow);
  if (panel === "repairs") return <section className="evidence-detail"><header className="evidence-detail-heading"><div><h3>本次任务的修复记录</h3><p>后端返回的修改原因与处理过程；修复是否有效，以重新验证的结果为准。</p></div></header>{data.repairs.map(item => <ArtifactCard key={item.key} artifact={item} />)}</section>;
  if (panel === "artifacts") return <section className="evidence-detail">
    <header className="evidence-detail-heading"><div><span>本次运行 · {data.artifacts.length} 项</span><h3>产物目录</h3><p>每项内容都标明生成方和所在阶段。</p></div></header>
    <div className="studio-artifact-list">{data.artifacts.length ? data.artifacts.map(artifact => <button type="button" key={artifact.key} disabled={!onNavigate} onClick={() => onNavigate?.(artifact.step)}>
      <div><strong>{artifact.title}</strong><small>{artifact.owner} · {data.steps.find(step => step.id === artifact.step)?.title}</small></div><span aria-hidden="true">↗</span>
    </button>) : <p className="workflow-empty">此任务尚未返回产物。</p>}</div>
  </section>;
  if (panel === "model_calls") return <section className="evidence-detail" id="workflow-model-calls">
    <header className="evidence-detail-heading"><div><span>调用记录 · {data.calls.length} 次</span><h3>大语言模型调用</h3><p>{data.modelNote}</p></div></header>
    {data.calls.map((call, index) => <details className="model-call" key={text(call.call_id) || index}>
      <summary><strong>{text(call.model) || "模型未记录"}</strong> · {text(call.node ?? call.langgraph_node) || "节点未记录"} · {call.success === true ? "响应已返回" : "调用未成功"}</summary>
      <dl><div><dt>用途</dt><dd>{text(call.purpose) || "未记录"}</dd></div><div><dt>调用标识</dt><dd>{text(call.call_id ?? call.model_call_id)}</dd></div><div><dt>用量 / 耗时</dt><dd>{typeof call.total_tokens === "number" ? `${call.total_tokens} tokens` : "用量未返回"} / {typeof call.duration_seconds === "number" ? `${call.duration_seconds.toFixed(1)} 秒` : "耗时未返回"}</dd></div><div><dt>证据存放位置</dt><dd>{text(call.artifact_directory) || "后端未公开文件位置"}</dd></div></dl>
      <pre>{content(call)}</pre>
    </details>)}
    <p className="evidence-footnote">生成内容可在「需求理解」和「草图与动作计划」中查看。</p>
  </section>;
  if (!step) return null;
  return <section className="evidence-detail" id={`workflow-section-${step.id}`}>
    <header className="evidence-detail-heading"><div><span>阶段 {data.steps.indexOf(step) + 1} / {data.steps.length}</span><h3>{step.title}</h3><p>{step.description}</p></div><span className={`workflow-stage-state ${step.status}`}>{statusLabels[step.status]}</span></header>
    {step.id === "requirements" && data.calls.length > 0 ? <div className="generation-context"><div><span>本次模型调用</span><strong>{[...new Set(data.calls.map(call => text(call.model)).filter(Boolean))].join(" · ") || "模型名称未记录"}</strong><p>{data.modelNote}</p></div><button type="button" onClick={() => onNavigate?.("model_calls")} disabled={!onNavigate}>查看 {data.calls.length} 次调用 ↗</button></div> : null}
    {step.id === "retrieval" ? <div id="workflow-knowledge"><p className="evidence-footnote">{data.ragNote}</p>{data.knowledge.length ? data.knowledge.map((item, index) => <article className="knowledge-card" key={`${item.id}-${index}`}>
      <header><div><small>{item.kind}</small><h4>{item.title}</h4></div><span className={item.calls.length ? "knowledge-bound" : "knowledge-unbound"}>{item.calls.length ? "已送入模型" : "尚无调用绑定证据"}</span></header>
      <dl><div><dt>知识标识</dt><dd><code>{item.id}</code></dd></div><div><dt>来源</dt><dd>{item.source}</dd></div><div><dt>内容指纹</dt><dd><code>{item.sourceHash || "后端未返回"}</code></dd></div><div><dt>绑定调用</dt><dd>{item.calls.join("、") || "未确认"}</dd></div></dl>
      {item.value.text ? <pre>{text(item.value.text)}</pre> : <pre>{content(item.value.contract ?? item.value)}</pre>}
      {Array.isArray(item.value.graph_paths) && item.value.graph_paths.length ? <GraphPathList paths={item.value.graph_paths as RagGraphPath[]} /> : null}
    </article>) : <p className="workflow-empty">{step.status === "skipped" ? "此运行路径无需检索知识。" : "后端尚未返回检索条目。独立检索页面的结果不会当成本次调用证据。"}</p>}</div> : null}
    {step.artifacts.map(artifact => <ArtifactCard artifact={artifact} key={artifact.key} />)}
    {!step.artifacts.length && !["retrieval", "result"].includes(step.id) ? <div className="stage-empty"><span aria-hidden="true">{String(data.steps.indexOf(step) + 1).padStart(2, "0")}</span><h4>{step.status === "active" ? "正在处理这个阶段" : "此阶段还没有返回产物"}</h4><p>{step.status === "active" ? "后端返回内容后会自动更新，您也可以查看其他阶段。" : step.id === "sketch" && lane === "sketch" ? "提交草图后，这里会展示固定骨架与填充结果。" : "这里保留该阶段的位置，不会把缺少证据的步骤标为完成。"}</p></div> : null}
    {step.id === "compile" && data.workflow.workflow_id && !data.artifacts.some(a => a.key === "model_spthy") ? <p className="evidence-footnote">当前接口未返回候选模型源码。后端严格验收通过后，可在「查看结果」下载模型。</p> : null}
    {step.id === "result" ? <div className="workflow-verdict"><strong>{verdict.label}</strong><p>{verdict.reason}</p></div> : null}
  </section>;
}

export function WorkflowWorkspace({ workflow, lane = "semantic_action", initialPanel }: { workflow?: unknown; lane?: string; initialPanel?: string }) {
  const data = buildWorkspace(workflow);
  const id = text(data.workflow.workflow_id);
  const [selection, setSelection] = useState<{ workflowId: string; id: string } | null>(initialPanel ? { workflowId: id, id: initialPanel } : null);
  const following = selection?.workflowId !== id;
  const selected = following ? data.current ?? "input" : selection.id;
  const execution = executionResultDisplay(data.state);
  const tabs = [...data.steps.map(step => ({ id: step.id as string, title: step.title, detail: statusLabels[step.status], status: step.status })),
    { id: "model_calls", title: "模型调用", detail: `${data.calls.length} 次调用记录`, status: "resource" },
    { id: "artifacts", title: "产物目录", detail: `${data.artifacts.length} 项内容`, status: "resource" },
    ...(data.repairs.length > 0 ? [{ id: "repairs", title: "修复记录", detail: "本次修改与重验", status: "resource" }] : [])];
  const choose = (panel: string) => setSelection({ workflowId: id, id: panel });
  function moveTab(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const next = event.key === "ArrowDown" ? (index + 1) % tabs.length : event.key === "ArrowUp" ? (index + tabs.length - 1) % tabs.length : event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : -1;
    if (next < 0) return;
    event.preventDefault();
    choose(tabs[next].id);
    document.getElementById(`workflow-tab-${tabs[next].id}`)?.focus();
  }
  return <section className="workflow-workspace evidence-workbench" aria-label="流程与产物">
    <header className="evidence-run-heading"><div><span className={`runtime-dot state-${data.state}`} /><h2>流程与产物</h2><strong role="status" aria-live="polite">{execution.label ?? executionLabels[data.state] ?? data.state}</strong></div><code title={id}>{id || "尚未创建任务"}</code></header>
    <div className={`evidence-current activity-banner ${data.activity.live ? "is-live" : ""}`}>
      <div className="activity-symbol" aria-hidden="true"><i /><i /><i /></div>
      <div className="activity-copy"><span>当前阶段 · {data.steps.find(step => step.id === data.current)?.title ?? "等待后台更新"}</span><strong key={data.activity.title} role="status" aria-live="polite">{data.activity.title}</strong><small>{data.activity.description}</small></div>
      <button type="button" aria-pressed={following} onClick={() => setSelection(null)}>{following ? "正在跟随进度" : "跟随当前步骤"}</button>
    </div>
    {data.workflow.error || data.workflow.terminal_reason ? <p className="workflow-reason">{text(data.workflow.error ?? data.workflow.terminal_reason)}</p> : null}
    <details className="activity-record"><summary>后台运行位置与更新时间</summary><dl><div><dt>运行节点</dt><dd><code>{data.activity.node || "后端尚未返回"}</code></dd></div><div><dt>最近更新</dt><dd>{data.activity.updatedAt || "后端尚未返回时间"}</dd></div></dl></details>
    <RequirementAlignment value={data.workflow.layer1_output_alignment} />
    {rows(data.workflow.clarification_items).length > 0 && <section aria-label="需要补充需求">
      <h3>{data.workflow.requirement_outcome === "unsupported" ? "当前表示能力不足" : "需要补充需求"}</h3>
      <p>请按下面的定位核对需求，并创建新的审核版本。这不是协议安全结论。</p>
      {rows(data.workflow.clarification_items).map((item, index) => <article key={index}>
        <strong>{text(record(item.target).id)} · {text(record(item.target).field)}</strong><p>{text(item.reason)}</p>
        {rows(record(item.source).spans).map((span, spanIndex) => <blockquote key={spanIndex}>{text(span.quote)}</blockquote>)}
      </article>)}
    </section>}
    <div className="evidence-split"><aside className="evidence-navigation"><p>运行阶段</p><div role="tablist" aria-label="阶段与证据" aria-orientation="vertical">
      {tabs.map((tab, index) => <button key={tab.id} id={`workflow-tab-${tab.id}`} type="button" role="tab" aria-controls="workflow-detail" aria-selected={selected === tab.id} aria-current={data.current === tab.id ? "step" : undefined} tabIndex={selected === tab.id ? 0 : -1} className={`evidence-nav-item ${tab.status}`} onClick={() => choose(tab.id)} onKeyDown={event => moveTab(event, index)}>
        <span className="evidence-nav-number">{index < data.steps.length ? String(index + 1).padStart(2, "0") : index === data.steps.length ? "AI" : "↗"}</span><div><strong>{tab.title}</strong><small>{tab.detail}</small></div>{data.current === tab.id ? <i aria-hidden="true" /> : null}
      </button>)}
    </div><p className="evidence-nav-note">阶段状态以当前后端记录为准；检索和修复可重复发生。</p></aside>
      <div className="evidence-content" id="workflow-detail" role="tabpanel" aria-labelledby={`workflow-tab-${selected}`} tabIndex={0}><WorkflowDetail key={`${id}-${selected}`} data={data} panel={selected} lane={lane} onNavigate={choose} /></div>
    </div>
  </section>;
}
