"use client";
import {RepairProgress} from "./RepairProgress";
import {retrievalDeliveryLabel, workflowReasonLabel} from "../lib/workflowContract";

import { useState, type KeyboardEvent } from "react";
import { buildWorkspace, record, rows, text, type Artifact } from "../lib/workflowWorkspace";
import { executionResultDisplay, workflowResultDisplay } from "../lib/strictVerdict";
import { GraphPathList } from "./WorkflowPipeline";
import type { RagGraphPath } from "../types";
import { CompetitionEvidence } from "./CompetitionEvidence";

const statusLabels: Record<string, string> = { active: "正在执行", stopped: "已停止", available: "可查看产物", pending: "尚无产物", skipped: "未启用" };
const executionLabels: Record<string, string> = { idle: "等待提交", queued: "排队中", running: "执行中", submitting: "提交中", cancelling: "正在取消", cancelled: "已取消", failed: "执行失败", rejected: "已拒绝", timeout: "已超时", interrupted: "已中断", awaiting_fidelity: "等待保真审核" };
const content = (value: unknown) => typeof value === "string" ? value : JSON.stringify(value, null, 2);

function SketchFlow({ value }: { value: unknown }) {
  const plan = record(value);
  const steps = rows(plan.steps ?? plan.transitions);
  const skeleton = record(plan.frozen_skeleton);
  const messages = Array.isArray(skeleton.message_flow) ? skeleton.message_flow : [];
  if (!steps.length && !messages.length) return null;
  return <ol className="artifact-flow" aria-label="协议草图步骤">{(steps.length ? steps : messages).map((item, index) => {
    const step = record(item);
    return <li key={index}><span>{index + 1}</span><div><strong>{text(step.role ?? step.actor ?? step.sender) || "协议步骤"}</strong><p>{typeof item === "string" ? item : text(step.step_id ?? step.id) || `步骤 ${index + 1}`}</p><code>{typeof step.action === "string" ? step.action : text(step.kind ?? step.operation) || content(step.action ?? step.actions ?? step)}</code></div></li>;
  })}</ol>;
}

function ArtifactCard({ artifact }: { artifact: Artifact }) {
  return <article className="workspace-artifact" id={`workflow-artifact-${artifact.key}`}>
    <header><div><small>{artifact.owner}</small><h4>{artifact.title}</h4></div><a download={`${artifact.key}.${typeof artifact.value === "string" ? "spthy" : "json"}`} href={`data:text/plain;charset=utf-8,${encodeURIComponent(content(artifact.value))}`}>下载产物</a></header>
    {["semantic_action_plan", "protocol_dsl", "sketch"].includes(artifact.key) ? <SketchFlow value={artifact.value} /> : null}
    <details><summary>查看完整内容</summary><pre>{content(artifact.value)}</pre></details>
  </article>;
}

type WorkspaceData = ReturnType<typeof buildWorkspace>;

export function WorkflowDetail({ data, panel, lane = "semantic_action", onNavigate }: {
  data: WorkspaceData; panel: string; lane?: string; onNavigate?: (panel: string) => void;
}) {
  const step = data.steps.find(item => item.id === panel);
  const verdict = workflowResultDisplay(data.workflow);
  if (panel === "repairs") return <section className="evidence-detail"><header className="evidence-detail-heading"><div><h3>本次任务的修复记录</h3><p>后端返回的修改原因与处理过程；修复是否有效，以重新验证的结果为准。</p></div></header><RepairProgress workflow={data.workflow}/>{data.repairs.map(item => <ArtifactCard key={item.key} artifact={item} />)}</section>;
  if (panel === "artifacts") return <section className="evidence-detail">
    <header className="evidence-detail-heading"><div><span>本次运行 · {data.artifacts.length} 项</span><h3>产物目录</h3><p>每项内容都标明生成方和所在阶段。</p></div></header>
    <div className="studio-artifact-list">{data.artifacts.length ? data.artifacts.map(artifact => <button type="button" key={artifact.key} disabled={!onNavigate} onClick={() => onNavigate?.(artifact.step)}>
      <div><strong>{artifact.title}</strong><small>{artifact.owner} · {data.steps.find(step => step.id === artifact.step)?.title}</small></div><span aria-hidden="true">↗</span>
    </button>) : <p className="workflow-empty">此任务尚未返回产物。</p>}</div>
  </section>;
  if (panel === "model_calls") return <section className="evidence-detail" id="workflow-model-calls">
    <header className="evidence-detail-heading"><div><span>调用记录 · {data.calls.length} 次</span><h3>大语言模型调用</h3><p>{data.modelNote}</p></div></header>
    {data.calls.map((call, index) => <details className="model-call" key={text(call.call_id) || index}>
      <summary><strong>{text(call.model) || "模型未记录"}</strong> · {text(call.node ?? call.langgraph_node) || "节点未记录"} · {call.success === true ? "响应已返回" : call.success === false ? "调用未成功" : "响应结果未记录"}</summary>
      <dl><div><dt>用途</dt><dd>{text(call.purpose) || "未记录"}</dd></div><div><dt>调用标识</dt><dd>{text(call.call_id ?? call.model_call_id)}</dd></div><div><dt>用量 / 耗时</dt><dd>{typeof call.total_tokens === "number" ? `${call.total_tokens} tokens` : "用量未返回"} / {typeof call.duration_seconds === "number" ? `${call.duration_seconds.toFixed(1)} 秒` : "耗时未返回"}</dd></div><div><dt>证据存放位置</dt><dd>{text(call.artifact_directory) || "后端未公开文件位置"}</dd></div></dl>
      <pre>{content(call)}</pre>
    </details>)}
    <p className="evidence-footnote">生成内容可在「需求理解」和「草图与动作计划」中查看。</p>
  </section>;
  if (!step) return null;
  return <section className="evidence-detail" id={`workflow-section-${step.id}`}>
    <header className="evidence-detail-heading"><div><span>阶段 {data.steps.indexOf(step) + 1} / {data.steps.length}</span><h3>{step.title}</h3><p>{step.description}</p></div><span className={`workflow-stage-state ${step.status}`}>{statusLabels[step.status]}</span></header>
    {step.id === "retrieval" ? <div id="workflow-knowledge"><p className="evidence-footnote">{data.ragNote}</p>{rows(data.workflow.retrieval_delivery).map((row, index) => <p className="retrieval-delivery" key={index}>请求 {index + 1}：{retrievalDeliveryLabel(row.delivery_state)}</p>)}{data.knowledge.length ? data.knowledge.map((item, index) => <article className="knowledge-card" key={`${item.id}-${index}`}>
      <header><div><small>{item.kind}</small><h4>{item.title}</h4></div><span className={item.calls.length ? "knowledge-bound" : "knowledge-unbound"}>{item.calls.length ? "模型请求已携带" : "尚无调用绑定证据"}</span></header>
      <p>来源：{item.source}</p><details><summary>来源标识、调用绑定与知识原文（审计）</summary>
      <dl><div><dt>知识标识</dt><dd><code>{item.id}</code></dd></div><div><dt>内容指纹</dt><dd><code>{item.sourceHash || "后端未返回"}</code></dd></div><div><dt>绑定调用</dt><dd>{item.calls.join("、") || "未确认"}</dd></div></dl>
      {item.value.text ? <pre>{text(item.value.text)}</pre> : <pre>{content(item.value.contract ?? item.value)}</pre>}
      {Array.isArray(item.value.graph_paths) && item.value.graph_paths.length ? <GraphPathList paths={item.value.graph_paths as RagGraphPath[]} /> : null}</details>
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
    <header className="evidence-run-heading"><div><span className={`runtime-dot state-${data.state}`} /><h2>流程与产物</h2><strong role="status" aria-live="polite">{execution.label ?? executionLabels[data.state] ?? "等待后端更新"}</strong></div><details><summary>任务审计标识</summary><code>{id || "尚未创建任务"}</code></details></header>
    <div className="evidence-current"><div><span>当前阶段</span><strong>{data.steps.find(step => step.id === data.current)?.title ?? "后端执行中"}</strong><small>{data.steps.find(step => step.id === data.current)?.description || "正在等待后台返回具体进度。"}</small></div><button type="button" aria-pressed={following} onClick={() => setSelection(null)}>{following ? "正在跟随进度" : "跟随当前步骤"}</button></div>
    {data.workflow.error || data.workflow.terminal_reason ? <p className="workflow-reason">{workflowReasonLabel(text(data.workflow.error ?? data.workflow.terminal_reason))}</p> : null}
    <details className="workspace-observation"><summary>公开观察与回放（审计）</summary><CompetitionEvidence workflow={workflow} /></details>
    <div className="evidence-split"><aside className="evidence-navigation"><p>运行阶段</p><div role="tablist" aria-label="阶段与证据" aria-orientation="vertical">
      {tabs.map((tab, index) => <button key={tab.id} id={`workflow-tab-${tab.id}`} type="button" role="tab" aria-controls="workflow-detail" aria-selected={selected === tab.id} aria-current={data.current === tab.id ? "step" : undefined} tabIndex={selected === tab.id ? 0 : -1} className={`evidence-nav-item ${tab.status}`} onClick={() => choose(tab.id)} onKeyDown={event => moveTab(event, index)}>
        <span className="evidence-nav-number">{index < data.steps.length ? String(index + 1).padStart(2, "0") : index === data.steps.length ? "AI" : "↗"}</span><div><strong>{tab.title}</strong><small>{tab.detail}</small></div>{data.current === tab.id ? <i aria-hidden="true" /> : null}
      </button>)}
    </div><p className="evidence-nav-note">阶段状态以当前后端记录为准；检索和修复可重复发生。</p></aside>
      <div className="evidence-content" id="workflow-detail" role="tabpanel" aria-labelledby={`workflow-tab-${selected}`} tabIndex={0}><WorkflowDetail key={`${id}-${selected}`} data={data} panel={selected} lane={lane} onNavigate={choose} /></div>
    </div>
  </section>;
}
