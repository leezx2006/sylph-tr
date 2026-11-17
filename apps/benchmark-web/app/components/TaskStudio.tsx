"use client";

import { useState, type ReactNode, type KeyboardEvent } from "react";
import { buildWorkspace, record, text } from "../lib/workflowWorkspace";
import { workflowResultDisplay } from "../lib/strictVerdict";
import { EmptyState, ErrorNotice, JsonViewer } from "./Primitives";
import { WorkflowWorkspace } from "./WorkflowWorkspace";
import { EvidenceShelf } from "./WorkflowJourney";

type StudioPanel = "setup" | "run" | "audit";
type Selection = { key: string; panel: StudioPanel } | null;
const panels: Array<{ id: StudioPanel; title: string; detail: string }> = [
  { id: "setup", title: "填写需求", detail: "描述你要做的协议" },
  { id: "run", title: "查看进度", detail: "系统正在做什么" },
  { id: "audit", title: "查看结果", detail: "结论、原因与下一步" },
];

export function resolveStudioPanel(selection: Selection, key: string, hasRun: boolean, state: string): StudioPanel {
  if (selection?.key === key) return selection.panel;
  if (hasRun && ["succeeded", "completed", "accepted", "rejected", "failed", "cancelled", "interrupted", "timeout", "budget_exhausted", "awaiting_fidelity", "needs_revalidation"].includes(state)) return "audit";
  return hasRun || ["submitting", "queued", "running", "cancelling"].includes(state) ? "run" : "setup";
}

export function TaskStudio({ workflow, lane, state, setup, audit, onCancel, onDownload, onRetry, error, taskId, progress, result, setupTitle }: {
  workflow?: unknown; lane: string; state: string; setup: ReactNode; audit?: ReactNode;
  onCancel?: () => void; onDownload?: () => void; onRetry?: () => void; error?: string;
  taskId?: string; progress?: ReactNode; result?: ReactNode; setupTitle?: string;
}) {
  const id = taskId || text(record(workflow).workflow_id);
  const key = `${lane}:${id || "draft"}`;
  const [selection, setSelection] = useState<Selection>(null);
  const [evidence, setEvidence] = useState<{ key: string; panel: string } | null>(null);
  const panel = resolveStudioPanel(selection, key, Boolean(id), state);
  const verdict = workflowResultDisplay(workflow);
  const data = buildWorkspace(workflow);
  const repaired = data.repairs.length > 0;
  const awaitingReview = verdict.status === "awaiting_fidelity" || state === "awaiting_fidelity";
  const nextStep = verdict.accepted ? "可以下载已验收模型，也可以查看生成过程和引用的知识。" : verdict.modeling_accepted ? "已保留忠实模型与分析结论。发现攻击不代表建模失败；修改协议设计需要显式授权的新合同与新候选，不能继续把原模型修到安全。" : awaitingReview ? "请由独立评估者检查需求与模型是否一致，并在下方提交审核签名。完成审核前，任务尚未通过严格验收。" : ["running", "queued", "submitting", "cancelling"].includes(state) ? "任务仍在处理，请在查看进度中等待更新。" : "打开验证记录查看未通过或未完成的原因；修正模型需要原文或确认合同依据，修改协议设计需要新的授权。";
  const canCancel = Boolean(id && onCancel && ["running", "queued"].includes(state));
  const choose = (panel: StudioPanel) => setSelection({ key, panel });
  const inspect = (panel: string) => { setEvidence({ key, panel }); choose("run"); };
  function moveTab(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const next = event.key === "ArrowRight" ? (index + 1) % panels.length : event.key === "ArrowLeft" ? (index + panels.length - 1) % panels.length : event.key === "Home" ? 0 : event.key === "End" ? panels.length - 1 : -1;
    if (next < 0) return;
    event.preventDefault();
    choose(panels[next].id);
    document.getElementById(`studio-tab-${panels[next].id}`)?.focus();
  }
  return <div className="task-studio">
    <div className="studio-toolbar">
      <div className="studio-tabs" role="tablist" aria-label="任务工作区">
        {panels.map((item, index) => <button key={item.id} type="button" role="tab" id={`studio-tab-${item.id}`} aria-controls="studio-panel" aria-selected={panel === item.id} tabIndex={panel === item.id ? 0 : -1} onClick={() => choose(item.id)} onKeyDown={event => moveTab(event, index)}>
          <span>{String(index + 1).padStart(2, "0")}</span><div><strong>{item.id === "setup" ? setupTitle || item.title : item.title}</strong><small>{item.id === "setup" && setupTitle ? "准备本次任务的输入" : item.detail}</small></div>
        </button>)}
      </div>
      {canCancel ? <button className="studio-stop" type="button" onClick={onCancel}>停止运行</button> : state === "cancelling" ? <span className="studio-cancelling" role="status">正在停止…</span> : null}
    </div>
    <ErrorNotice message={error || ""} />
    <div id="studio-panel" role="tabpanel" aria-labelledby={`studio-tab-${panel}`}>
      <div className="studio-setup" hidden={panel !== "setup"}>{id ? <p className="studio-draft-note">这里保留任务配置。编辑草稿不会改变正在查看的运行记录；再次提交会创建新任务。</p> : null}{setup}</div>
      <div className="studio-run" hidden={panel !== "run"}>{id ? progress ?? <WorkflowWorkspace key={`${key}:${evidence?.key === key ? evidence.panel : "follow"}`} initialPanel={evidence?.key === key ? evidence.panel : undefined} workflow={workflow} lane={lane} /> : <div className="studio-run-empty"><EmptyState title={state === "submitting" ? "正在提交任务" : "等待本次运行"} detail={state === "submitting" ? "任务创建后，这里会自动显示进度，无需重复提交。" : setupTitle ? "先准备本次任务的输入，再开始运行。" : "先填写协议需求，再点击开始生成并验证。"} /><button type="button" onClick={() => choose("setup")}>返回{setupTitle || "填写需求"}</button></div>}</div>
      {panel === "audit" ? id ? result ?? <div className="studio-audit">
        <article className="studio-review-summary"><div><span>本次任务结果</span><h2>{verdict.modeling_accepted ? verdict.modeling_label : verdict.label}</h2><p>{verdict.reason}</p><div className="studio-next-step"><strong>下一步</strong><p>{nextStep}</p></div></div>{verdict.accepted && onDownload ? <button type="button" className="primary" onClick={onDownload}>下载已验收模型</button> : <button type="button" onClick={() => inspect("verification")}>查看验证记录</button>}</article>
        {onRetry && ["failed", "rejected", "cancelled", "interrupted"].includes(state) ? <div className="button-row"><button type="button" onClick={() => { choose("run"); onRetry(); }}>重试本次任务</button><span className="studio-scope-note">沿用本次任务的原始输入和绑定。</span></div> : null}
        <EvidenceShelf workflow={workflow} onInspect={inspect} />
        {repaired ? <button className="studio-repair-link" type="button" onClick={() => inspect("repairs")}>查看修复记录 <span>修改原因、过程与重新验证 ↗</span></button> : null}
        <details className="studio-review-details" open={awaitingReview}><summary>{awaitingReview ? "完成独立审核" : "高级验证详情与审核操作"}</summary>{audit}</details>
        <details className="studio-review-details"><summary>完整任务记录与原始数据</summary><JsonViewer value={workflow} label="本次任务完整响应" /></details>
      </div> : <EmptyState title="尚无可审核的任务" detail="任务创建后，这里集中保留严格判定、审核操作与完整响应。" /> : null}
    </div>
  </div>;
}
