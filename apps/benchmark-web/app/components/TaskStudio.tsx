"use client";

import { useState, type ReactNode, type KeyboardEvent } from "react";
import { buildWorkspace, record, text } from "../lib/workflowWorkspace";
import { workflowResultExplanation } from "../lib/strictVerdict";
import { EmptyState, ErrorNotice, JsonViewer } from "./Primitives";
import { WorkflowWorkspace } from "./WorkflowWorkspace";
import {useProtocolWorkbench, WorkbenchStageHeading} from "./ProtocolWorkbench";
import {ToolExecutionSummary} from "./ToolExecutionSummary";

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
  return hasRun || ["submitting", "queued", "running", "pausing", "paused", "cancelling"].includes(state) ? "run" : "setup";
}

export function TaskStudio({ workflow, lane, state, setup, audit, onCancel, onDownload, onRefresh, error, workbenchStatus }: {
  workflow?: unknown; lane: string; state: string; setup: ReactNode; audit?: ReactNode;
  onCancel?: () => void; onDownload?: () => void; onRefresh?: () => void; error?: string;
  workbenchStatus?: ReactNode;
}) {
  const id = text(record(workflow).workflow_id);
  const key = `${lane}:${id || "draft"}`;
  const [selection, setSelection] = useState<Selection>(null);
  const [evidence, setEvidence] = useState<{ key: string; panel: string } | null>(null);
  const workbench = useProtocolWorkbench();
  const panel = workbench ? workbench.stage === "run" ? "run" : workbench.stage === "audit" ? "audit" : "setup"
    : resolveStudioPanel(selection, key, Boolean(id), state);
  const explanation = workflowResultExplanation(workflow, state);
  const {verdict} = explanation;
  const data = buildWorkspace(workflow);
  const repaired = data.repairs.length > 0;
  const awaitingReview = verdict.status === "awaiting_fidelity" || state === "awaiting_fidelity";
  const canCancel = Boolean(id && onCancel && ["running", "queued", "pausing", "paused"].includes(state));
  const choose = (panel: StudioPanel) => {
    setSelection({ key, panel });
    workbench?.navigate(panel === "setup" ? "input" : panel);
  };
  const inspect = (panel: string) => {
    setEvidence({ key, panel }); choose("run");
    requestAnimationFrame(() => document.getElementById(`workflow-tab-${panel}`)?.focus());
  };
  function moveTab(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const next = event.key === "ArrowRight" ? (index + 1) % panels.length : event.key === "ArrowLeft" ? (index + panels.length - 1) % panels.length : event.key === "Home" ? 0 : event.key === "End" ? panels.length - 1 : -1;
    if (next < 0) return;
    event.preventDefault();
    choose(panels[next].id);
    document.getElementById(`studio-tab-${panels[next].id}`)?.focus();
  }
  return <div className="task-studio" data-workbench-stage={workbench?.stage}>
    {workbench && <WorkbenchStageHeading actions={<>
      {workbenchStatus}
      {id && onRefresh && <button type="button" onClick={onRefresh}>刷新进度</button>}
      {canCancel && <button type="button" className="studio-stop" onClick={onCancel}>停止运行</button>}
      {state === "cancelling" && <span role="status">正在停止…</span>}
    </>} />}
    {!workbench && <div className="studio-toolbar">
      <div className="studio-tabs" role="tablist" aria-label="任务工作区">
        {panels.map((item, index) => <button key={item.id} type="button" role="tab" id={`studio-tab-${item.id}`} aria-controls="studio-panel" aria-selected={panel === item.id} tabIndex={panel === item.id ? 0 : -1} onClick={() => choose(item.id)} onKeyDown={event => moveTab(event, index)}>
          <span>{String(index + 1).padStart(2, "0")}</span><div><strong>{item.title}</strong><small>{item.detail}</small></div>
        </button>)}
      </div>
      <div className="studio-runtime-actions">{id && onRefresh ? <button type="button" onClick={onRefresh}>刷新进度</button> : null}
      {canCancel ? <button className="studio-stop" type="button" onClick={onCancel}>停止运行</button> : state === "cancelling" ? <span className="studio-cancelling" role="status">正在停止…</span> : null}</div>
    </div>}
    <ErrorNotice message={error || ""} focusOnChange />
    <div id="studio-panel" role={workbench ? "region" : "tabpanel"} aria-labelledby={workbench ? "workbench-stage-title" : `studio-tab-${panel}`} tabIndex={0}>
      <div className="studio-setup" hidden={panel !== "setup"}>{id && (!workbench || workbench.stage === "configure") ? <p className="studio-draft-note">这里保留任务配置。编辑草稿不会改变正在查看的运行记录；再次提交会创建新任务。</p> : null}{setup}</div>
      <div className="studio-run" hidden={panel !== "run"}>{id ? <WorkflowWorkspace key={`${key}:${evidence?.key === key ? evidence.panel : "follow"}`} initialPanel={evidence?.key === key ? evidence.panel : undefined} workflow={workflow} lane={lane} /> : <div className="studio-run-empty"><EmptyState title={state === "submitting" ? "正在提交任务" : "等待本次运行"} detail={state === "submitting" ? "任务创建后，这里会自动显示进度，无需重复提交。" : "先填写协议需求，再点击开始生成并验证。"} /><button type="button" onClick={() => choose("setup")}>返回填写需求</button></div>}</div>
      {panel === "audit" ? id ? <div className="studio-audit">
        <article className="studio-review-summary"><div><span>本次任务结果</span><h2>{explanation.title}</h2>
          <p>{explanation.activity}</p>
          <div className="result-explanation">
            <section><h3>已确认什么</h3>{explanation.confirmed.length ? <ul>{explanation.confirmed.map(item=><li key={item}>{item}</li>)}</ul> : <p>尚无可用于当前验收的确认结论。</p>}</section>
            <section><h3>还缺少什么</h3>{explanation.missing.length ? <ul>{explanation.missing.map(item=><li key={item}>{item}</li>)}</ul> : <p>本次严格验收所需证据已齐备。</p>}</section>
          </div>
          <div className="studio-next-step"><strong>下一步能做什么</strong><p>{explanation.nextStep}</p></div>
          <p className="evidence-footnote">结论仅适用于本次绑定的需求、攻击者假设、目标与模型。</p>
        </div>{verdict.accepted && onDownload ? <button type="button" className="primary" onClick={onDownload}>下载已验收模型</button> : <button type="button" onClick={() => inspect("verification")}>查看验证记录</button>}</article>
        <ToolExecutionSummary workflow={workflow} />
        <div className="result-evidence-links" aria-label="本次任务的生成与证据">
          <button type="button" onClick={() => inspect("requirements")}><strong>模型生成了什么</strong><small>需求理解与生成内容</small></button>
          <button type="button" onClick={() => inspect("retrieval")}><strong>参考了哪些知识</strong><small>{data.knowledge.length} 条检索记录 · 查看来源与使用情况</small></button>
          <button type="button" onClick={() => inspect("sketch")}><strong>协议草图</strong><small>角色、消息和动作步骤</small></button>
          {repaired ? <button type="button" onClick={() => inspect("repairs")}><strong>查看修复记录</strong><small>修改原因、过程与重新验证</small></button> : null}
        </div>
        <details className="studio-review-details" open={awaitingReview}><summary>{awaitingReview ? "完成独立审核" : "高级验证详情与审核操作"}</summary>{audit}</details>
        <details className="studio-review-details"><summary>审计记录：判定原文、适用范围与完整数据</summary><p>{verdict.reason}</p><p>服务端范围：{verdict.scope}</p><JsonViewer value={workflow} label="本次任务完整响应" /></details>
      </div> : <EmptyState title="尚无可审核的任务" detail="任务创建后，这里集中保留严格判定、审核操作与完整响应。" /> : null}
    </div>
  </div>;
}
