"use client";

import { buildWorkspace, rows, record } from "../lib/workflowWorkspace";

/** The diagram describes the route; illumination comes only from observed activity. */
export function WorkflowJourney({ workflow }: { workflow?: unknown }) {
  const data = buildWorkspace(workflow);
  const groups = [
    { id: "requirements", label: "理解需求", note: "模型提取 · 你来确认", icon: "01" },
    { id: "retrieval", label: "查找知识", note: "RAG 检索 · 标明来源", icon: "02" },
    { id: "sketch", label: "构造协议", note: "角色、消息与动作草图", icon: "03" },
    { id: "verification", label: "验证与审核", note: "可执行性 · 安全目标", icon: "04" },
  ];
  return <section className="journey-card" aria-label="协议任务路线">
    <header><span className="journey-eyebrow">IDEA TO EVIDENCE</span><span className="journey-chip">{data.workflow.workflow_id ? "本次任务" : "任务路线"}</span></header>
    <h2>每一步，都有依据。</h2><p>从你的需求出发，留下可查看的过程与产物。</p>
    <ol className="journey-route">{groups.map(group => {
      const step = data.steps.find(step => step.id === group.id);
      const active = data.activity.live && (data.current === group.id || group.id === "verification" && data.current === "compile");
      return <li key={group.id} className={active ? "is-live" : ""}><span className="journey-node">{group.icon}</span><div><strong>{group.label}</strong><small>{group.note}</small></div><span className="journey-stage-dot" data-state={active ? "active" : step?.status} /></li>;
    })}</ol>
    <footer><span className="journey-footer-symbol" aria-hidden="true">↳</span><p>运行后，模型输出、引用知识和协议草图会保留在同一任务中。</p></footer>
  </section>;
}

export function EvidenceShelf({ workflow, onInspect }: { workflow?: unknown; onInspect: (panel: string) => void }) {
  const data = buildWorkspace(workflow);
  const generated = data.artifacts.filter(a => a.owner.includes("大语言模型"));
  const steps = rows(record(data.workflow.semantic_action_plan ?? data.workflow.protocol_dsl).steps ?? record(data.workflow.protocol_dsl).transitions);
  const proofs = rows(data.workflow.proofs);
  const items = [
    { panel: "requirements", icon: "✦", title: "模型输出", value: generated.length ? `${generated.length} 项候选内容` : "等待生成内容", note: `${data.calls.length} 次调用记录`, className: "model" },
    { panel: "retrieval", icon: "⌘", title: "参考知识", value: `${data.knowledge.length} 条检索知识`, note: `${data.knowledge.filter(item => item.calls.length).length} 条已送入模型`, className: "knowledge" },
    { panel: "sketch", icon: "↗", title: "协议草图", value: steps.length ? `${steps.length} 个协议步骤` : "等待动作与消息", note: data.artifacts.find(a => a.key === "semantic_action_plan")?.owner ?? "随任务生成", className: "sketch" },
    { panel: "verification", icon: "◎", title: "验证记录", value: proofs.length ? `${proofs.length} 条性质记录` : "等待检查结果", note: data.repairs.length ? `${data.repairs.length} 组修复记录` : "证明与反例在这里", className: "verification" },
  ];
  return <div className="evidence-shelf" aria-label="本次运行的关键产物">{items.map(item => <button type="button" key={item.panel} className={`evidence-shortcut ${item.className}`} onClick={() => onInspect(item.panel)}>
    <span className="evidence-shortcut-icon" aria-hidden="true">{item.icon}</span><span className="evidence-shortcut-label">{item.title}<span aria-hidden="true">↗</span></span><strong>{item.value}</strong><small>{item.note}</small>
  </button>)}</div>;
}
