"use client";

import type { SemanticV3Workflow } from "../types";
import { EmptyState, ErrorNotice, JsonViewer, Notice, StatusPill } from "./Primitives";

/** Read-only historical presentation, never a current verification endpoint. */
export function LegacyV3History({ workflow, onDownload }: {
  workflow: SemanticV3Workflow | null;
  onDownload: (filename: string, source: string) => void;
}) {
  return <>
    <Notice>旧 v3 固定族执行模式已退役，仅供读取与审计。不能新建、重试、恢复或提高旧任务预算。重新运行须显式创建当前语义动作主链任务，不自动迁移合同或继承历史证明。</Notice>
    {!workflow ? <EmptyState title="尚未选择历史任务" detail="从运行历史打开或导入旧任务；这里不再加载旧草图目录。" /> : <>
      <article className="panel status-card">
        <div className="panel-heading"><div><span>LEGACY V3 · READ ONLY</span><h2>历史任务与原始结果</h2></div><StatusPill state="needs_revalidation">历史证据，待重验</StatusPill></div>
        <dl className="definition-list">
          <div><dt>任务</dt><dd><code>{workflow.workflow_id}</code></dd></div>
          <div><dt>协议标识</dt><dd>{workflow.input?.pilot_id ?? "未记录"}</dd></div>
          <div><dt>记录的执行状态</dt><dd>{workflow.execution_state ?? workflow.state}（非当前安全判定）</dd></div>
          <div><dt>历史阶段</dt><dd>{workflow.current_node ?? "未记录"}</dd></div>
          <div><dt>原证明时限</dt><dd>{workflow.options?.proof_timeout_seconds ?? "未记录"}</dd></div>
          <div><dt>记录的模型哈希</dt><dd><code>{workflow.compiled?.model_sha256 ?? "未记录"}</code></dd></div>
        </dl>
        <p>{workflow.input?.natural_language ?? "未记录需求原文"}</p>
        <ErrorNotice message={workflow.error ?? ""} />
        {workflow.terminal_reason ? <Notice>{workflow.terminal_reason}</Notice> : null}
      </article>
      <div className="raw-grid generation-artifacts">
        <JsonViewer value={{ selection: workflow.selection, decision: workflow.semantic_decision }} label="历史选择与展开记录" />
        <JsonViewer value={workflow.rag_isolation ?? null} label="历史 RAG 隔离记录" />
        <JsonViewer value={{ fidelity: workflow.semantic_fidelity, rule_seal: workflow.rule_seal_report, static: workflow.static_check }} label="历史检查记录（非当前验收）" />
        <JsonViewer value={{ queue: workflow.proof_queue, endpoint: workflow.proof_endpoint }} label="历史证明队列与结果（未重验）" />
      </div>
      {workflow.compiled?.model_spthy ? <article className="panel code-panel">
        <div className="panel-heading"><div><span>HISTORICAL ARTIFACT · UNVERIFIED</span><h2>历史 Tamarin 模型</h2></div>
          <button type="button" onClick={() => onDownload(`${workflow.workflow_id}-historical-unverified.spthy`, workflow.compiled?.model_spthy ?? "")}>下载历史模型（未重新验证）</button>
        </div>
        <Notice>此处保存的是旧任务返回的模型文本和记录哈希，不是当前重新验证的模型或证书。</Notice>
        <pre className="code-output">{workflow.compiled.model_spthy}</pre>
      </article> : null}
    </>}
  </>;
}
