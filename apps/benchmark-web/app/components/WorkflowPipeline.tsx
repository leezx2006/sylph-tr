"use client";

import { workflowResultDisplay, type StrictVerdictCarrier } from "../lib/strictVerdict";
import type { RagGraphPath, WorkflowPipeline } from "../types";
import { EmptyState, StatusPill } from "./Primitives";

const stageLabels: Record<string, string> = {
  intake: "输入规范化",
  requirement_analysis: "需求分析",
  retrieval: "查找参考知识",
  design_retrieve: "查找设计参考",
  protocol_ir: "组织协议结构",
  tamarin_plan: "准备验证计划",
  generation: "源码生成",
  constraint_gate: "检查建模约束",
  verification: "Tamarin 验证",
  obligation_closure: "核对验收证据",
  repair: "受约束修复",
  terminal: "最终判定",
  protocol_intent: "明确协议意图",
  protocol_dsl: "构建协议状态机",
  dsl_constraint_gate: "检查知识与状态使用",
  deterministic_compile: "确定性编译",
  source_constraint_gate: "源码约束门",
  tamarin_check: "真实 Tamarin",
  audit: "证据审计",
  cegis_repair: "依据反例检查修复",
};

const statusLabels: Record<string, string> = {
  pending: "等待",
  active: "执行中",
  completed: "已产出",
  blocked: "已阻断",
  failed: "失败",
  skipped: "跳过",
};

export function WorkflowPipelineView({ pipeline, result }: { pipeline?: WorkflowPipeline | null; result?: StrictVerdictCarrier | null }) {
  if (!pipeline) {
    return <EmptyState title="等待规范工作流" detail="运行义务闭环后显示后端实时推导的十三阶段流水线。" />;
  }
  const verdict = workflowResultDisplay(result);
  return (
    <div className="workflow-pipeline" data-pipeline-id={pipeline.pipeline_id}>
      <div className="pipeline-summary">
        <div><span>当前阶段</span><strong>{stageLabels[pipeline.current_stage] ?? "其他处理步骤"}</strong></div>
        <div><span>严格验收</span><strong>{verdict.label}</strong></div>
      </div>
      <ol className="pipeline-stages">
        {pipeline.stages.map((stage, index) => (
          <li className={`pipeline-stage pipeline-stage-${stage.status}`} key={stage.id}>
            <span className="pipeline-index">{String(index + 1).padStart(2, "0")}</span>
            <span className="pipeline-marker" aria-hidden="true" />
            <div className="pipeline-stage-body">
              <div>
                <strong>{stageLabels[stage.id] ?? "其他处理步骤"}</strong>
                <StatusPill state={stage.status}>{statusLabels[stage.status] ?? stage.status}</StatusPill>
              </div>
              <details><summary>阶段审计信息</summary><small>内部阶段：{stage.id} · 判定来源：{stage.owner}</small>
              {stage.artifacts.length ? (
                <div className="pipeline-artifacts">
                  {stage.artifacts.map((name) => (
                    <code key={name} title={pipeline.artifacts[name] ?? undefined}>
                      {name}={pipeline.artifacts[name] ?? "—"}
                    </code>
                  ))}
                </div>
              ) : null}</details>
            </div>
          </li>
        ))}
      </ol>
      {pipeline.execution_events?.length ? (
        <details className="pipeline-events"><summary>后端节点执行轨迹与原始结果（审计）</summary>
          <p>工具原始结果：{pipeline.verification_outcome ?? "未返回"}</p>
          {pipeline.execution_events.map((event, index) => (
            <div key={`${event.node}-${event.started_at}-${index}`}>
              <code>{event.node}</code>
              <StatusPill state={event.status}>{statusLabels[event.status] ?? event.status}</StatusPill>
              <small>{event.started_at} → {event.ended_at} · route={event.route_reason}</small>
            </div>
          ))}
        </details>
      ) : <p className="pipeline-terminal">该旧任务没有节点事件，前端不会根据字段猜测其阶段已执行。</p>}
      {pipeline.terminal_reason ? <p className="pipeline-terminal">{pipeline.terminal_reason}</p> : null}
    </div>
  );
}

function edgeLabel(path: RagGraphPath, index: number) {
  const edge = path.edges?.[index];
  const relation = edge?.relation ?? path.relations?.[index] ?? "→";
  if (!edge) return relation;
  const assertion = edge.assertion_type === "inferred" ? "推断" : "事实";
  const confidence = typeof edge.confidence === "number" ? ` · ${edge.confidence.toFixed(2)}` : "";
  return `${relation} · ${assertion}${confidence}`;
}

export function GraphPathList({ paths }: { paths?: RagGraphPath[] }) {
  if (!paths?.length) {
    return <p className="graph-path-empty">此命中没有可链接的确定性结构路径。</p>;
  }
  return (
    <div className="graph-paths">
      {paths.slice(0, 8).map((path, index) => (
        <div className="graph-path" key={`${path.path_content_sha256 ?? path.model_id ?? "model"}-${index}`}>
          <div>
            <strong>{path.selected_document ?? path.theory_name ?? path.model_id ?? "模型结构路径"}</strong>
            <span>{path.distance} hop · score {path.score?.toFixed(4) ?? "—"}</span>
          </div>
          {path.path_content_sha256 ? <small>path {path.path_content_sha256.slice(0, 16)}…</small> : null}
          <div className="graph-path-chain">
            {path.nodes.map((node, nodeIndex) => (
              <span key={`${node}-${nodeIndex}`}>
                <code>{node}</code>
                {nodeIndex < path.nodes.length - 1 ? <b>{edgeLabel(path, nodeIndex)}</b> : null}
              </span>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}
