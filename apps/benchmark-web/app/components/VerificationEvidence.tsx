"use client";

import type { Job } from "../types";
import { executionResultDisplay } from "../lib/strictVerdict";
import { record, rows, text } from "../lib/workflowWorkspace";
import { EmptyState, ErrorNotice, JsonViewer, Metric, StatusPill } from "./Primitives";

const states: Record<string, string> = { queued: "等待验证资源", running: "正在运行 Tamarin 检查", cancelling: "正在停止验证", cancelled: "验证已取消", failed: "验证执行失败", interrupted: "验证已中断", succeeded: "验证执行完成" };
const outcomes: Record<string, string> = { passed: "本项检查通过", failed: "本项检查未通过", unknown: "未得出结论", skipped: "未运行" };
const stages: Record<string, string> = { syntax: "语法与结构", syntax_wellformed: "语法与良构检查", syntax_validation: "语法与结构", executability: "可执行性", executability_check: "可执行性", property_verification: "模型声明的安全性质" };

export function VerificationEvidence({ job }: { job: Job | null }) {
  if (!job) return <EmptyState title="等待本次验证" detail="导入模型并提交后，在这里查看后台状态和检查证据。" />;
  const execution = executionResultDisplay(job.execution_state ?? job.state);
  const envelope = record(job.summary);
  const summary = record(envelope.summary ?? job.summary);
  const active = ["queued", "running", "cancelling"].includes(job.state);
  return <div className="verification-evidence">
    <article className="panel">
      <div className="panel-heading"><div><span>本次模型验证</span><h2 role="status" aria-live="polite">{states[job.state] ?? job.state}</h2></div><StatusPill state={execution.state}>{execution.label ?? states[job.state] ?? job.state}</StatusPill></div>
      <p>{active ? "后台返回状态后会自动更新；检查报告将在运行结束后显示。" : "检查结果基于本次提交的模型、声明的引理或指定基准案例。协议需求是否得到完整满足，仍需相应的需求绑定与独立审核。"}</p>
      <dl className="definition-list"><div><dt>任务 ID</dt><dd><code>{job.job_id}</code></dd></div><div><dt>检查对象</dt><dd>{job.candidate_filename ?? "服务端基准语料"}</dd></div><div><dt>检查方式</dt><dd>{job.mode === "self_test" ? "语料自检" : job.mode === "candidate" ? "指定基准案例" : "已有模型检查"}</dd></div><div><dt>最近更新</dt><dd>{job.updated_at ? new Date(job.updated_at).toLocaleString("zh-CN", { hour12: false }) : "后端尚未返回"}</dd></div></dl>
      <ErrorNotice message={job.error || ""} />
    </article>
    {job.summary ? <div className="metric-grid verification-counts">
      <Metric label="检查案例" value={typeof summary.total_cases === "number" ? summary.total_cases : "—"} />
      <Metric label="检查通过" value={typeof summary.passed_cases === "number" ? summary.passed_cases : "—"} />
      <Metric label="检查未通过" value={typeof summary.failed_cases === "number" ? summary.failed_cases : "—"} />
      <Metric label="未得出结论" value={typeof summary.unknown_cases === "number" ? summary.unknown_cases : "—"} />
    </div> : null}
    {rows(job.results).map((result, index) => <article className="panel verification-case" key={index}>
      <div className="panel-heading"><h3>{text(result.case_id ?? result.name) || `检查记录 ${index + 1}`}</h3><StatusPill state={text(result.overall_outcome ?? result.outcome) || "unknown"}>{outcomes[text(result.overall_outcome ?? result.outcome)] ?? (text(result.overall_outcome ?? result.outcome) || "结果见下方记录")}</StatusPill></div>
      {rows(result.stages).map((stage, stageIndex) => <div className="verification-stage" key={stageIndex}><strong>{stages[text(stage.name)] ?? text(stage.name)}</strong><span>{outcomes[text(stage.outcome)] ?? text(stage.outcome)}</span>{stage.diagnostic ? <p>{text(stage.diagnostic)}</p> : null}<JsonViewer value={stage} label="命令、证明输出与原始证据" /></div>)}
      <JsonViewer value={result} label="完整案例记录" />
    </article>)}
    <JsonViewer value={job} label="下载或查看完整验证报告" />
  </div>;
}
