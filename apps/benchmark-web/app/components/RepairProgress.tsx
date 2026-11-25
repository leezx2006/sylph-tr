import {record, rows} from "../lib/workflowWorkspace";
import {repairLevelLabels} from "../lib/workflowContract";
import {workflowResultDisplay} from "../lib/strictVerdict";

export function RepairProgress({workflow}: {workflow: unknown}) {
  const data = record(workflow);
  const attempts = ["semantic_action_repairs", "semantic_action_global_repairs", "cross_layer_feedback", "repair_history", "operator_cegis"]
    .flatMap(key => rows(data[key])).filter(row => Object.keys(record(row.repair_levels)).length || typeof row.candidate_committed === "boolean");
  const stats = record(data.repair_statistics);
  if (!attempts.length && !Object.keys(stats).length) return null;
  return <div className="repair-progress" aria-label="修复的分层结果">
    <p>候选推进、约束检查与重新验证分别记录。最终接受以当前后端严格判定为准。</p>
    {attempts.map((attempt, index) => <article key={index}>
      <h4>修复尝试 {index + 1} · {attempt.candidate_committed === true ? "候选已推进" : attempt.candidate_committed === false ? "候选未推进" : "候选推进情况未返回"}</h4>
      <dl>{Object.entries(repairLevelLabels).map(([key, label]) => <div key={key}><dt>{label}</dt><dd>{record(attempt.repair_levels)[key] === true ? "已达到" : record(attempt.repair_levels)[key] === false ? "未达到" : "未返回，待确认"}</dd></div>)}</dl>
    </article>)}
    {Object.keys(stats).length ? <details><summary>查看后端修复计数</summary><dl>{Object.entries({attempts: "尝试次数", candidate_committed: "候选推进次数", ...repairLevelLabels}).map(([key, label]) => <div key={key}><dt>{label}</dt><dd>{typeof stats[key] === "number" ? String(stats[key]) : "未返回"}</dd></div>)}</dl></details> : null}
    <p>当前最终验收：<strong>{workflowResultDisplay(workflow).label}</strong></p>
  </div>;
}
