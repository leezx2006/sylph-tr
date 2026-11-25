"use client";
import {useState} from 'react';
import {JsonViewer} from './Primitives';
import type {AutoRepairRecord, RepairLimits} from '../lib/requirementAutoRepair';

export function RequirementAutoRepair({job, disabled, authorized, scope, restoreId, onRestoreId, onStart, onCancel, onRestore, onResume, onParent, onContinue}: {
  job: AutoRepairRecord | null; disabled: boolean; authorized: boolean; scope: string[]; restoreId: string;
  onRestoreId: (value: string) => void; onStart: (limits: RepairLimits) => void; onCancel: () => void;
  onRestore: () => void; onResume: () => void; onParent: () => void;
  onContinue?: (limits: RepairLimits) => void;
}) {
  const [rounds, setRounds] = useState(2), [calls, setCalls] = useState(3), [seconds, setSeconds] = useState(180);
  const active = Boolean(job && ['queued', 'running', 'cancelling'].includes(job.state));
  const stops: Record<string, string> = {ready_for_user_review:'可交用户审核', human_review_required:'需要人工核对或补充',
    call_budget_exhausted:'调用预算耗尽', round_budget_exhausted:'轮数耗尽', execution_budget_exhausted:'执行预算耗尽',
    cancelled:'已取消', explicit_resume_required:'执行中断，需明确恢复', binding_or_policy_changed:'依据或政策变化，需重新审核',
    execution_failure:'提供器执行失败', patch_rejected:'补丁被拒绝', stale_candidate:'候选已过期'};
  stops.unsupported_remaining='仍有当前不支持的语义';
  Object.assign(stops, {scope_incomplete:'修复依赖超出本次授权，请核对所需字段',
    scope_completed_remaining_issues:'本次范围已处理，其他范围仍有未解决问题',
    'provider.insufficient_balance':'提供器余额不足；保留当前候选和已消耗预算',
    'provider.output_format_error':'模型输出格式错误', 'provider.output_incomplete':'模型输出截断',
    'repair.context_budget_exceeded':'完整必要上下文超过输入预算，本轮未调用模型',
    'repair.content_removed':'内容保持检查拒绝了载荷或保护层丢失',
    'repair.source_content_regression':'修改违背了原文记法中已表达的载荷或顺序',
    'repair.known_fact_regressed':'已知事实被降为未知', 'repair.hash_inputs_mismatch':'哈希输入与完整原文公式不一致',
    'repair.consumer_alias_split':'验证引用的消费者尚未一致修改'});
  stops['repair.representation_only']='仅改变内部表示，没有内容进展；已停止';
  Object.assign(stops, {'repair.no_progress':'没有可核验的进展，请人工检查', 'repair.new_conflict':'完整候选出现新阻断',
    'repair.obligation_changed':'目标或攻击者保留检查拒绝', 'repair.semantic_choice':'需要有来源依据的人工裁决',
    'repair.behavior_removed':'拒绝删除已有行为或数据', 'repair.scope':'修改超出允许范围',
    repeated_candidate_or_patch:'候选或补丁重复，已停止', binding_or_request_invalid:'来源、候选或请求已失效',
    internal_error:'宿主执行故障，请保留任务编号检查日志'});
  const progress: Record<string, string> = {metadata_progress:'元数据已修正，原语义阻断仍保留',
    content_progress:'局部内容有进展，仍需检查', incomplete_proposal:'候选不完整，仅保留尝试记录',
    work_item_satisfied_pending_review:'本工作项义务满足，等待用户审核', dependency_recheck_required:'依赖变化，需要重审',
    not_changed:'该工作项未改变', scoped:'授权范围完整', scope_incomplete:'缺少关联字段授权',
    protected_dependency:'依赖字段受保护', unsupported:'当前不支持', source_review_required:'等待来源核对'};
  return <details className="review-assisted-panel"><summary>自动修复提取问题（有限授权）</summary>
    <p>使用上方选中的局部修改范围，先检查完整依赖，再执行确定性修正或有限模型建议。所有结果保持待确认；原文未说明的事项交由用户补充。</p>
    <p>范围：{scope.length ? scope.join('、') : '尚未选择'}。调用与时间上限受宿主检查；已知 token 是观察值，费用未知，不构成金额上限。</p>
    <fieldset disabled={disabled}><legend>本次授权的最大预算</legend>
      <label>轮数<input type="number" min={1} max={5} value={rounds} onChange={e=>setRounds(Number(e.target.value))}/></label>
      <label>提供器调用次数（包含宿主重试）<input type="number" min={1} max={10} value={calls} onChange={e=>setCalls(Number(e.target.value))}/></label>
      <label>总时间（秒）<input type="number" min={1} max={600} value={seconds} onChange={e=>setSeconds(Number(e.target.value))}/></label>
      <button type="button" disabled={!authorized || !scope.length || scope.length > 16} onClick={()=>onStart({max_rounds:rounds,max_model_calls:calls,max_wall_seconds:seconds})}>授权并启动本次自动修复</button>
      {job?.status==='stopped' && !job.read_only && onContinue && <button type="button" disabled={!authorized || !scope.length}
        onClick={()=>onContinue({max_rounds:rounds,max_model_calls:calls,max_wall_seconds:seconds})}>明确新授权，创建绑定剩余工作的后续任务</button>}
    </fieldset>
    {job && <section aria-label="自动修复进度"><p>任务编号：<code>{job.clarification_id}</code></p>
      <p>任务模型：{job.provider_binding ? `${job.provider_binding.provider} / ${job.provider_binding.resolved_model}` : '历史配置未绑定，须重新审核'}。</p>
      <p role="status">{job.status} · {stops[job.stop_reason ?? ''] ?? job.stop_reason ?? '执行中'}；尚未确认需求、通过独立保真或证明安全。</p>
      <p>轮次 {job.rounds.length}/{job.max_rounds}，调用 {job.budget.host_model_calls}/{job.budget.max_host_model_calls}，耗时 {Math.round(job.budget.elapsed_seconds)}/{job.budget.max_wall_seconds} 秒；已观察 token {job.budget.observed_provider_tokens}，缺失用量记录 {job.budget.usage_missing_host_calls}（中断调用还可能未知）。</p>
      {job.lineage_usage && <p>含前序任务累计调用 {job.lineage_usage.total_host_calls}，累计已观察 token {job.lineage_usage.total_observed_tokens}；旧失败与未知用量保留。</p>}
      {active && <button type="button" onClick={onCancel}>取消自动修复</button>}
      {job.status==='interrupted' && <button type="button" disabled={disabled || !authorized || job.read_only} onClick={onResume}>明确授权，按原剩余预算恢复</button>}
      <button type="button" disabled={disabled || active} onClick={onParent}>返回原父草案</button>
      {job.work_plan?.items.map((item, index)=>![item.read_set, item.write_set, item.impact_set,
        item.missing_authorization, item.unavailable_targets, item.allowed_operators].every(Array.isArray)
        ? <p key={item.work_id ?? index}>历史工作项缺少当前依赖合同，仅供查看；需要重新审核。</p>
        : <details key={item.work_id}><summary>{item.selected_target} · {progress[item.status] ?? item.status}</summary>
        <p>允许修改：{item.write_set.join('、')}。读取依据：{item.read_set.join('、') || '元数据定位'}。</p>
        <p>影响范围（需要复查，不授予修改权限）：{item.impact_set.join('、') || '无额外投影'}。</p>
        <p>缺少授权：{item.missing_authorization.join('、') || '无'}；受保护或不可编辑：{item.unavailable_targets.join('、') || '无'}。</p>
        <p>适用算子：{item.allowed_operators.join('、')}。恢复操作：{item.recovery}。</p>
        <JsonViewer value={item.source_evidence} label="工作项原文依据"/>
        <JsonViewer value={item.remaining_obligations} label="仍需完成的关联义务"/></details>)}
      {Object.entries(job.completion_records ?? {}).map(([id, record])=><p key={id}>{record.selected_target}：
        {progress[record.status] ?? record.status}。工作项完成不代表整个协议完成。</p>)}
      {job.rounds.map(round=><details key={round.round_index}><summary>第 {round.round_index} 轮 · {round.outcome}</summary>
        <p>{round.phase==='host_operator' ? '宿主确定性算子（本轮不调用模型）' : '受限模型建议'}。失败或不完整尝试不会替换当前有效草案。</p>
        <p>{round.targets.join('、')} · {round.reason_code} · {round.reason}</p><JsonViewer value={round.attempted_candidate?.correction_audit?.slice(round.audit_offset ?? 0) ?? []} label="本轮修改前后与来源依据（待审）"/>
        <JsonViewer value={round.attempted_candidate?.failed_patch ?? round.violations ?? []} label="失败补丁与实际违反项"/>
        <JsonViewer value={round.attempted_candidate?.rejected_metadata_transactions ?? []} label="独立元数据失败"/>
        <JsonViewer value={round.retrieval ?? null} label="案例选择、拒选及适用理由"/>
        <JsonViewer value={round.retention ?? null} label="案例质量与隔离状态"/>
        <JsonViewer value={round.completion_records ?? null} label="本轮各工作项完成条件与剩余义务"/>
        <JsonViewer value={round.attempted_candidate?.repair_delivery ?? null} label="实际输入预算与遗漏清单"/>
        <JsonViewer value={round.checks ?? round.attempted_candidate?.issues ?? []} label="内容义务、连接完整性与进展类别"/></details>)}
      <JsonViewer value={job.work_plan ?? null} label="依赖工作项与额外授权需求"/>
      {Boolean(job.host_failure) && <JsonViewer value={job.host_failure} label="宿主故障诊断"/>}
      <details><summary>剩余待核对、待补充及支持边界</summary>{job.assessment.items.map(i=><p key={i.problem_id}>{i.target} · {i.action}：{i.question}</p>)}</details>
    </section>}
    <label>恢复修复任务编号<input value={restoreId} onChange={e=>onRestoreId(e.target.value)} disabled={disabled}/></label>
    <button type="button" disabled={disabled || !/^[0-9a-f]{24}$/.test(restoreId)} onClick={onRestore}>读取历史与当前进度（不调用模型）</button>
  </details>;
}
