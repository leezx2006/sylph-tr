import {availableRequirementCorrections, assertRequirementReviewBinding, currentRecoveryProjection,
  type ClarificationRecord} from './requirementClarification';

export const autoRepairPolicy = 'sylph-tr.requirement-auto-repair/5.0';
export type RepairWorkItem = {
  work_id: string; selected_target: string; status: string; category: string;
  read_set: string[]; write_set: string[]; impact_set: string[]; allowed_operators: string[];
  missing_authorization: string[]; unavailable_targets: string[]; recovery: string;
  remaining_obligations: unknown[]; completion_conditions: string[]; source_evidence: unknown[];
};
export type RepairCompletion = {selected_target: string; status: string; remaining_obligations: unknown[];
  remaining_issue_keys: string[]; grants_confirmation: false; grants_fidelity: false};
export type AutoRepairRecord = {
  clarification_id: string; review_kind: 'requirement_auto_repair'; policy_version: string;
  job_sha256: string; source_sha256: string; parent_clarification_id: string; parent_draft_sha256: string;
  current_clarification_id: string; current_draft_sha256: string;
  authorized_targets: string[]; status: string; state: string; read_only: boolean; stop_reason: string | null;
  max_rounds: number;
  lineage_usage?: {total_host_calls: number; total_observed_tokens: number; previous_spent_calls?: number};
  work_plan?: {required_additional_targets: string[]; items: RepairWorkItem[]};
  completion_records?: Record<string, RepairCompletion>;
  host_failure?: unknown;
  provider_binding?: {provider: string; resolved_model: string; configuration_sha256: string} | null;
  accepted: false; semantic_fidelity_passed: false; ready_to_resolve: false;
  budget: {host_model_calls: number; max_host_model_calls: number; elapsed_seconds: number; max_wall_seconds: number;
    observed_provider_tokens: number; usage_missing_host_calls: number};
  rounds: Array<{round_index: number; targets: string[]; outcome: string; reason_code?: string;
    phase?: string; work_items?: RepairWorkItem[]; completion_records?: Record<string, RepairCompletion>;
    audit_offset?: number; reason?: string; violations?: unknown[]; retrieval?: unknown; retention?: unknown;
    attempted_candidate?: {correction_audit?: unknown[]; failed_patch?: unknown; issues?: unknown[];
      repair_delivery?: unknown; rejected_metadata_transactions?: unknown[]}; checks?: unknown}>;
  assessment: {items: Array<{problem_id: string; target: string; action: string; question?: string}>};
};
export type RepairLimits = {max_rounds: number; max_model_calls: number; max_wall_seconds: number};

export function requirementAutoRepairRequest(draft: ClarificationRecord, targets: string[],
  options: RepairLimits & {requestId: string; authorize: boolean; source: string; protocolId: string;
    taskMode: string; provider: string; model: string; reasoning: string}) {
  assertRequirementReviewBinding(draft, options.source, options.protocolId, options.taskMode);
  if (currentRecoveryProjection(draft)?.blocked_fragments.length)
    throw new Error('请先处理身份不明确的片段；无关字段仍可通过局部修正保存。系统不会猜测身份或调用模型补齐歧义。');
  const fields = availableRequirementCorrections(draft);
  if (!options.authorize || draft.resolution_sha256 || draft.recovery?.can_retry_parent || !fields.length)
    throw new Error('自动修复需要当前未确认草案和本次有限模型调用授权。');
  if (!/^[0-9a-f]{24}$/.test(options.requestId) || targets.length < 1 || targets.length > 16
      || new Set(targets).size !== targets.length || targets.some(t => !fields.some(f => f.target === t)))
    throw new Error('请选择 1–16 项当前允许的修复范围。');
  for (const [name, cap] of [['max_rounds', 5], ['max_model_calls', 10], ['max_wall_seconds', 600]] as const)
    if (!Number.isInteger(options[name]) || options[name] < 1 || options[name] > cap)
      throw new Error('修复预算超出宿主允许范围。');
  return {intent: 'start_requirement_auto_repair', request_id: options.requestId,
    strategy: 'case_guided',
    clarification_id: draft.clarification_id, draft_sha256: draft.draft_sha256, source_sha256: draft.source_sha256,
    allowed_targets: targets, provider: options.provider, model: options.model || undefined,
    reasoning_effort: options.reasoning, confirm_model_calls: true,
    max_rounds: options.max_rounds, max_model_calls: options.max_model_calls, max_wall_seconds: options.max_wall_seconds};
}

export function assertRepairJobBinding(job: AutoRepairRecord, draft: ClarificationRecord) {
  if (job.review_kind !== 'requirement_auto_repair' || job.source_sha256 !== draft.source_sha256
      || job.accepted !== false || job.semantic_fidelity_passed !== false || job.ready_to_resolve !== false
      || !/^[0-9a-f]{64}$/.test(job.job_sha256)
      || !(job.parent_clarification_id === draft.clarification_id && job.parent_draft_sha256 === draft.draft_sha256
        || job.current_clarification_id === draft.clarification_id && job.current_draft_sha256 === draft.draft_sha256))
    throw new Error('修复记录与当前来源或草案不匹配，请恢复对应版本。');
}

export function requirementRepairResumeRequest(job: AutoRepairRecord, draft: ClarificationRecord, authorize: boolean) {
  assertRepairJobBinding(job, draft);
  if (!authorize || job.read_only || job.policy_version !== autoRepairPolicy || job.status !== 'interrupted')
    throw new Error('仅当前中断任务可以在明确授权后使用原预算恢复。');
  return {intent: 'resume_requirement_auto_repair', clarification_id: job.clarification_id,
    job_sha256: job.job_sha256, confirm_model_calls: true};
}

export function bindRepairContinuation(body: ReturnType<typeof requirementAutoRepairRequest>, job: AutoRepairRecord, draft: ClarificationRecord) {
  assertRepairJobBinding(job, draft);
  if (job.read_only || job.policy_version !== autoRepairPolicy || job.status !== 'stopped'
      || job.current_clarification_id !== draft.clarification_id || job.current_draft_sha256 !== draft.draft_sha256)
    throw new Error('后续任务需要已停止任务及其当前候选；旧历史与消耗将保留。');
  return {...body, continuation_of: job.clarification_id, continuation_job_sha256: job.job_sha256};
}

export const repairRecoveryKey = (base: string, source: string, protocol: string, mode: string) =>
  `sylph:requirement-repair:${JSON.stringify([base, source, protocol, mode])}`;
