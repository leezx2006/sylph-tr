type Data = Record<string, unknown>;
export const record = (value: unknown): Data => value && typeof value === "object" && !Array.isArray(value) ? value as Data : {};
export const rows = (value: unknown): Data[] => Array.isArray(value) ? value.filter(item => item && typeof item === "object" && !Array.isArray(item)) : [];
export const text = (value: unknown): string => typeof value === "string" ? value : "";
const strings = (value: unknown): string[] => Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
const present = (value: unknown) => value != null && value !== "" && (!Array.isArray(value) || value.length > 0);

export type StepId = "input" | "requirements" | "retrieval" | "sketch" | "compile" | "verification" | "result";
export type Artifact = { key: string; title: string; step: StepId; owner: string; value: unknown };
export type Knowledge = { id: string; title: string; kind: string; source: string; sourceHash: string; calls: string[]; value: Data };
const definitions: Array<{ id: StepId; title: string; description: string }> = [
  { id: "input", title: "协议输入", description: "保存需求、环境和本次运行的约束。" },
  { id: "requirements", title: "需求理解", description: "提取需求计划，再由主机展开与检查。" },
  { id: "retrieval", title: "查找参考知识", description: "查看检索到的知识、来源，以及哪些知识实际送入了模型。" },
  { id: "sketch", title: "草图与动作计划", description: "查看角色、消息步骤、算子组合和填充结果。" },
  { id: "compile", title: "构建验证模型", description: "系统检查协议结构，将方案转换为可验证的模型。" },
  { id: "verification", title: "验证协议", description: "使用 Tamarin 检查协议能否执行、是否满足安全目标；有反例时尝试修复。" },
  { id: "result", title: "结论与证据", description: "分别查看执行结果、验证证据与严格判定。" },
];

function nodeStep(node: string): StepId | undefined {
  if (/repair|regenerat|operator.*search|operator.*composition|semantic_action_plan|protocol_dsl|protocol_sketch|sketch_instance|completion/.test(node)) return "sketch";
  if (/host_elaboration_and_tamarin|tamarin|proof|seal|static_check|verification/.test(node)) return "verification";
  if (/retriev|rag/.test(node)) return "retrieval";
  if (/requirement|signature_goal|protocol_intent|layer1_output/.test(node)) return "requirements";
  if (/compil|typed|dsl_constraint|source_constraint|knowledge|scoped/.test(node)) return "compile";
  if (/intake|admission|input/.test(node)) return "input";
  if (/terminal|complete|accepted|fidelity|audit|closure/.test(node)) return "result";
  return undefined;
}

export function buildWorkspace(value: unknown) {
  const workflow = record(value), options = record(workflow.options), input = record(workflow.input);
  const frozen = present(input.fixed_semantic_action_plan) || options.model_output_authority === "none_frozen_model";
  const sketch = workflow.workflow_kind === "sketch";
  const artifacts: Artifact[] = [];
  const add = (key: string, title: string, step: StepId, owner: string, value = workflow[key]) => {
    if (present(value)) artifacts.push({ key, title, step, owner, value });
  };
  add("input", "本次协议需求", "input", "用户输入");
  add("signature_goal", "签名认证目标", "requirements", options.signature_goal_mode ? "大语言模型候选" : "结构化输入", input.signature_goal);
  add("requirement_semantic_plan", "大模型生成的需求计划", "requirements", "大语言模型候选");
  add("requirement_analysis", "需求分析", "requirements", "大语言模型候选");
  add("protocol_intent", "协议意图", "requirements", "大语言模型候选");
  add("requirement_elaboration", "需求展开结果", "requirements", "主机检查");
  add("layer1_output_alignment", "需求与输出对照报告", "requirements", "主机显式字段检查");
  add("requirement_stage", "需求阶段记录", "requirements", "后端记录");
  add("retrieval", "本次检索证据", "retrieval", "检索器");
  add("sketch", "协议草图与固定骨架", "sketch", "草图库");
  add("completion_validation", "草图填充检查", "sketch", "主机检查");
  add("semantic_action_plan", "协议动作草图", "sketch", frozen ? "用户冻结输入" : options.executable_operator_mode || options.signature_goal_mode ? "主机确定性生成" : "大语言模型候选", workflow.semantic_action_plan ?? input.fixed_semantic_action_plan);
  add("operator_composition", "知识算子组合", "sketch", "主机搜索");
  add("protocol_dsl", "协议状态机草图", "sketch", sketch ? "主机确定性生成" : "结构化候选");
  add("trace", "动作提案与处理轨迹", "sketch", "模型提案 / 主机检查");
  for (const [key, title] of [["typed_action_ir", "类型化动作"], ["scoped_ir", "作用域与来源"], ["knowledge_flow", "知识流"], ["state_lifecycle", "状态生命周期"], ["compiler_report", "编译报告"]]) add(key, title, "compile", "主机确定性检查 / 编译");
  add("model_spthy", "当前候选 Tamarin 模型", "compile", "后端模型产物", workflow.model_spthy ?? record(workflow.rendered).source);
  for (const [key, title] of [["rule_seal_report", "逐规则检查"], ["static_check", "静态检查"], ["proofs", "性质证明与反例"], ["verification", "Tamarin 验证结果"], ["security_endpoint", "安全性质端点"], ["semantic_action_repairs", "动作修复记录"], ["semantic_action_global_repairs", "整体方案修复"], ["operator_cegis", "反例驱动修复"], ["repair_history", "修复历史"]]) add(key, title, "verification", "检查器 / 验证器");
  for (const [key, title] of [["unified_verdict", "后端严格判定"], ["semantic_fidelity", "语义保真证据"], ["certificate_semantics", "证书边界"], ["certification_blockers", "未完成的认证要求"]]) add(key, title, "result", "后端判定");
  const repairRounds = rows(workflow.operator_cegis);
  const repairs = artifacts.filter(item => ["semantic_action_repairs", "semantic_action_global_repairs", "repair_history"].includes(item.key) || item.key === "operator_cegis" && (repairRounds.length > 1 || repairRounds.some(round => Object.keys(record(round.blocking_constraint)).length > 0)));
  const calls = rows(workflow.model_call_records);
  const knowledge: Knowledge[] = [];
  const packets = [record(workflow.retrieval), ...rows(workflow.retrieval_history), ...rows(workflow.trace).map(row => record(row.retrieval))];
  for (const packet of packets) {
    const retrieval = record(packet.retrieval).schema_version ? record(packet.retrieval) : packet;
    for (const [key, kind] of [["hits", "文档片段"], ["retrieved_units", "协议知识"], ["retrieved_executable_operators", "组合算子"], ["retrieved_atomic_operators", "原子算子"]]) {
      for (const row of rows(retrieval[key])) {
        const identities = [row.id, row.chunk_id, row.document_id, row.operator_id, row.pilot_id].map(text).filter(Boolean);
        const id = identities[0] || `${kind}-${knowledge.length + 1}`;
        const sourceHash = text(row.source_sha256 ?? row.source_hash);
        if (knowledge.some(item => item.id === id && item.sourceHash === sourceHash)) continue;
        const bound = calls.filter(call => call.success === true && call.provider_called !== false && call.retrieval_context_bound === true && call.specific_retrieval_in_prompt === true && strings(call.selected_retrieval_ids).some(selected => identities.includes(selected)));
        knowledge.push({ id, title: text(row.title) || id, kind, source: text(row.source_path ?? row.source_document ?? row.document_id) || "后端未返回来源路径", sourceHash, calls: bound.map(call => text(call.call_id ?? call.model_call_id)), value: row });
      }
    }
  }
  const state = text(workflow.execution_state ?? workflow.state) || "idle";
  const running = ["running", "submitting", "cancelling"].includes(state);
  const stopped = ["failed", "rejected", "cancelled", "interrupted", "timeout", "budget_exhausted"].includes(state);
  const node = text(workflow.current_node ?? record(workflow.pipeline).current_stage);
  const projection = record(workflow.workbench);
  const fromBackend = projection.schema_version === "sylph-tr.workbench/1.0" && projection.workflow_id === workflow.workflow_id;
  const backendActivity = fromBackend ? record(projection.activity) : {};
  const reportedStage = text(backendActivity.stage_id);
  const current = fromBackend ? definitions.find(step => step.id === reportedStage)?.id
    : ["awaiting_fidelity", "succeeded", "completed", "needs_revalidation"].includes(state) ? "result"
    : nodeStep(node) ?? (running ? undefined : workflow.workflow_id && !["idle", "queued"].includes(state) ? "result" : "input");
  const noRag = frozen || sketch || options.text_rag_enabled === false || options.rag_enabled === false;
  const steps = definitions.map(step => {
    const reportedStatus = text(rows(projection.stages).find(row => row.id === step.id)?.status);
    const fallback = step.id === "retrieval" && noRag ? "skipped" : step.id === current && stopped ? "stopped" : step.id === current && state === "running" ? "active" : artifacts.some(a => a.step === step.id) ? "available" : "pending";
    const status = fromBackend && ["skipped", "stopped", "active", "available", "pending"].includes(reportedStatus) ? reportedStatus : fallback;
    return { ...step, artifacts: artifacts.filter(a => a.step === step.id), status: status === "active" && state !== "running" ? stopped ? "stopped" : "pending" : status };
  });
  const stateTitles: Record<string, string> = { queued: "任务已提交，正在排队", submitting: "正在提交任务", cancelling: "正在停止任务", cancelled: "任务已取消", failed: "任务执行失败", rejected: "本次任务未通过", interrupted: "任务已中断", timeout: "本次执行已超时", budget_exhausted: "本次运行预算已用尽", awaiting_fidelity: "等待独立保真审核", needs_revalidation: "现有证据需要重新核验", succeeded: "执行已结束，请查看判定" };
  const currentStep = steps.find(step => step.id === current);
  const activityTitles: Record<StepId, string> = { input: "正在准备协议输入", requirements: "正在理解协议需求", retrieval: "正在检索参考知识", sketch: "正在构造协议草图", compile: "正在构建验证模型", verification: "正在验证协议", result: "正在整理结论与证据" };
  const activity = { title: text(backendActivity.title) || stateTitles[state] || (state === "running" ? current ? activityTitles[current] : "等待后端进度" : "准备开始新任务"),
    description: text(backendActivity.description) || currentStep?.description || "后端返回内容后，这里会自动更新。",
    live: state === "running" && (fromBackend ? backendActivity.live === true : Boolean(current)),
    node: text(backendActivity.node) || node,
    updatedAt: text(projection.updated_at ?? workflow.updated_at), fromBackend };
  return { workflow, state, node, current, activity, steps, artifacts, repairs, calls, knowledge,
    modelNote: frozen ? "冻结已有协议：使用原始动作计划，不调用大模型改写。" : sketch ? "确定性草图：主机填充和编译，不调用大模型。" : calls.length ? `后端已记录 ${calls.length} 次模型调用；生成内容仍需主机检查与验证。` : "尚无模型调用记录；配置的模型不代表已经调用。",
    ragNote: noRag ? "此路径关闭 RAG；如有历史检索记录，仅作为历史证据显示。" : "检索命中不等于已用于生成；只有调用记录绑定的条目才标记为已送入模型。",
  };
}
