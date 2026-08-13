"use client";

import {
  ChangeEvent,
  DragEvent,
  useMemo,
  useRef,
  useState,
} from "react";

type CaseDefinition = {
  id: string;
  name: string;
  code: string;
  primitive: string;
  properties: string[];
  variantId: string | null;
  variantName: string;
  defect: string;
  obligationCount: number;
  actions: number;
  requiredActions: Array<{
    name: string;
    arity: number;
    purpose: string;
  }>;
  tone: "lime" | "blue" | "amber";
};

type ObligationResult = {
  id?: string;
  lemma?: string;
  category?: string;
  mandatory?: boolean;
  expected?: string | boolean;
  observed?: string | boolean;
  matched?: boolean;
  duration_seconds?: number;
  steps?: number | null;
  diagnostic?: string;
};

type StageResult = {
  name?: string;
  outcome?: string;
  observed_status?: string;
  expected_status?: string;
  duration_seconds?: number;
  diagnostic?: string;
  return_code?: number | null;
  details?: {
    obligations?: ObligationResult[];
    syntax_ok?: boolean;
    wellformed_ok?: boolean;
    included_files?: string[];
    action_arities?: Record<string, number[]>;
    output_truncated?: boolean;
  };
};

type ImportedResult = {
  case_id: string;
  variant_id?: string | null;
  source_sha256?: string;
  project_sha256?: string;
  overall_outcome?: string;
  stages?: StageResult[];
};

type RunSummary = {
  total_cases: number;
  passed_cases: number;
  reference_cases: number;
  reference_passed: number;
  variant_cases: number;
  variant_passed: number;
  reachability_total: number;
  reachability_verified: number;
  property_total: number;
  property_correct: number;
  pr: number | null;
  wfr: number | null;
  er: number | null;
  vra: number | null;
  psr: number | null;
  adr: number | null;
  semantic_total: number;
  semantic_correct: number;
  sc: number | null;
  pipeline_pass_rate: number | null;
};

type BackendCheck = {
  ok: boolean;
  message: string;
  version?: string;
  reference_cases?: number;
  total_with_variants?: number;
};

type BackendHealth = {
  status: "ok" | "degraded";
  checked_at: string;
  checks: Record<"api" | "sylph_tr" | "tamarin" | "corpus", BackendCheck>;
  capabilities: {
    run_benchmark: boolean;
    candidate_upload: boolean;
    generic_check?: boolean;
    include_variants: boolean;
    live_progress: boolean;
    candidate_extensions: string[];
    max_candidate_bytes: number;
    derivcheck_timeout_seconds?: number;
    semantic_contract?: boolean;
    benchmark_layers?: number;
    obligation_hypergraph?: boolean;
    obligation_graph_hash?: string;
    trusted_evidence_endpoint?: boolean;
    natural_language_generation?: boolean;
    generation_agent_bridge?: boolean;
    generation_agent_mode?: "contract_only" | "external_callback";
    trusted_agent_endpoint?: boolean;
    deepseek_generation?: boolean;
    deepseek_model?: string;
    langgraph_runtime?: boolean;
    obligation_guided_generation?: boolean;
    generation_constraint_gate?: boolean;
    generation_workflow_endpoint?: string;
    obligation_aware_rag?: boolean;
    rag_retriever?: string;
    rag_corpus_hash?: string;
    rag_endpoint?: string;
  };
};

type BackendJob = {
  job_id: string;
  state: "queued" | "running" | "succeeded" | "failed";
  mode?: "self_test" | "candidate" | "generic";
  case_id?: string | null;
  candidate_filename?: string | null;
  error?: string | null;
  summary?: {
    summary?: RunSummary;
  } | null;
  results?: ImportedResult[] | null;
};

type ConnectionState = "idle" | "checking" | "connected" | "degraded" | "offline";
type RemoteRunState = "idle" | "starting" | "queued" | "running" | "succeeded" | "failed";
type EvaluationMode = "generic" | "benchmark";
type ResultMode = "baseline" | "generic" | "benchmark" | "imported";
type EvidenceVerdict = "discharged" | "failed" | "unknown";

type ObligationNode = {
  id: string;
  kind: string;
  claim: string;
  description: string;
  tags: string[];
};

type ObligationEdge = {
  id: string;
  tail: string[];
  head: string;
};

type ObligationClosure = {
  seeds: string[];
  required: string[];
  rounds: string[][];
  iterations: number;
};

type ObligationCertification = {
  required: string[];
  directly_discharged: string[];
  certified: string[];
  unresolved: string[];
  steps: Array<{ head: string; tail: string[] }>;
  accepted: boolean;
};

type ArtifactHashes = {
  source_sha256: string;
  ir_sha256: string;
  model_sha256: string;
};

type ObligationGraphPayload = {
  schema_version: string;
  graph_hash: string;
  graph: {
    schema_version: string;
    normal_form: string;
    nodes: ObligationNode[];
    edges: ObligationEdge[];
  };
  root_obligation: string;
  root_closure: ObligationClosure;
  root_leaf_obligations: string[];
  dependency_cycles: string[][];
  load_errors: string[];
};

type AttemptObligation = ObligationNode & {
  status: string;
  composite: boolean;
  dependencies: string[];
  candidate_count: number;
  evidence_count: number;
};

type ObligationAttempt = {
  schema_version: string;
  attempt_id: string;
  created_at: string;
  goal: string;
  root_obligation: string;
  graph_hash: string;
  artifacts: ArtifactHashes;
  closure: ObligationClosure;
  obligations: AttemptObligation[];
  certification: ObligationCertification;
  missing_leaf_obligations: string[];
  accepted: boolean;
  candidate_count: number;
  evidence_count: number;
  invariants: Record<string, boolean>;
};

type GenerationAgentContract = {
  schema_version: string;
  status: string;
  mode: "contract_only" | "external_callback";
  trusted_agent_endpoint: boolean;
  create_request: {
    method: "POST";
    path: string;
    required_header: string;
    max_natural_language_chars: number;
  };
  agent_result_callback: {
    method: "POST";
    path_template: string;
    token_header: string;
    enabled: boolean;
  };
  deepseek_run?: {
    method: "POST";
    path_template: string;
    enabled: boolean;
    model: string;
    api_key_source: string;
    generation_mode?: "two_stage" | "structured_cot" | "vost_cot";
    supported_modes?: Array<"two_stage" | "structured_cot" | "vost_cot">;
    stages?: string[];
  };
  output_contract: {
    required: string[];
    optional: string[];
    hashes_computed_by_backend: string[];
  };
  downstream: Record<string, string>;
};

type GenerationAgentResult = {
  schema_version: string;
  received_at: string;
  model_spthy: string;
  confirmed_ir: unknown;
  explanation: string;
  diagnostics: string[];
  assumptions: string[];
  source_sha256: string;
  ir_sha256: string;
  model_sha256: string;
  ir_validation?: ProtocolIRValidation;
  generation_pipeline?: GenerationPipeline;
  requirement_analysis?: Record<string, unknown>;
  requirement_validation?: Record<string, unknown>;
  retrieval_plan?: Array<Record<string, unknown>>;
  tamarin_plan?: Record<string, unknown>;
  tamarin_plan_validation?: Record<string, unknown>;
  repair_diagnosis?: Record<string, unknown>;
};

type ProtocolIRValidation = {
  schema_version: string;
  passed: boolean;
  checked_constraints: string[];
  violations: Array<{
    code: string;
    path: string;
    message: string;
    facts: Record<string, unknown>;
  }>;
  protocol_ir: Record<string, unknown>;
  protocol_ir_sha256: string;
  input_packet_sha256: string;
};

type GenerationPipeline = {
  schema_version: string;
  mode: "two_stage" | "structured_cot" | "vost_cot";
  ir_reused?: boolean;
  reasoning_policy?: string;
  stages: Array<{
    name: string;
    status: string;
    model_calls: number;
    requirement_analysis_sha256?: string;
    protocol_ir_sha256?: string;
    tamarin_plan_sha256?: string;
    input_packet_sha256?: string;
    source_sha256?: string;
    query_count?: number;
    hit_count?: number;
  }>;
};

type GenerationRequest = {
  schema_version: string;
  request_id: string;
  state: "awaiting_agent" | "agent_result_received";
  created_at: string;
  updated_at: string;
  input: {
    natural_language: string;
    threat_model: string;
    security_goals: string[];
    modeling_notes: string;
  };
  source_sha256: string;
  input_sha256: string;
  prompt_bundle: Record<string, unknown>;
  agent_result: GenerationAgentResult | null;
  error: string | null;
};

type ConnectivityCheck = {
  id: string;
  label: string;
  status: "idle" | "checking" | "ok" | "failed";
  message: string;
};

type LangGraphRoute =
  | "generate"
  | "check"
  | "retry_or_repair"
  | "accept"
  | "reject";

type GenerationConstraintViolation = {
  code: string;
  obligation_id: string;
  message: string;
  facts: Record<string, unknown>;
};

type RagRoutingEvidence = {
  reasons: string[];
  category_matches: string[];
  tag_matches: string[];
  term_matches: string[];
};

type RagHit = {
  chunk_id: string;
  source_path: string;
  source_sha256: string;
  source_tier?: string;
  source_family?: string;
  kind: string;
  title: string;
  score: number;
  matched_terms?: string[];
  obligation_id?: string;
  context_type?: string;
  template_id?: string;
  validation_status?: string;
  fusion?: {
    method: string;
    channels: Record<string, { rank: number; contribution: number }>;
  };
  text: string;
  tags?: string[];
  categories?: string[];
  routing_evidence?: RagRoutingEvidence;
};

type RagRetrieval = {
  schema_version: string;
  retriever: string;
  corpus_hash: string;
  query_sha256: string;
  obligation_ids: string[];
  category_filter?: string[];
  property_family_filter?: string[];
  query_expansion?: string;
  channels?: Record<string, number>;
  routed: Array<{
    obligation_id: string;
    routing_profile?: Record<string, unknown>;
    query: string;
    hits: RagHit[];
  }>;
  hits: RagHit[];
};

type RagStats = {
  schema_version: string;
  retriever: string;
  corpus_hash: string;
  chunk_count: number;
  source_count: number;
  model_count?: number;
  property_template_count?: number;
  hybrid?: boolean;
  channels?: Record<string, unknown>;
  kinds: Record<string, number>;
  source_tiers?: Record<string, number>;
  source_families?: Record<string, number>;
  categories?: Record<string, number>;
  top_tags?: Record<string, number>;
  storage?: {
    knowledge_base_disk_bytes?: number;
    cold_archive_disk_bytes?: number;
    manifest_declared_bytes?: number;
  };
  excluded_patterns: string[];
  direct_retrieve_endpoint?: string;
};

type GenerationWorkflow = {
  schema_version: string;
  workflow_id: string;
  state: "queued" | "running" | "succeeded" | "rejected" | "failed";
  created_at: string;
  updated_at: string;
  options: {
    max_rounds: number;
    timeout_seconds: number;
    model: string;
    reasoning_mode?: "two_stage" | "structured_cot" | "vost_cot";
  };
  input: GenerationRequest["input"];
  current_node:
    | "initialize"
    | "retrieve"
    | "generate"
    | "constraint_gate"
    | "check"
    | "audit"
    | "repair";
  route: LangGraphRoute;
  accepted: boolean;
  remaining_budget: number;
  round_index: number;
  terminal_reason: string;
  graph_hash: string | null;
  required_obligations: ObligationNode[];
  constraint_report: {
    schema_version: string;
    passed: boolean;
    closed: boolean;
    required_generation_obligations: string[];
    satisfied_generation_obligations: string[];
    failed_generation_obligations: string[];
    checked_constraints: string[];
    violations: GenerationConstraintViolation[];
    source_sha256: string;
    ir_sha256: string;
  } | null;
  constraint_history: Array<{
    round: number;
    passed: boolean;
    route: LangGraphRoute;
    violations: GenerationConstraintViolation[];
  }>;
  retrieval: RagRetrieval | null;
  retrieval_history: Array<{
    round: number;
    query_sha256: string;
    corpus_hash: string;
    obligation_ids: string[];
    hits: RagHit[];
  }>;
  attempt: ObligationAttempt | null;
  attempt_ids: string[];
  history: Array<{
    round: number;
    attempt_id: string;
    route: LangGraphRoute;
    accepted: boolean;
    verification_return_code: number | null;
    evaluations: Array<{
      obligation_id: string;
      verdict: EvidenceVerdict;
      facts: Record<string, unknown>;
      assumptions: string[];
    }>;
  }>;
  feedback: Array<{
    obligation_id: string;
    verdict: EvidenceVerdict;
    facts: Record<string, unknown>;
    assumptions: string[];
  }>;
  model_spthy: string | null;
  confirmed_ir: unknown;
  bound_ir: Record<string, unknown> | null;
  ir_validation: ProtocolIRValidation | null;
  requirement_analysis?: Record<string, unknown> | null;
  requirement_validation?: Record<string, unknown> | null;
  retrieval_plan?: Array<Record<string, unknown>>;
  tamarin_plan?: Record<string, unknown> | null;
  tamarin_plan_validation?: Record<string, unknown> | null;
  repair_diagnosis?: Record<string, unknown> | null;
  repair_history?: Array<Record<string, unknown>>;
  proof_state?: Record<string, unknown> | null;
  search_config?: Record<string, unknown> | null;
  search_tree?: Array<Record<string, unknown>>;
  search_dag?: {
    schema_version: string;
    algorithm: string;
    storage_path?: string;
    nodes: Array<Record<string, unknown>>;
    edges: Array<Record<string, unknown>>;
    transposition_merges: number;
    verification_cache: { entries: number; hits: number };
    trajectory_library: { total: number; improved: number };
  } | null;
  verification_cache?: {
    hits?: number;
    misses?: number;
    targeted_calls?: number;
    full_calls?: number;
    full_skipped?: number;
  };
  search_frontier?: Array<Record<string, unknown>>;
  failed_patch_signatures?: string[];
  generation_pipeline: GenerationPipeline | null;
  verification: {
    return_code: number;
    message?: string;
    summary?: { summary?: RunSummary };
    results?: ImportedResult[];
    stdout?: string;
    stderr?: string;
  } | null;
  targeted_verification?: Record<string, unknown> | null;
  error: string | null;
};

type WorkflowNodeStatus = "done" | "active" | "idle" | "blocked";
type ResearchView = "benchmark" | "langgraph" | "verification" | "closure";
type GenerationPhase =
  | "idle"
  | "preparing"
  | "generating"
  | "verifying"
  | "done"
  | "error";

const generationExamples = [
  {
    id: "nonce-auth",
    label: "Nonce 认证",
    naturalLanguage:
      "Alice 生成一个新鲜 nonce 发给 Bob；Bob 用长期签名密钥对 nonce、双方身份和会话标识签名并返回。请建模双方消息流和 Bob 对 Alice 的认证。",
    goals:
      "存在至少一条完整诚实执行轨迹\nBob 的接受事件应由 Alice 的发送事件认证\n旧响应不能在新会话中重放成功",
  },
  {
    id: "shared-secret",
    label: "共享密钥保密",
    naturalLanguage:
      "Alice 与 Bob 预共享对称密钥。Alice 生成新鲜消息和会话 nonce，用认证加密发送给 Bob，Bob 解密后确认接收。",
    goals:
      "存在至少一条完整诚实执行轨迹\n新鲜消息对网络攻击者保密\nBob 接受的消息必须来自 Alice",
  },
  {
    id: "signed-dh",
    label: "签名 DH",
    naturalLanguage:
      "Alice 与 Bob 交换临时 Diffie-Hellman 公共值，并分别签名双方身份、两个公共值和会话上下文，最终导出共享会话密钥。",
    goals:
      "存在至少一条完整诚实执行轨迹\n双方导出的会话密钥一致\n会话密钥对攻击者保密\n完成事件满足双向认证",
  },
] as const;

const researchViews: Array<{
  id: ResearchView;
  index: string;
  label: string;
  description: string;
}> = [
  {
    id: "benchmark",
    index: "01",
    label: "Benchmark 语料",
    description: "参考协议、漏洞变体与四层指标",
  },
  {
    id: "langgraph",
    index: "02",
    label: "LangGraph",
    description: "生成、检查、修复与路由状态",
  },
  {
    id: "verification",
    index: "03",
    label: "手动检查",
    description: "上传任意 .spthy 并查看证明证据",
  },
  {
    id: "closure",
    index: "04",
    label: "义务闭包",
    description: "超图、artifact 绑定与受信证据",
  },
];
const DEFAULT_BACKEND_URL =
  process.env.NEXT_PUBLIC_BENCHMARK_API_URL ?? "http://127.0.0.1:8788";

const backendCheckLabels: Record<keyof BackendHealth["checks"], string> = {
  api: "API",
  sylph_tr: "Sylph-TR",
  tamarin: "Tamarin",
  corpus: "Benchmark 语料",
};

const defaultConnectivityChecks: ConnectivityCheck[] = [
  {
    id: "health",
    label: "后端健康检查",
    status: "idle",
    message: "等待自检",
  },
  {
    id: "generation-agent",
    label: "Agent 合约接口",
    status: "idle",
    message: "等待自检",
  },
  {
    id: "obligation-graph",
    label: "闭包超图接口",
    status: "idle",
    message: "等待自检",
  },
  {
    id: "rag",
    label: "义务 RAG 索引",
    status: "idle",
    message: "等待自检",
  },
];

const langGraphRouteLabels: Record<LangGraphRoute, string> = {
  generate: "generate",
  check: "check",
  retry_or_repair: "retry_or_repair",
  accept: "accept",
  reject: "reject",
};

const langGraphRouteDescriptions: Record<LangGraphRoute, string> = {
  generate: "没有可审计候选或仍缺叶子义务，下一步应让 LLM/Agent 生成候选。",
  check: "已有候选义务，下一步必须交给受信 checker，而不是直接接受 LLM 说法。",
  retry_or_repair: "出现 failed / unknown / conflict，流程进入修复或重试分支。",
  accept: "所有根闭包叶子义务都有受信证据，系统证书可接受。",
  reject: "预算耗尽仍未闭包，流程失败关闭。",
};

const stageLabels: Record<string, { index: string; label: string }> = {
  syntax_wellformed: { index: "01", label: "语法与良构" },
  executability: { index: "02", label: "隐藏可达性" },
  property_verification: { index: "03", label: "安全性质 Oracle" },
  semantic_fidelity: { index: "04", label: "语义契约" },
};

const genericStageLabels: Record<string, { index: string; label: string }> = {
  syntax_wellformed: { index: "01", label: "语法与良构" },
  executability: { index: "02", label: "自带可达性 Lemma" },
  property_verification: { index: "03", label: "自带安全 Lemma" },
};
const baseline: RunSummary = {
  total_cases: 13,
  passed_cases: 13,
  reference_cases: 7,
  reference_passed: 7,
  variant_cases: 6,
  variant_passed: 6,
  reachability_total: 26,
  reachability_verified: 26,
  property_total: 20,
  property_correct: 20,
  semantic_total: 56,
  semantic_correct: 56,
  pr: 1,
  wfr: 1,
  er: 1,
  vra: 1,
  psr: 1,
  adr: 1,
  sc: 1,
  pipeline_pass_rate: 1,
};

const cases: CaseDefinition[] = [
  {
    id: "shared_key_message",
    name: "共享密钥消息",
    code: "SKM-01",
    primitive: "对称加密",
    properties: ["机密性", "认证性"],
    variantId: "plaintext_leak",
    variantName: "明文泄露",
    defect: "发送方在输出密文之外，额外公开新鲜消息。",
    obligationCount: 8,
    actions: 3,
    requiredActions: [
      { name: "MessageSecret", arity: 1, purpose: "标记新鲜应用消息为秘密" },
      { name: "Sent", arity: 3, purpose: "记录发送方、接收方与受保护消息" },
      { name: "Received", arity: 3, purpose: "记录预期接收方成功解密" },
    ],
    tone: "lime",
  },
  {
    id: "one_time_challenge",
    name: "一次性挑战",
    code: "OTC-02",
    primitive: "对称加密",
    properties: ["认证性", "抗重放"],
    variantId: "reusable_state",
    variantName: "状态复用",
    defect: "将线性发起方状态改为持久状态，使同一响应可被重复提交。",
    obligationCount: 7,
    actions: 3,
    requiredActions: [
      { name: "ChallengeIssued", arity: 3, purpose: "记录新鲜挑战与目标对端" },
      { name: "ResponseCreated", arity: 3, purpose: "记录响应方生成的受保护响应" },
      { name: "Commit", arity: 3, purpose: "记录发起方成功完成" },
    ],
    tone: "amber",
  },
  {
    id: "signed_identity_binding",
    name: "签名身份绑定",
    code: "SIB-03",
    primitive: "数字签名",
    properties: ["身份绑定"],
    variantId: "identity_misbinding",
    variantName: "身份错绑",
    defect: "接收方身份位于签名载荷之外，可被攻击者替换。",
    obligationCount: 8,
    actions: 2,
    requiredActions: [
      { name: "Running", arity: 3, purpose: "记录签名方、目标对端与新鲜 nonce" },
      { name: "Commit", arity: 3, purpose: "记录接受方、签名方与 nonce" },
    ],
    tone: "blue",
  },
  {
    id: "signed_dh_binding",
    name: "签名 DH 绑定",
    code: "SDH-04",
    primitive: "DH + 签名",
    properties: ["密钥协商"],
    variantId: "unbound_initiator_share",
    variantName: "Share 未绑定",
    defect: "响应方签名遗漏发起方 DH share，导致密钥协商错绑。",
    obligationCount: 9,
    actions: 3,
    requiredActions: [
      { name: "InitiatorStart", arity: 3, purpose: "记录双方与发起方 DH share" },
      { name: "ResponderKey", arity: 3, purpose: "记录双方与响应方计算的会话密钥" },
      { name: "Commit", arity: 3, purpose: "记录双方与发起方接受的会话密钥" },
    ],
    tone: "blue",
  },
  {
    id: "public_key_encryption",
    name: "公钥加密消息",
    code: "PKE-05",
    primitive: "非对称加密",
    properties: ["机密性"],
    variantId: "private_key_leak",
    variantName: "私钥泄露",
    defect: "注册阶段错误地发布接收方私钥，攻击者可直接解密消息。",
    obligationCount: 7,
    actions: 3,
    requiredActions: [
      { name: "MessageSecret", arity: 1, purpose: "标记新鲜明文为秘密" },
      { name: "Sent", arity: 3, purpose: "记录发送方、接收方与明文" },
      { name: "Received", arity: 3, purpose: "记录接收方成功解密" },
    ],
    tone: "lime",
  },
  {
    id: "password_challenge",
    name: "口令挑战响应",
    code: "PCR-06",
    primitive: "哈希",
    properties: ["机密性", "认证性"],
    variantId: "password_leak",
    variantName: "口令泄露",
    defect: "注册阶段发布共享口令，导致秘密泄露并允许伪造响应。",
    obligationCount: 8,
    actions: 4,
    requiredActions: [
      { name: "PasswordSecret", arity: 1, purpose: "标记共享口令为秘密" },
      { name: "ChallengeIssued", arity: 2, purpose: "记录身份与新鲜服务端挑战" },
      { name: "ResponseCreated", arity: 2, purpose: "记录客户端对挑战的响应" },
      { name: "Accepted", arity: 2, purpose: "记录服务端接受身份与挑战" },
    ],
    tone: "amber",
  },
];

const filters = ["全部", "机密性", "认证性", "抗重放", "密钥协商"];

function percent(value: number | null | undefined) {
  if (value === null || value === undefined) return "—";
  return `${Math.round(value * 100)}%`;
}

function resultKey(result: ImportedResult) {
  return `${result.case_id}::${result.variant_id ?? "reference"}`;
}

function stagePassed(stage: StageResult) {
  return (
    stage.outcome === "passed" ||
    ["passed", "verified", "matched"].includes(stage.observed_status ?? "")
  );
}

function statusLabel(status: string | boolean | null | undefined) {
  const labels: Record<string, string> = {
    passed: "通过",
    verified: "已证明",
    falsified: "发现攻击",
    matched: "符合 Oracle",
    failed: "未通过",
    unknown: "未知",
    skipped: "已跳过",
    timeout: "超时",
    error: "错误",
    not_declared: "未声明",
    optional: "可选",
    all_declared_verified: "均须证明",
    proof_failed: "证明未通过",
    contract_mismatch: "契约不一致",
    true: "满足",
    false: "不满足",
  };
  if (status === null || status === undefined) return "—";
  const key = String(status);
  return labels[key] ?? key;
}

function seconds(value: number | null | undefined) {
  if (value === null || value === undefined) return "—";
  return `${value.toFixed(value < 10 ? 2 : 1)}s`;
}
function normalizeBackendUrl(value: string) {
  return value.trim().replace(/\/+$/, "");
}

async function fileToBase64(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const chunks: string[] = [];
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(
      String.fromCharCode(...bytes.subarray(offset, offset + chunkSize)),
    );
  }
  return window.btoa(chunks.join(""));
}

function bytesToHex(bytes: ArrayBuffer) {
  return Array.from(new Uint8Array(bytes))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Text(value: string) {
  return bytesToHex(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
  );
}

async function sha256File(file: File) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", await file.arrayBuffer()));
}

async function responseJson<T>(response: Response): Promise<T> {
  const payload = (await response.json()) as T & { message?: string };
  if (!response.ok) {
    throw new Error(payload.message || `HTTP ${response.status}`);
  }
  return payload;
}

function isSha256(value: string) {
  return /^[a-f0-9]{64}$/.test(value);
}

function shortHash(value: string | null | undefined) {
  if (!value) return "未绑定";
  return `${value.slice(0, 10)}...${value.slice(-6)}`;
}

function formatBytes(value: number | null | undefined) {
  if (!value) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = value;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return `${size.toFixed(size >= 10 || index === 0 ? 0 : 1)} ${units[index]}`;
}

function prettyToken(value: string) {
  return value.replace(/_/g, " ");
}

function parseListInput(value: string) {
  return value
    .split(/[\s,\n]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function friendlyGenerationError(error: unknown) {
  const message = error instanceof Error ? error.message : String(error ?? "");
  if (/content is empty|未返回可用的代码内容/i.test(message)) {
    return "模型没有返回可用的 Tamarin 代码。请在高级设置中选择 deepseek-chat 后重试；若仍失败，可减少协议描述或提高输出长度。";
  }
  if (/timed?\s*out|timeout|超时/i.test(message)) {
    return "AI 生成超时。协议描述可能过长，或模型服务暂时繁忙；请稍后重试。已经创建的请求会保留。";
  }
  if (/HTTP 401|HTTP 403|authentication|api key/i.test(message)) {
    return "AI 服务鉴权失败。请检查后端的 DeepSeek 密钥配置，密钥不会发送到浏览器。";
  }
  return message || "生成失败，请检查连接后重试。";
}

function makeUiEvidenceRequestId(obligationId: string) {
  return `ui-${obligationId}-${Date.now().toString(36)}`;
}

function obligationStatusLabel(status: string | null | undefined) {
  const labels: Record<string, string> = {
    discharged: "已关闭",
    failed: "失败",
    unknown: "未知",
    conflict: "冲突",
    candidate: "候选",
    required: "待证据",
  };
  return status ? (labels[status] ?? status) : "未加载";
}

function obligationStatusClass(status: string | null | undefined) {
  if (status === "discharged") return "status-discharged";
  if (status === "failed" || status === "conflict") return "status-failed";
  if (status === "unknown") return "status-unknown";
  if (status === "candidate") return "status-candidate";
  return "status-required";
}
function summarizeResults(rows: ImportedResult[]): RunSummary {
  const valid = rows.filter((row) => typeof row.case_id === "string");
  const references = valid.filter((row) => !row.variant_id);
  const variants = valid.filter((row) => Boolean(row.variant_id));
  const passed = (row: ImportedResult) => row.overall_outcome === "passed";
  const reachability = valid.flatMap((row) =>
    (row.stages ?? [])
      .filter((stage) => stage.name === "executability")
      .flatMap((stage) => stage.details?.obligations ?? []),
  );
  const properties = valid.flatMap((row) =>
    (row.stages ?? [])
      .filter((stage) => stage.name === "property_verification")
      .flatMap((stage) => stage.details?.obligations ?? []),
  );
  const semantic = valid.flatMap((row) =>
    (row.stages ?? [])
      .filter((stage) => stage.name === "semantic_fidelity")
      .flatMap((stage) => stage.details?.obligations ?? []),
  );
  const matched = properties.filter((item) => item.matched).length;
  const expectedVerified = properties.filter(
    (item) => item.expected === "verified",
  );
  const expectedFalsified = properties.filter(
    (item) => item.expected === "falsified",
  );
  const ratio = (a: number, b: number) => (b ? a / b : null);
  const syntaxStages = valid.flatMap((row) =>
    (row.stages ?? []).filter((stage) => stage.name === "syntax_wellformed"),
  );

  return {
    total_cases: valid.length,
    passed_cases: valid.filter(passed).length,
    reference_cases: references.length,
    reference_passed: references.filter(passed).length,
    variant_cases: variants.length,
    variant_passed: variants.filter(passed).length,
    reachability_total: reachability.length,
    reachability_verified: reachability.filter(
      (item) => item.observed === "verified",
    ).length,
    property_total: properties.length,
    property_correct: matched,
    semantic_total: semantic.length,
    semantic_correct: semantic.filter((item) => item.matched).length,
    pr: ratio(
      syntaxStages.filter((stage) => stage.observed_status === "passed").length,
      valid.length,
    ),
    wfr: ratio(
      syntaxStages.filter((stage) => stage.observed_status === "passed").length,
      valid.length,
    ),
    er: ratio(
      valid.filter((row) =>
        row.stages?.some(
          (stage) =>
            stage.name === "executability" &&
            stage.observed_status === "verified",
        ),
      ).length,
      valid.length,
    ),
    vra: ratio(matched, properties.length),
    psr: ratio(
      expectedVerified.filter((item) => item.matched).length,
      expectedVerified.length,
    ),
    adr: ratio(
      expectedFalsified.filter((item) => item.matched).length,
      expectedFalsified.length,
    ),
    sc: ratio(
      semantic.filter((item) => item.matched).length,
      semantic.length,
    ),
    pipeline_pass_rate: ratio(valid.filter(passed).length, valid.length),
  };
}

export function BenchmarkConsole() {
  const [researchView, setResearchView] =
    useState<ResearchView>("benchmark");
  const [selectedId, setSelectedId] = useState(cases[0].id);
  const [activeFilter, setActiveFilter] = useState("鍏ㄩ儴");
  const [query, setQuery] = useState("");
  const [summary, setSummary] = useState<RunSummary>(baseline);
  const [importedResults, setImportedResults] = useState<ImportedResult[]>([]);
  const [importLabel, setImportLabel] = useState("Oracle VM 鍥哄畾鍩虹嚎");
  const [resultMode, setResultMode] = useState<ResultMode>("baseline");
  const [activeResultKey, setActiveResultKey] = useState("");
  const [importError, setImportError] = useState("");
  const [includeVariants, setIncludeVariants] = useState(true);
  const [timeout, setTimeoutValue] = useState(180);
  const [jobs, setJobs] = useState(1);
  const [copied, setCopied] = useState(false);
  const [backendUrl, setBackendUrl] = useState(DEFAULT_BACKEND_URL);
  const [connectionState, setConnectionState] =
    useState<ConnectionState>("idle");
  const [backendHealth, setBackendHealth] = useState<BackendHealth | null>(null);
  const [connectionMessage, setConnectionMessage] = useState(
    "检测连接后即可提交代码或运行基线自检。",
  );
  const [remoteRunState, setRemoteRunState] = useState<RemoteRunState>("idle");
  const [remoteRunMessage, setRemoteRunMessage] = useState("");
  const [candidateFile, setCandidateFile] = useState<File | null>(null);
  const [evaluationMode, setEvaluationMode] =
    useState<EvaluationMode>("generic");
  const [candidateCaseId, setCandidateCaseId] = useState(cases[0].id);
  const [candidateError, setCandidateError] = useState("");
  const [generationAgent, setGenerationAgent] =
    useState<GenerationAgentContract | null>(null);
  const [generationRequest, setGenerationRequest] =
    useState<GenerationRequest | null>(null);
  const [generationWorkflow, setGenerationWorkflow] =
    useState<GenerationWorkflow | null>(null);
  const [ragStats, setRagStats] = useState<RagStats | null>(null);
  const [ragPreview, setRagPreview] = useState<RagRetrieval | null>(null);
  const [ragPreviewBusy, setRagPreviewBusy] = useState(false);
  const [ragCategoryFilterInput, setRagCategoryFilterInput] = useState("");
  const [generationBusy, setGenerationBusy] = useState(false);
  const [generationPhase, setGenerationPhase] =
    useState<GenerationPhase>("idle");
  const [generationMessage, setGenerationMessage] = useState(
    "准备就绪。描述协议后，点击一次即可完成 AI 生成和 Tamarin 验证。",
  );
  const [naturalLanguageInput, setNaturalLanguageInput] = useState(
    "Alice 生成一个新鲜 nonce 并发送给 Bob；Bob 验证消息后返回签名响应。请建模认证目标和至少一条完整诚实轨迹。",
  );
  const [threatModelInput, setThreatModelInput] = useState(
    "Dolev-Yao 网络攻击者；攻击者可拦截、重放、组合公开消息，但不能破解理想密码原语。",
  );
  const [securityGoalsInput, setSecurityGoalsInput] = useState(
    "存在至少一条完整诚实执行轨迹\nBob 的接受事件应由 Alice 的发送事件认证\nnonce 不应在未授权路径中泄露",
  );
  const [modelingNotesInput, setModelingNotesInput] = useState(
    "生成时必须显式添加 action facts，用于后续 O_live、O_pres、O_sim 和证据闭包检查。",
  );
  const [deepSeekModelInput, setDeepSeekModelInput] = useState("deepseek-chat");
  const [deepSeekInstruction, setDeepSeekInstruction] = useState(
    "优先生成最小但完整的 Tamarin theory；如果有歧义，把它写入 assumptions，不要伪造已证明结论。",
  );
  const [connectivityChecks, setConnectivityChecks] = useState<
    ConnectivityCheck[]
  >(defaultConnectivityChecks);
  const [workflowBudget, setWorkflowBudget] = useState(3);
  const [obligationGraph, setObligationGraph] =
    useState<ObligationGraphPayload | null>(null);
  const [obligationAttempt, setObligationAttempt] =
    useState<ObligationAttempt | null>(null);
  const [obligationMessage, setObligationMessage] = useState(
    "连接后端后可以加载固定闭包超图，并为一次 LLM-to-Tamarin 生成建立认证 attempt。",
  );
  const [obligationBusy, setObligationBusy] = useState(false);
  const [certificateGoal, setCertificateGoal] = useState(
    "证明当前 LLM 生成的 Tamarin 模型满足语义锚定、性质保持、非空洞性和运行时证据要求。",
  );
  const [artifactHashes, setArtifactHashes] = useState<ArtifactHashes>({
    source_sha256: "",
    ir_sha256: "",
    model_sha256: "",
  });
  const [selectedObligationId, setSelectedObligationId] = useState("O_sim");
  const [obligationCandidateSummary, setObligationCandidateSummary] =
    useState("LLM 生成的候选论证，等待受信 checker 复核。");
  const [obligationCandidateContent, setObligationCandidateContent] =
    useState("");
  const [checkerToken, setCheckerToken] = useState("");
  const [evidenceVerdict, setEvidenceVerdict] =
    useState<EvidenceVerdict>("discharged");
  const [evidenceText, setEvidenceText] = useState("");
  const [evidenceChecker, setEvidenceChecker] = useState("manual-dev-checker");
  const [evidenceCommand, setEvidenceCommand] = useState("");
  const [evidenceAssumptions, setEvidenceAssumptions] = useState(
    "人工录入的开发期证据；生产环境应替换为真实 checker 输出摘要。",
  );
  const candidateFileInput = useRef<HTMLInputElement>(null);
  const reportFileInput = useRef<HTMLInputElement>(null);

  const filteredCases = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return cases.filter((item) => {
      const filterMatches =
        activeFilter === "鍏ㄩ儴" || item.properties.includes(activeFilter);
      const searchMatches =
        !needle ||
        [item.name, item.id, item.primitive, item.variantName]
          .join(" ")
          .toLowerCase()
          .includes(needle);
      return filterMatches && searchMatches;
    });
  }, [activeFilter, query]);

  const selected =
    cases.find((item) => item.id === selectedId) ?? filteredCases[0] ?? cases[0];
  const candidateCase =
    cases.find((item) => item.id === candidateCaseId) ?? cases[0];

  const selectedRuns = importedResults.filter(
    (row) =>
      row.case_id === selected.id ||
      row.case_id === `${selected.id}__${selected.variantId}`,
  );

  const activeResult =
    importedResults.find((row) => resultKey(row) === activeResultKey) ??
    importedResults[0] ??
    null;
  const activeStages = activeResult?.stages ?? [];
  const activeObligations = activeStages.flatMap((stage) =>
    (stage.details?.obligations ?? []).map((obligation) => ({
      ...obligation,
      stageName: stage.name ?? "unknown",
    })),
  );
  const failedStages = activeStages.filter((stage) => !stagePassed(stage));
  const mismatchedObligations = activeObligations.filter(
    (obligation) => obligation.matched === false,
  );
  const activeDuration = activeStages.reduce(
    (total, stage) => total + (stage.duration_seconds ?? 0),
    0,
  );
  const hasCurrentReport = importLabel !== "Oracle VM 鍥哄畾鍩虹嚎";
  const isGenericResult = resultMode === "generic";
  const activeStageLabels = isGenericResult ? genericStageLabels : stageLabels;
  const reportPassed =
    summary.total_cases > 0 && summary.passed_cases === summary.total_cases;
  const obligationNodes =
    obligationAttempt?.obligations ??
    obligationGraph?.graph.nodes.map((node) => ({
      ...node,
      status: "required",
      composite: Boolean(
        obligationGraph.graph.edges.find((edge) => edge.head === node.id),
      ),
      dependencies:
        obligationGraph.graph.edges.find((edge) => edge.head === node.id)?.tail ?? [],
      candidate_count: 0,
      evidence_count: 0,
    })) ??
    [];
  const obligationNodeById = new Map(
    obligationNodes.map((node) => [node.id, node]),
  );
  const leafObligations =
    obligationAttempt?.obligations.filter((node) => !node.composite) ??
    obligationGraph?.root_leaf_obligations
      .map((id) => obligationNodeById.get(id))
      .filter((node): node is AttemptObligation => Boolean(node)) ??
    [];
  const selectedObligation =
    obligationNodeById.get(selectedObligationId) ?? leafObligations[0] ?? null;
  const artifactBindingReady = Object.values(artifactHashes).every(isSha256);
  const certifiedCount =
    obligationAttempt?.certification.certified.length ??
    obligationNodes.filter((node) => node.status === "discharged").length;
  const requiredCount =
    obligationAttempt?.certification.required.length ??
    obligationGraph?.root_closure.required.length ??
    obligationNodes.length;
  const certificateProgress = requiredCount ? certifiedCount / requiredCount : 0;
  const missingLeafCount =
    obligationAttempt?.missing_leaf_obligations.length ?? leafObligations.length;
  const selectedEvidenceCommand =
    evidenceCommand || `manual-check ${selectedObligation?.id ?? "obligation"}`;
  const trustedEvidenceConfigured =
    backendHealth?.capabilities.trusted_evidence_endpoint === true;
  const trustedAgentConfigured =
    generationAgent?.trusted_agent_endpoint ??
    backendHealth?.capabilities.trusted_agent_endpoint ??
    false;
  const deepSeekConfigured =
    generationAgent?.deepseek_run?.enabled ??
    backendHealth?.capabilities.deepseek_generation ??
    false;
  const activeDeepSeekModel =
    deepSeekModelInput.trim() ||
    generationAgent?.deepseek_run?.model ||
    backendHealth?.capabilities.deepseek_model ||
    "deepseek-v4-flash";
  const generationStateLabel = generationWorkflow
    ? `${generationWorkflow.current_node} · round ${generationWorkflow.round_index}`
    : generationRequest?.state === "agent_result_received"
      ? "Agent 已回传模型"
      : generationRequest?.state === "awaiting_agent"
        ? "等待 Agent 回调"
        : "尚未创建请求";
  const generationPromptPreview = generationRequest
    ? JSON.stringify(generationRequest.prompt_bundle, null, 2)
    : "";
  const generatedModel =
    generationWorkflow?.model_spthy ??
    generationRequest?.agent_result?.model_spthy ??
    "";
  const generationPipeline =
    generationWorkflow?.generation_pipeline ??
    generationRequest?.agent_result?.generation_pipeline ??
    null;
  const protocolIrValidation =
    generationWorkflow?.ir_validation ??
    generationRequest?.agent_result?.ir_validation ??
    null;
  const rawConstraintReport = generationWorkflow?.constraint_report;
  const generationConstraintReport =
    rawConstraintReport &&
    typeof rawConstraintReport.passed === "boolean" &&
    Array.isArray(rawConstraintReport.violations) &&
    Array.isArray(rawConstraintReport.required_generation_obligations) &&
    Array.isArray(rawConstraintReport.satisfied_generation_obligations) &&
    Array.isArray(rawConstraintReport.failed_generation_obligations)
      ? rawConstraintReport
      : null;
  const rawRetrieval = generationWorkflow?.retrieval;
  const generationRetrieval =
    rawRetrieval &&
    Array.isArray(rawRetrieval.hits) &&
    Array.isArray(rawRetrieval.obligation_ids)
      ? rawRetrieval
      : null;
  const ragDebugObligationIds = Array.from(
    new Set(
      (
        generationConstraintReport?.failed_generation_obligations.length
          ? generationConstraintReport.failed_generation_obligations
          : generationConstraintReport?.required_generation_obligations?.length
            ? generationConstraintReport.required_generation_obligations
            : generationRetrieval?.obligation_ids?.length
              ? generationRetrieval.obligation_ids
              : selectedObligationId
                ? [selectedObligationId]
                : ["O_sim", "O_live_theta", "Tamarin_check"]
      ).filter(Boolean),
    ),
  ).slice(0, 6);
  const ragDebugCategories = parseListInput(ragCategoryFilterInput);
  const ragDebugQuery = [
    naturalLanguageInput.trim(),
    threatModelInput.trim(),
    securityGoalsInput.trim(),
    modelingNotesInput.trim(),
  ]
    .filter(Boolean)
    .join("\n");
  const quickVerificationAvailable =
    resultMode === "generic" && importedResults.length > 0;
  const quickStatusSteps = [
    {
      id: "request",
      label: "理解需求",
      detail: generationWorkflow || generationRequest ? "需求已固定并进入执行图" : "等待开始",
      state:
        generationWorkflow || generationRequest
          ? "done"
          : generationPhase === "preparing"
            ? "active"
            : "idle",
    },
    {
      id: "retrieval",
      label: "按义务检索",
      detail: generationRetrieval
        ? `${generationRetrieval.obligation_ids.length} 个义务，命中 ${generationRetrieval.hits.length} 个可信片段`
        : generationWorkflow?.current_node === "retrieve"
          ? "正在按当前义务和失败反馈检索 Tamarin 证据片段"
          : "等待需求与义务集合",
      state: generationRetrieval
        ? "done"
        : generationWorkflow?.current_node === "retrieve"
          ? "active"
          : "idle",
    },
    {
      id: "generation",
      label: "生成代码",
      detail: generatedModel
        ? "已收到 Tamarin 候选"
        : generationPhase === "generating"
          ? `第 ${generationWorkflow?.round_index || 1} 轮调用 ${activeDeepSeekModel}`
          : "等待需求",
      state: generatedModel
        ? "done"
        : generationPhase === "generating"
          ? "active"
          : "idle",
    },
    {
      id: "constraint",
      label: "强约束门禁",
      detail: generationConstraintReport
        ? generationConstraintReport.passed
          ? "生成契约全部满足，允许进入 Tamarin"
          : `${generationConstraintReport.violations.length} 项违规，禁止进入 Tamarin`
        : generationWorkflow?.current_node === "constraint_gate"
          ? "正在检查 IR、lemma 映射与 action facts 覆盖"
          : "等待候选代码",
      state: generationConstraintReport
        ? generationConstraintReport.passed
          ? "done"
          : "failed"
        : generationWorkflow?.current_node === "constraint_gate"
          ? "active"
          : "idle",
    },
    {
      id: "verification",
      label: "Tamarin 验证",
      detail: quickVerificationAvailable
        ? remoteRunState === "succeeded"
          ? "检查通过"
          : "已返回检查证据"
        : generationPhase === "verifying"
          ? `正在执行 ${generationWorkflow?.current_node ?? "Tamarin check"}`
          : "等待代码",
      state: quickVerificationAvailable
        ? remoteRunState === "succeeded"
          ? "done"
          : "failed"
        : generationPhase === "verifying"
          ? "active"
          : "idle",
    },
  ];
  const obligationStatuses = new Set(
    obligationAttempt?.obligations.map((node) => node.status) ?? [],
  );
  const workflowHasCandidate = obligationStatuses.has("candidate");
  const workflowHasEvidence = (obligationAttempt?.evidence_count ?? 0) > 0;
  const workflowHasBadStatus =
    obligationStatuses.has("conflict") ||
    obligationStatuses.has("failed") ||
    obligationStatuses.has("unknown");
  const langGraphRoute: LangGraphRoute = generationWorkflow
    ? generationWorkflow.route
    : obligationAttempt?.accepted === true
      ? "accept"
      : workflowBudget <= 0
        ? "reject"
        : workflowHasBadStatus
          ? "retry_or_repair"
          : workflowHasCandidate
            ? "check"
            : "generate";
  const workflowNodes: Array<{
    id: string;
    title: string;
    subtitle: string;
    description: string;
    status: WorkflowNodeStatus;
  }> = [
    {
      id: "initialize",
      title: "Initialize Attempt",
      subtitle: "bind graph + artifacts",
      description: "创建闭包 attempt，并绑定 source / IR / model hash。",
      status: generationWorkflow || obligationAttempt
        ? "done"
        : artifactBindingReady
          ? "active"
          : "blocked",
    },
    {
      id: "retrieve",
      title: "Obligation RAG",
      subtitle: "route + retrieve",
      description: "按义务检索可信 Tamarin 规则、lemma 与语义契约片段。",
      status: generationWorkflow?.current_node === "retrieve"
        ? "active"
        : generationRetrieval
          ? "done"
          : "idle",
    },
    {
      id: "generate",
      title: "Generate Candidate",
      subtitle: "LLM / Agent",
      description: "把自然语言请求和检索片段交给生成器，得到 Tamarin 候选。",
      status: generationWorkflow?.current_node === "generate"
        ? "active"
        : generationWorkflow || generationRequest
        ? "done"
        : langGraphRoute === "generate"
          ? "active"
          : "idle",
    },
    {
      id: "candidate",
      title: "Submit Candidate",
      subtitle: "candidate-only",
      description: "候选只能进入 candidate 状态，不能直接关闭义务。",
      status: workflowHasCandidate || generatedModel ? "done" : "idle",
    },
    {
      id: "constraint_gate",
      title: "Strong Constraint Gate",
      subtitle: "generation-time closure",
      description: "进入 Tamarin 前检查 IR 映射、action 覆盖、见证和时间点语法。",
      status: generationWorkflow?.current_node === "constraint_gate"
        ? "active"
        : generationConstraintReport?.passed
          ? "done"
          : generationConstraintReport
            ? "blocked"
            : "idle",
    },
    {
      id: "audit",
      title: "Audit State",
      subtitle: "route_after_audit",
      description: "读取 accepted、remaining_budget 和 obligation_status，计算条件边。",
      status: generationWorkflow?.current_node === "audit"
        ? "active"
        : obligationAttempt
          ? "done"
          : "idle",
    },
    {
      id: "check",
      title: "Trusted Check",
      subtitle: "checker evidence",
      description: "只有受信 checker 证据能把叶子义务推进到 discharged。",
      status: generationWorkflow?.current_node === "check"
        ? "active"
        : workflowHasEvidence
        ? "done"
        : langGraphRoute === "check"
          ? "active"
          : "idle",
    },
    {
      id: "repair",
      title: "Retry / Repair",
      subtitle: "failed-closed repair",
      description: "failed、unknown、conflict 不被接受，只能修复、重试或拒绝。",
      status:
        generationWorkflow?.current_node === "repair" ||
        langGraphRoute === "retry_or_repair"
          ? "active"
          : "idle",
    },
    {
      id: "accept",
      title: "Accept",
      subtitle: "C_sys certified",
      description: "所有根闭包叶子义务都有受信证据后，系统证书接受。",
      status: langGraphRoute === "accept" ? "active" : "idle",
    },
    {
      id: "reject",
      title: "Reject",
      subtitle: "budget exhausted",
      description: "预算耗尽或外部条件无法满足时，系统保持失败关闭。",
      status: langGraphRoute === "reject" ? "active" : "idle",
    },
  ];
  const workflowStateRows = [
    ["workflow_id", generationWorkflow?.workflow_id.slice(0, 12) ?? "未启动"],
    ["reasoning_mode", generationWorkflow?.options.reasoning_mode ?? "vost_cot"],
    ["attempt_id", obligationAttempt?.attempt_id.slice(0, 12) ?? "未创建"],
    ["graph_hash", shortHash(generationWorkflow?.graph_hash ?? obligationGraph?.graph_hash)],
    ["required_obligations", String(requiredCount)],
    [
      "rag_obligations",
      generationRetrieval?.obligation_ids.join(", ") || "not-run",
    ],
    ["rag_hits", String(generationRetrieval?.hits.length ?? 0)],
    ["rag_corpus_hash", shortHash(generationRetrieval?.corpus_hash)],
    [
      "constraint_gate",
      generationConstraintReport
        ? generationConstraintReport.passed
          ? "passed"
          : `blocked (${generationConstraintReport.violations.length})`
        : "not-run",
    ],
    [
      "generation_obligation_closure",
      generationConstraintReport
        ? `${generationConstraintReport.satisfied_generation_obligations.length}/${generationConstraintReport.required_generation_obligations.length}`
        : "0/6",
    ],
    ["missing_leaf_obligations", String(missingLeafCount)],
    ["accepted", obligationAttempt?.accepted ? "true" : "false"],
    ["proof_phase", String(generationWorkflow?.proof_state?.phase ?? "not-run")],
    [
      "search_nodes",
      String(
        generationWorkflow?.search_dag?.nodes.length ??
          generationWorkflow?.search_tree?.length ??
          0,
      ),
    ],
    ["search_edges", String(generationWorkflow?.search_dag?.edges.length ?? 0)],
    [
      "state_merges",
      String(generationWorkflow?.search_dag?.transposition_merges ?? 0),
    ],
    [
      "verifier_cache_hits",
      String(generationWorkflow?.verification_cache?.hits ?? 0),
    ],
    [
      "targeted_checks",
      String(generationWorkflow?.verification_cache?.targeted_calls ?? 0),
    ],
    [
      "full_regressions",
      String(generationWorkflow?.verification_cache?.full_calls ?? 0),
    ],
    [
      "repair_trajectories",
      String(generationWorkflow?.search_dag?.trajectory_library.total ?? 0),
    ],
    ["frontier_branches", String(generationWorkflow?.search_frontier?.length ?? 0)],
    [
      "failed_patch_edges",
      String(generationWorkflow?.failed_patch_signatures?.length ?? 0),
    ],
    ["round_index", String(generationWorkflow?.round_index ?? 0)],
    ["remaining_budget", String(generationWorkflow?.remaining_budget ?? workflowBudget)],
    ["next_route", langGraphRouteLabels[langGraphRoute]],
  ];

  const command = [
    "sylph-tr benchmark run benchmarks/sylph_tr_legacy/cases",
    includeVariants ? "--include-variants" : "",
    `--timeout ${timeout}`,
    `--jobs ${jobs}`,
    "--output-dir artifacts/benchmark-console",
    "--fail-on-case-failure",
    "--fail-on-unknown",
  ]
    .filter(Boolean)
    .join(" ");

  async function parseFiles(files: FileList | File[]) {
    const file = Array.from(files)[0];
    if (!file) return;
    setImportError("");
    try {
      const text = await file.text();
      if (file.name.endsWith(".jsonl")) {
        const rows = text
          .split(/\r?\n/)
          .filter(Boolean)
          .map((line) => JSON.parse(line) as ImportedResult);
        if (!rows.length) throw new Error("empty");
        setImportedResults(rows);
        setActiveResultKey(resultKey(rows[0]));
        setSummary(summarizeResults(rows));
      } else {
        const payload = JSON.parse(text) as {
          summary?: RunSummary;
          results?: ImportedResult[];
          metadata?: { mode?: string };
        };
        const nextSummary = payload.summary ?? (payload as RunSummary);
        if (
          typeof nextSummary.total_cases !== "number" ||
          typeof nextSummary.passed_cases !== "number"
        ) {
          throw new Error("schema");
        }
        setSummary(nextSummary);
        if (Array.isArray(payload.results)) {
          setImportedResults(payload.results);
          setActiveResultKey(
            payload.results.length ? resultKey(payload.results[0]) : "",
          );
        } else {
          setImportedResults([]);
          setActiveResultKey("");
        }
      }
      setImportLabel(file.name);
      setResultMode(
        !file.name.endsWith(".jsonl") &&
          JSON.parse(text)?.metadata?.mode === "generic"
          ? "generic"
          : "imported",
      );
      window.setTimeout(() => scrollTo("results"), 0);
    } catch {
      setImportError("鏃犳硶璇嗗埆杩欎釜鏂囦欢銆傝閫夋嫨 summary.json 鎴?per_case.jsonl銆?");
    }
  }

  function onReportFileChange(event: ChangeEvent<HTMLInputElement>) {
    void parseFiles(event.target.files ?? []);
  }

  function selectCandidate(files: FileList | File[]) {
    const file = Array.from(files)[0];
    if (!file) return;
    const suffix = file.name.slice(file.name.lastIndexOf(".")).toLowerCase();
    if (![".spthy", ".zip"].includes(suffix)) {
      setCandidateFile(null);
      setCandidateError("鍙敮鎸佸崟鏂囦欢 .spthy 鎴栨ā鍧楀寲宸ョ▼ .zip銆?");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setCandidateFile(null);
      setCandidateError("鍊欓€変唬鐮佷笉鑳借秴杩?5 MiB銆?");
      return;
    }
    setCandidateFile(file);
    setCandidateError("");
    const stem = file.name.slice(0, file.name.lastIndexOf("."));
    if (cases.some((item) => item.id === stem)) {
      setCandidateCaseId(stem);
    }
  }

  function onCandidateFileChange(event: ChangeEvent<HTMLInputElement>) {
    selectCandidate(event.target.files ?? []);
  }

  function onCandidateDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    selectCandidate(event.dataTransfer.files);
  }

  async function copyCommand() {
    await navigator.clipboard.writeText(command);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  }

  async function checkBackend() {
    const endpoint = normalizeBackendUrl(backendUrl);
    if (!endpoint) {
      setConnectionState("offline");
      setConnectionMessage("璇峰～鍐?Benchmark API 鍦板潃銆?");
      return false;
    }
    setConnectionState("checking");
    setConnectionMessage("姝ｅ湪妫€鏌ラ獙璇佺幆澧冣€︹€?");
    try {
      const response = await fetch(`${endpoint}/api/health`, {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      const payload = (await response.json()) as BackendHealth & {
        message?: string;
      };
      setBackendHealth(payload);
      if (response.ok && payload.status === "ok") {
        setConnectionState("connected");
        setConnectionMessage("鍚庣宸茶繛鎺ワ紝鍙互鎻愪氦妫€鏌ヤ换鍔°€?");
        if (payload.capabilities?.obligation_hypergraph) {
          void loadObligationGraph(endpoint, true);
        }
        if (payload.capabilities?.generation_agent_bridge) {
          void loadGenerationAgent(endpoint, true);
        }
        if (payload.capabilities?.obligation_aware_rag) {
          void loadRagStats(endpoint, true);
        }
        return true;
      }
      setConnectionState("degraded");
      const failed = Object.values(payload.checks ?? {})
        .filter((item) => !item.ok)
        .map((item) => item.message)
        .join("锛?");
      setConnectionMessage(failed || payload.message || "鍚庣閮ㄥ垎缁勪欢涓嶅彲鐢ㄣ€?");
      return false;
    } catch (error) {
      setBackendHealth(null);
      setConnectionState("offline");
      setConnectionMessage(
        error instanceof Error
          ? `鏃犳硶杩炴帴鍚庣锛?{error.message}`
          : "鏃犳硶杩炴帴鍚庣銆?",
      );
      return false;
    }
  }

  function updateConnectivityCheck(
    id: string,
    update: Omit<Partial<ConnectivityCheck>, "id">,
  ) {
    setConnectivityChecks((current) =>
      current.map((item) => (item.id === id ? { ...item, ...update } : item)),
    );
  }

  async function loadGenerationAgent(endpointOverride?: string, silent = false) {
    const endpoint = endpointOverride ?? normalizeBackendUrl(backendUrl);
    if (!endpoint) {
      if (!silent) setGenerationMessage("璇峰厛濉啓 Benchmark API 鍦板潃銆?");
      return null;
    }
    if (!silent) {
      setGenerationBusy(true);
      setGenerationMessage("姝ｅ湪璇诲彇鏈潵 AI Agent 鐨勬帴鍙ｅ悎绾︹€?");
    }
    try {
      const response = await fetch(`${endpoint}/api/generation-agent`, {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      const contract = await responseJson<GenerationAgentContract>(response);
      setGenerationAgent(contract);
      if (!silent) {
        setGenerationMessage(
          contract.agent_result_callback.enabled
            ? "Agent 鍚堢害宸插姞杞斤紱鍚庣宸查厤缃彈淇″洖璋?token銆?"
            : "Agent 鍚堢害宸插姞杞斤紱褰撳墠涓?contract_only 妯″紡锛屾殏涓嶆帴鏀跺閮?Agent 鍥炶皟銆?",
        );
      }
      return contract;
    } catch (error) {
      if (!silent) {
        setGenerationMessage(
          error instanceof Error ? error.message : "Agent 鍚堢害鎺ュ彛鍔犺浇澶辫触銆?",
        );
      }
      return null;
    } finally {
      if (!silent) setGenerationBusy(false);
    }
  }

  async function loadRagStats(endpointOverride?: string, silent = false) {
    const endpoint = endpointOverride ?? normalizeBackendUrl(backendUrl);
    if (!endpoint) {
      if (!silent) setGenerationMessage("请先填写 Benchmark API 地址。");
      return null;
    }
    if (!silent) {
      setRagPreviewBusy(true);
      setGenerationMessage("正在读取 RAG 知识库状态...");
    }
    try {
      const response = await fetch(`${endpoint}/api/rag`, {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      const stats = await responseJson<RagStats>(response);
      setRagStats(stats);
      if (!silent) {
        setGenerationMessage(
          `RAG 知识库已加载：${stats.source_count} 个来源、${stats.chunk_count} 个片段，语料 hash ${shortHash(stats.corpus_hash)}。`,
        );
      }
      return stats;
    } catch (error) {
      if (!silent) {
        setGenerationMessage(
          error instanceof Error ? error.message : "RAG 知识库状态加载失败。",
        );
      }
      return null;
    } finally {
      if (!silent) setRagPreviewBusy(false);
    }
  }

  async function previewRagRetrieval() {
    const ready = connectionState === "connected" ? true : await checkBackend();
    if (!ready) return null;
    const endpoint = normalizeBackendUrl(backendUrl);
    if (!ragDebugQuery.trim()) {
      setGenerationMessage("请先输入自然语言需求，才能按当前义务试检索。");
      return null;
    }
    setRagPreviewBusy(true);
    setGenerationMessage("正在按当前义务和类别过滤检索证据片段...");
    try {
      const response = await fetch(`${endpoint}/api/rag/retrieve`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sylph-TR-Client": "benchmark-console",
        },
        body: JSON.stringify({
          query: ragDebugQuery,
          obligation_ids: ragDebugObligationIds,
          top_k_per_obligation: 3,
          categories: ragDebugCategories,
        }),
      });
      const retrieval = await responseJson<RagRetrieval>(response);
      setRagPreview(retrieval);
      setGenerationMessage(
        `检索完成：${retrieval.obligation_ids.length} 个义务、${retrieval.hits.length} 个去重命中。`,
      );
      if (!ragStats) {
        void loadRagStats(endpoint, true);
      }
      return retrieval;
    } catch (error) {
      setGenerationMessage(
        error instanceof Error ? error.message : "RAG 检索调试失败。",
      );
      return null;
    } finally {
      setRagPreviewBusy(false);
    }
  }

  async function runGenerationConnectivityCheck() {
    const endpoint = normalizeBackendUrl(backendUrl);
    if (!endpoint) {
      setGenerationMessage("请先填写 Benchmark API 地址。");
      return;
    }
    setGenerationBusy(true);
    setGenerationMessage("正在执行前后端连接性自检...");
    setConnectivityChecks(
      defaultConnectivityChecks.map((item) => ({
        ...item,
        status: "checking",
        message: "检查中...",
      })),
    );
    try {
      try {
        const healthResponse = await fetch(`${endpoint}/api/health`, {
          headers: { Accept: "application/json" },
          cache: "no-store",
        });
        const health = (await healthResponse.json()) as BackendHealth & {
          message?: string;
        };
        setBackendHealth(health);
        updateConnectivityCheck("health", {
          status: healthResponse.ok && health.status === "ok" ? "ok" : "failed",
          message:
            healthResponse.ok && health.status === "ok"
              ? "API、Sylph-TR、Tamarin、语料库均可访问。"
              : health.message ?? "后端健康检查未完全通过。",
        });
      } catch (error) {
        updateConnectivityCheck("health", {
          status: "failed",
          message: error instanceof Error ? error.message : "无法访问 /api/health。",
        });
      }

      try {
        const contract = await loadGenerationAgent(endpoint, true);
        updateConnectivityCheck("generation-agent", {
          status: contract ? "ok" : "failed",
          message: contract
            ? `${contract.mode}; create ${contract.create_request.path}; callback ${contract.agent_result_callback.enabled ? "enabled" : "disabled"}.`
            : "无法读取 /api/generation-agent。",
        });
      } catch (error) {
        updateConnectivityCheck("generation-agent", {
          status: "failed",
          message:
            error instanceof Error
              ? error.message
              : "无法读取 /api/generation-agent。",
        });
      }

      try {
        const graphResponse = await fetch(`${endpoint}/api/obligation-graph`, {
          headers: { Accept: "application/json" },
          cache: "no-store",
        });
        const graph = await responseJson<ObligationGraphPayload>(graphResponse);
        setObligationGraph(graph);
        updateConnectivityCheck("obligation-graph", {
          status: "ok",
          message: `graph ${shortHash(graph.graph_hash)}; ${graph.root_leaf_obligations.length} leaf obligations.`,
        });
      } catch (error) {
        updateConnectivityCheck("obligation-graph", {
          status: "failed",
          message:
            error instanceof Error ? error.message : "无法读取 /api/obligation-graph。",
        });
      }

      try {
        const rag = await loadRagStats(endpoint, true);
        updateConnectivityCheck("rag", {
          status:
            rag && rag.chunk_count > 0 && rag.source_count > 0 ? "ok" : "failed",
          message: rag
            ? `${rag.retriever}; ${rag.source_count} sources, ${rag.chunk_count} chunks; corpus ${shortHash(rag.corpus_hash)}.`
            : "无法读取 /api/rag。",
        });
      } catch (error) {
        updateConnectivityCheck("rag", {
          status: "failed",
          message: error instanceof Error ? error.message : "无法读取 /api/rag。",
        });
      }

      setGenerationMessage("连接性自检完成；失败项会保持红色提示。");
    } finally {
      setGenerationBusy(false);
    }
  }
  async function createGenerationRequest(): Promise<GenerationRequest | null> {
    const ready = connectionState === "connected" ? true : await checkBackend();
    if (!ready) return null;
    if (!naturalLanguageInput.trim()) {
      setGenerationMessage("自然语言协议描述不能为空。");
      setGenerationPhase("error");
      return null;
    }
    const endpoint = normalizeBackendUrl(backendUrl);
    setGenerationBusy(true);
    setGenerationMessage("正在创建自然语言生成请求...");
    try {
      const securityGoals = securityGoalsInput
        .split(/\r?\n/)
        .map((item) => item.trim())
        .filter(Boolean);
      const response = await fetch(`${endpoint}/api/generation-requests`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sylph-TR-Client": "benchmark-console",
        },
        body: JSON.stringify({
          natural_language: naturalLanguageInput,
          threat_model: threatModelInput,
          security_goals: securityGoals,
          modeling_notes: modelingNotesInput,
        }),
      });
      const request = await responseJson<GenerationRequest>(response);
      setGenerationRequest(request);
      setArtifactHashes((current) => ({
        ...current,
        source_sha256: request.source_sha256,
      }));
      setGenerationMessage(
        `已创建请求 ${request.request_id.slice(0, 8)}；Prompt Bundle 可交给后续 AI Agent。`,
      );
      return request;
    } catch (error) {
      setGenerationPhase("error");
      setGenerationMessage(friendlyGenerationError(error));
      return null;
    } finally {
      setGenerationBusy(false);
    }
  }

  async function refreshGenerationRequest() {
    if (!generationRequest) {
      setGenerationMessage("还没有生成请求可刷新。");
      return;
    }
    const endpoint = normalizeBackendUrl(backendUrl);
    setGenerationBusy(true);
    try {
      const response = await fetch(
        `${endpoint}/api/generation-requests/${encodeURIComponent(
          generationRequest.request_id,
        )}`,
        { headers: { Accept: "application/json" }, cache: "no-store" },
      );
      const request = await responseJson<GenerationRequest>(response);
      setGenerationRequest(request);
      setGenerationMessage(
        request.agent_result
          ? "已刷新：Agent 结果已经回传，可以把 hash 送入闭包认证。"
          : "已刷新：仍在等待 Agent 回调。",
      );
    } catch (error) {
      setGenerationMessage(
        error instanceof Error ? error.message : "刷新生成请求失败。",
      );
    } finally {
      setGenerationBusy(false);
    }
  }

  async function runDeepSeekGeneration(
    requestOverride?: GenerationRequest,
  ): Promise<GenerationRequest | null> {
    const targetRequest = requestOverride ?? generationRequest;
    if (!targetRequest) {
      setGenerationMessage("请先创建自然语言生成请求。");
      setGenerationPhase("error");
      return null;
    }
    const ready = connectionState === "connected" ? true : await checkBackend();
    if (!ready) return null;
    const endpoint = normalizeBackendUrl(backendUrl);
    const currentAgent = generationAgent ?? (await loadGenerationAgent(endpoint, true));
    const canRunDeepSeek =
      currentAgent?.deepseek_run?.enabled ?? deepSeekConfigured;
    if (!canRunDeepSeek) {
      setGenerationMessage(
        "后端还没有配置 DEEPSEEK_API_KEY。密钥不会进入前端源码，请在后端环境变量中配置。",
      );
      setGenerationPhase("error");
      return null;
    }
    const selectedModel =
      deepSeekModelInput.trim() || currentAgent?.deepseek_run?.model || activeDeepSeekModel;
    setGenerationBusy(true);
    setGenerationPhase("generating");
    setGenerationMessage(
      `正在调用 DeepSeek (${selectedModel}) 生成候选，并由真实 Tamarin 排序和修复...`,
    );
    try {
      const response = await fetch(
        `${endpoint}/api/generation-requests/${encodeURIComponent(
          targetRequest.request_id,
        )}/deepseek-run`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Sylph-TR-Client": "benchmark-console",
          },
          body: JSON.stringify({
            model: selectedModel,
            reasoning_mode: "vost_cot",
            temperature: 0.1,
            max_tokens: 12000,
            candidate_count: 3,
            repair_rounds: 1,
            verification_timeout_seconds: 60,
            extra_instruction: deepSeekInstruction,
          }),
        },
      );
      const request = await responseJson<GenerationRequest>(response);
      setGenerationRequest(request);
      if (request.agent_result) {
        setArtifactHashes({
          source_sha256: request.agent_result.source_sha256,
          ir_sha256: request.agent_result.ir_sha256,
          model_sha256: request.agent_result.model_sha256,
        });
      }
      setGenerationMessage(
        "候选已通过同步 Tamarin-in-the-loop；验证证据和 source / IR / model hash 已保存。",
      );
      setGenerationPhase("done");
      return request;
    } catch (error) {
      setGenerationPhase("error");
      setGenerationMessage(friendlyGenerationError(error));
      return null;
    } finally {
      setGenerationBusy(false);
    }
  }

  async function verifyGeneratedModel(request: GenerationRequest) {
    const model = request.agent_result?.model_spthy;
    if (!model) {
      setGenerationPhase("error");
      setGenerationMessage("AI 没有返回可供验证的 Tamarin 代码。");
      return false;
    }
    const ready = connectionState === "connected" ? true : await checkBackend();
    if (!ready) return false;
    const endpoint = normalizeBackendUrl(backendUrl);
    const generatedFile = new File(
      [model],
      `generated-${request.request_id.slice(0, 8)}.spthy`,
      { type: "text/plain" },
    );
    setCandidateFile(generatedFile);
    setEvaluationMode("generic");
    setGenerationPhase("verifying");
    setGenerationMessage("Tamarin 正在检查语法、良构、可达性和代码中声明的安全性质...");
    setRemoteRunState("starting");
    try {
      const startedResponse = await fetch(`${endpoint}/api/checks`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sylph-TR-Client": "benchmark-console",
        },
        body: JSON.stringify({
          candidate: {
            name: generatedFile.name,
            content_base64: await fileToBase64(generatedFile),
          },
          timeout_seconds: timeout,
          jobs: 1,
        }),
      });
      const started = await responseJson<BackendJob>(startedResponse);
      const job = await waitForRemoteJob(endpoint, started);
      applyRemoteResult(
        job,
        `AI 生成并验证 · ${generatedFile.name} · ${job.job_id.slice(0, 8)}`,
        "generic",
        "quick-result",
      );
      setGenerationPhase("done");
      setGenerationMessage(
        job.state === "succeeded"
          ? "完成：AI 已生成代码，Tamarin 检查已通过。请继续查看证据闭包。"
          : "AI 已生成代码，但 Tamarin 检查发现问题。请查看下方失败项和代码。",
      );
      return job.state === "succeeded";
    } catch (error) {
      setRemoteRunState("failed");
      setGenerationPhase("error");
      setGenerationMessage(
        `代码已生成，但 Tamarin 验证未完成：${friendlyGenerationError(error)}`,
      );
      return false;
    }
  }

  async function waitForGenerationWorkflow(
    endpoint: string,
    initial: GenerationWorkflow,
  ): Promise<GenerationWorkflow> {
    let workflow = initial;
    while (workflow.state === "queued" || workflow.state === "running") {
      setGenerationWorkflow(workflow);
      if (workflow.attempt) {
        setObligationAttempt(workflow.attempt);
        setArtifactHashes(workflow.attempt.artifacts);
      }
      if (
        workflow.current_node === "retrieve" ||
        workflow.current_node === "generate" ||
        workflow.current_node === "constraint_gate" ||
        workflow.current_node === "repair"
      ) {
        setGenerationPhase("generating");
      } else if (
        workflow.current_node === "check" ||
        workflow.current_node === "audit"
      ) {
        setGenerationPhase("verifying");
      }
      setGenerationMessage(
        `LangGraph 第 ${workflow.round_index || 1}/${workflow.options.max_rounds} 轮：${workflow.current_node}；下一路由 ${workflow.route}。`,
      );
      await new Promise((resolve) => window.setTimeout(resolve, 900));
      const response = await fetch(
        `${endpoint}/api/generation-workflows/${encodeURIComponent(workflow.workflow_id)}`,
        { headers: { Accept: "application/json" }, cache: "no-store" },
      );
      workflow = await responseJson<GenerationWorkflow>(response);
    }
    setGenerationWorkflow(workflow);
    if (workflow.attempt) {
      setObligationAttempt(workflow.attempt);
      setArtifactHashes(workflow.attempt.artifacts);
    }
    return workflow;
  }
  async function generateAndVerify() {
    if (!naturalLanguageInput.trim()) {
      setGenerationPhase("error");
      setGenerationMessage("请先描述协议参与者、消息流和希望验证的安全目标。");
      return;
    }
    const ready = connectionState === "connected" ? true : await checkBackend();
    if (!ready) return;
    const endpoint = normalizeBackendUrl(backendUrl);
    const securityGoals = securityGoalsInput
      .split(/\r?\n/)
      .map((item) => item.trim())
      .filter(Boolean);
    setGenerationRequest(null);
    setGenerationWorkflow(null);
    setObligationAttempt(null);
    setGenerationBusy(true);
    setGenerationPhase("preparing");
    setRemoteRunState("starting");
    setGenerationMessage("正在启动义务约束的 LangGraph 生成、Tamarin 检查和闭包审计...");
    try {
      const response = await fetch(`${endpoint}/api/generation-workflows`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sylph-TR-Client": "benchmark-console",
        },
        body: JSON.stringify({
          natural_language: naturalLanguageInput,
          threat_model: threatModelInput,
          security_goals: securityGoals,
          modeling_notes: modelingNotesInput,
          model: activeDeepSeekModel,
          reasoning_mode: "vost_cot",
          extra_instruction: deepSeekInstruction,
          max_rounds: workflowBudget,
          timeout_seconds: timeout,
        }),
      });
      const started = await responseJson<GenerationWorkflow>(response);
      const workflow = await waitForGenerationWorkflow(endpoint, started);
      if (workflow.verification) {
        const reportJob: BackendJob = {
          job_id: workflow.workflow_id,
          state: workflow.accepted ? "succeeded" : "failed",
          mode: "generic",
          summary: workflow.verification.summary ?? null,
          results: workflow.verification.results ?? [],
          error: workflow.error,
        };
        setRemoteRunState(reportJob.state);
        applyRemoteResult(
          reportJob,
          `LangGraph 闭包 · ${workflow.workflow_id.slice(0, 8)} · 第 ${workflow.round_index} 轮`,
          "generic",
          "quick-result",
        );
      }
      if (workflow.state === "failed") {
        throw new Error(workflow.error || "LangGraph 工作流执行失败。");
      }
      setGenerationPhase("done");
      setGenerationMessage(
        workflow.accepted
          ? `已接受：第 ${workflow.round_index} 轮 Tamarin 检查通过，C_sys 的叶子义务均已闭包。`
          : `已拒绝：${workflow.terminal_reason || "修复预算耗尽，C_sys 未闭包。"}`,
      );
    } catch (error) {
      setRemoteRunState("failed");
      setGenerationPhase("error");
      setGenerationMessage(friendlyGenerationError(error));
    } finally {
      setGenerationBusy(false);
    }
  }

  function applyGenerationExample(exampleId: string) {
    const example = generationExamples.find((item) => item.id === exampleId);
    if (!example) return;
    setNaturalLanguageInput(example.naturalLanguage);
    setSecurityGoalsInput(example.goals);
    setGenerationMessage(`已填入“${example.label}”示例，可以直接生成并验证。`);
    setGenerationPhase("idle");
  }

  async function copyGeneratedModel() {
    const model = generatedModel;
    if (!model) return;
    await navigator.clipboard.writeText(model);
    setGenerationMessage("Tamarin 代码已复制到剪贴板。");
  }

  function downloadGeneratedModel() {
    const model = generatedModel;
    if (!model) return;
    const blob = new Blob([model], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    const runId = generationWorkflow?.workflow_id ?? generationRequest?.request_id ?? "model";
    link.download = `generated-${runId.slice(0, 8)}.spthy`;
    link.click();
    URL.revokeObjectURL(url);
    setGenerationMessage("Tamarin 文件已下载。");
  }

  async function copyPromptBundle() {
    if (!generationRequest) {
      setGenerationMessage("请先创建一个生成请求。");
      return;
    }
    await navigator.clipboard.writeText(generationPromptPreview);
    setGenerationMessage("Prompt Bundle 已复制，可交给后续 AI Agent 按合约生成 Tamarin。");
  }

  function applyGenerationHashesToCertificate() {
    if (!generationRequest) {
      setGenerationMessage("请先创建一个生成请求。");
      return;
    }
    if (!generationRequest.agent_result) {
      setArtifactHashes((current) => ({
        ...current,
        source_sha256: generationRequest.source_sha256,
      }));
      setGenerationMessage(
        "已填入 source_sha256；IR/model hash 需要等待 Agent 回调后才能绑定。",
      );
      return;
    }
    setArtifactHashes({
      source_sha256: generationRequest.agent_result.source_sha256,
      ir_sha256: generationRequest.agent_result.ir_sha256,
      model_sha256: generationRequest.agent_result.model_sha256,
    });
    setGenerationMessage("已把 source / IR / model 三个 hash 写入闭包认证区。");
    window.setTimeout(() => scrollTo("certificate"), 0);
  }
  function applyObligationAttempt(attempt: ObligationAttempt) {
    setObligationAttempt(attempt);
    const nextLeaf =
      attempt.missing_leaf_obligations[0] ??
      attempt.obligations.find((node) => !node.composite)?.id ??
      selectedObligationId;
    setSelectedObligationId(nextLeaf);
  }

  async function loadObligationGraph(endpointOverride?: string, silent = false) {
    const endpoint = endpointOverride ?? normalizeBackendUrl(backendUrl);
    if (!endpoint) {
      setObligationMessage("请先填写 Benchmark API 地址。");
      return null;
    }
    if (!silent) {
      setObligationBusy(true);
      setObligationMessage("正在加载义务闭包超图...");
    }
    try {
      const response = await fetch(`${endpoint}/api/obligation-graph`, {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      const graph = await responseJson<ObligationGraphPayload>(response);
      setObligationGraph(graph);
      setSelectedObligationId(
        graph.root_leaf_obligations[0] ?? graph.root_obligation,
      );
      setObligationMessage(
        `已加载固定超图：${graph.root_closure.required.length} 个闭包节点，${graph.root_leaf_obligations.length} 个叶子义务。`,
      );
      return graph;
    } catch (error) {
      if (!silent) {
        setObligationMessage(
          error instanceof Error ? error.message : "义务超图加载失败。",
        );
      }
      return null;
    } finally {
      if (!silent) setObligationBusy(false);
    }
  }

  async function fillDemoArtifactHashes() {
    setObligationBusy(true);
    try {
      const [source, ir, model] = await Promise.all([
        sha256Text("demo natural-language source"),
        sha256Text("demo confirmed protocol ir"),
        sha256Text("demo generated tamarin model"),
      ]);
      setArtifactHashes({
        source_sha256: source,
        ir_sha256: ir,
        model_sha256: model,
      });
      setObligationMessage("已填入本地演示 artifact 绑定；真实实验请替换为实际文件哈希。");
    } finally {
      setObligationBusy(false);
    }
  }

  async function fillModelHashFromCandidate() {
    if (!candidateFile) {
      setObligationMessage("请先在上方选择一个 .spthy 或 .zip 候选文件。");
      return;
    }
    setObligationBusy(true);
    try {
      const modelHash = await sha256File(candidateFile);
      setArtifactHashes((current) => ({
        ...current,
        model_sha256: modelHash,
      }));
      setObligationMessage(`已用 ${candidateFile.name} 的 SHA-256 绑定模型 artifact。`);
    } finally {
      setObligationBusy(false);
    }
  }

  function updateArtifactHash(key: keyof ArtifactHashes, value: string) {
    setArtifactHashes((current) => ({
      ...current,
      [key]: value.trim().toLowerCase(),
    }));
  }

  async function createObligationAttempt() {
    const ready =
      connectionState === "connected" ? true : await checkBackend();
    if (!ready) return;
    if (!artifactBindingReady) {
      setObligationMessage("请先填写 source / IR / model 三个小写 SHA-256。");
      return;
    }
    const endpoint = normalizeBackendUrl(backendUrl);
    setObligationBusy(true);
    setObligationMessage("正在创建证据闭包 attempt...");
    try {
      if (!obligationGraph) {
        await loadObligationGraph(endpoint, true);
      }
      const response = await fetch(`${endpoint}/api/obligation-attempts`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sylph-TR-Client": "benchmark-console",
        },
        body: JSON.stringify({
          goal: certificateGoal,
          root_obligation: "C_sys",
          artifacts: artifactHashes,
        }),
      });
      const attempt = await responseJson<ObligationAttempt>(response);
      applyObligationAttempt(attempt);
      setObligationMessage(
        `已创建 attempt ${attempt.attempt_id.slice(0, 8)}；仍有 ${attempt.missing_leaf_obligations.length} 个叶子义务等待证据。`,
      );
    } catch (error) {
      setObligationMessage(
        error instanceof Error ? error.message : "创建 attempt 失败。",
      );
    } finally {
      setObligationBusy(false);
    }
  }

  async function refreshObligationAttempt() {
    if (!obligationAttempt) {
      setObligationMessage("还没有 attempt 可刷新。");
      return;
    }
    const endpoint = normalizeBackendUrl(backendUrl);
    setObligationBusy(true);
    try {
      const response = await fetch(
        `${endpoint}/api/obligation-attempts/${encodeURIComponent(
          obligationAttempt.attempt_id,
        )}`,
        { headers: { Accept: "application/json" }, cache: "no-store" },
      );
      const attempt = await responseJson<ObligationAttempt>(response);
      applyObligationAttempt(attempt);
      setObligationMessage(
        attempt.accepted
          ? "认证闭包已接受：所有根闭包叶子义务都有受信证据。"
          : `状态已刷新；仍缺 ${attempt.missing_leaf_obligations.length} 个叶子义务。`,
      );
    } catch (error) {
      setObligationMessage(
        error instanceof Error ? error.message : "刷新 attempt 失败。",
      );
    } finally {
      setObligationBusy(false);
    }
  }

  async function submitObligationCandidate() {
    if (!obligationAttempt || !selectedObligation) {
      setObligationMessage("请先创建 attempt 并选择一个叶子义务。");
      return;
    }
    if (selectedObligation.composite) {
      setObligationMessage("复合义务只能由叶子义务推导，不能直接提交候选。");
      return;
    }
    if (!obligationCandidateContent.trim()) {
      setObligationMessage("候选内容不能为空。");
      return;
    }
    const endpoint = normalizeBackendUrl(backendUrl);
    setObligationBusy(true);
    try {
      const response = await fetch(
        `${endpoint}/api/obligation-attempts/${encodeURIComponent(
          obligationAttempt.attempt_id,
        )}/candidates`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Sylph-TR-Client": "benchmark-console",
          },
          body: JSON.stringify({
            obligation_id: selectedObligation.id,
            summary: obligationCandidateSummary,
            content: obligationCandidateContent,
          }),
        },
      );
      const attempt = await responseJson<ObligationAttempt>(response);
      applyObligationAttempt(attempt);
      setObligationMessage(
        `${selectedObligation.id} 已记录为候选；它不会关闭义务，仍需 checker 证据。`,
      );
    } catch (error) {
      setObligationMessage(
        error instanceof Error ? error.message : "候选提交失败。",
      );
    } finally {
      setObligationBusy(false);
    }
  }

  async function recordObligationEvidence() {
    if (!obligationAttempt || !selectedObligation) {
      setObligationMessage("请先创建 attempt 并选择一个叶子义务。");
      return;
    }
    if (selectedObligation.composite) {
      setObligationMessage("复合义务由闭包自动推导，不能直接写入证据。");
      return;
    }
    if (backendHealth?.capabilities.trusted_evidence_endpoint === false) {
      setObligationMessage(
        "后端尚未配置 SYLPH_TR_CHECKER_TOKEN；证据端点当前禁用，只能记录候选。",
      );
      return;
    }
    if (!checkerToken.trim()) {
      setObligationMessage("请填写受信 checker token；没有 token 时系统保持 fail-closed。");
      return;
    }
    if (!evidenceText.trim()) {
      setObligationMessage("请填写 checker 输出、证明摘要或证据文件摘要，用于生成 evidence digest。");
      return;
    }
    const endpoint = normalizeBackendUrl(backendUrl);
    setObligationBusy(true);
    try {
      const evidenceDigest = await sha256Text(evidenceText);
      const assumptions = evidenceAssumptions
        .split(/\r?\n/)
        .map((item) => item.trim())
        .filter(Boolean);
      const response = await fetch(
        `${endpoint}/api/obligation-attempts/${encodeURIComponent(
          obligationAttempt.attempt_id,
        )}/evidence`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Sylph-TR-Client": "benchmark-console",
            "X-Sylph-TR-Checker-Token": checkerToken,
          },
          body: JSON.stringify({
            request_id: makeUiEvidenceRequestId(selectedObligation.id),
            obligation_id: selectedObligation.id,
            verdict: evidenceVerdict,
            graph_hash: obligationAttempt.graph_hash,
            artifacts: obligationAttempt.artifacts,
            checker: evidenceChecker,
            checker_version: "ui-1.0",
            command: selectedEvidenceCommand,
            evidence_sha256: [evidenceDigest],
            assumptions,
          }),
        },
      );
      const attempt = await responseJson<ObligationAttempt>(response);
      applyObligationAttempt(attempt);
      setEvidenceText("");
      setObligationMessage(
        attempt.accepted
          ? "认证闭包已接受：C_sys 可由所有叶子证据正向推出。"
          : `${selectedObligation.id} 已记录 ${obligationStatusLabel(evidenceVerdict)} 证据；仍缺 ${attempt.missing_leaf_obligations.length} 个叶子义务。`,
      );
    } catch (error) {
      setObligationMessage(
        error instanceof Error ? error.message : "证据记录失败。",
      );
    } finally {
      setObligationBusy(false);
    }
  }

  async function waitForRemoteJob(endpoint: string, started: BackendJob) {
    let job = started;
    setRemoteRunState(job.state);
    setRemoteRunMessage(`任务 ${job.job_id.slice(0, 8)} 已进入执行队列。`);

    while (job.state === "queued" || job.state === "running") {
      await new Promise((resolve) => window.setTimeout(resolve, 1500));
      const statusResponse = await fetch(
        `${endpoint}/api/runs/${encodeURIComponent(job.job_id)}`,
        { headers: { Accept: "application/json" }, cache: "no-store" },
      );
      job = await responseJson<BackendJob>(statusResponse);
      setRemoteRunState(job.state);
      setRemoteRunMessage(
        job.state === "running"
          ? `任务 ${job.job_id.slice(0, 8)} 正在执行${
              job.mode === "generic" ? "通用检查" : "四层验证"
            }...`
          : `任务 ${job.job_id.slice(0, 8)} 正在等待执行...`,
      );
    }
    return job;
  }
  function applyRemoteResult(
    job: BackendJob,
    label: string,
    mode: Exclude<ResultMode, "baseline" | "imported">,
    scrollTarget = "results",
  ) {
    const nextSummary = job.summary?.summary;
    const nextResults = job.results ?? [];
    if (!nextSummary && !nextResults.length) {
      throw new Error(job.error || "Benchmark 运行失败。");
    }
    if (nextSummary) setSummary(nextSummary);
    setImportedResults(nextResults);
    setActiveResultKey(nextResults.length ? resultKey(nextResults[0]) : "");
    setImportLabel(label);
    setResultMode(mode);
    setRemoteRunMessage(
      job.state === "succeeded"
        ? mode === "generic"
          ? "通用检查完成。请查看语法、良构与候选自带 lemma 的证据。"
          : `真实运行完成：${nextSummary?.passed_cases ?? 0}/${nextSummary?.total_cases ?? 0} 个案例通过。`
        : `${mode === "generic" ? "检查" : "评测"}已完成，但有目标未通过：${nextSummary?.passed_cases ?? 0}/${nextSummary?.total_cases ?? 0}。请查看下方证据。`,
    );
    window.setTimeout(() => scrollTo(scrollTarget), 0);
  }

  async function runCorpusSelfTest() {
    const ready =
      connectionState === "connected" ? true : await checkBackend();
    if (!ready) return;

    const endpoint = normalizeBackendUrl(backendUrl);
    setRemoteRunState("starting");
    setRemoteRunMessage("正在提交 Benchmark 基线自检...");
    try {
      const startedResponse = await fetch(`${endpoint}/api/runs`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Sylph-TR-Client": "benchmark-console",
        },
        body: JSON.stringify({
          include_variants: includeVariants,
          timeout_seconds: timeout,
          jobs,
        }),
      });
      const started = await responseJson<BackendJob>(startedResponse);
      const job = await waitForRemoteJob(endpoint, started);
      applyRemoteResult(
        job,
        `语料自检 · ${job.job_id.slice(0, 8)}`,
        "benchmark",
      );
    } catch (error) {
      setRemoteRunState("failed");
      setRemoteRunMessage(
        error instanceof Error ? error.message : "Benchmark 运行失败。",
      );
    }
  }

  async function evaluateCandidate() {
    if (!candidateFile) {
      setCandidateError("请先选择待评测的 .spthy 或 .zip 文件。");
      return;
    }
    const ready =
      connectionState === "connected" ? true : await checkBackend();
    if (!ready) return;
    if (
      evaluationMode === "generic" &&
      backendHealth?.capabilities.generic_check === false
    ) {
      setCandidateError("当前后端版本不支持通用检查，请先更新 Oracle VM 服务。");
      return;
    }

    const endpoint = normalizeBackendUrl(backendUrl);
    setCandidateError("");
    setRemoteRunState("starting");
    setRemoteRunMessage(
      `正在上传 ${candidateFile.name} 并创建${
        evaluationMode === "generic" ? "检查" : "评测"
      }任务...`,
    );
    try {
      const startedResponse = await fetch(
        `${endpoint}${
          evaluationMode === "generic"
            ? "/api/checks"
            : "/api/candidate-runs"
        }`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Sylph-TR-Client": "benchmark-console",
          },
          body: JSON.stringify({
            ...(evaluationMode === "benchmark"
              ? { case_id: candidateCaseId }
              : {}),
            candidate: {
              name: candidateFile.name,
              content_base64: await fileToBase64(candidateFile),
            },
            timeout_seconds: timeout,
            jobs,
          }),
        },
      );
      const started = await responseJson<BackendJob>(startedResponse);
      const job = await waitForRemoteJob(endpoint, started);
      applyRemoteResult(
        job,
        `${
          evaluationMode === "generic" ? "通用检查" : "Benchmark 任务评测"
        } · ${candidateFile.name} · ${job.job_id.slice(0, 8)}`,
        evaluationMode,
      );
    } catch (error) {
      setRemoteRunState("failed");
      const message =
        error instanceof Error
          ? error.message
          : evaluationMode === "generic"
            ? "候选代码检查失败。"
            : "候选代码评测失败。";
      setCandidateError(message);
      setRemoteRunMessage(message);
    }
  }
  function scrollTo(id: string) {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth" });
  }

  return (
    <div className="console-shell">
      <header className="topbar">
        <button
          className="wordmark"
          onClick={() => scrollTo("overview")}
          aria-label="杩斿洖鎬昏"
        >
          <span>SYLPH</span>
          <b>/</b>
          <span>TR</span>
        </button>
        <nav aria-label="主导航">
          <button onClick={() => scrollTo("quick-start")}>生成工作台</button>
          <button onClick={() => scrollTo("quick-result")}>验证结果</button>
          <button onClick={() => scrollTo("research")}>研究模式</button>
        </nav>
        <div className="environment">
          <i aria-hidden="true" />
          Tamarin 1.12
        </div>
      </header>

      <main>
        <section className="quick-workspace" id="quick-start">
          <div className="quick-intro">
            <div>
              <p className="eyebrow">NATURAL LANGUAGE → TAMARIN</p>
              <h1>描述协议，生成并验证代码</h1>
              <p>
                写清参与者、消息顺序和安全目标。系统会调用 AI 生成 Tamarin，
                随后自动送入 Oracle VM 检查。
              </p>
            </div>
            <div className={`quick-service service-${connectionState}`}>
              <i aria-hidden="true" />
              <span>
                <b>{connectionState === "connected" ? "验证环境可用" : "自动检测验证环境"}</b>
                <small>
                  {deepSeekConfigured
                    ? `${activeDeepSeekModel} · Tamarin 1.12`
                    : "首次运行时会检查 AI 与 Tamarin"}
                </small>
              </span>
            </div>
          </div>

          <div className="quick-layout">
            <article className="quick-composer">
              <div className="quick-card-heading">
                <span>01</span>
                <div>
                  <h2>你想建模什么协议？</h2>
                  <p>可以直接用中文描述，不需要先懂 Tamarin 语法。</p>
                </div>
              </div>

              <div className="example-row" aria-label="协议示例">
                <span>试试示例</span>
                {generationExamples.map((example) => (
                  <button
                    type="button"
                    key={example.id}
                    onClick={() => applyGenerationExample(example.id)}
                    disabled={generationBusy}
                  >
                    {example.label}
                  </button>
                ))}
              </div>

              <label className="primary-prompt-field">
                <span>协议描述</span>
                <textarea
                  value={naturalLanguageInput}
                  onChange={(event) => setNaturalLanguageInput(event.target.value)}
                  rows={9}
                  placeholder="例如：Alice 生成新鲜 nonce 发给 Bob；Bob 签名后返回。要求认证、抗重放，并存在一条完整诚实轨迹。"
                />
                <small>{naturalLanguageInput.trim().length} 字 · 建议说明参与者、消息、密钥和攻击者能力</small>
              </label>

              <details className="quick-advanced">
                <summary>
                  <span>高级设置</span>
                  <small>威胁模型、安全目标、模型与额外指令</small>
                </summary>
                <div className="quick-advanced-grid">
                  <label>
                    威胁模型
                    <textarea
                      value={threatModelInput}
                      onChange={(event) => setThreatModelInput(event.target.value)}
                      rows={3}
                    />
                  </label>
                  <label>
                    安全目标（每行一个）
                    <textarea
                      value={securityGoalsInput}
                      onChange={(event) => setSecurityGoalsInput(event.target.value)}
                      rows={4}
                    />
                  </label>
                  <label>
                    建模约束
                    <textarea
                      value={modelingNotesInput}
                      onChange={(event) => setModelingNotesInput(event.target.value)}
                      rows={3}
                    />
                  </label>
                  <label>
                    DeepSeek 模型
                    <input
                      value={deepSeekModelInput}
                      onChange={(event) => setDeepSeekModelInput(event.target.value)}
                      spellCheck={false}
                    />
                  </label>
                  <label className="wide-field">
                    额外生成指令
                    <textarea
                      value={deepSeekInstruction}
                      onChange={(event) => setDeepSeekInstruction(event.target.value)}
                      rows={3}
                    />
                  </label>
                </div>
              </details>

              <div className="quick-primary-actions">
                <button
                  type="button"
                  className="quick-generate-button"
                  onClick={() => void generateAndVerify()}
                  disabled={generationBusy || generationPhase === "verifying" || !naturalLanguageInput.trim()}
                >
                  {generationBusy || generationPhase === "verifying"
                    ? "正在处理，请稍候..."
                    : generatedModel
                      ? "重新生成并验证"
                      : "生成并用 Tamarin 验证"}
                </button>
                <button
                  type="button"
                  className="quick-secondary-button"
                  onClick={() => void runGenerationConnectivityCheck()}
                  disabled={generationBusy}
                >
                  检查连接
                </button>
              </div>

              <div
                className={`quick-message message-${generationPhase}`}
                role="status"
                aria-live="polite"
              >
                <i aria-hidden="true" />
                <p>{generationMessage}</p>
              </div>
            </article>

            <aside className="quick-progress-card">
              <div className="quick-card-heading compact-heading">
                <span>02</span>
                <div>
                  <h2>当前进度</h2>
                  <p>每一步都保留可追踪的输入和证据。</p>
                </div>
              </div>
              <ol className="quick-step-list">
                {quickStatusSteps.map((step, index) => (
                  <li className={`step-${step.state}`} key={step.id}>
                    <i>{step.state === "done" ? "✓" : index + 1}</i>
                    <span>
                      <b>{step.label}</b>
                      <small>{step.detail}</small>
                    </span>
                  </li>
                ))}
              </ol>

              {generationPipeline ? (
                <div className="two-stage-card" data-testid="two-stage-generation">
                  <div>
                    <span>
                      {generationPipeline.mode === "vost_cot"
                        ? "VOST-CoT 验证器引导树搜索"
                        : generationPipeline.mode === "structured_cot"
                          ? "旧结构化线性 CoT"
                          : "两阶段生成"}
                    </span>
                    <small>
                      {protocolIrValidation?.passed ? "IR 约束通过" : "IR 等待校验"}
                    </small>
                  </div>
                  <ol>
                    {generationPipeline.stages.map((stage, index) => (
                      <li key={stage.name}>
                        <b>{index + 1}</b>
                        <span>
                          <strong>
                            {{
                              requirement_analysis: "需求分析与歧义消解",
                              planned_retrieval: "义务驱动检索规划",
                              protocol_interpretation: "协议解释 → Protocol IR",
                              tamarin_planning: "规则与性质 → TamarinPlan",
                              tamarin_codegen: "验证计划 → Tamarin 代码",
                              semantic_contract: "冻结语义合同",
                              proof_state_retrieval: "按验证状态动态检索",
                              typed_plan: "类型化规则与性质计划",
                              beam_transition: "局部补丁候选束",
                              verifier_selection: "Tamarin 评分与分支选择",
                            }[stage.name] ?? stage.name}
                          </strong>
                          <small>
                            {stage.status} · {stage.model_calls} 次模型调用
                          </small>
                        </span>
                      </li>
                    ))}
                  </ol>
                  {protocolIrValidation?.protocol_ir_sha256 ? (
                    <code>IR {protocolIrValidation.protocol_ir_sha256.slice(0, 16)}</code>
                  ) : null}
                </div>
              ) : null}

              {generatedModel ? (
                <div className="quick-code-card">
                  <div>
                    <span>生成的 Tamarin 代码</span>
                    <small>{generatedModel.split(/\r?\n/).length} 行</small>
                  </div>
                  <pre>{generatedModel}</pre>
                  <div className="quick-code-actions">
                    <button type="button" onClick={() => void copyGeneratedModel()}>
                      复制代码
                    </button>
                    <button type="button" onClick={downloadGeneratedModel}>
                      下载 .spthy
                    </button>
                    <button
                      type="button"
                      onClick={() => void generateAndVerify()}
                      disabled={generationPhase === "verifying"}
                    >
                      重新运行闭包
                    </button>
                  </div>
                </div>
              ) : (
                <div className="quick-empty-state">
                  <span>SPTHY</span>
                  <p>生成完成后，代码会直接显示在这里，并自动开始验证。</p>
                </div>
              )}
            </aside>
          </div>

          <section className="quick-result" id="quick-result">
            <div className="quick-result-heading">
              <div>
                <span>03 路 VERIFICATION EVIDENCE</span>
                <h2>验证结果</h2>
              </div>
              <strong className={quickVerificationAvailable && remoteRunState === "succeeded" ? "result-pass" : "result-wait"}>
                {quickVerificationAvailable
                  ? remoteRunState === "succeeded"
                    ? "检查通过"
                    : "需要修复"
                  : "等待生成"}
              </strong>
            </div>
            {quickVerificationAvailable ? (
              <div className="quick-result-grid">
                {activeStages.map((stage, index) => (
                  <article key={`${stage.name ?? "stage"}-${index}`}>
                    <span>{String(index + 1).padStart(2, "0")}</span>
                    <h3>{activeStageLabels[stage.name ?? ""]?.label ?? stage.name}</h3>
                    <b>{statusLabel(stage.observed_status ?? stage.outcome)}</b>
                    <p>{stage.diagnostic || "检查已返回结构化证据。"}</p>
                  </article>
                ))}
              </div>
            ) : (
              <div className="quick-result-placeholder">
                <p>点击“生成并用 Tamarin 验证”后，这里会显示语法、可达性与安全性质检查结果。</p>
              </div>
            )}
          </section>
        </section>

        <details className="research-console" id="research">
          <summary>
            <span>打开研究与调试模式</span>
            <small>Benchmark 案例、LangGraph、完整验证工作台和义务闭包超图</small>
          </summary>
          <div className="research-console-body" data-view={researchView}>
            <section className="research-hub-header">
              <div className="research-hub-title">
                <div>
                  <p className="eyebrow">RESEARCH &amp; DEBUG</p>
                  <h2>研究工作台</h2>
                </div>
                <p>
                  从语料基准到义务闭包，按研究问题进入对应工作区。
                  普通代码生成仍在页面上方完成。
                </p>
              </div>

              <nav className="research-tabs" aria-label="研究工作区">
                {researchViews.map((view) => (
                  <button
                    type="button"
                    className={researchView === view.id ? "active" : ""}
                    aria-pressed={researchView === view.id}
                    key={view.id}
                    onClick={() => setResearchView(view.id)}
                  >
                    <span>{view.index}</span>
                    <b>{view.label}</b>
                    <small>{view.description}</small>
                  </button>
                ))}
              </nav>

              <div className="research-health-strip" aria-label="研究环境状态">
                <div>
                  <i className={connectionState === "connected" ? "ok" : "idle"} />
                  <span>
                    <b>后端 API</b>
                    <small>
                      {connectionState === "connected" ? "已连接" : "进入工作区后自动检测"}
                    </small>
                  </span>
                </div>
                <div>
                  <i className={backendHealth?.checks.tamarin.ok ? "ok" : "idle"} />
                  <span>
                    <b>Tamarin</b>
                    <small>{backendHealth?.checks.tamarin.ok ? "Oracle VM 可用" : "等待检测"}</small>
                  </span>
                </div>
                <div>
                  <i className={deepSeekConfigured ? "ok" : "idle"} />
                  <span>
                    <b>AI 生成</b>
                    <small>{deepSeekConfigured ? activeDeepSeekModel : "等待检测"}</small>
                  </span>
                </div>
                <div>
                  <i className={obligationGraph ? "ok" : "idle"} />
                  <span>
                    <b>闭包超图</b>
                    <small>
                      {obligationGraph
                        ? `${obligationGraph.root_leaf_obligations.length} 个叶子义务`
                        : "等待加载"}
                    </small>
                  </span>
                </div>
              </div>
            </section>
        <section className="hero" id="overview">
          <div className="hero-copy">
            <p className="eyebrow">SYLPH-TR · TAMARIN WORKBENCH</p>
            <h1>检查 Tamarin 协议</h1>
            <p className="hero-summary">
              上传协议代码，获得语法、良构、可达性与安全性质证据。
              支持任意协议检查，也支持按任务接口评测模型输出。
            </p>
            <div className="hero-actions">
              <button className="primary-action" onClick={() => scrollTo("generation")}>
                自然语言生成 <span aria-hidden="true">→</span>
              </button>
              <button className="text-action" onClick={() => scrollTo("corpus")}>
                查看 Benchmark 案例
              </button>
            </div>
          </div>

          <div className="proof-board" aria-label="当前基线通过率">
            <div className="board-meta">
              <span>BASELINE / 2026.07.27</span>
              <span>ORACLE VM</span>
            </div>
            <div className="score-circle">
              <strong>{percent(summary.pipeline_pass_rate)}</strong>
              <span>当前结果</span>
            </div>
            <div className="board-footer">
              <span>{summary.passed_cases} PASSED</span>
              <span>{Math.max(0, summary.total_cases - summary.passed_cases)} OPEN</span>
            </div>
          </div>
        </section>

        <section className="baseline-summary" aria-label="当前 Benchmark 基线">
          <div className="baseline-summary-heading">
            <div>
              <span>当前 Benchmark 基线</span>
              <small>参考模型与漏洞变体</small>
            </div>
            <strong>
              {summary.passed_cases}/{summary.total_cases} 目标通过
            </strong>
          </div>
          <div className="baseline-metrics">
            <article>
              <span>全链通过</span>
              <strong>{percent(summary.pipeline_pass_rate)}</strong>
              <small>四层均满足要求</small>
            </article>
            <article>
              <span>可达性</span>
              <strong>
                {summary.reachability_verified}/{summary.reachability_total}
              </strong>
              <small>关键正常路径</small>
            </article>
            <article>
              <span>性质裁决</span>
              <strong>
                {summary.property_correct}/{summary.property_total}
              </strong>
              <small>与预期结论一致</small>
            </article>
            <article className="metric-accent">
              <span>语义契约</span>
              <strong>
                {summary.semantic_correct}/{summary.semantic_total}
              </strong>
              <small>结构与数据流一致</small>
            </article>
          </div>
        </section>

        <section className="pipeline-section">
          <div className="section-heading">
            <p className="eyebrow">02 · 验证结构</p>
            <h2>每个结论都有对应证据</h2>
          </div>
          <div className="pipeline">
            <article>
              <div className="stage-number">01</div>
              <div>
                <span>syntax_wellformed</span>
                <h3>语法与良构</h3>
                <p>检查解析、变量绑定、fact 元数与 include。</p>
              </div>
              <b>{percent(summary.wfr)}</b>
            </article>
            <article>
              <div className="stage-number">02</div>
              <div>
                <span>executability</span>
                <h3>可达性</h3>
                <p>确认协议的关键正常执行路径真实可达。</p>
              </div>
              <b>{percent(summary.er)}</b>
            </article>
            <article>
              <div className="stage-number">03</div>
              <div>
                <span>property_verification</span>
                <h3>安全性质</h3>
                <p>逐条检查 lemma，记录证明结果或攻击轨迹。</p>
              </div>
              <b>{percent(summary.vra)}</b>
            </article>
            <article>
              <div className="stage-number">04</div>
              <div>
                <span>semantic_fidelity</span>
                <h3>语义契约</h3>
                <p>核对原语、新鲜性、状态线性与敏感数据流。</p>
              </div>
              <b>{percent(summary.sc)}</b>
            </article>
          </div>
        </section>

        <section className="corpus-section" id="corpus">
          <div className="section-heading light-heading">
            <p className="eyebrow">03 · Benchmark 案例</p>
            <h2>任务接口与漏洞变体</h2>
            <p>
              查看每个任务要求的协议接口，以及用于验证检测能力的最小漏洞变体。
            </p>
          </div>

          <div className="corpus-toolbar">
            <div className="filter-group" aria-label="鎬ц川绛涢€?">
              {filters.map((filter) => (
                <button
                  key={filter}
                  className={activeFilter === filter ? "active" : ""}
                  onClick={() => setActiveFilter(filter)}
                >
                  {filter}
                </button>
              ))}
            </div>
            <label className="search-box">
              <span>鈱</span>
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="鎼滅储鍗忚銆佸師璇垨鍙樹綋"
              />
            </label>
          </div>

          <div className="corpus-layout">
            <div className="case-table" role="list" aria-label="鍗忚妗堜緥">
              <div className="case-table-head">
                <span>妗堜緥</span>
                <span>瀵嗙爜瀛﹀師璇</span>
                <span>楠岃瘉鎬ц川</span>
                <span>鐘舵€</span>
              </div>
              {filteredCases.map((item) => {
                const active = item.id === selected.id;
                const imported = importedResults.find(
                  (row) => row.case_id === item.id,
                );
                const passed =
                  !imported || imported.overall_outcome === "passed";
                return (
                  <button
                    role="listitem"
                    className={`case-row ${active ? "selected" : ""}`}
                    key={item.id}
                    onClick={() => setSelectedId(item.id)}
                  >
                    <span className="case-name">
                      <i className={`tone-${item.tone}`} aria-hidden="true" />
                      <span>
                        <strong>{item.name}</strong>
                        <small>{item.code}</small>
                      </span>
                    </span>
                    <span>{item.primitive}</span>
                    <span className="property-list">
                      {item.properties.map((property) => (
                        <small key={property}>{property}</small>
                      ))}
                    </span>
                    <span className={`status ${passed ? "passed" : "failed"}`}>
                      {passed ? "VERIFIED" : "CHECK"}
                    </span>
                  </button>
                );
              })}
              {!filteredCases.length && (
                <div className="empty-state">娌℃湁鍖归厤鐨勫崗璁渚嬨€</div>
              )}
            </div>

            <aside className="case-detail">
              <div className="detail-kicker">
                <span>{selected.code}</span>
                <span>{selected.obligationCount} OBLIGATIONS</span>
              </div>
              <h3>{selected.name}</h3>
              <code>{selected.id}</code>
              <div className="reference-result">
                <span>瀹夊叏鍙傝€冩ā鍨</span>
                <strong>
                  <i aria-hidden="true" /> VERIFIED
                </strong>
              </div>
              <div className="variant-card">
                <div>
                  <span>MINIMAL DEFECT</span>
                  <strong>{selected.variantName}</strong>
                </div>
                <p>{selected.defect}</p>
                <footer>
                  <code>{selected.variantId}</code>
                  <span>ATTACK FOUND</span>
                </footer>
              </div>
              <dl>
                <div>
                  <dt>Action facts</dt>
                  <dd>{selected.actions}</dd>
                </div>
                <div>
                  <dt>瀹夊叏鎬ц川</dt>
                  <dd>{selected.properties.length}</dd>
                </div>
                <div>
                  <dt>瀵煎叆璁板綍</dt>
                  <dd>{selectedRuns.length || "鈥?"}</dd>
                </div>
              </dl>
            </aside>
          </div>
        </section>

        <details className="generation-section research-agent-tools" id="generation">
          <summary>
            <span>Agent 鎺ュ彛涓?Prompt 璋冭瘯</span>
            <small>鑷劧璇█杈撳叆鍖呫€丏eepSeek 鍙傛暟銆佸洖璋冨悎绾︿笌 artifact hash</small>
          </summary>
          <div className="section-heading">
            <p className="eyebrow">02B 路 AGENT DEBUG</p>
            <h2>妫€鏌ョ敓鎴愯姹備笌 Agent 鍚堢害</h2>
            <p>
              鐢ㄤ簬鐮旂┒ Prompt Bundle銆佹ā鍨嬪弬鏁板拰澶栭儴 Agent 鍥炶皟銆?              鏃ュ父鑷劧璇█鐢熸垚璇蜂娇鐢ㄩ〉闈㈤《閮ㄧ殑涓€閿伐浣滃彴銆?            </p>
          </div>

          <div className="generation-layout">
            <article className="natural-language-panel">
              <div className="panel-heading">
                <span>NATURAL LANGUAGE INPUT</span>
                <h3>鍗忚闇€姹傝緭鍏</h3>
              </div>
              <label>
                鍗忚鑷劧璇█鎻忚堪
                <textarea
                  value={naturalLanguageInput}
                  onChange={(event) => setNaturalLanguageInput(event.target.value)}
                  rows={8}
                  placeholder="渚嬪锛欰lice 鍙戦€?fresh nonce 缁?Bob锛孊ob 浣跨敤绛惧悕杩斿洖鍝嶅簲锛屽苟瑕佹眰璁よ瘉涓庝繚瀵嗘€ц川鈥︹€?"
                />
              </label>
              <label>
                鏀诲嚮鑰?/ 濞佽儊妯″瀷
                <textarea
                  value={threatModelInput}
                  onChange={(event) => setThreatModelInput(event.target.value)}
                  rows={3}
                  placeholder="渚嬪锛欴olev-Yao 缃戠粶鏀诲嚮鑰咃紱鍙嫤鎴€侀噸鏀俱€佺粍鍚堝叕寮€娑堟伅鈥︹€?"
                />
              </label>
              <label>
                瀹夊叏鐩爣锛堟瘡琛屼竴涓級
                <textarea
                  value={securityGoalsInput}
                  onChange={(event) => setSecurityGoalsInput(event.target.value)}
                  rows={4}
                  placeholder="瀛樺湪瀹屾暣璇氬疄杞ㄨ抗&#10;璁よ瘉鎬ц川&#10;淇濆瘑鎬ц川"
                />
              </label>
              <label>
                寤烘ā澶囨敞 / 绾︽潫
                <textarea
                  value={modelingNotesInput}
                  onChange={(event) => setModelingNotesInput(event.target.value)}
                  rows={3}
                  placeholder="渚嬪锛氬繀椤诲姞鍏?action facts锛涢渶瑕佹樉寮忕姸鎬佺嚎鎬у寲锛涗笉瑕佺渷鐣?fresh 绾︽潫鈥︹€?"
                />
              </label>
              <div className="generation-actions">
                <button
                  type="button"
                  className="connection-button"
                  onClick={() => void runGenerationConnectivityCheck()}
                  disabled={generationBusy}
                >
                  杩炴帴鎬ц嚜妫€
                </button>
                <button
                  type="button"
                  className="primary-action compact"
                  onClick={() => void createGenerationRequest()}
                  disabled={generationBusy || !naturalLanguageInput.trim()}
                >
                  鍒涘缓鐢熸垚璇锋眰
                </button>
              </div>
              <p className="generation-message" role="status" aria-live="polite">
                {generationMessage}
              </p>
            </article>

            <aside className="agent-bridge-panel">
              <div className="panel-heading">
                <span>AI AGENT BRIDGE</span>
                <h3>鏈潵鏅鸿兘浣撴帴鍙</h3>
              </div>
              <div
                className={`agent-mode-card ${
                  trustedAgentConfigured || deepSeekConfigured
                    ? "agent-trusted"
                    : "agent-contract"
                }`}
              >
                <span>{generationAgent?.mode ?? "not_loaded"}</span>
                <strong>{generationStateLabel}</strong>
                <small>
                  {deepSeekConfigured
                    ? `DeepSeek 已由后端配置，可直接调用 ${activeDeepSeekModel}。`
                    : trustedAgentConfigured
                      ? "后端已配置受信 Agent 回调 token。"
                      : "当前只暴露合约；不会接收未授权 Agent 回调。"}
                </small>
              </div>
              <div className="connectivity-grid">
                {connectivityChecks.map((item) => (
                  <div
                    className={`connectivity-item connectivity-${item.status}`}
                    key={item.id}
                  >
                    <i aria-hidden="true">
                      {item.status === "ok"
                        ? "鉁?"
                        : item.status === "failed"
                          ? "脳"
                          : item.status === "checking"
                            ? "鈥?"
                            : "路"}
                    </i>
                    <span>
                      <b>{item.label}</b>
                      <small>{item.message}</small>
                    </span>
                  </div>
                ))}
              </div>
              <div className="agent-contract-box">
                <dl>
                  <div>
                    <dt>鍒涘缓璇锋眰</dt>
                    <dd>{generationAgent?.create_request.path ?? "/api/generation-requests"}</dd>
                  </div>
                  <div>
                    <dt>Agent 鍥炶皟</dt>
                    <dd>
                      {generationAgent?.agent_result_callback.path_template ??
                        "/api/generation-requests/{request_id}/agent-result"}
                    </dd>
                  </div>
                  <div>
                    <dt>DeepSeek</dt>
                    <dd>
                      {generationAgent?.deepseek_run?.enabled
                        ? generationAgent.deepseek_run.path_template
                        : "绛夊緟鍚庣閰嶇疆 DEEPSEEK_API_KEY"}
                    </dd>
                  </div>
                  <div>
                    <dt>杈撳嚭瑕佹眰</dt>
                    <dd>
                      {(generationAgent?.output_contract.required ?? [
                        "model_spthy",
                      ]).join(", ")}
                    </dd>
                  </div>
                </dl>
              </div>
              <div className="agent-action-row">
                <button
                  type="button"
                  onClick={() => void loadGenerationAgent()}
                  disabled={generationBusy}
                >
                  璇诲彇 Agent 鍚堢害
                </button>
                <button
                  type="button"
                  onClick={() => void refreshGenerationRequest()}
                  disabled={generationBusy || !generationRequest}
                >
                  鍒锋柊璇锋眰鐘舵€?                </button>
              </div>
              <label className="deepseek-control">
                DeepSeek 妯″瀷
                <input
                  value={deepSeekModelInput}
                  onChange={(event) => setDeepSeekModelInput(event.target.value)}
                  placeholder={activeDeepSeekModel}
                  spellCheck={false}
                />
              </label>
              <label className="deepseek-control">
                棰濆鐢熸垚鎸囦护
                <textarea
                  value={deepSeekInstruction}
                  onChange={(event) => setDeepSeekInstruction(event.target.value)}
                  rows={3}
                />
              </label>
            </aside>
          </div>

          <div className="generation-output-grid">
            <article className="generation-request-card">
              <span>REQUEST STATE</span>
              <h3>{generationRequest?.request_id ?? "灏氭湭鍒涘缓"}</h3>
              <div className="hash-list">
                <div>
                  <small>source_sha256</small>
                  <code>{shortHash(generationRequest?.source_sha256)}</code>
                </div>
                <div>
                  <small>input_sha256</small>
                  <code>{shortHash(generationRequest?.input_sha256)}</code>
                </div>
                <div>
                  <small>agent callback</small>
                  <code>
                    {generationRequest
                      ? `/api/generation-requests/${generationRequest.request_id}/agent-result`
                      : "绛夊緟璇锋眰"}
                  </code>
                </div>
              </div>
              <div className="generation-actions">
                <button
                  type="button"
                  onClick={() => void copyPromptBundle()}
                  disabled={!generationRequest}
                >
                  澶嶅埗 Agent Prompt
                </button>
                <button
                  type="button"
                  onClick={() => void runDeepSeekGeneration()}
                  disabled={!generationRequest || generationBusy || !deepSeekConfigured}
                  title={
                    deepSeekConfigured
                      ? "鐢卞悗绔皟鐢?DeepSeek锛屼笉鎶?key 鏆撮湶缁欐祻瑙堝櫒"
                      : "鍚庣闇€瑕侀厤缃?DEEPSEEK_API_KEY"
                  }
                >
                  璋冪敤 DeepSeek 鐢熸垚
                </button>
                <button
                  type="button"
                  onClick={applyGenerationHashesToCertificate}
                  disabled={!generationRequest}
                >
                  閫佸叆闂寘璁よ瘉
                </button>
              </div>
            </article>

            <article className="generation-request-card">
              <span>AGENT RESULT</span>
              <h3>
                {generationRequest?.agent_result
                  ? "宸叉敹鍒?Tamarin 鍊欓€変唬鐮?"
                  : "绛夊緟鏈潵 Agent 鍥炶皟"}
              </h3>
              {generationRequest?.agent_result ? (
                <>
                  <div className="hash-list">
                    <div>
                      <small>ir_sha256</small>
                      <code>{shortHash(generationRequest.agent_result.ir_sha256)}</code>
                    </div>
                    <div>
                      <small>model_sha256</small>
                      <code>{shortHash(generationRequest.agent_result.model_sha256)}</code>
                    </div>
                    <div>
                      <small>璇存槑</small>
                      <p>{generationRequest.agent_result.explanation || "鏃?"}</p>
                    </div>
                  </div>
                  <div className="generation-actions">
                    <button
                      type="button"
                      onClick={() => void verifyGeneratedModel(generationRequest)}
                      disabled={generationBusy || generationPhase === "verifying"}
                    >
                      鍗曠嫭杩愯 Tamarin 妫€鏌?                    </button>
                  </div>
                </>
              ) : (
                <p>
                  鐜板湪涓嶄細浼€?Tamarin 杈撳嚭銆傜瓑浣犱互鍚庢帴鍏?AI Agent 鍚庯紝
                  Agent 鍙鎸夊彸渚у悎绾?POST `model_spthy`锛岃繖閲屽氨浼氳嚜鍔ㄥ嚭鐜?hash銆?                </p>
              )}
            </article>
          </div>

          {generationPromptPreview ? (
            <details className="prompt-bundle-preview">
              <summary>
                <span>Prompt Bundle 棰勮</span>
                <small>缁欐湭鏉?AI Agent 鐨勭ǔ瀹氳緭鍏ュ寘</small>
              </summary>
              <pre>{generationPromptPreview}</pre>
            </details>
          ) : null}
        </details>

        <section className="langgraph-section" id="langgraph">
          <div className="section-heading">
            <p className="eyebrow">02 路 LANGGRAPH</p>
            <h2>鐢熸垚銆佹鏌ヤ笌淇璺敱</h2>
            <p>
              杩欓噷璇诲彇鍚庣宸茬紪璇?StateGraph 鐨勫疄鏃剁姸鎬侊細LLM 鍙兘鎻愪氦鍊欓€夛紝
              Tamarin 涓庣粨鏋勫寲 checker 鍐欏叆璇佹嵁锛屽璁¤妭鐐规牴鎹棴鍖呯粨鏋滈€夋嫨
              repair銆乤ccept 鎴?reject銆?            </p>
          </div>

          <div className="project-capability-grid" aria-label="褰撳墠椤圭洰鑳藉姏姒傝">
            <article>
              <span>01</span>
              <h3>鑷劧璇█鐢熸垚鍏ュ彛</h3>
              <p>鎶婂崗璁弿杩般€佸▉鑳佹ā鍨嬪拰瀹夊叏鐩爣鎵撳寘涓?Prompt Bundle 涓庤緭鍏?hash銆</p>
            </article>
            <article>
              <span>02</span>
              <h3>鐪熷疄 LangGraph 鎵ц</h3>
              <p>鍚庣鎵ц generate 鈫?check 鈫?audit锛屽苟鎸夊け璐ヤ箟鍔¤嚜鍔ㄨ繘鍏?repair銆</p>
            </article>
            <article>
              <span>03</span>
              <h3>Tamarin 妫€鏌ラ摼</h3>
              <p>鏀寔璇硶/鑹瀯銆佸彲鎵ц鎬с€佹€ц川 lemma 鍜?benchmark oracle 妫€鏌ャ€</p>
            </article>
            <article>
              <span>04</span>
              <h3>涔夊姟闂寘璁よ瘉</h3>
              <p>鐢ㄥ浐瀹?AND 瓒呭浘銆佽瘉鎹?hash 鍜屽彈淇?checker 鍋氬け璐ュ叧闂璇併€</p>
            </article>
          </div>

          <div className="langgraph-workbench">
            <article className="langgraph-canvas" aria-label="LangGraph workflow">
              <div className="langgraph-canvas-header">
                <div>
                  <span>STATEGRAPH VIEW</span>
                  <h3>鐢熸垚鈥斿己绾︽潫鈥旀鏌モ€斾慨澶嶁€旇璇佹祦绋</h3>
                </div>
                <strong className={`route-pill route-${langGraphRoute}`}>
                  next: {langGraphRouteLabels[langGraphRoute]}
                </strong>
              </div>

              <div className="langgraph-flow">
                {workflowNodes.map((node, index) => (
                  <div className="workflow-step" key={node.id}>
                    <div className={`workflow-node node-${node.status}`}>
                      <small>{String(index + 1).padStart(2, "0")}</small>
                      <span>{node.subtitle}</span>
                      <h4>{node.title}</h4>
                      <p>{node.description}</p>
                    </div>
                    {index < workflowNodes.length - 1 ? (
                      <i className="workflow-edge" aria-hidden="true">
                        鈫?                      </i>
                    ) : null}
                  </div>
                ))}
              </div>

              <div className="conditional-edge-list">
                {(Object.keys(langGraphRouteLabels) as LangGraphRoute[]).map(
                  (route) => (
                    <div
                      className={
                        route === langGraphRoute
                          ? "conditional-edge active"
                          : "conditional-edge"
                      }
                      key={route}
                    >
                      <b>{langGraphRouteLabels[route]}</b>
                      <span>{langGraphRouteDescriptions[route]}</span>
                    </div>
                  ),
                )}
              </div>
            </article>

            <aside className="langgraph-state-panel">
              <div className="panel-heading">
                <span>SHARED STATE</span>
                <h3>褰撳墠鐘舵€佸揩鐓</h3>
              </div>
              <p>
                杩欎釜闈㈡澘涓嶆槸闈欐€佸浘锛氬畠浼氶殢鐫€鑷劧璇█璇锋眰銆侀棴鍖?attempt銆佸€欓€夌姸鎬佸拰璇佹嵁鐘舵€佹敼鍙樸€?              </p>
              <label className="budget-control">
                remaining_budget: {workflowBudget}
                <input
                  type="range"
                  min={0}
                  max={5}
                  value={workflowBudget}
                  onChange={(event) => setWorkflowBudget(Number(event.target.value))}
                />
              </label>
              <dl className="workflow-state-table">
                {workflowStateRows.map(([key, value]) => (
                  <div key={key}>
                    <dt>{key}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>
              <div className="knowledge-base-panel">
                <div className="rag-hit-heading">
                  <strong>涔夊姟 RAG / 鐭ヨ瘑搴撻潰鏉</strong>
                  <span>{ragStats?.retriever ?? "not-loaded"}</span>
                </div>
                <p>
                  杩欓噷鐩存帴灞曠ず鍚庣鐭ヨ瘑搴撴槸鍚﹀凡鎺ュ叆銆佺幇鍦ㄥ彲妫€绱㈠摢浜涚被鍒紝浠ュ強褰撳墠涔夊姟涓轰粈涔堜細鍛戒腑杩欎簺鐗囨銆?                </p>
                {ragStats ? (
                  <>
                    <div className="kb-stat-grid">
                      <article>
                        <small>active KB</small>
                        <strong>
                          {formatBytes(
                            ragStats.storage?.knowledge_base_disk_bytes,
                          )}
                        </strong>
                      </article>
                      <article>
                        <small>declared corpus</small>
                        <strong>
                          {formatBytes(
                            ragStats.storage?.manifest_declared_bytes,
                          )}
                        </strong>
                      </article>
                      <article>
                        <small>sources / chunks</small>
                        <strong>
                          {ragStats.source_count} / {ragStats.chunk_count}
                        </strong>
                      </article>
                      <article>
                        <small>retrieve API</small>
                        <strong>
                          {ragStats.direct_retrieve_endpoint ?? "/api/rag/retrieve"}
                        </strong>
                      </article>
                    </div>
                    <div className="kb-bucket-grid">
                      <div>
                        <small>source tiers</small>
                        <div className="kb-chip-list">
                          {Object.entries(ragStats.source_tiers ?? {})
                            .slice(0, 8)
                            .map(([key, value]) => (
                              <span key={key}>
                                {prettyToken(key)} 路 {value}
                              </span>
                            ))}
                        </div>
                      </div>
                      <div>
                        <small>categories</small>
                        <div className="kb-chip-list">
                          {Object.entries(ragStats.categories ?? {})
                            .slice(0, 10)
                            .map(([key, value]) => (
                              <span key={key}>
                                {prettyToken(key)} 路 {value}
                              </span>
                            ))}
                        </div>
                      </div>
                    </div>
                  </>
                ) : (
                  <small className="kb-empty">
                    杩樻病鍔犺浇 RAG 鐘舵€併€傚厛鐐光€滃埛鏂扮煡璇嗗簱鈥濓紝鎴栬€呭厛璺戜竴娆¤繛閫氭€ц嚜妫€銆?                  </small>
                )}
                <div className="rag-debug-box">
                  <div className="rag-debug-row">
                    <label className="rag-debug-control">
                      褰撳墠涔夊姟
                      <input
                        value={ragDebugObligationIds.join(", ")}
                        readOnly
                        spellCheck={false}
                      />
                    </label>
                    <label className="rag-debug-control">
                      绫诲埆杩囨护锛堝彲閫夛級
                      <input
                        value={ragCategoryFilterInput}
                        onChange={(event) => setRagCategoryFilterInput(event.target.value)}
                        placeholder="syntax_grammar, property_templates"
                        spellCheck={false}
                      />
                    </label>
                  </div>
                  <div className="rag-debug-actions">
                    <button
                      type="button"
                      onClick={() => void loadRagStats()}
                      disabled={generationBusy || obligationBusy || ragPreviewBusy}
                    >
                      鍒锋柊鐭ヨ瘑搴?                    </button>
                    <button
                      type="button"
                      onClick={() => void previewRagRetrieval()}
                      disabled={generationBusy || obligationBusy || ragPreviewBusy}
                    >
                      鎸夊綋鍓嶄箟鍔¤瘯妫€绱?                    </button>
                  </div>
                </div>
                {ragPreview ? (
                  <div className="rag-debug-results">
                    <div className="rag-hit-heading">
                      <strong>妫€绱㈣皟璇曠粨鏋</strong>
                      <span>
                        corpus {shortHash(ragPreview.corpus_hash)} 路 query{" "}
                        {shortHash(ragPreview.query_sha256)}
                      </span>
                    </div>
                    <ul className="rag-route-list">
                      {ragPreview.routed.map((route) => (
                        <li key={route.obligation_id}>
                          <div className="rag-route-heading">
                            <code>{route.obligation_id}</code>
                            <small>{route.hits.length} hits</small>
                          </div>
                          <p>{route.query}</p>
                          <div className="rag-route-hit-list">
                            {route.hits.map((hit) => (
                              <article key={`${route.obligation_id}-${hit.chunk_id}`}>
                                <div className="rag-route-heading">
                                  <b>{hit.title}</b>
                                  <small>
                                    {(hit.source_tier ?? hit.kind) +
                                      " 路 " +
                                      hit.score.toFixed(2)}
                                  </small>
                                </div>
                                <span title={hit.source_path}>{hit.source_path}</span>
                                <div className="kb-chip-list">
                                  {(hit.categories ?? []).slice(0, 4).map((item) => (
                                    <span key={item}>{prettyToken(item)}</span>
                                  ))}
                                  {(hit.routing_evidence?.term_matches ?? []).map(
                                    (item) => (
                                      <span key={item}>term:{item}</span>
                                    ),
                                  )}
                                </div>
                                {hit.routing_evidence?.reasons?.length ? (
                                  <small>
                                    {hit.routing_evidence.reasons.join(" 路 ")}
                                  </small>
                                ) : null}
                              </article>
                            ))}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </div>
              {generationRetrieval ? (
                <div className="rag-hit-panel">
                  <div className="rag-hit-heading">
                    <strong>鎸変箟鍔℃绱㈠懡涓</strong>
                    <span>{generationRetrieval.retriever}</span>
                  </div>
                  <p>
                    浠ヤ笅鐗囨宸插甫鏉ユ簮娉ㄥ叆鏈疆鐢熸垚锛涘畠浠槸鐢熸垚涓婁笅鏂囷紝涓嶄細琚綋浣滆瘉鏄庤瘉鎹€?                  </p>
                  <ul>
                    {generationRetrieval.hits.slice(0, 6).map((hit) => (
                      <li key={`${hit.obligation_id ?? hit.context_type}-${hit.chunk_id}`}>
                        <div>
                          <code>{hit.obligation_id ?? hit.context_type ?? "hybrid"}</code>
                          <b>{hit.title}</b>
                          <small>{hit.context_type ?? hit.kind} 路 score {hit.score.toFixed(2)}</small>
                        </div>
                        <span title={hit.source_path}>{hit.source_path}</span>
                      </li>
                    ))}
                  </ul>
                  <small>
                    corpus {shortHash(generationRetrieval.corpus_hash)} 路 query {shortHash(generationRetrieval.query_sha256)}
                  </small>
                </div>
              ) : null}
              {generationConstraintReport?.violations.length ? (
                <div className="constraint-violation-panel" role="alert">
                  <strong>鐢熸垚闂ㄧ宸叉嫤鎴</strong>
                  <p>
                    浠ヤ笅闂涓嶄細琚氦缁?Tamarin锛屼篃涓嶈兘鍐欏叆闂寘璇佷功锛?                  </p>
                  <ul>
                    {generationConstraintReport.violations.map(
                      (violation, index) => (
                        <li key={`${violation.code}-${index}`}>
                          <code>{violation.obligation_id}</code>
                          <span>{violation.message}</span>
                          <small>{violation.code}</small>
                        </li>
                      ),
                    )}
                  </ul>
                </div>
              ) : generationConstraintReport?.passed ? (
                <div className="constraint-pass-panel">
                  寮虹害鏉熼棬绂侀€氳繃锛氬€欓€夊凡鍏峰杩涘叆鍙椾俊 Tamarin 妫€鏌ョ殑瀹屾暣鎺ュ彛銆?                </div>
              ) : null}
              <div className="langgraph-actions">
                <button
                  type="button"
                  onClick={() => void runGenerationConnectivityCheck()}
                  disabled={generationBusy || obligationBusy}
                >
                  璺戣繛鎺ヨ嚜妫€
                </button>
                <button
                  type="button"
                  onClick={() => void loadObligationGraph()}
                  disabled={generationBusy || obligationBusy}
                >
                  鍔犺浇闂寘鍥?                </button>
                <button
                  type="button"
                  onClick={() => void createGenerationRequest()}
                  disabled={generationBusy || !naturalLanguageInput.trim()}
                >
                  鍒涘缓鐢熸垚璇锋眰
                </button>
                <button
                  type="button"
                  onClick={() => void createObligationAttempt()}
                  disabled={obligationBusy || !artifactBindingReady}
                >
                  鍒涘缓璁よ瘉 attempt
                </button>
              </div>
            </aside>
          </div>
        </section>

        <section className="run-section" id="runs">
          <div className="section-heading">
            <p className="eyebrow">03 路 TAMARIN CHECKER</p>
            <h2>涓婁紶浠ｇ爜锛屾煡鐪嬭瘉鏄庤瘉鎹</h2>
            <p>
              閫氱敤妫€鏌ヤ笉缁戝畾妗堜緥锛汢enchmark 浠诲姟璇勬祴瑕佹眰鍊欓€夊疄鐜版寚瀹?Action
              鎺ュ彛銆?            </p>
          </div>

          <div className={`backend-bridge bridge-${connectionState}`}>
            <div className="bridge-header">
              <div>
                <span>BACKEND BRIDGE</span>
                <h3>楠岃瘉鍚庣</h3>
              </div>
              <div className="bridge-status" role="status" aria-live="polite">
                <i aria-hidden="true" />
                {connectionState === "connected"
                  ? "宸茶繛鎺?"
                  : connectionState === "checking"
                    ? "妫€娴嬩腑"
                    : connectionState === "degraded"
                      ? "缁勪欢寮傚父"
                      : connectionState === "offline"
                        ? "鏈繛鎺?"
                        : "寰呮娴?"}
              </div>
            </div>
            <div className="bridge-controls">
              <label>
                API 鍦板潃
                <input
                  value={backendUrl}
                  onChange={(event) => setBackendUrl(event.target.value)}
                  spellCheck={false}
                  aria-label="Benchmark API 鍦板潃"
                />
              </label>
              <button
                className="connection-button"
                type="button"
                onClick={() => void checkBackend()}
                disabled={connectionState === "checking"}
              >
                {connectionState === "checking" ? "正在检测..." : "检测连接"}
              </button>
              <button
                className="run-button"
                type="button"
                onClick={() => void runCorpusSelfTest()}
                disabled={
                  remoteRunState === "starting" ||
                  remoteRunState === "queued" ||
                  remoteRunState === "running"
                }
              >
                {remoteRunState === "starting" ||
                remoteRunState === "queued" ||
                remoteRunState === "running"
                  ? "鍩虹嚎杩愯涓€?"
                  : "杩愯鍩虹嚎鑷"}
              </button>
            </div>
            <p className="bridge-message">{connectionMessage}</p>
            {backendHealth ? (
              <div className="bridge-checks">
                {(
                  Object.entries(backendHealth.checks) as Array<
                    [keyof BackendHealth["checks"], BackendCheck]
                  >
                ).map(([key, check]) => (
                  <div className={check.ok ? "check-ok" : "check-failed"} key={key}>
                    <i aria-hidden="true">{check.ok ? "OK" : "X"}</i>
                    <span>
                      <b>{backendCheckLabels[key]}</b>
                      <small>{check.message}</small>
                    </span>
                  </div>
                ))}
              </div>
            ) : null}
            {remoteRunMessage ? (
              <p
                className={`remote-run-message run-${remoteRunState}`}
                role="status"
                aria-live="polite"
              >
                {remoteRunMessage}
              </p>
            ) : null}
          </div>

          <div className="run-grid">
            <div
              className="drop-zone"
              onDrop={onCandidateDrop}
              onDragOver={(event) => event.preventDefault()}
            >
              <input
                ref={candidateFileInput}
                type="file"
                accept=".spthy,.zip,application/zip"
                onChange={onCandidateFileChange}
                tabIndex={-1}
              />
              <div className="evaluation-mode" role="group" aria-label="妫€鏌ユā寮?">
                <button
                  type="button"
                  className={evaluationMode === "generic" ? "active" : ""}
                  onClick={() => setEvaluationMode("generic")}
                >
                  <strong>閫氱敤妫€鏌</strong>
                  <small>浠绘剰 Tamarin 鍗忚 路 鎺ㄨ崘</small>
                </button>
                <button
                  type="button"
                  className={evaluationMode === "benchmark" ? "active" : ""}
                  onClick={() => setEvaluationMode("benchmark")}
                >
                  <strong>Benchmark 浠诲姟璇勬祴</strong>
                  <small>闇€瑕佸尮閰嶆渚嬫帴鍙</small>
                </button>
              </div>
              <div className="drop-mark">鈫</div>
              <span>CANDIDATE INPUT</span>
              <h3>
                {evaluationMode === "generic"
                  ? "涓婁紶寰呮鏌ヤ唬鐮?"
                  : "涓婁紶寰呰瘎娴嬩唬鐮?"}
              </h3>
              <p>
                {evaluationMode === "generic"
                  ? "妫€鏌ヨ娉曘€佽壇鏋勫拰浠ｇ爜涓嚜琛屽０鏄庣殑 lemma锛涗笉濂楃敤闅愯棌 Oracle"
                  : "鎸夐€夊畾妗堜緥杩愯闅愯棌 Oracle 涓庣鍥涘眰璇箟濂戠害"}
              </p>
              <button
                className="file-picker"
                type="button"
                onClick={() => candidateFileInput.current?.click()}
              >
                {candidateFile ? "鏇存崲浠ｇ爜" : "閫夋嫨浠ｇ爜"}
              </button>
              <small className={candidateError ? "import-error" : ""}>
                {candidateError ||
                  (candidateFile
                    ? `${candidateFile.name} 路 ${(candidateFile.size / 1024).toFixed(1)} KiB`
                    : "鏈€澶?5 MiB锛涗换鍔″畬鎴愬悗鑷姩鍒犻櫎涓婁紶婧愮爜")}
              </small>
              {evaluationMode === "benchmark" ? (
                <>
                  <label className="candidate-case">
                    瀵瑰簲 benchmark 妗堜緥
                    <select
                      value={candidateCaseId}
                      onChange={(event) => setCandidateCaseId(event.target.value)}
                    >
                      {cases.map((item) => (
                        <option value={item.id} key={item.id}>
                          {item.id} 路 {item.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="action-contract">
                    <span>ACTION INTERFACE 路 蹇呴』鍏ㄩ儴鎻愪緵</span>
                    <div>
                      {candidateCase.requiredActions.map((action) => (
                        <code
                          title={action.purpose}
                          key={`${action.name}/${action.arity}`}
                        >
                          {action.name}/{action.arity}
                        </code>
                      ))}
                    </div>
                    <p>
                      杩欎簺 Action fact 鏄渚嬪绾︼紝涓嶆槸閫氱敤 Tamarin
                      姝ｇ‘鎬ц鍒欍€傛帴鍙ｄ笉鍖归厤鏃讹紝闅愯棌 Oracle 鏃犳硶璇勬祴銆?                    </p>
                  </div>
                </>
              ) : (
                <div className="generic-scope-note">
                  <strong>閫氱敤妯″紡涓嶈姹傛渚嬫帴鍙</strong>
                  <span>
                    鏈０鏄?`exists-trace` 鎴?`all-traces` lemma
                    鏃讹紝瀵瑰簲鎬ц川鏄剧ず鈥滄湭澹版槑鈥濓紝涓嶄細鏇夸綘鎺ㄦ柇瀹夊叏鎬с€?                  </span>
                </div>
              )}
              <button
                className="evaluate-button"
                type="button"
                onClick={() => void evaluateCandidate()}
                disabled={
                  !candidateFile ||
                  remoteRunState === "starting" ||
                  remoteRunState === "queued" ||
                  remoteRunState === "running"
                }
              >
                {remoteRunState === "starting" ||
                  remoteRunState === "queued" ||
                  remoteRunState === "running"
                  ? `正在${evaluationMode === "generic" ? "检查" : "评测"}...`
                  : `开始${evaluationMode === "generic" ? "通用检查" : "任务评测"}`}
              </button>
            </div>

            <details className="command-builder">
              <summary>
                <span>鏈湴 / CI 鍛戒护</span>
                <small>灞曞紑楂樼骇璁剧疆</small>
              </summary>
              <div className="builder-header">
                <div>
                  <span>LOCAL COMMAND</span>
                  <h3>鐢熸垚杩愯鍛戒护</h3>
                </div>
                <button onClick={copyCommand}>{copied ? "已复制" : "复制命令"}</button>
              </div>
              <div className="control-row">
                <label className="toggle-label">
                  <input
                    type="checkbox"
                    checked={includeVariants}
                    onChange={(event) => setIncludeVariants(event.target.checked)}
                  />
                  <span aria-hidden="true" />
                  鍖呭惈婕忔礊鍙樹綋
                </label>
                <label>
                  骞跺彂鏁?                  <select
                    value={jobs}
                    onChange={(event) => setJobs(Number(event.target.value))}
                  >
                    <option value={1}>1 路 绋冲畾</option>
                    <option value={2}>2</option>
                    <option value={4}>4 路 蹇€</option>
                  </select>
                </label>
                <label>
                  瓒呮椂
                  <select
                    value={timeout}
                    onChange={(event) =>
                      setTimeoutValue(Number(event.target.value))
                    }
                  >
                    <option value={60}>60 绉</option>
                    <option value={120}>120 绉</option>
                    <option value={180}>180 绉</option>
                    <option value={300}>300 绉</option>
                  </select>
                </label>
              </div>
              <pre>
                <span>$</span> {command}
              </pre>
              <div className="builder-note">
                <span>!</span>
                杩欓噷鐢熸垚璇枡鑷鍛戒护锛涙壒閲忚瘎娴嬫ā鍨嬭緭鍑烘椂锛岃鍦?CLI 涓娇鐢?                `--candidates`銆?              </div>
            </details>
          </div>

          <div
            className={`result-report ${hasCurrentReport ? "has-report" : "result-empty"}`}
            id="results"
            aria-live="polite"
          >
            <div className="result-report-header">
              <div>
                <span>EVALUATION REPORT</span>
                <h3>妫€鏌?/ 璇勬祴缁撴灉</h3>
                <p>
                  {hasCurrentReport
                    ? importLabel
                    : "瀹屾垚閫氱敤妫€鏌ャ€佷换鍔¤瘎娴嬫垨瀵煎叆鎶ュ憡鍚庯紝杩欓噷浼氬睍绀哄畬鏁磋瘉鎹€?"}
                </p>
              </div>
              {hasCurrentReport ? (
                <div
                  className={`report-verdict ${
                    reportPassed ? "verdict-pass" : "verdict-review"
                  }`}
                >
                  <i aria-hidden="true">{reportPassed ? "OK" : "!"}</i>
                  <span>
                    <small>FINAL VERDICT</small>
                    <strong>
                      {reportPassed
                        ? isGenericResult
                          ? "妫€鏌ラ€氳繃"
                          : "鍏ㄩ儴閫氳繃"
                        : "闇€瑕佹鏌?"}
                    </strong>
                  </span>
                </div>
              ) : (
                <div className="report-awaiting">
                  <span>AWAITING EVIDENCE</span>
                  <i aria-hidden="true" />
                  <i aria-hidden="true" />
                  <i aria-hidden="true" />
                </div>
              )}
            </div>

            {hasCurrentReport ? (
              <>
                <div className="result-score-grid">
                  <article className="score-primary">
                    <span>鍏ㄩ摼閫氳繃鐜</span>
                    <strong>{percent(summary.pipeline_pass_rate)}</strong>
                    <div className="score-track" aria-hidden="true">
                      <i
                        style={{
                          width: `${Math.max(
                            0,
                            Math.min(100, (summary.pipeline_pass_rate ?? 0) * 100),
                          )}%`,
                        }}
                      />
                    </div>
                    <small>
                      {summary.passed_cases} / {summary.total_cases} 涓瘎娴嬬洰鏍囬€氳繃
                    </small>
                  </article>
                  <article>
                    <span>璇硶涓庤壇鏋</span>
                    <strong>{percent(summary.wfr)}</strong>
                    <small>PR {percent(summary.pr)}</small>
                  </article>
                  <article>
                    <span>
                      {isGenericResult ? "鑷甫鍙揪鎬?Lemma" : "鍙墽琛屾€?"}
                    </span>
                    <strong>{percent(summary.er)}</strong>
                    <small>
                      {summary.reachability_verified}/{summary.reachability_total}{" "}
                      鍙揪
                    </small>
                  </article>
                  <article>
                    <span>
                      {isGenericResult ? "鑷甫瀹夊叏 Lemma" : "鎬ц川 Oracle"}
                    </span>
                    <strong>{percent(summary.vra)}</strong>
                    <small>
                      {summary.property_correct}/{summary.property_total}{" "}
                      {isGenericResult ? "璇佹槑" : "鍖归厤"}
                    </small>
                  </article>
                  {!isGenericResult ? (
                    <article>
                      <span>璇箟濂戠害</span>
                      <strong>{percent(summary.sc)}</strong>
                      <small>
                        {summary.semantic_correct}/{summary.semantic_total} 鍖归厤
                      </small>
                    </article>
                  ) : null}
                </div>

                {activeResult ? (
                  <div
                    className={`result-detail-grid ${
                      importedResults.length === 1 ? "single-result" : ""
                    }`}
                  >
                    {importedResults.length > 1 ? (
                      <aside className="result-case-list">
                        <div className="result-case-list-head">
                          <span>CASE RESULTS</span>
                          <b>{importedResults.length}</b>
                        </div>
                        <div>
                          {importedResults.map((result) => {
                            const key = resultKey(result);
                            const passed = result.overall_outcome === "passed";
                            return (
                              <button
                                className={
                                  key === resultKey(activeResult) ? "active" : ""
                                }
                                key={key}
                                type="button"
                                onClick={() => setActiveResultKey(key)}
                              >
                                <i
                                  className={passed ? "result-ok" : "result-bad"}
                                  aria-hidden="true"
                                >
                                  {passed ? "OK" : "X"}
                                </i>
                                <span>
                                  <strong>{result.case_id}</strong>
                                  <small>
                                    {result.variant_id
                                      ? `鍙樹綋 路 ${result.variant_id}`
                                      : "鍙傝€?/ 鍊欓€夋ā鍨?"}
                                  </small>
                                </span>
                                <b>{passed ? "PASS" : "CHECK"}</b>
                              </button>
                            );
                          })}
                        </div>
                      </aside>
                    ) : null}

                    <div className="result-evidence">
                      <div className="evidence-heading">
                        <div>
                          <span>SELECTED TARGET</span>
                          <h4>{activeResult.case_id}</h4>
                          <p>
                            {activeResult.variant_id
                              ? `婕忔礊鍙樹綋 路 ${activeResult.variant_id}`
                              : isGenericResult
                                ? "鍊欓€夋ā鍨?路 閫氱敤 Tamarin 妫€鏌ヨ瘉鎹?"
                                : "鍊欓€夋ā鍨?路 鍥涘眰楠岃瘉璇佹嵁"}
                          </p>
                        </div>
                        <div className="evidence-meta">
                          <span>
                            <small>鎬昏€楁椂</small>
                            <b>{seconds(activeDuration)}</b>
                          </span>
                          <span>
                            <small>Obligations</small>
                            <b>{activeObligations.length}</b>
                          </span>
                          <span>
                            <small>缁撴灉</small>
                            <b>
                              {activeResult.overall_outcome === "passed"
                                ? "PASS"
                                : "CHECK"}
                            </b>
                          </span>
                        </div>
                      </div>

                      <div className="stage-results">
                        {activeStages.map((stage, index) => {
                          const meta = activeStageLabels[stage.name ?? ""] ?? {
                            index: String(index + 1).padStart(2, "0"),
                            label: stage.name ?? "鏈煡闃舵",
                          };
                          const passed = stagePassed(stage);
                          return (
                            <article
                              className={passed ? "stage-pass" : "stage-fail"}
                              key={`${stage.name ?? "stage"}-${index}`}
                            >
                              <div className="stage-result-top">
                                <span>{meta.index}</span>
                                <i aria-hidden="true">{passed ? "OK" : "X"}</i>
                              </div>
                              <code>{stage.name}</code>
                              <h5>{meta.label}</h5>
                              <p>{stage.diagnostic || "鏆傛棤闃舵璇婃柇銆?"}</p>
                              <footer>
                                <b>
                                  {statusLabel(
                                    stage.outcome ?? stage.observed_status,
                                  )}
                                </b>
                                <span>{seconds(stage.duration_seconds)}</span>
                              </footer>
                            </article>
                          );
                        })}
                      </div>

                      {activeObligations.length ? (
                        <div className="obligation-panel">
                          <div className="obligation-heading">
                            <div>
                              <span>EVALUATION OBLIGATIONS</span>
                              <h5>閫愭潯璇佹槑涓庤涔夌害鏉</h5>
                            </div>
                            <p>
                              {isGenericResult
                                ? "閫氱敤妯″紡瑕佹眰鍊欓€夎嚜甯?lemma 寰楀埌 `verified`锛涙湭澹版槑鐨勬€ц川涓嶄綔瀹夊叏缁撹銆?"
                                : "鍓嶄笁灞傛牳瀵硅瘉鏄?verdict锛涚鍥涘眰鏍稿鍘熻銆佺姸鎬佸拰鏁版嵁娴佹槸鍚︾鍚堣涔夊绾︺€?"}
                            </p>
                          </div>
                          <div className="obligation-table">
                            <div className="obligation-table-head">
                              <span>鎬ц川</span>
                              <span>闃舵 / 绫诲埆</span>
                              <span>棰勬湡</span>
                              <span>瀹為檯</span>
                              <span>璇佹嵁</span>
                            </div>
                            {activeObligations.map((obligation, index) => (
                              <div
                                className={`obligation-row ${
                                  obligation.matched === false
                                    ? "obligation-mismatch"
                                    : ""
                                }`}
                                key={`${obligation.stageName}-${obligation.id ?? index}`}
                              >
                                <span>
                                  <strong>
                                    {obligation.id ?? obligation.lemma ?? "鏈懡鍚嶆€ц川"}
                                  </strong>
                                  <small>
                                    {obligation.steps !== null &&
                                    obligation.steps !== undefined
                                      ? `${obligation.steps} steps`
                                      : obligation.lemma ?? "鈥?"}
                                  </small>
                                </span>
                                <span>
                                  <b>
                                    {activeStageLabels[obligation.stageName]
                                      ?.label ??
                                      obligation.stageName}
                                  </b>
                                  <small>{obligation.category ?? "鈥?"}</small>
                                </span>
                                <code>{statusLabel(obligation.expected)}</code>
                                <code>{statusLabel(obligation.observed)}</code>
                                <span
                                  className={
                                    obligation.matched === false
                                      ? "evidence-bad"
                                      : "evidence-ok"
                                  }
                                >
                                  <i aria-hidden="true">
                                    {obligation.matched === false ? "脳" : "鉁?"}
                                  </i>
                                  <b>
                                    {obligation.matched === false
                                      ? isGenericResult
                                        ? "鏈€氳繃"
                                        : "涓嶄竴鑷?"
                                      : isGenericResult
                                        ? "宸茶瘉鏄?"
                                        : "涓€鑷?"}
                                  </b>
                                  <small>{seconds(obligation.duration_seconds)}</small>
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      ) : null}

                      <div
                        className={`diagnosis-banner ${
                          failedStages.length || mismatchedObligations.length
                            ? "diagnosis-warning"
                            : "diagnosis-clean"
                        }`}
                      >
                        <i aria-hidden="true">
                          {failedStages.length || mismatchedObligations.length
                            ? "!"
                            : "鉁?"}
                        </i>
                        <div>
                          <strong>
                            {failedStages.length || mismatchedObligations.length
                              ? "瀛樺湪闇€瑕佷慨澶嶇殑璇佹嵁"
                              : isGenericResult
                                ? "閫氱敤妫€鏌ュ畬鎴?"
                                : "鍥涘眰璇佹嵁瀹屾暣锛孫racle 涓庤涔夊绾﹀潎涓€鑷?"}
                          </strong>
                          <p>
                            {failedStages.length || mismatchedObligations.length
                              ? `${failedStages.length} 个阶段未通过；${mismatchedObligations.length} 条 obligation 与预期不一致。`
                              : isGenericResult
                                ? "语法与良构通过；候选代码中已声明的 lemma 均由 Tamarin 证明。"
                                : "语法、可达性和安全性质验证均达到该案例的评测要求。"}
                          </p>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="summary-only-note">
                    <i aria-hidden="true">i</i>
                    <p>
                      这个文件只有汇总指标。导入 per_case.jsonl 才能查看四层状态、逐条 obligation 和失败诊断。
                    </p>
                  </div>
                )}
              </>
            ) : (
              <div className="result-empty-body">
                <span>01</span>
                <i aria-hidden="true" />
                <span>02</span>
                <i aria-hidden="true" />
                <span>03</span>
                <p>绛夊緟璇硶銆佸彲鎵ц鎬с€佸畨鍏ㄦ€ц川涓庤涔夊绾﹁瘉鎹</p>
              </div>
            )}
          </div>

          <div className="report-fallback">
            <div>
              <span>OFFLINE FALLBACK</span>
              <p>宸叉湁缁撴灉浠嶅彲鍦ㄦ祻瑙堝櫒鏈湴瑙ｆ瀽锛屼笉浼氫笂浼犲埌鍚庣銆</p>
            </div>
            <input
              ref={reportFileInput}
              type="file"
              accept=".json,.jsonl,application/json"
              onChange={onReportFileChange}
            />
            <button
              type="button"
              onClick={() => reportFileInput.current?.click()}
            >
              瀵煎叆宸叉湁鎶ュ憡锛堝鐢級
            </button>
            <small className={importError ? "import-error" : ""}>
              {importError || `褰撳墠缁撴灉锛?{importLabel}`}
            </small>
          </div>
        </section>

        <section className="certificate-section" id="certificate">
          <div className="section-heading">
            <p className="eyebrow">04 路 OBLIGATION CLOSURE</p>
            <h2>浠庡彾瀛愯瘉鎹帹鍑虹郴缁熻瘉涔</h2>
            <p>
              杩欓噷瀵规帴鍚庣鐨勪箟鍔￠棴鍖呰秴鍥撅細LLM 鍙兘鎻愪氦鍊欓€夛紝鍙湁缁戝畾鍒板悓涓€ graph銆?              source銆両R 鍜?model 鐨勫彈淇?checker 璇佹嵁锛屾墠鑳藉叧闂彾瀛愪箟鍔″苟鎺ㄥ嚭鏍硅瘉涔︺€?            </p>
          </div>

          <div className="closure-guide" aria-label="闂寘璁よ瘉姝ラ">
            <article>
              <span>01</span>
              <div>
                <h3>缁戝畾鐮旂┒瀵硅薄</h3>
                <p>鍥哄畾鑷劧璇█鏉ユ簮銆佺粨鏋勫寲 IR 涓?Tamarin 妯″瀷涓変釜鍝堝笇銆</p>
              </div>
            </article>
            <article>
              <span>02</span>
              <div>
                <h3>閫愰」鍙栧緱璇佹嵁</h3>
                <p>LLM 鍙兘鎻愪氦鍊欓€夛紱鍙跺瓙涔夊姟蹇呴』鐢卞彈淇?checker 鍒ゅ畾銆</p>
              </div>
            </article>
            <article>
              <span>03</span>
              <div>
                <h3>鎵ц姝ｅ悜闂寘</h3>
                <p>鎵€鏈?AND 鍓嶆彁婊¤冻鍚庤嚜鍔ㄦ帹鍑哄鍚堜箟鍔″拰 C_sys銆</p>
              </div>
            </article>
          </div>

          <div className="certificate-shell">
            <article className="certificate-graph-panel">
              <div className="certificate-panel-head">
                <span>FIXED HYPERGRAPH</span>
                <h3>闂寘灞傜骇</h3>
                <p>{obligationGraph ? shortHash(obligationGraph.graph_hash) : "灏氭湭鍔犺浇 graph"}</p>
              </div>
              <div className="certificate-actions">
                <button
                  type="button"
                  onClick={() => void loadObligationGraph()}
                  disabled={obligationBusy}
                >
                  鍔犺浇瓒呭浘
                </button>
                <button
                  type="button"
                  onClick={() => scrollTo("runs")}
                >
                  杩斿洖妫€鏌ュ彴
                </button>
              </div>
              <div className="closure-rounds" aria-label="涔夊姟闂寘灞傜骇">
                {(obligationAttempt?.closure.rounds ??
                  obligationGraph?.root_closure.rounds ??
                  [["C_sys"]]
                ).map((round, roundIndex) => (
                  <div className="closure-round" key={`round-${roundIndex}`}>
                    <span>R{roundIndex}</span>
                    <div>
                      {round.map((id) => {
                        const node = obligationNodeById.get(id);
                        return (
                          <button
                            type="button"
                            key={id}
                            className={`${obligationStatusClass(
                              node?.status,
                            )} ${selectedObligationId === id ? "selected" : ""}`}
                            onClick={() => setSelectedObligationId(id)}
                            title={node?.claim ?? id}
                          >
                            <b>{id}</b>
                            <small>
                              {node?.composite ? "derived" : obligationStatusLabel(node?.status)}
                            </small>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
              <div className="hyperedge-list">
                <span>AND HYPEREDGES</span>
                {(obligationGraph?.graph.edges ?? []).map((edge) => (
                  <code key={edge.id}>
                    {edge.tail.join(" 鈭?")} 鈫?{edge.head}
                  </code>
                ))}
                {!obligationGraph ? <small>鍏堣繛鎺ュ悗绔苟鍔犺浇瓒呭浘銆</small> : null}
              </div>
            </article>

            <article className="certificate-workflow-panel">
              <div className="certificate-panel-head">
                <span>CERTIFICATION ATTEMPT</span>
                <h3>artifact 缁戝畾</h3>
                <p>
                  {obligationAttempt
                    ? `attempt ${obligationAttempt.attempt_id.slice(0, 8)}`
                    : "鍏堢粦瀹?source / IR / model 涓変釜鍝堝笇"}
                </p>
              </div>
              <div
                className={`certificate-verdict ${
                  obligationAttempt?.accepted ? "accepted" : "pending"
                }`}
              >
                <strong>
                  {obligationAttempt?.accepted ? "ACCEPTED" : "FAIL-CLOSED"}
                </strong>
                <span>
                  {certifiedCount}/{requiredCount} nodes certified 路 {missingLeafCount} leaves open
                </span>
                <i
                  style={{
                    width: `${Math.round(certificateProgress * 100)}%`,
                  }}
                  aria-hidden="true"
                />
              </div>
              <label className="certificate-field">
                璁よ瘉鐩爣
                <textarea
                  value={certificateGoal}
                  onChange={(event) => setCertificateGoal(event.target.value)}
                  rows={4}
                />
              </label>
              <div className="artifact-grid">
                {(
                  [
                    ["source_sha256", "Source SHA-256"],
                    ["ir_sha256", "IR SHA-256"],
                    ["model_sha256", "Model SHA-256"],
                  ] as Array<[keyof ArtifactHashes, string]>
                ).map(([key, label]) => (
                  <label className="certificate-field" key={key}>
                    {label}
                    <input
                      value={artifactHashes[key]}
                      onChange={(event) => updateArtifactHash(key, event.target.value)}
                      spellCheck={false}
                      className={artifactHashes[key] && !isSha256(artifactHashes[key]) ? "invalid" : ""}
                    />
                  </label>
                ))}
              </div>
              <div className="certificate-actions">
                <button
                  type="button"
                  onClick={() => void fillModelHashFromCandidate()}
                  disabled={obligationBusy}
                >
                  鐢ㄥ€欓€夋枃浠剁粦瀹氭ā鍨?                </button>
                <button
                  type="button"
                  onClick={() => void fillDemoArtifactHashes()}
                  disabled={obligationBusy}
                >
                  濉叆婕旂ず缁戝畾
                </button>
                <button
                  type="button"
                  className="primary-certificate-action"
                  onClick={() => void createObligationAttempt()}
                  disabled={obligationBusy || !artifactBindingReady}
                >
                  鍒涘缓 attempt
                </button>
                <button
                  type="button"
                  onClick={() => void refreshObligationAttempt()}
                  disabled={obligationBusy || !obligationAttempt}
                >
                  鍒锋柊鐘舵€?                </button>
              </div>
              <p className="certificate-message" role="status" aria-live="polite">
                {obligationMessage}
              </p>
              {obligationAttempt ? (
                <div className="artifact-digest-strip">
                  <span>source {shortHash(obligationAttempt.artifacts.source_sha256)}</span>
                  <span>ir {shortHash(obligationAttempt.artifacts.ir_sha256)}</span>
                  <span>model {shortHash(obligationAttempt.artifacts.model_sha256)}</span>
                </div>
              ) : null}
            </article>

            <article className="certificate-evidence-panel">
              <div className="certificate-panel-head">
                <span>LEAF EVIDENCE</span>
                <h3>鍊欓€変笌璇佹嵁</h3>
                <p>{selectedObligation ? selectedObligation.claim : "璇烽€夋嫨鍙跺瓙涔夊姟"}</p>
                <small className={trustedEvidenceConfigured ? "endpoint-ready" : "endpoint-locked"}>
                  {trustedEvidenceConfigured
                    ? "trusted evidence endpoint enabled"
                    : "trusted evidence endpoint disabled"}
                </small>
              </div>
              <label className="certificate-field">
                鍙跺瓙涔夊姟
                <select
                  value={selectedObligationId}
                  onChange={(event) => setSelectedObligationId(event.target.value)}
                >
                  {leafObligations.map((node) => (
                    <option value={node.id} key={node.id}>
                      {node.id} 路 {obligationStatusLabel(node.status)}
                    </option>
                  ))}
                </select>
              </label>
              {selectedObligation ? (
                <div className="selected-obligation-card">
                  <div>
                    <b>{selectedObligation.id}</b>
                    <span className={obligationStatusClass(selectedObligation.status)}>
                      {obligationStatusLabel(selectedObligation.status)}
                    </span>
                  </div>
                  <p>{selectedObligation.description}</p>
                  <small>
                    candidate {selectedObligation.candidate_count} 路 evidence {selectedObligation.evidence_count}
                  </small>
                </div>
              ) : null}
              <div className="candidate-evidence-grid">
                <div>
                  <span>LLM CANDIDATE</span>
                  <input
                    value={obligationCandidateSummary}
                    onChange={(event) =>
                      setObligationCandidateSummary(event.target.value)
                    }
                    aria-label="鍊欓€夋憳瑕?"
                  />
                  <textarea
                    value={obligationCandidateContent}
                    onChange={(event) =>
                      setObligationCandidateContent(event.target.value)
                    }
                    rows={5}
                    placeholder="绮樿创 LLM 瀵硅涔夊姟鐨勫€欓€夎璇併€乀amarin 鐗囨鎴栦慨澶嶈鏄庛€?"
                  />
                  <button
                    type="button"
                    onClick={() => void submitObligationCandidate()}
                    disabled={obligationBusy || !obligationAttempt}
                  >
                    璁板綍鍊欓€?                  </button>
                </div>
                <div>
                  <span>TRUSTED CHECKER</span>
                  <input
                    value={checkerToken}
                    onChange={(event) => setCheckerToken(event.target.value)}
                    placeholder="checker token"
                    type="password"
                  />
                  <div className="evidence-row">
                    <select
                      value={evidenceVerdict}
                      onChange={(event) =>
                        setEvidenceVerdict(event.target.value as EvidenceVerdict)
                      }
                    >
                      <option value="discharged">discharged</option>
                      <option value="failed">failed</option>
                      <option value="unknown">unknown</option>
                    </select>
                    <input
                      value={evidenceChecker}
                      onChange={(event) => setEvidenceChecker(event.target.value)}
                      aria-label="checker 鍚嶇О"
                    />
                  </div>
                  <input
                    value={evidenceCommand}
                    onChange={(event) => setEvidenceCommand(event.target.value)}
                    placeholder={selectedEvidenceCommand}
                  />
                  <textarea
                    value={evidenceText}
                    onChange={(event) => setEvidenceText(event.target.value)}
                    rows={5}
                    placeholder="绮樿创 checker 杈撳嚭鎽樿锛涘墠绔細鍙彁浜?SHA-256 digest銆?"
                  />
                  <textarea
                    value={evidenceAssumptions}
                    onChange={(event) => setEvidenceAssumptions(event.target.value)}
                    rows={3}
                    placeholder="姣忚涓€涓亣璁?"
                  />
                  <button
                    type="button"
                    className="primary-certificate-action"
                    onClick={() => void recordObligationEvidence()}
                    disabled={
                      obligationBusy ||
                      !obligationAttempt ||
                      backendHealth?.capabilities.trusted_evidence_endpoint === false
                    }
                  >
                    鍐欏叆鍙椾俊璇佹嵁
                  </button>
                </div>
              </div>
            </article>
          </div>
        </section>
          </div>
        </details>
      </main>

      <footer className="site-footer">
        <div className="wordmark">
          <span>SYLPH</span>
          <b>/</b>
          <span>TR</span>
        </div>
        <p>LLM 鈫?Tamarin 鈫?Evidence</p>
        <span>Benchmark Console 路 v0.8</span>
      </footer>
    </div>
  );
}
