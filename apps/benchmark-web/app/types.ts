import type { StrictVerdictCarrier } from "./lib/strictVerdict";
export type TaskState =
  | "idle"
  | "validating"
  | "submitting"
  | "queued"
  | "running"
  | "pausing"
  | "paused"
  | "completed"
  | "needs_revalidation"
  | "cancelling"
  | "cancelled"
  | "succeeded"
  | "awaiting_fidelity"
  | "rejected"
  | "failed"
  | "timeout"
  | "budget_exhausted"
  | "unknown"
  | "interrupted"
  | "disabled"
  | "degraded";

export type BackendBlocker = {
  code?: string;
  remediation?: string;
};

export type PublicRagReadiness = {
  configured: boolean;
  ready: boolean;
  document_count: number;
  blockers?: string[];
  compatibility?: string;
  delivery_status?: string;
  proof_authority?: string;
};

export type BackendCheck = {
  ok: boolean;
  installed?: boolean;
  configured?: boolean;
  ready?: boolean;
  disabled?: boolean;
  probe_performed?: boolean;
  message: string;
  version?: string;
  reference_cases?: number;
  total_with_variants?: number;
  property_templates?: number;
  models?: number;
  chunks?: number;
  vectors?: number;
  blockers?: BackendBlocker[];
  canonical_public?: PublicRagReadiness;
};

export type CapabilityReadiness = {
  supported: boolean;
  ready: boolean;
  blockers: Array<string | BackendBlocker>;
};

export type CapabilityStatus = {
  supported: boolean;
  configured: boolean;
  dependency_ready: boolean;
  functionally_verified: boolean;
  last_verified_at?: string | null;
  last_evidence_id?: string | null;
  blockers: string[];
  contract_available?: boolean;
  callback_enabled?: boolean;
  evidence_scope?: string | null;
  claim_status?: string;
  reason?: string;
};

export type CapabilitySmoke = {
  schema_version: string;
  smoke_id: string;
  state: "succeeded" | "failed";
  created_at: string;
  updated_at: string;
  scope: string;
  model_calls: 0;
  paid_provider_called: false;
  tamarin: Record<string, unknown>;
  typed_verifier_search: Record<string, unknown> & { functionally_verified: boolean };
  finite_dsl_cegis: Record<string, unknown> & { functionally_verified: boolean };
  protocol_semantic_graphrag: Record<string, unknown> & { functionally_verified: boolean };
  local_adapter_generation: Record<string, unknown> & { supported: boolean; functionally_verified: false };
};

export type BackendHealth = {
  execution_mode?: "offline_inspection";
  schema_version: string;
  status: "ok" | "degraded";
  checked_at: string;
  security_mode?: "bearer_token" | "local_development";
  security?: {
    mode: "bearer_token" | "local_development";
    authentication_required: boolean;
    public_endpoints: string[];
    rate_limit_per_minute: number;
    heavy_rate_limit_per_minute: number;
    max_model_calls_per_workflow: number;
  };
  release?: {
    build_id: string | null;
    git_commit: string | null;
    source_tree_sha256: string | null;
    manifest_sha256: string | null;
    verified: boolean;
    blockers: string[];
  };
  task_runtime?: {
    max_workers: number;
    queue_capacity: number;
    running: number;
    queued: number;
    tracked: number;
    execution_policy: string;
    restart_policy: string;
  };
  checks: Record<string, BackendCheck>;
  capabilities: Record<string, unknown> & {
    readiness?: Record<string, CapabilityReadiness>;
    status_matrix?: Record<string, CapabilityStatus>;
    candidate_extensions?: string[];
    max_candidate_bytes?: number;
    deepseek_model?: string;
    codex_app_model?: string;
    codex_app_reasoning_effort?: string;
    direct_generation_providers?: string[];
    generation_agent_mode?: string;
    trusted_agent_endpoint?: boolean;
    trusted_evidence_endpoint?: boolean;
    semantic_fidelity_trust_configured?: boolean;
  };
  recovery?: {
    diagnostic_count: number;
    diagnostics: Array<Record<string, unknown>>;
  };
  generation_provider?: {
    active: "codex_app_cli" | "deepseek" | "local_adapter" | "base_local_model" | "disabled";
    available?: string[];
    codex_app_cli_configured?: boolean;
    codex_app_model?: string;
    codex_app_reasoning_effort?: string;
    deepseek_configured?: boolean;
    adapter_loaded: boolean;
    local_adapter: string;
    base_local_model: string;
  };
};

export type GenerationAgentContract = {
  schema_version: string;
  status: string;
  mode: string;
  trusted_agent_endpoint: boolean;
  create_request: Record<string, unknown>;
  agent_result_callback: {
    enabled: boolean;
    path_template: string;
    token_header: string;
  };
  deepseek_run?: {
    enabled: boolean;
    model: string;
    supported_modes?: string[];
    stages?: string[];
    verifier_guided_search_options?: Record<string, string>;
    vost_tamarin_in_loop_options?: Record<string, string>;
  };
  output_contract: Record<string, unknown>;
  downstream: Record<string, string>;
};

export type RagStats = {
  schema_version: string;
  retriever: string;
  corpus_hash: string;
  chunk_count: number;
  source_count: number;
  model_count?: number;
  property_template_count?: number;
  kinds: Record<string, number>;
  categories?: Record<string, number>;
  top_tags?: Record<string, number>;
  channels?: Record<string, unknown>;
  graphrag?: RagGraphSummary;
  governance?: RagGovernanceSummary;
  probe?: { passed: boolean; hit_count: number };
  canonical_public?: PublicRagReadiness;
};

export type RagGovernanceSummary = {
  schema_version?: string;
  corpus_hash?: string;
  document_count?: number;
  generation_document_count?: number;
  benchmark_generation_leakage_count?: number;
  duplicate_cluster_counts?: {
    exact?: number;
    normalized?: number;
    semantic?: number;
  };
  policy?: string;
  fail_closed?: boolean;
  rejected_by_channel?: Record<string, number>;
  semantic_cluster_diversity?: boolean;
};

export type RagGraphEdge = {
  edge_id?: string;
  relation: string;
  from: string;
  to: string;
  symbol?: string;
  confidence?: number;
  assertion_type?: "fact" | "inferred" | string;
  source_document?: string;
  generation_authorized?: boolean;
};

export type RagGraphPath = {
  namespace?: string;
  model_id?: string;
  theory_name?: string;
  distance: number;
  nodes: string[];
  edges?: RagGraphEdge[];
  relations?: string[];
  score?: number;
  source_document?: string | null;
  selected_document?: string;
  path_content_sha256?: string;
};

export type RagGraphSummary = {
  enabled?: boolean;
  namespace?: string;
  authority?: string;
  proof_authority?: string;
  graph_version?: string;
  graph_hash?: string;
  edge_count?: number;
  node_count?: number;
  node_kinds?: Record<string, number>;
  relation_types?: Record<string, number>;
  connected_components?: number;
  largest_component_nodes?: number;
  isolated_nodes?: number;
  seed_count?: number;
  path_count?: number;
  cross_protocol_related_documents?: number;
  expansion_count?: number;
  rerank_enabled?: boolean;
  max_hops?: number;
  max_degree?: number;
  node_budget?: number;
  relation_whitelist?: string[];
  ranking?: string[];
  graph_query?: Record<string, unknown>;
  selected_paths?: RagGraphPath[];
  selected_documents?: string[];
  context_hash?: string;
  safe_fallback?: boolean;
  assertion_types?: Record<string, number>;
};

export type RagHit = {
  chunk_id: string;
  source_path: string;
  source_sha256: string;
  source_tier?: string;
  source_family?: string;
  context_type?: string;
  template_id?: string;
  kind: string;
  title: string;
  score?: number;
  retrieval_score?: number;
  graph_score?: number;
  graph_rerank_contribution?: number;
  graph_paths?: RagGraphPath[];
  governance?: {
    document_id?: string;
    semantic_fingerprint?: string;
    source_revision?: string;
    license?: string;
    license_verified?: boolean;
    protocol_family?: string;
    trust_tier?: string;
    verification_status?: string;
    verification_report_sha256?: string | null;
    allowed_capabilities?: string[];
  };
  text: string;
  matched_terms?: string[];
  tags?: string[];
  categories?: string[];
  validation_status?: string;
  obligation_id?: string;
  fusion?: {
    method: string;
    channels: Record<string, { rank: number; contribution: number }>;
  };
};

export type RagRetrieval = {
  schema_version: string;
  retriever: string;
  corpus_hash: string;
  query_sha256: string;
  graph_hash?: string | null;
  graph_version?: string | null;
  graph_query?: Record<string, unknown>;
  selected_graph_paths?: RagGraphPath[];
  selected_graph_documents?: string[];
  graph_context_hash?: string | null;
  knowledge_graph_hash?: string | null;
  retrieval_mode?: "design_retrieval" | "repair_retrieval";
  design_retrieval?: Record<string, unknown>;
  repair_retrieval?: Record<string, unknown>;
  graph_hashes?: string[];
  graph?: RagGraphSummary;
  governance?: RagGovernanceSummary;
  obligation_ids: string[];
  query_expansion?: string;
  channels?: Record<string, number>;
  routed: Array<{ obligation_id: string; query: string; hits: RagHit[] }> | Record<string, unknown>;
  planned_queries?: Array<Record<string, unknown>>;
  hits: RagHit[];
};

export type PipelineStageStatus =
  | "pending"
  | "active"
  | "completed"
  | "blocked"
  | "failed"
  | "skipped";

export type PipelineStage = {
  id: string;
  owner: string;
  status: PipelineStageStatus;
  evidence_fields: string[];
  artifacts: string[];
};

export type WorkflowPipeline = StrictVerdictCarrier & {
  schema_version: string;
  pipeline_id: string;
  state: TaskState;
  current_stage: string;
  accepted: boolean;
  terminal_reason: string;
  verification_outcome?: "verified" | "falsified" | "timeout" | "parse_error" | "wellformedness_error" | "unknown" | "tool_error" | "dependency_unavailable" | "constraint_rejected" | "accepted" | null;
  execution_events?: ExecutionEvent[];
  stages: PipelineStage[];
  artifacts: Record<string, string | null | undefined>;
  links: {
    self: string;
    obligation_attempts: string[];
  };
  truth_owners: Record<string, string>;
};

export type ExecutionEvent = {
  node: string;
  started_at: string;
  ended_at: string;
  input_artifact_hashes: Record<string, string>;
  output_artifact_hashes: Record<string, string>;
  status: "running" | "completed" | "failed";
  route_reason: string;
};

export type ModelCallRecord = {
  schema_version?: "sylph-tr.model-call-evidence/2.0" | string;
  model_call_id?: string;
  call_id: string;
  workflow_id: string;
  round?: number;
  langgraph_node?: string;
  node: string;
  purpose: string;
  model: string;
  started_at: string;
  duration_seconds: number;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  total_tokens: number | null;
  cached_tokens: number | null;
  prompt_sha256?: string;
  request_sha256?: string;
  context_sha256?: string;
  retrieval_sha256?: string;
  response_sha256: string | null;
  source_sha256?: string;
  prompt_context_binding_sha256?: string;
  evidence_chain_sha256?: string;
  context_in_prompt?: boolean;
  context_hash_in_prompt?: boolean;
  retrieval_context_bound?: boolean;
  specific_retrieval_in_prompt?: boolean;
  selected_retrieval_ids?: string[];
  artifact_directory?: string;
  provider_called?: boolean;
  success: boolean;
  usage_missing: boolean;
};

export type ObligationNode = {
  id: string;
  kind: string;
  claim: string;
  description: string;
  tags: string[];
};

export type ObligationEdge = {
  id: string;
  tail: string[];
  head: string;
};

export type ObligationGraph = {
  schema_version: string;
  graph_hash: string;
  graph: {
    normal_form: string;
    nodes: ObligationNode[];
    edges: ObligationEdge[];
  };
  root_obligation: string;
  root_leaf_obligations: string[];
  dependency_cycles: string[][];
  load_errors: string[];
};

export type Job = StrictVerdictCarrier & {
  job_id: string;
  state: TaskState;
  mode?: "self_test" | "candidate" | "generic";
  created_at?: string;
  updated_at?: string;
  case_id?: string | null;
  candidate_filename?: string | null;
  error?: string | null;
  summary?: Record<string, unknown> | null;
  results?: Array<Record<string, unknown>> | null;
};

export type GenerationResult = {
  model_spthy: string;
  explanation?: string;
  diagnostics?: string[];
  assumptions?: string[];
  generation_pipeline?: Record<string, unknown>;
  requirement_analysis?: Record<string, unknown>;
  requirement_validation?: Record<string, unknown>;
  retrieval_plan?: Array<Record<string, unknown>>;
  tamarin_plan?: Record<string, unknown>;
  tamarin_plan_validation?: Record<string, unknown>;
  repair_diagnosis?: Record<string, unknown>;
  test_time_search?: Record<string, unknown>;
  proof_state?: Record<string, unknown>;
  source_sha256?: string;
  ir_sha256?: string;
  model_sha256?: string;
};

export type GenerationRequest = {
  schema_version: string;
  request_id: string;
  state: TaskState | "awaiting_agent" | "agent_result_received";
  created_at: string;
  updated_at: string;
  input: {
    natural_language: string;
    threat_model: string;
    security_goals: string[];
    modeling_notes: string;
  };
  prompt_bundle: Record<string, unknown>;
  agent_result: GenerationResult | null;
  error: string | null;
};

export type GenerationWorkflow = StrictVerdictCarrier & {
  schema_version: string;
  workflow_kind?: "typed_dsl";
  canonical_endpoint?: string;
  workflow_id: string;
  state: TaskState;
  created_at: string;
  updated_at: string;
  retry_of?: string | null;
  options?: {
    max_rounds: number;
    timeout_seconds: number;
    provider: "codex_app_cli" | "deepseek";
    model: string;
    reasoning_effort: "low" | "medium" | "high" | "xhigh";
    reasoning_mode: string;
    extra_instruction: string;
    model_call_budget: number;
    tamarin_call_budget: number;
  };
  input?: GenerationRequest["input"];
  current_node?: string;
  route?: string;
  accepted?: boolean;
  remaining_budget?: number;
  round_index?: number;
  terminal_reason?: string;
  graph_hash?: string | null;
  required_obligations?: ObligationNode[];
  constraint_report?: Record<string, unknown> | null;
  constraint_history?: Array<Record<string, unknown>>;
  retrieval?: RagRetrieval | null;
  retrieval_history?: Array<Record<string, unknown>>;
  attempt?: Record<string, unknown> | null;
  attempt_ids?: string[];
  history?: Array<Record<string, unknown>>;
  feedback?: Array<Record<string, unknown>>;
  model_spthy?: string | null;
  confirmed_ir?: Record<string, unknown> | null;
  bound_ir?: Record<string, unknown> | null;
  ir_validation?: Record<string, unknown> | null;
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
    algorithm?: string;
    nodes?: Array<Record<string, unknown>>;
    edges?: Array<Record<string, unknown>>;
    transposition_merges?: number;
    verification_cache?: Record<string, number>;
    trajectory_library?: Record<string, number>;
  } | null;
  verification_cache?: Record<string, number>;
  search_frontier?: Array<Record<string, unknown>>;
  failed_patch_signatures?: string[];
  generation_pipeline?: Record<string, unknown> | null;
  codegen_units?: Array<Record<string, unknown>>;
  codegen_validation?: Record<string, unknown> | null;
  property_ast?: Record<string, unknown> | null;
  property_ast_validation?: Record<string, unknown> | null;
  variable_origin_analysis?: Record<string, unknown> | null;
  protocol_intent?: Record<string, unknown> | null;
  protocol_intent_validation?: Record<string, unknown> | null;
  protocol_intent_sha256?: string | null;
  ambiguities?: Array<Record<string, unknown>>;
  protocol_dsl?: Record<string, unknown> | null;
  protocol_dsl_sha256?: string | null;
  transitions?: Array<Record<string, unknown>>;
  dsl_schema_version?: string | null;
  dsl_validation?: Record<string, unknown> | null;
  knowledge_flow?: Record<string, unknown> | null;
  state_lifecycle?: Record<string, unknown> | null;
  scoped_ir?: Record<string, unknown> | null;
  local_derivability?: Record<string, unknown> | null;
  rule_seal_report?: Record<string, unknown> | null;
  compiler_report?: Record<string, unknown> | null;
  model_sha256?: string | null;
  rule_ast?: Record<string, unknown> | null;
  rag_evidence?: Record<string, unknown> | null;
  cegis?: Record<string, unknown> | null;
  verification?: Record<string, unknown> | null;
  targeted_verification?: Record<string, unknown> | null;
  obligation_certificate?: Record<string, unknown> | null;
  certificate_semantics?: {
    proved: string[];
    checked: string[];
    assumed: string[];
    not_established: string[];
    anchor_boundary: string;
  };
  execution_events?: ExecutionEvent[];
  artifact_bindings?: Record<string, string | null>;
  artifact_bindings_sha256?: string | null;
  model_call_evidence_schema_version?: string | null;
  model_call_evidence_root_sha256?: string | null;
  certificate_evidence_chain?: Record<string, unknown> | null;
  certificate_evidence_chain_sha256?: string | null;
  model_calls?: number;
  model_call_records?: ModelCallRecord[];
  model_usage_summary?: {
    call_count: number;
    usage_record_count: number;
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
    cached_tokens: number;
  };
  pipeline: WorkflowPipeline;
  error: string | null;
};

export type ProtocolSketchHole = {
  id: string;
  kind: "enum" | "identifier";
  label: string;
  description: string;
  default: string;
  required: boolean;
  allowed_values?: string[];
  pattern?: string;
};

export type ProtocolSketch = {
  schema_version: string;
  sketch_id: string;
  title: string;
  summary: string;
  family: string;
  sketch_sha256: string;
  frozen_skeleton: {
    roles: string[];
    message_flow: string[];
    cryptography: string[];
    bindings: string[];
    event_contract: string[];
    security_contract: string[];
  };
  holes: ProtocolSketchHole[];
  certificate: {
    scope: string;
    reference_status: string;
    host_enforced: string[];
    not_established: string[];
  };
  completion_contract: Record<string, unknown>;
};

export type ProtocolSketchRegistry = {
  schema_version: string;
  items: ProtocolSketch[];
  count: number;
  raw_tamarin_from_caller_allowed: boolean;
  raw_protocol_dsl_from_caller_allowed: boolean;
};

export type SemanticV3Sketch = {
  pilot_id: string;
  family_id: string;
  title: string;
  decision_holes: Array<{
    id: string;
    category: string;
    values: string[];
  }>;
  security_contract: string[];
  message_fields: Record<string, string[]>;
  state_lifecycle: Record<string, unknown>;
};

export type SemanticV3Registry = {
  schema_version: string;
  workflow_kind: "semantic_v3";
  count: number;
  sketches: SemanticV3Sketch[];
  generation_contract: string;
  strict_endpoint: string;
};

export type SemanticV3Workflow = StrictVerdictCarrier & {
  schema_version: string;
  workflow_kind: "semantic_v3";
  canonical_endpoint: string;
  workflow_id: string;
  state: TaskState;
  created_at: string;
  updated_at: string;
  input: { pilot_id: string; natural_language: string };
  options: {
    provider: "codex_app_cli" | "deepseek";
    model: string;
    reasoning_effort: "low" | "medium" | "high" | "xhigh";
    model_timeout_seconds: number;
    rule_seal_timeout_seconds: number;
    static_timeout_seconds: number;
    proof_timeout_seconds: number;
    blind_benchmark: boolean;
    cross_family_rag: true;
    excluded_family_ids: string[];
    online_feedback_enabled: boolean;
    counterexample_repair_enabled: boolean;
  };
  current_node?: string;
  accepted?: boolean;
  semantic_fidelity_passed?: boolean;
  executability_proved?: boolean;
  security_goal_proved?: boolean;
  strict_endpoint?: string;
  selection?: Record<string, unknown> | null;
  semantic_decision?: Record<string, unknown> | null;
  compiled?: Record<string, unknown> & { model_spthy?: string; model_sha256?: string };
  semantic_fidelity?: Record<string, unknown> | null;
  rule_seal_report?: Record<string, unknown> | null;
  static_check?: Record<string, unknown> | null;
  proof_queue?: Record<string, unknown> | null;
  proof_endpoint?: Record<string, unknown> | null;
  counterexample_repair?: Record<string, unknown> | null;
  rag_isolation?: Record<string, unknown> | null;
  model_call_records?: ModelCallRecord[];
  model_usage_summary?: GenerationWorkflow["model_usage_summary"];
  terminal_reason?: string;
  error?: string | null;
};

export type SemanticActionWorkflow = StrictVerdictCarrier & {
  schema_version: string;
  workflow_kind: "semantic_action";
  canonical_endpoint: string;
  workflow_id: string;
  state: TaskState;
  created_at: string;
  updated_at: string;
  input: {
    natural_language: string;
    requirement_environment: Record<string, unknown> & { protocol_id?: string };
    signature_goal?: Record<string, unknown> | null;
    document_contract?: Record<string, unknown> | null;
    clarification_id?: string | null;
    fixed_semantic_action_plan?: Record<string, unknown> | null;
    candidate_requirement_plan?: Record<string, unknown> | null;
  };
  options: {
    provider: "codex_app_cli" | "deepseek";
    model: string;
    reasoning_effort: "low" | "medium" | "high" | "xhigh";
    model_timeout_seconds: number;
    rule_seal_timeout_seconds: number;
    static_timeout_seconds: number;
    proof_timeout_seconds: number;
    benchmark_mode: boolean;
    excluded_family_ids: string[];
    executable_operator_mode: boolean;
    operator_cegis_enabled?: boolean;
    signature_goal_mode?: boolean;
    text_rag_enabled: boolean;
    retrieval_scope?: "public_and_atomic" | "atomic_only";
    task_mode?: "model_existing" | "synthesize_new";
    model_output_authority: "semantic_actions_only" | "closed_signature_goal_only" | "none_frozen_model";
    candidate_generation?: import("./lib/loraCandidate").CandidateGeneration;
  };
  current_node?: string;
  accepted?: boolean;
  semantic_fidelity_passed?: boolean;
  executability_proved?: boolean;
  security_goal_proved?: boolean;
  strict_endpoint?: string;
  requirement_semantic_plan?: Record<string, unknown> | null;
  requirement_elaboration?: Record<string, unknown> | null;
  requirement_stage?: Record<string, unknown> | null;
  lora_generation?: import("./lib/loraCandidate").LoraGeneration | null;
  semantic_action_plan?: Record<string, unknown> | null;
  semantic_action_repairs?: Array<Record<string, unknown>>;
  semantic_action_global_repairs?: Array<Record<string, unknown>>;
  cross_layer_feedback?: Array<Record<string, unknown>>;
  repair_statistics?: Partial<Record<keyof typeof import("./lib/workflowContract").repairLevelLabels | "attempts" | "candidate_committed", number>>;
  typed_action_ir?: Record<string, unknown> | null;
  rule_seal_report?: Record<string, unknown> | null;
  static_check?: Record<string, unknown> | null;
  proofs?: Array<Record<string, unknown>>;
  semantic_fidelity?: Record<string, unknown> | null;
  fidelity_review_available?: boolean;
  analysis_complete?: boolean;
  attack_found?: boolean;
  modeling_accepted?: boolean;
  modeling_status?: string;
  modeling_reason?: string;
  proof_outcome_counts?: Record<string, number>;
  unresolved_lemmas?: string[];
  experimental_features?: string[];
  certification_blockers?: string[];
  source_compiler_lineage?: Record<string, unknown> | null;
  canonical_kernel_check?: {
    schema_version: string;
    profile: string;
    status: "passed" | "rejected" | "unsupported" | "dependency_unavailable" | "cancelled";
    passed: boolean;
    applicable: boolean;
    full_refinement_proved: boolean;
    protocol_security_proved: boolean;
    natural_language_fidelity_proved: boolean;
    [key: string]: unknown;
  } | null;
  rag_isolation?: Record<string, unknown> | null;
  retrieval_delivery?: Array<{phase: string; availability: {requested_scope: string; effective_scope: string;
    public_knowledge_status: string; diagnostics: string[]};
    channels: Record<string, {enabled: boolean; candidate_count: number; hit_count: number}>;
    preparation: Record<string, unknown>; prepared_prompt_context: Record<string, unknown>;
    delivery_state: "sent_to_provider" | "request_attempted" | "not_sent" | "binding_mismatch";
    model_calls: RetrievalDeliveryCall[]; unbound_model_calls?: RetrievalDeliveryCall[]}>;
  retrieval?: Record<string, unknown> | null;
  operator_composition?: Record<string, unknown> | null;
  operator_cegis?: Array<Record<string, unknown>>;
  operator_repair_decision?: Record<string, unknown> | null;
  model_sha256?: string | null;
  model_call_records?: ModelCallRecord[];
  model_usage_summary?: GenerationWorkflow["model_usage_summary"];
  terminal_reason?: string;
  error?: string | null;
};

export type RetrievalDeliveryCall = {
  model_call_id: string; provider_called: boolean; status: string;
  binding_status: "verified" | "mismatch";
  phase: string; candidate_id: string; retrieval_packet_sha256: string;
  prepared_context_sha256: string; actual_context_sha256: string;
  prepared_context_matches_actual: boolean; retrieval_context_bound: boolean;
  delivered_ids: string[]; prompt_context: Record<string, unknown>; proof_authority: "none";
};

export type SketchWorkflow = StrictVerdictCarrier & {
  schema_version: string;
  workflow_kind: "sketch";
  canonical_endpoint: string;
  workflow_id: string;
  state: TaskState;
  created_at: string;
  updated_at: string;
  input: { sketch_id: string; completion: Record<string, string> };
  options: { timeout_seconds: number };
  retry_of?: string | null;
  current_node?: string;
  accepted?: boolean;
  proof_accepted?: boolean;
  executability_proved?: boolean;
  security_goal_proved?: boolean;
  semantic_fidelity_passed?: boolean;
  acceptance_scope?: string;
  sketch?: ProtocolSketch;
  completion_validation?: Record<string, unknown> | null;
  instance_sha256?: string | null;
  protocol_dsl?: Record<string, unknown> | null;
  protocol_dsl_sha256?: string | null;
  dsl_validation?: Record<string, unknown> | null;
  scoped_ir?: Record<string, unknown> | null;
  local_derivability?: Record<string, unknown> | null;
  rule_seal_report?: Record<string, unknown> | null;
  property_ast?: Record<string, unknown> | null;
  model_spthy?: string | null;
  model_sha256?: string | null;
  compiler_report?: Record<string, unknown> | null;
  verification?: Record<string, unknown> | null;
  security_endpoint?: Record<string, unknown> | null;
  certificate_semantics?: Record<string, unknown> | null;
  terminal_reason?: string;
  error?: string | null;
};

export type DirectGenerationTrace = {
  event: "model_proposal" | "host_contract_registration";
  model_call: number;
  action: { kind?: string; parameters?: Record<string, unknown> } | unknown;
  status: string;
  reason: string;
  diagnostics?: Array<Record<string, unknown>>;
  certificates?: Array<Record<string, unknown>>;
  state_before_sha256: string;
  state_after_sha256: string;
  proof_boundary?: { lean_checked?: boolean; formal_theorems?: Record<string, string> };
  constraints?: Record<string, unknown>;
  retrieval?: Record<string, unknown> | null;
};

export type DirectGenerationWorkflow = StrictVerdictCarrier & {
  schema_version: string;
  workflow_kind?: "online";
  canonical_endpoint?: string;
  workflow_id: string;
  state: TaskState;
  created_at: string;
  updated_at: string;
  input: {
    theory_name: string;
    natural_language: string;
    required_actions: Array<{ name: string; arity: number }>;
    security_properties: string[];
  };
  options: {
    max_model_calls: number;
    max_rejected_proposals: number;
    timeout_seconds: number;
    model: string;
    provider?: string;
    reasoning_effort?: string;
    rag_enabled?: boolean;
    evaluation_case_id?: string;
    retrieval_excluded_source_sha256?: string[];
  };
  status?: string | null;
  accepted?: boolean;
  executability_proved?: boolean;
  security_goal_proved?: boolean;
  semantic_fidelity_passed?: boolean;
  security_endpoint?: Record<string, unknown> | null;
  current_state?: Record<string, unknown> | null;
  trace: DirectGenerationTrace[];
  metrics: {
    model_calls: number;
    accepted_proposals: number;
    rejected_proposals: number;
    lean_checks: number;
    retrieval_calls?: number;
    retrieval_units?: number;
  };
  rendered?: {
    source: string;
    source_sha256: string;
    state_sha256: string;
    contract_sha256: string;
  } | null;
  result_sha256?: string | null;
  model_call_records?: ModelCallRecord[];
  model_call_evidence_root_sha256?: string | null;
  model_usage_summary?: GenerationWorkflow["model_usage_summary"];
  proof_policy: {
    kernel: string;
    lean_checked_operations: string[];
    contract_owner: string;
    raw_tamarin_from_model_allowed: boolean;
    retrieval_authority?: string;
    retrieval_can_bypass_checker?: boolean;
    benchmark_isolation?: string;
  };
  error?: string | null;
};

export type ObligationAttempt = {
  schema_version: string;
  attempt_id: string;
  created_at: string;
  goal: string;
  root_obligation: string;
  graph_hash: string;
  artifacts: Record<string, string>;
  obligations: Array<ObligationNode & {
    status: string;
    composite: boolean;
    dependencies: string[];
    candidate_count: number;
    evidence_count: number;
  }>;
  certification: Record<string, unknown>;
  missing_leaf_obligations: string[];
  accepted: boolean;
  candidate_count: number;
  evidence_count: number;
  invariants: Record<string, boolean>;
};

export type RecentTask = StrictVerdictCarrier & {
  id: string;
  kind: "check" | "benchmark" | "generation" | "workflow" | "semantic_action" | "semantic_v3" | "sketch" | "direct" | "search" | "attempt" | "capability";
  label: string;
  state: string;
  createdAt: string;
};

export type HistoryItem = StrictVerdictCarrier & {
  type: "semantic_action_workflow" | "semantic_v3_workflow" | "protocol_sketch_workflow" | "generation_workflow" | "direct_generation_workflow" | "generation_request" | "benchmark_job" | "obligation_attempt" | "verifier_search" | "capability_smoke";
  id: string;
  state: string;
  created_at: string;
  updated_at: string;
  accepted?: boolean;
  link: string;
};

export type HistoryResponse = {
  schema_version: string;
  items: HistoryItem[];
  limit: number;
  next_cursor: string | null;
  total: number;
  source: string;
};
