export type TaskState =
  | "idle"
  | "validating"
  | "submitting"
  | "queued"
  | "running"
  | "cancelling"
  | "cancelled"
  | "succeeded"
  | "rejected"
  | "failed"
  | "timeout"
  | "unknown"
  | "interrupted"
  | "disabled"
  | "degraded";

export type BackendBlocker = {
  code?: string;
  remediation?: string;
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
};

export type BackendHealth = {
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
  generation_contract?: {
    schema_version: string;
    prompt_version: string;
    model: string;
    runtime_code_sha256: string;
    search_ablation_schema_version: string;
    search_ablations: string[];
    paired_experiment_seed_support?: string;
    paired_initial_candidate_support?: string;
    semantic_adequacy_modes?: Array<"disabled" | "detect_only" | "feedback">;
    semantic_adequacy_feedback_policy?: string;
    structured_patch_schema_version?: string;
    patch_prompt_context_version?: string;
    patch_retry_policy_version?: string;
    patch_dedup_policy_version?: string;
    rag_index_version?: string | null;
    rag_corpus_hash?: string | null;
    rag_governance_corpus_hash?: string | null;
    rag_model_level_index_sha256?: string | null;
    rag_graph_hash?: string | null;
  };
  checks: Record<string, BackendCheck>;
  capabilities: Record<string, unknown> & {
    readiness?: Record<string, CapabilityReadiness>;
    status_matrix?: Record<string, CapabilityStatus>;
    candidate_extensions?: string[];
    max_candidate_bytes?: number;
    deepseek_model?: string;
    trusted_evidence_endpoint?: boolean;
  };
  recovery?: {
    diagnostic_count: number;
    diagnostics: Array<Record<string, unknown>>;
  };
  generation_provider?: {
    active: "deepseek" | "disabled";
    deepseek_configured?: boolean;
  };
};

export type GenerationContract = {
  schema_version: string;
  status: string;
  mode: string;
  contract_available: boolean;
  generation_provider: {
    active: "deepseek" | "disabled";
    model: string;
  };
  generation_workflow?: {
    enabled: boolean;
    method?: string;
    path: string;
    model: string;
    api_key_source?: string;
    strategy: "verifier_guided_search";
    stages?: string[];
    verifier_guided_search_options?: Record<string, unknown>;
    vost_tamarin_in_loop_options?: Record<string, unknown>;
    codegen_contract?: Record<string, unknown>;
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

export type WorkflowPipeline = {
  schema_version: string;
  pipeline_id: string;
  state: TaskState;
  current_stage: string;
  accepted: boolean;
  terminal_reason: string;
  verification_outcome?: "verified" | "falsified" | "timeout" | "parse_error" | "wellformedness_error" | "unknown" | "tool_error" | "dependency_unavailable" | "constraint_rejected" | "accepted" | null;
  execution_events?: ExecutionEvent[];
  constraint_gates?: Array<Record<string, unknown>>;
  layered_constraint_report?: Record<string, unknown>;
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
  prompt_compaction?: Record<string, unknown>;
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

export type Job = {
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

export type SemanticAdequacyMode = "disabled" | "detect_only" | "feedback";

export type GenerationInput = {
  natural_language: string;
  threat_model: string;
  security_goals: string[];
  modeling_notes: string;
  semantic_adequacy_contract?: Record<string, unknown>;
  semantic_oracle_evidence?: Record<string, unknown>;
};

export type GenerationWorkflow = {
  schema_version: string;
  workflow_id: string;
  state: TaskState;
  created_at: string;
  updated_at: string;
  retry_of?: string | null;
  options?: {
    max_rounds: number;
    timeout_seconds: number;
    model: string;
    extra_instruction: string;
    retrieval_mode: string;
    model_call_budget: number;
    tamarin_call_budget: number;
    search_ablation: string;
    beam_width: number;
    obligation_guidance_enabled: boolean;
    semantic_adequacy_mode?: SemanticAdequacyMode;
    prompt_version: string;
    experiment_seed: number;
    frozen_initial_candidate?: Record<string, unknown> | null;
    frozen_initial_candidate_sha256?: string | null;
    search_ablation_schema_version: string;
  };
  input?: GenerationInput;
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
  paper_a_certification?: {
    schema_version?: string;
    decision?: "pass" | "fail" | "unknown" | "provenance_error";
    accepted?: boolean;
    certification_sha256?: string;
    requirement_sha256?: string;
    candidate_source_sha256?: string;
    contract_sha256?: string;
    candidate_independence_required?: boolean;
    candidate_independence_verified?: boolean;
    diagnostics?: Array<Record<string, unknown>>;
    gate?: Record<string, unknown> | null;
  } | null;
  protocol_dsl_sha256?: string | null;
  transitions?: Array<Record<string, unknown>>;
  dsl_schema_version?: string | null;
  dsl_validation?: Record<string, unknown> | null;
  knowledge_flow?: Record<string, unknown> | null;
  state_lifecycle?: Record<string, unknown> | null;
  compiler_report?: Record<string, unknown> | null;
  model_sha256?: string | null;
  rule_ast?: Record<string, unknown> | null;
  rag_evidence?: Record<string, unknown> | null;
  cegis?: Record<string, unknown> | null;
  verification?: (Record<string, unknown> & {
    model_sha256?: string;
    tamarin_version?: string;
    tamarin_binary_sha256?: string;
    tamarin_frontend_attestation?: {
      schema_version: string;
      candidate_source_sha256: string;
      tamarin_version: string;
      executable_sha256: string;
      attestation_sha256: string;
      parse_stage: TamarinFrontendStage;
      wellformed_stage: TamarinFrontendStage;
      environment?: Record<string, unknown>;
    };
  }) | null;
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
  generation_attempt_events?: Array<Record<string, unknown>>;
  candidate_verification_events?: Array<Record<string, unknown>>;
  patch_request_count?: number;
  patch_attempt_events?: Array<Record<string, unknown>>;
  patch_response_classification?: {
    schema_version: string;
    response_count: number;
    classified_count: number;
    unclassified_count: number;
    all_classified: boolean;
    failure_distribution: Record<string, number>;
    pre_tamarin_rejection_count: number;
    duplicate_or_no_op_pre_tamarin_count: number;
  };
  patch_prompt_usage?: {
    request_count: number;
    prompt_tokens: number;
    compaction: Array<Record<string, unknown>>;
  };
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

export type TamarinFrontendStage = {
  outcome: "pass" | "fail" | "timeout";
  return_code: number | null;
  timed_out: boolean;
  duration_seconds: number;
  command: string[];
  stdout_sha256: string;
  stderr_sha256: string;
  transcript: {
    path: string;
    uncompressed_bytes: number;
    uncompressed_sha256: string;
    gzip_sha256: string;
  };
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

export type RecentTask = {
  id: string;
  kind: "check" | "benchmark" | "workflow" | "search" | "attempt" | "capability";
  label: string;
  state: string;
  createdAt: string;
};

export type HistoryItem = {
  type: "generation_workflow" | "benchmark_job" | "obligation_attempt" | "verifier_search" | "capability_smoke";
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
