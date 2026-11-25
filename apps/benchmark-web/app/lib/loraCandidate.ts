export type CandidateGeneration = {provider: "compiler"} | {
  provider: "v7_lora"; max_new_tokens: number; timeout_seconds: number; max_repairs: number;
};

export type LoraRuntimeStatus = {
  supported: boolean; configured: boolean; available_for_attempt: boolean;
  execution_profile?: "cpu_nf4" | "cuda_nf4_bf16";
  historical_execution_profile?: boolean; adapter_loaded: boolean;
  inference_verified: boolean; blockers: string[];
};

export type LoraGeneration = {
  provider: "v7_lora"; compiler_fallback_used: false;
  execution_profile?: string; selected_model_sha256?: string;
  attempts: Array<{call_id: string; task: string; status: string; adapter_loaded?: boolean;
    execution_profile?: string; verification_status?: string;
    usage?: {input_tokens: number; output_tokens: number; generation_seconds: number; hit_token_limit: boolean}}>;
};

export function loraCandidateInput(provider: "compiler" | "v7_lora", plan: Record<string, unknown> | null | undefined,
  options: {maxNewTokens: number; timeoutSeconds: number; maxRepairs: number}, mode: string) {
  if (provider === "compiler") return {candidate_generation: {provider: "compiler"} as CandidateGeneration};
  if (!["derive", "import"].includes(mode)) throw new Error("V7 需要明确的完整需求；固定模型与目标设计入口不适用。");
  if (!plan || Array.isArray(plan) || plan.schema_version !== "sylph-tr.requirement-semantic-plan/3.0")
    throw new Error("请提供与已固定需求一致的 v3 需求计划，再运行 V7；旧计划需要重新审核。");
  for (const [key, low, high] of [["maxNewTokens", 1, 8192], ["timeoutSeconds", 1, 900], ["maxRepairs", 0, 1]] as const) {
    const value = options[key];
    if (!Number.isInteger(value) || value < low || value > high) throw new Error("V7 预算超出允许范围。");
  }
  return {candidate_generation: {provider: "v7_lora", max_new_tokens: options.maxNewTokens,
    timeout_seconds: options.timeoutSeconds, max_repairs: options.maxRepairs} as CandidateGeneration,
    candidate_requirement_plan: plan, operator_cegis_enabled: false};
}
