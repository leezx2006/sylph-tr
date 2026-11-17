import type {
  BackendHealth,
  CapabilitySmoke,
  DirectGenerationWorkflow,
  GenerationAgentContract,
  GenerationRequest,
  GenerationWorkflow,
  HistoryResponse,
  Job,
  ObligationAttempt,
  ObligationGraph,
  ProtocolSketchRegistry,
  RagRetrieval,
  RagStats,
  SemanticActionWorkflow,
  SemanticV3Registry,
  SemanticV3Workflow,
  SketchWorkflow,
} from "../types";
import type { ClarificationRecord, SourceReview } from "./requirementClarification";

export class ApiError extends Error {
  status: number;
  code?: string;
  blockers: string[];
  clarification_id?: string;
  candidate_url?: string;

  constructor(message: string, status: number, code?: string, blockers: string[] = [],
    recovery?: {clarification_id?: unknown; candidate_url?: unknown}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.blockers = blockers;
    if (typeof recovery?.clarification_id === 'string' && /^[0-9a-f]{24}$/.test(recovery.clarification_id)) {
      this.clarification_id = recovery.clarification_id;
      this.candidate_url = `/api/requirement-clarifications/${this.clarification_id}`;
    }
  }
}

function normalizeBaseUrl(value: string) {
  return value.trim().replace(/\/+$/, "");
}

function blockerText(value: unknown) {
  if (typeof value === "string") return value;
  if (!value || typeof value !== "object") return "";
  const row = value as { code?: unknown; remediation?: unknown };
  return [row.code, row.remediation].filter((item) => typeof item === "string").join("：");
}

export class SylphApi<ReviewRecord = ClarificationRecord> {
  readonly baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    timeoutMs = 120_000,
    acceptedStatuses: number[] = [],
  ): Promise<T> {
    if (!this.baseUrl) throw new ApiError("请先配置后端 API 地址。", 0);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(`${this.baseUrl}${path}`, {
        ...init,
        signal: init.signal ?? controller.signal,
        headers: {
          Accept: "application/json",
          ...(init.body ? { "Content-Type": "application/json" } : {}),
          ...(init.method === "POST" ? { "X-Sylph-TR-Client": "benchmark-console" } : {}),
          ...init.headers,
        },
      });
      const raw = await response.text();
      let payload: unknown = {};
      try {
        payload = raw ? JSON.parse(raw) : {};
      } catch {
        throw new ApiError(`后端返回了无法解析的响应（HTTP ${response.status}）。`, response.status);
      }
      if (!response.ok && !acceptedStatuses.includes(response.status)) {
        const error = payload as { error?: string; message?: string; blockers?: unknown[];
          clarification_id?: unknown; candidate_url?: unknown };
        const blockers = Array.isArray(error.blockers)
          ? error.blockers.map(blockerText).filter(Boolean)
          : [];
        throw new ApiError(
          [error.message || error.error || `HTTP ${response.status}`, ...blockers].join("；"),
          response.status,
          error.error,
          blockers,
          error,
        );
      }
      return payload as T;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (error instanceof DOMException && error.name === "AbortError") {
        throw new ApiError("请求超时，后端可能仍在处理。", 0, "request_timeout");
      }
      throw new ApiError(error instanceof Error ? error.message : "无法连接后端。", 0);
    } finally {
      window.clearTimeout(timer);
    }
  }

  getHealth() { return this.request<BackendHealth>("/api/health", {}, 180_000, [503]); }
  getGenerationAgent() { return this.request<GenerationAgentContract>("/api/generation-agent"); }
  getRagStats() { return this.request<RagStats>("/api/rag", {}, 180_000); }
  getObligationGraph() { return this.request<ObligationGraph>("/api/obligation-graph"); }
  getJob(id: string) { return this.request<Job>(`/api/runs/${id}`); }
  getGenerationRequest(id: string) { return this.request<GenerationRequest>(`/api/generation-requests/${id}`); }
  getWorkflow(id: string) { return this.request<GenerationWorkflow>(`/api/generation-workflows/${id}`); }
  getCanonicalWorkflow(id: string) { return this.request<GenerationWorkflow | DirectGenerationWorkflow | SketchWorkflow | SemanticActionWorkflow | SemanticV3Workflow>(`/api/generation-workflows/${id}`); }
  getProtocolSketches() { return this.request<ProtocolSketchRegistry>("/api/protocol-sketches"); }
  getSemanticV3Sketches() { return this.request<SemanticV3Registry>("/api/semantic-sketches-v3"); }
  startSemanticActionWorkflow(body: Record<string, unknown>) { return this.post<SemanticActionWorkflow>("/api/generation-workflows", { workflow_kind: "semantic_action", ...body }); }
  getSemanticActionWorkflow(id: string) { return this.request<SemanticActionWorkflow>(`/api/generation-workflows/${id}`); }
  prepareRequirementClarification(body: Record<string, unknown>) { return this.post<ReviewRecord>("/api/requirement-clarifications", body); }
  async submitRequirementExtraction(body: Record<string, unknown>, identity: string) {
    if (!/^[0-9a-f]{24}$/.test(identity)) throw new ApiError('提取记录 ID 无效。', 0);
    try {
      return await this.post<ReviewRecord>('/api/requirement-clarifications',
        {...body, execution_mode: 'async', submission_id: identity});
    } catch (cause) {
      if (cause instanceof ApiError) {
        cause.clarification_id = identity;
        cause.candidate_url = `/api/requirement-clarifications/${identity}`;
      }
      throw cause;
    }
  }
  getRequirementClarification(id: string) { return this.request<ReviewRecord>(`/api/requirement-clarifications/${id}`); }
  resolveRequirementClarification(id: string, body: Record<string, unknown>) { return this.post<ReviewRecord>(`/api/requirement-clarifications/${id}/resolve`, body); }
  reviewRequirementSource(id: string, body: Record<string, unknown>) { return this.post<SourceReview>(`/api/requirement-clarifications/${id}/resolve`, {...body, action:'review_source'}); }
  cancelSemanticActionWorkflow(id: string) { return this.post<SemanticActionWorkflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  submitSemanticActionFidelity(id: string, evidence: Record<string, unknown>) { return this.post<SemanticActionWorkflow>(`/api/generation-workflows/${id}/semantic-fidelity`, evidence); }
  startSemanticV3Workflow(_body: Record<string, unknown>): Promise<SemanticV3Workflow> {
    return Promise.reject(new ApiError("旧 v3 执行模式已退役；请显式创建新的 semantic_action 任务。历史证据不会自动继承。", 410, "legacy_v3_retired"));
  }
  getSemanticV3Workflow(id: string) { return this.request<SemanticV3Workflow>(`/api/generation-workflows/${id}`); }
  resumeSemanticV3Workflow(_id: string, _proofTimeoutSeconds: number): Promise<SemanticV3Workflow> {
    return Promise.reject(new ApiError("旧 v3 任务仅供读取与审计，不能恢复或提高证明预算。", 410, "legacy_v3_retired"));
  }
  cancelSemanticV3Workflow(id: string) { return this.post<SemanticV3Workflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  startSketchWorkflow(body: Record<string, unknown>) { return this.post<SketchWorkflow>("/api/generation-workflows", { workflow_kind: "sketch", ...body }); }
  getSketchWorkflow(id: string) { return this.request<SketchWorkflow>(`/api/generation-workflows/${id}`); }
  retrySketchWorkflow(id: string) { return this.post<SketchWorkflow>(`/api/generation-workflows/${id}/retry`, {}); }
  cancelSketchWorkflow(id: string) { return this.post<SketchWorkflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  getDirectWorkflow(id: string) { return this.request<DirectGenerationWorkflow>(`/api/generation-workflows/${id}`); }
  startDirectWorkflow(body: Record<string, unknown>) { return this.post<DirectGenerationWorkflow>("/api/generation-workflows", { workflow_kind: "online", ...body }); }
  cancelDirectWorkflow(id: string) { return this.post<DirectGenerationWorkflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  submitDirectSemanticFidelity(id: string, evidence: Record<string, unknown>) { return this.post<DirectGenerationWorkflow>(`/api/generation-workflows/${id}/semantic-fidelity`, evidence); }
  cancelWorkflow(id: string) { return this.post<GenerationWorkflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  retryWorkflow(id: string) { return this.post<GenerationWorkflow>(`/api/generation-workflows/${id}/retry`, {}); }
  cancelJob(id: string) { return this.post<Job>(`/api/runs/${id}/cancel`, {}); }
  getAttempt(id: string) { return this.request<ObligationAttempt>(`/api/obligation-attempts/${id}`); }
  getCapabilitySmoke(id: string) { return this.request<CapabilitySmoke>(`/api/capability-smokes/${id}`); }
  getHistory(options: { limit?: number; cursor?: string; type?: string; state?: string } = {}) {
    const query = new URLSearchParams();
    if (options.limit) query.set("limit", String(options.limit));
    if (options.cursor) query.set("cursor", options.cursor);
    if (options.type) query.set("type", options.type);
    if (options.state) query.set("state", options.state);
    return this.request<HistoryResponse>(`/api/history${query.size ? `?${query}` : ""}`);
  }

  post<T>(path: string, body: Record<string, unknown>, timeoutMs = 120_000) {
    return this.request<T>(path, { method: "POST", body: JSON.stringify(body) }, timeoutMs);
  }

  retrieveRag(body: Record<string, unknown>) {
    return this.post<RagRetrieval>("/api/rag/retrieve", body, 180_000);
  }

  runCapabilitySmoke() {
    return this.post<CapabilitySmoke>("/api/capability-smokes", {}, 600_000);
  }

  async poll<T extends { state: string }>(
    load: () => Promise<T>,
    options: {
      signal?: AbortSignal;
      intervalMs?: number;
      timeoutMs?: number;
      onUpdate?: (value: T) => void;
    } = {},
  ) {
    const started = Date.now();
    const interval = options.intervalMs ?? 1_000;
    const timeout = options.timeoutMs ?? 900_000;
    while (true) {
      if (options.signal?.aborted) throw new DOMException("Polling cancelled", "AbortError");
      const value = await load();
      options.onUpdate?.(value);
      if (!["queued", "running", "submitting", "cancelling"].includes(value.state)) return value;
      if (Date.now() - started > timeout) {
        throw new ApiError("前端停止轮询：任务超过等待上限，后端任务可能仍在运行。", 0, "poll_timeout");
      }
      await new Promise<void>((resolve, reject) => {
        const timer = window.setTimeout(resolve, interval);
        options.signal?.addEventListener("abort", () => {
          window.clearTimeout(timer);
          reject(new DOMException("Polling cancelled", "AbortError"));
        }, { once: true });
      });
    }
  }
}

export async function fileToBase64(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

export function textToBase64(value: string) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}
