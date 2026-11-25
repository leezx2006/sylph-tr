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
import type { ClarificationRecord } from "./requirementClarification";
import type { AutoRepairRecord } from './requirementAutoRepair';

export const isWorkflowActive = (state: unknown) =>
  typeof state === "string" && ["queued", "running", "submitting", "pausing", "cancelling"].includes(state);

export class ApiError extends Error {
  status: number;
  code?: string;
  blockers: string[];

  constructor(message: string, status: number, code?: string, blockers: string[] = []) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.blockers = blockers;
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

function isHealthReport(value: unknown) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  const object = (item: unknown) => Boolean(item && typeof item === "object" && !Array.isArray(item));
  return typeof row.schema_version === "string" && Boolean(row.schema_version.trim())
    && (row.status === "ok" || row.status === "degraded")
    && object(row.checks) && object(row.capabilities);
}

export class SylphApi {
  readonly baseUrl: string;

  constructor(baseUrl: string) {
    this.baseUrl = normalizeBaseUrl(baseUrl);
  }

  private async request<T>(
    path: string,
    init: RequestInit = {},
    timeoutMs = 120_000,
    acceptedStatuses: number[] = [],
    binary = false,
    validatePayload?: (payload: unknown) => boolean,
  ): Promise<T> {
    if (!this.baseUrl) throw new ApiError("请先配置后端 API 地址。", 0);
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(`${this.baseUrl}${path}`, {
        ...init,
        signal: init.signal ? AbortSignal.any([init.signal, controller.signal]) : controller.signal,
        headers: {
          Accept: "application/json",
          ...(init.body ? { "Content-Type": "application/json" } : {}),
          ...(init.method === "POST" ? { "X-Sylph-TR-Client": "benchmark-console" } : {}),
          ...init.headers,
        },
      });
      if (binary && response.ok) {
        const bytes = await response.arrayBuffer();
        const expected = response.headers.get("X-Content-SHA256");
        const digest = await crypto.subtle.digest("SHA-256", bytes);
        const actual = [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
        if (!expected || expected !== actual) throw new ApiError("下载内容的校验摘要不匹配，请重新读取任务后再试。", 0, "download_integrity_error");
        return {blob: new Blob([bytes], {type: "application/octet-stream"}), sha256: actual} as T;
      }
      const raw = await response.text();
      let payload: unknown = {};
      try {
        payload = raw ? JSON.parse(raw) : {};
      } catch {
        throw new ApiError(`后端返回了无法解析的响应（HTTP ${response.status}）。`, response.status);
      }
      if (!response.ok && (!acceptedStatuses.includes(response.status) || validatePayload?.(payload) === false)) {
        const error = (payload ?? {}) as { error?: string; message?: string; blockers?: unknown[] };
        const blockers = Array.isArray(error.blockers)
          ? error.blockers.map(blockerText).filter(Boolean)
          : [];
        throw new ApiError(
          [error.message || error.error || `HTTP ${response.status}`, ...blockers].join("；"),
          response.status,
          error.error,
          blockers,
        );
      }
      if (validatePayload && !validatePayload(payload)) {
        throw new ApiError("后端环境检测响应不完整，请检查连接设置；当前输入已保留。", response.status, "invalid_health_response");
      }
      return payload as T;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (init.signal?.aborted) throw new DOMException("Request cancelled", "AbortError");
      if (error instanceof DOMException && error.name === "AbortError") {
        throw new ApiError("请求超时，后端可能仍在处理。", 0, "request_timeout");
      }
      throw new ApiError(error instanceof Error ? error.message : "无法连接后端。", 0);
    } finally {
      window.clearTimeout(timer);
    }
  }

  getHealth() { return this.request<BackendHealth>("/api/health", {}, 180_000, [503], false, isHealthReport); }
  getGenerationAgent() { return this.request<GenerationAgentContract>("/api/generation-agent"); }
  getRagStats() { return this.request<RagStats>("/api/rag", {}, 180_000); }
  getObligationGraph() { return this.request<ObligationGraph>("/api/obligation-graph"); }
  getJob(id: string, signal?: AbortSignal) { return this.request<Job>(`/api/runs/${id}`, {signal}); }
  getGenerationRequest(id: string) { return this.request<GenerationRequest>(`/api/generation-requests/${id}`); }
  getWorkflow(id: string, signal?: AbortSignal) { return this.request<GenerationWorkflow>(`/api/generation-workflows/${id}`, {signal}); }
  downloadWorkflowModel(id: string, signal?: AbortSignal) {
    return this.request<{blob: Blob; sha256: string}>(`/api/generation-workflows/${encodeURIComponent(id)}/model`, {signal, cache: "no-store"}, 120_000, [], true);
  }
  getCanonicalWorkflow(id: string) { return this.request<GenerationWorkflow | DirectGenerationWorkflow | SketchWorkflow | SemanticActionWorkflow | SemanticV3Workflow>(`/api/generation-workflows/${id}`); }
  getProtocolSketches() { return this.request<ProtocolSketchRegistry>("/api/protocol-sketches"); }
  getSemanticV3Sketches() { return this.request<SemanticV3Registry>("/api/semantic-sketches-v3"); }
  startSemanticActionWorkflow(body: Record<string, unknown>) { return this.post<SemanticActionWorkflow>("/api/generation-workflows", { workflow_kind: "semantic_action", ...body }); }
  getSemanticActionWorkflow(id: string, signal?: AbortSignal) { return this.request<SemanticActionWorkflow>(`/api/generation-workflows/${id}`, {signal}); }
  prepareRequirementClarification(body: Record<string, unknown>) { return this.post<ClarificationRecord>("/api/requirement-clarifications", body); }
  startRequirementAutoRepair(body: Record<string, unknown>) {
    return this.request<AutoRepairRecord>('/api/requirement-clarifications', {
      method:'POST', headers:{Prefer:'respond-async'}, body:JSON.stringify(body)});
  }
  getRequirementAutoRepair(id: string, signal?: AbortSignal) {
    return this.request<AutoRepairRecord>(`/api/requirement-clarifications/${id}`, {signal});
  }
  cancelRequirementAutoRepair(id: string) {return this.post<AutoRepairRecord>(`/api/requirement-clarifications/${id}/cancel`, {});}
  waitRequirementAutoRepair(id: string, onUpdate: (job: AutoRepairRecord)=>void, signal?: AbortSignal) {
    return this.poll(()=>this.getRequirementAutoRepair(id, signal), {onUpdate, signal});
  }
  startRequirementExtraction(body: Record<string, unknown>) {
    return this.request<ClarificationRecord>("/api/requirement-clarifications", {
      method: "POST", headers: {Prefer: "respond-async"}, body: JSON.stringify(body),
    });
  }
  async waitRequirementExtraction(record: ClarificationRecord, onUpdate?: (value: ClarificationRecord) => void, signal?: AbortSignal) {
    const completed = await this.poll(async () => {
      const next = await this.getRequirementClarification(record.clarification_id, signal);
      return {...next, state: next.state ?? "completed"};
    }, {onUpdate, signal});
    const draft: Partial<typeof completed> = {...completed};
    delete draft.state;
    return draft as ClarificationRecord;
  }
  cancelRequirementExtraction(id: string) { return this.post<ClarificationRecord>(`/api/requirement-clarifications/${id}/cancel`, {}); }
  getRequirementClarification(id: string, signal?: AbortSignal) { return this.request<ClarificationRecord>(`/api/requirement-clarifications/${id}`, {signal}); }
  resolveRequirementClarification(id: string, body: Record<string, unknown>) { return this.post<ClarificationRecord>(`/api/requirement-clarifications/${id}/resolve`, body); }
  cancelSemanticActionWorkflow(id: string) { return this.post<SemanticActionWorkflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  submitSemanticActionFidelity(id: string, evidence: Record<string, unknown>) { return this.post<SemanticActionWorkflow>(`/api/generation-workflows/${id}/semantic-fidelity`, evidence); }
  startSemanticV3Workflow(...args: [body: Record<string, unknown>]): Promise<SemanticV3Workflow> {
    void args;
    return Promise.reject(new ApiError("旧 v3 执行模式已退役；请显式创建新的 semantic_action 任务。历史证据不会自动继承。", 410, "legacy_v3_retired"));
  }
  getSemanticV3Workflow(id: string) { return this.request<SemanticV3Workflow>(`/api/generation-workflows/${id}`); }
  resumeSemanticV3Workflow(...args: [id: string, proofTimeoutSeconds: number]): Promise<SemanticV3Workflow> {
    void args;
    return Promise.reject(new ApiError("旧 v3 任务仅供读取与审计，不能恢复或提高证明预算。", 410, "legacy_v3_retired"));
  }
  cancelSemanticV3Workflow(id: string) { return this.post<SemanticV3Workflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  startSketchWorkflow(body: Record<string, unknown>) { return this.post<SketchWorkflow>("/api/generation-workflows", { workflow_kind: "sketch", ...body }); }
  getSketchWorkflow(id: string, signal?: AbortSignal) { return this.request<SketchWorkflow>(`/api/generation-workflows/${id}`, {signal}); }
  retrySketchWorkflow(id: string) { return this.post<SketchWorkflow>(`/api/generation-workflows/${id}/retry`, {}); }
  cancelSketchWorkflow(id: string) { return this.post<SketchWorkflow>(`/api/generation-workflows/${id}/cancel`, {}); }
  getDirectWorkflow(id: string, signal?: AbortSignal) { return this.request<DirectGenerationWorkflow>(`/api/generation-workflows/${id}`, {signal}); }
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

  getLoraStatus(signal?: AbortSignal) {
    return this.request<{runtime: import("./loraCandidate").LoraRuntimeStatus}>("/api/lora/v7", {signal});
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
      if (options.signal?.aborted) throw new DOMException("Polling cancelled", "AbortError");
      options.onUpdate?.(value);
      if (!isWorkflowActive(value.state)) return value;
      if (Date.now() - started > timeout) {
        throw new ApiError("前端停止轮询：任务超过等待上限，后端任务可能仍在运行。", 0, "poll_timeout");
      }
      await new Promise<void>((resolve, reject) => {
        const abort = () => {
          window.clearTimeout(timer);
          options.signal?.removeEventListener('abort', abort);
          reject(new DOMException("Polling cancelled", "AbortError"));
        };
        const timer = window.setTimeout(() => {
          options.signal?.removeEventListener('abort', abort);
          resolve();
        }, interval);
        options.signal?.addEventListener("abort", abort, { once: true });
        if (options.signal?.aborted) abort();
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
