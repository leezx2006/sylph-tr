"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fileToBase64, SylphApi, textToBase64 } from "./lib/api";
import {
  EmptyState,
  ErrorNotice,
  JsonViewer,
  Metric,
  Notice,
  SectionTitle,
  StatusPill,
} from "./components/Primitives";
import { GraphPathList, WorkflowPipelineView } from "./components/WorkflowPipeline";
import type {
  BackendHealth,
  CapabilitySmoke,
  GenerationContract,
  GenerationWorkflow,
  Job,
  ObligationAttempt,
  ObligationGraph,
  RagRetrieval,
  RagStats,
  RecentTask,
  SemanticAdequacyMode,
  TaskState,
} from "./types";

type ViewId =
  | "overview"
  | "generate"
  | "search"
  | "rag"
  | "verify"
  | "obligations"
  | "repair"
  | "history"
  | "diagnostics";

const API_DEFAULT = process.env.NEXT_PUBLIC_BENCHMARK_API_URL ?? "/api/sylph";
const HISTORY_KEY = "sylph-tr:recent-tasks:v2";
const API_KEY = "sylph-tr:api-url:v2";

const navigation: Array<{ id: ViewId; index: string; label: string; detail: string }> = [
  { id: "overview", index: "01", label: "总览", detail: "环境与入口" },
  { id: "generate", index: "02", label: "协议生成", detail: "需求到模型" },
  { id: "search", index: "03", label: "Test-time Search", detail: "验证器引导搜索" },
  { id: "rag", index: "04", label: "RAG 检索", detail: "证据与模板" },
  { id: "verify", index: "05", label: "Tamarin 验证", detail: "模型与基准" },
  { id: "obligations", index: "06", label: "义务图", detail: "闭包与证据" },
  { id: "repair", index: "07", label: "修复审计", detail: "有限模板与重验" },
  { id: "history", index: "08", label: "运行历史", detail: "真实会话任务" },
  { id: "diagnostics", index: "09", label: "设置与诊断", detail: "连接与原始响应" },
];

const obligationOptions = ["O_sim", "O_live_theta", "O_pres_snd", "O_proof"];
const categoryOptions = [
  "property_templates",
  "rule_templates",
  "syntax_grammar",
  "trace_witness_templates",
  "protocol_case_studies",
];

const retrievalOptions = [
  { value: "hybrid", label: "Hybrid + GraphRAG" },
  { value: "hybrid_no_graph", label: "Hybrid（无图）" },
  { value: "vector_only", label: "仅向量" },
  { value: "bm25_only", label: "仅 BM25" },
  { value: "chunk_only", label: "仅 chunk" },
  { value: "closed_book", label: "闭卷 / 不检索" },
];

const fallbackSearchAblations = [
  "full_verifier_guided_search",
  "single_generation",
  "naive_retry",
  "rag_retry",
  "no_candidate_dedup",
  "no_transposition_table",
  "no_verification_cache",
  "no_trajectory_retrieval",
  "full_search_no_graphrag",
];

const searchAblationLabels: Record<string, string> = {
  full_verifier_guided_search: "完整验证器引导搜索",
  single_generation: "单次生成（无搜索）",
  naive_retry: "朴素重试",
  rag_retry: "RAG 重试",
  no_candidate_dedup: "关闭候选去重",
  no_transposition_table: "关闭转置表",
  no_verification_cache: "关闭验证缓存",
  no_trajectory_retrieval: "关闭轨迹检索",
  full_search_no_graphrag: "完整搜索（无 GraphRAG）",
};

const smokeTheory = `theory SylphTR_Smoke
begin

rule Start:
  [ Fr(~nonce) ]
  --[ Started(~nonce) ]->
  [ Out(~nonce) ]

lemma executable:
  exists-trace
  "Ex nonce #i. Started(nonce) @ i"

end`;

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : "发生未知错误。";
}

function parseOptionalJsonObject(value: string, label: string) {
  if (!value.trim()) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new Error(`${label}不是有效 JSON。`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`${label}必须是 JSON 对象。`);
  }
  return parsed as Record<string, unknown>;
}

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString("zh-CN", { hour12: false });
}

function stateLabel(state: string) {
  const labels: Record<string, string> = {
    idle: "未运行",
    checking: "检测中",
    validating: "校验中",
    submitting: "提交中",
    queued: "排队中",
    running: "运行中",
    cancelling: "取消中",
    cancelled: "已取消",
    succeeded: "已通过",
    rejected: "已拒绝",
    failed: "失败",
    timeout: "超时",
    unknown: "未知",
    interrupted: "已中断",
    active: "执行中",
    completed: "已产出",
    blocked: "已阻断",
    skipped: "已跳过",
    disabled: "未启用",
    awaiting_agent: "等待生成",
    agent_result_received: "生成完成",
    ok: "就绪",
    degraded: "降级",
  };
  return labels[state] ?? state;
}

function checkState(check?: { ready?: boolean; disabled?: boolean; ok?: boolean }) {
  if (!check) return "unknown";
  if (check.disabled) return "disabled";
  return check.ready ?? check.ok ? "succeeded" : "failed";
}

function shortHash(value?: string) {
  if (!value) return "—";
  return `${value.slice(0, 10)}…${value.slice(-6)}`;
}

function downloadText(filename: string, text: string, type = "text/plain") {
  const href = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = href;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(href);
}

async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function LoadingBar({ active }: { active: boolean }) {
  return <div className={`loading-line ${active ? "is-active" : ""}`} aria-hidden="true" />;
}

export function BenchmarkConsole() {
  const [view, setView] = useState<ViewId>("overview");
  const [apiUrl, setApiUrl] = useState(API_DEFAULT);
  const api = useMemo(() => new SylphApi(apiUrl), [apiUrl]);
  const [connection, setConnection] = useState<TaskState | "checking">("idle");
  const [connectionMessage, setConnectionMessage] = useState("等待环境检测");
  const [health, setHealth] = useState<BackendHealth | null>(null);
  const [generationContract, setGenerationContract] = useState<GenerationContract | null>(null);
  const [ragStats, setRagStats] = useState<RagStats | null>(null);
  const [graph, setGraph] = useState<ObligationGraph | null>(null);
  const [recentTasks, setRecentTasks] = useState<RecentTask[]>([]);
  const [diagnosticError, setDiagnosticError] = useState("");
  const [capabilitySmoke, setCapabilitySmoke] = useState<CapabilitySmoke | null>(null);
  const [capabilitySmokeState, setCapabilitySmokeState] = useState<TaskState>("idle");
  const [importTaskId, setImportTaskId] = useState("");

  const [ragQuery, setRagQuery] = useState("Tamarin 中如何构造非空的认证执行轨迹？");
  const [ragObligations, setRagObligations] = useState<string[]>(["O_proof"]);
  const [ragCategories, setRagCategories] = useState<string[]>([]);
  const [ragTopK, setRagTopK] = useState(3);
  const [ragMaxHits, setRagMaxHits] = useState(8);
  const [ragResult, setRagResult] = useState<RagRetrieval | null>(null);
  const [ragState, setRagState] = useState<TaskState>("idle");
  const [ragError, setRagError] = useState("");
  const [selectedHit, setSelectedHit] = useState(0);

  const [naturalLanguage, setNaturalLanguage] = useState(
    "Alice 生成新鲜 nonce 发送给 Bob。Bob 使用长期签名密钥签名 nonce、双方身份与会话上下文并返回。Alice 验证签名后接受。",
  );
  const [threatModel, setThreatModel] = useState("Dolev-Yao 主动网络攻击者；长期密钥默认不泄露。");
  const [securityGoals, setSecurityGoals] = useState(
    "存在一条完整诚实执行轨迹\nAlice 的接受对应 Bob 对相同身份与 nonce 的签名\n旧响应不能在新会话中重放成功",
  );
  const [modelingNotes, setModelingNotes] = useState("使用显式 Running/Commit action，并为安全性质加入独立可达性引理。");
  const [workflow, setWorkflow] = useState<GenerationWorkflow | null>(null);
  const [generationState, setGenerationState] = useState<TaskState>("idle");
  const [generationError, setGenerationError] = useState("");
  const [paidConfirmed, setPaidConfirmed] = useState(false);
  const [maxRounds, setMaxRounds] = useState(3);
  const [generationTimeout, setGenerationTimeout] = useState(180);
  const [extraInstruction, setExtraInstruction] = useState("");
  const [retrievalMode, setRetrievalMode] = useState("hybrid");
  const [searchAblation, setSearchAblation] = useState("full_verifier_guided_search");
  const [obligationGuidance, setObligationGuidance] = useState(true);
  const [experimentSeed, setExperimentSeed] = useState(0);
  const [semanticAdequacyMode, setSemanticAdequacyMode] = useState<Exclude<SemanticAdequacyMode, "disabled">>("detect_only");
  const [semanticContractText, setSemanticContractText] = useState("");
  const [semanticOracleEvidenceText, setSemanticOracleEvidenceText] = useState("");
  const [generationElapsed, setGenerationElapsed] = useState(0);
  const workflowPollController = useRef<AbortController | null>(null);

  const [maxModelCalls, setMaxModelCalls] = useState(24);
  const [maxTamarinCalls, setMaxTamarinCalls] = useState(24);
  const [searchState, setSearchState] = useState<TaskState>("idle");
  const [searchError] = useState("");

  const [verifyMode, setVerifyMode] = useState<"generic" | "candidate" | "self_test">("generic");
  const [candidateText, setCandidateText] = useState(smokeTheory);
  const [candidateFile, setCandidateFile] = useState<File | null>(null);
  const [caseId, setCaseId] = useState("smoke_executable");
  const [verifyTimeout, setVerifyTimeout] = useState(60);
  const [includeVariants, setIncludeVariants] = useState(true);
  const [job, setJob] = useState<Job | null>(null);
  const [verifyState, setVerifyState] = useState<TaskState>("idle");
  const [verifyError, setVerifyError] = useState("");
  const pollController = useRef<AbortController | null>(null);

  const [attempt, setAttempt] = useState<ObligationAttempt | null>(null);
  const [attemptGoal, setAttemptGoal] = useState("证明候选模型满足根义务 C_sys");
  const [sourceHash, setSourceHash] = useState("");
  const [irHash, setIrHash] = useState("");
  const [modelHash, setModelHash] = useState("");
  const [selectedObligation, setSelectedObligation] = useState("");
  const [candidateSummary, setCandidateSummary] = useState("候选模型片段与义务的对应说明");
  const [attemptState, setAttemptState] = useState<TaskState>("idle");
  const [attemptError, setAttemptError] = useState("");

  const active = ["checking", "submitting", "queued", "running", "cancelling", "validating"].includes(connection)
    || [ragState, generationState, searchState, verifyState, attemptState, capabilitySmokeState].some((state) =>
      ["submitting", "queued", "running", "cancelling", "validating"].includes(state),
    );

  const addTask = useCallback((task: RecentTask) => {
    setRecentTasks((current) => {
      const next = [task, ...current.filter((item) => item.id !== task.id)].slice(0, 30);
      localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      return next;
    });
  }, []);

  useEffect(() => {
    queueMicrotask(() => {
      const savedUrl = localStorage.getItem(API_KEY);
      if (savedUrl) setApiUrl(savedUrl);
      try {
        const parsed = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]") as RecentTask[];
        if (Array.isArray(parsed)) setRecentTasks(parsed.slice(0, 30));
      } catch {
        localStorage.removeItem(HISTORY_KEY);
      }
    });
  }, []);

  const connect = useCallback(async () => {
    setConnection("checking");
    setConnectionMessage("正在检查 API、Tamarin、RAG 与生成合约...");
    setDiagnosticError("");
    try {
      const currentHealth = await api.getHealth();
      setHealth(currentHealth);
      const results = await Promise.allSettled([
        api.getGenerationContract(),
        api.getRagStats(),
        api.getObligationGraph(),
        api.getHistory({ limit: 50 }),
      ]);
      if (results[0].status === "fulfilled") setGenerationContract(results[0].value);
      if (results[1].status === "fulfilled") setRagStats(results[1].value);
      if (results[2].status === "fulfilled") {
        const obligationGraph = results[2].value;
        setGraph(obligationGraph);
        setSelectedObligation((value) => value || obligationGraph.root_leaf_obligations[0] || "");
      }
      if (results[3].status === "fulfilled") {
        const kindMap: Record<string, RecentTask["kind"]> = {
          generation_workflow: "workflow",
          benchmark_job: "benchmark", obligation_attempt: "attempt", verifier_search: "search",
          capability_smoke: "capability",
        };
        const restored = results[3].value.items.map((item) => ({
          id: item.type === "verifier_search" ? item.id.replace(/:search$/, "") : item.id,
          kind: kindMap[item.type], label: item.type.replaceAll("_", " "),
          state: item.state, createdAt: item.created_at,
        })).filter((item) => Boolean(item.kind));
        setRecentTasks(restored);
        localStorage.setItem(HISTORY_KEY, JSON.stringify(restored.slice(0, 30)));
      }
      const partialFailures = results.filter((result) => result.status === "rejected");
      setConnection(currentHealth.status === "ok" && !partialFailures.length ? "succeeded" : "degraded");
      setConnectionMessage(
        partialFailures.length
          ? `API 已连接，但 ${partialFailures.length} 个模块接口未就绪。`
          : currentHealth.status === "degraded"
            ? `API 已连接；部分验证能力失败关闭 · schema ${currentHealth.schema_version}`
            : `验证环境可用 · schema ${currentHealth.schema_version}`,
      );
      localStorage.setItem(API_KEY, apiUrl.trim());
    } catch (error) {
      setConnection("failed");
      setConnectionMessage(errorMessage(error));
      setDiagnosticError(errorMessage(error));
    }
  }, [api, apiUrl]);

  useEffect(() => {
    const timer = window.setTimeout(() => void connect(), 0);
    return () => window.clearTimeout(timer);
  }, [connect]);

  useEffect(() => {
    if (!["running", "queued", "submitting", "cancelling"].includes(generationState)) return;
    const started = Date.now();
    const timer = window.setInterval(() => setGenerationElapsed(Math.round((Date.now() - started) / 1000)), 1_000);
    return () => window.clearInterval(timer);
  }, [generationState]);

  function generationInput() {
    return {
      natural_language: naturalLanguage,
      threat_model: threatModel,
      security_goals: securityGoals.split("\n").map((item) => item.trim()).filter(Boolean),
      modeling_notes: modelingNotes,
    };
  }

  function applyWorkflowOptions(value: GenerationWorkflow) {
    if (!value.options) return;
    setMaxRounds(value.options.max_rounds);
    setGenerationTimeout(value.options.timeout_seconds);
    setExtraInstruction(value.options.extra_instruction);
    setRetrievalMode(value.options.retrieval_mode);
    setMaxModelCalls(value.options.model_call_budget);
    setMaxTamarinCalls(value.options.tamarin_call_budget);
    setSearchAblation(value.options.search_ablation);
    setObligationGuidance(value.options.obligation_guidance_enabled);
    setExperimentSeed(value.options.experiment_seed);
    if (value.options.semantic_adequacy_mode && value.options.semantic_adequacy_mode !== "disabled") {
      setSemanticAdequacyMode(value.options.semantic_adequacy_mode);
    }
    if (value.input?.semantic_adequacy_contract) {
      setSemanticContractText(JSON.stringify(value.input.semantic_adequacy_contract, null, 2));
    }
    if (value.input?.semantic_oracle_evidence) {
      setSemanticOracleEvidenceText(JSON.stringify(value.input.semantic_oracle_evidence, null, 2));
    }
  }

  async function runRag() {
    setRagState("submitting");
    setRagError("");
    try {
      const result = await api.retrieveRag({
        query: ragQuery,
        obligation_ids: ragObligations,
        categories: ragCategories,
        top_k_per_obligation: ragTopK,
        max_total_hits: ragMaxHits,
        graph_enabled: true,
        graph_rerank: true,
      });
      setRagResult(result);
      setSelectedHit(0);
      setRagState("succeeded");
    } catch (error) {
      setRagState("failed");
      setRagError(errorMessage(error));
    }
  }

  async function runWorkflow() {
    if (!paidConfirmed) {
      setGenerationError("请先确认工作流会调用后端配置的付费模型。");
      return;
    }
    setGenerationState("submitting");
    setGenerationError("");
    setWorkflow(null);
    setGenerationElapsed(0);
    workflowPollController.current?.abort();
    workflowPollController.current = new AbortController();
    try {
      const semanticContract = parseOptionalJsonObject(semanticContractText, "Paper A 独立语义合约");
      const semanticOracleEvidence = parseOptionalJsonObject(semanticOracleEvidenceText, "Paper A 盲注证据");
      if (semanticOracleEvidence && !semanticContract) {
        throw new Error("Paper A 盲注证据必须与独立语义合约一起提交。");
      }
      const started = await api.post<GenerationWorkflow>("/api/generation-workflows", {
        ...generationInput(),
        max_rounds: maxRounds,
        timeout_seconds: generationTimeout,
        model: health?.generation_contract?.model ?? generationContract?.generation_workflow?.model ?? "deepseek-chat",
        extra_instruction: extraInstruction,
        retrieval_mode: retrievalMode,
        model_call_budget: maxModelCalls,
        tamarin_call_budget: maxTamarinCalls,
        search_ablation: searchAblation,
        obligation_guidance_enabled: obligationGuidance,
        experiment_seed: experimentSeed,
        ...(semanticContract
          ? {
              semantic_adequacy_contract: semanticContract,
              semantic_adequacy_mode: semanticAdequacyMode,
              ...(semanticOracleEvidence ? { semantic_oracle_evidence: semanticOracleEvidence } : {}),
            }
          : {}),
        ...(health?.generation_contract?.prompt_version
          ? { prompt_version: health.generation_contract.prompt_version }
          : {}),
      });
      setWorkflow(started);
      setGenerationState(started.state);
      addTask({ id: started.workflow_id, kind: "workflow", label: "义务引导工作流", state: started.state, createdAt: started.created_at });
      const finished = await api.poll(() => api.getWorkflow(started.workflow_id), {
        signal: workflowPollController.current.signal,
        timeoutMs: 900_000,
        onUpdate: (current) => {
          setWorkflow(current);
          setGenerationState(current.state);
        },
      });
      setWorkflow(finished);
      setGenerationState(finished.state);
      addTask({ id: finished.workflow_id, kind: "workflow", label: "义务引导工作流", state: finished.state, createdAt: finished.created_at });
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") return;
      setGenerationState("failed");
      setGenerationError(errorMessage(error));
    }
  }

  async function cancelWorkflow() {
    if (!workflow) return;
    setGenerationError("");
    try {
      const value = await api.cancelWorkflow(workflow.workflow_id);
      workflowPollController.current?.abort();
      setWorkflow(value);
      setGenerationState(value.state);
      addTask({ id: value.workflow_id, kind: "workflow", label: "义务引导工作流", state: value.state, createdAt: value.created_at });
    } catch (error) {
      setGenerationError(errorMessage(error));
    }
  }

  async function retryWorkflow() {
    if (!workflow || !paidConfirmed) {
      setGenerationError("重试会重新调用付费模型，请先确认付费调用。");
      return;
    }
    workflowPollController.current?.abort();
    workflowPollController.current = new AbortController();
    setGenerationError("");
    try {
      const started = await api.retryWorkflow(workflow.workflow_id);
      setWorkflow(started);
      setGenerationState(started.state);
      addTask({ id: started.workflow_id, kind: "workflow", label: `重试 ${started.retry_of?.slice(0, 8) ?? "workflow"}`, state: started.state, createdAt: started.created_at });
      const finished = await api.poll(() => api.getWorkflow(started.workflow_id), {
        signal: workflowPollController.current.signal,
        timeoutMs: 900_000,
        onUpdate: (current) => { setWorkflow(current); setGenerationState(current.state); },
      });
      setWorkflow(finished);
      setGenerationState(finished.state);
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") return;
      setGenerationError(errorMessage(error));
    }
  }

  async function runCapabilitySmoke() {
    setCapabilitySmokeState("running");
    setDiagnosticError("");
    try {
      const result = await api.runCapabilitySmoke();
      setCapabilitySmoke(result);
      setCapabilitySmokeState(result.state);
      addTask({ id: result.smoke_id, kind: "capability", label: "免费真实能力验收", state: result.state, createdAt: result.created_at });
      await connect();
    } catch (error) {
      setCapabilitySmokeState("failed");
      setDiagnosticError(errorMessage(error));
    }
  }

  async function candidatePayload() {
    if (candidateFile) {
      return { name: candidateFile.name, content_base64: await fileToBase64(candidateFile) };
    }
    if (!candidateText.trim()) throw new Error("请上传文件或粘贴 Tamarin 模型。");
    return { name: "candidate.spthy", content_base64: textToBase64(candidateText) };
  }

  async function runVerification() {
    pollController.current?.abort();
    pollController.current = new AbortController();
    setVerifyState("submitting");
    setVerifyError("");
    try {
      let started: Job;
      if (verifyMode === "self_test") {
        started = await api.post<Job>("/api/runs", {
          include_variants: includeVariants,
          timeout_seconds: verifyTimeout,
          jobs: 1,
        });
      } else {
        const candidate = await candidatePayload();
        started = await api.post<Job>(verifyMode === "generic" ? "/api/checks" : "/api/candidate-runs", {
          candidate,
          timeout_seconds: verifyTimeout,
          ...(verifyMode === "candidate" ? { case_id: caseId, jobs: 1 } : {}),
        });
      }
      setJob(started);
      setVerifyState(started.state);
      addTask({ id: started.job_id, kind: verifyMode === "self_test" ? "benchmark" : "check", label: verifyMode, state: started.state, createdAt: started.created_at ?? new Date().toISOString() });
      const finished = await api.poll(() => api.getJob(started.job_id), {
        signal: pollController.current.signal,
        timeoutMs: 930_000,
      });
      setJob(finished);
      setVerifyState(finished.state);
      addTask({ id: finished.job_id, kind: verifyMode === "self_test" ? "benchmark" : "check", label: verifyMode, state: finished.state, createdAt: finished.created_at ?? new Date().toISOString() });
    } catch (error) {
      if (error instanceof DOMException && error.name === "AbortError") {
        return;
      } else {
        setVerifyState("failed");
        setVerifyError(errorMessage(error));
      }
    }
  }

  async function cancelVerification() {
    if (!job) return;
    setVerifyError("");
    try {
      const value = await api.cancelJob(job.job_id);
      pollController.current?.abort();
      setJob(value);
      setVerifyState(value.state);
      addTask({ id: value.job_id, kind: value.mode === "self_test" ? "benchmark" : "check", label: value.mode ?? "verification", state: value.state, createdAt: value.created_at ?? new Date().toISOString() });
    } catch (error) {
      setVerifyError(errorMessage(error));
    }
  }

  async function fillHashes() {
    const model = candidateText.trim() || workflow?.model_spthy || "";
    if (!model) {
      setAttemptError("请先提供候选模型。");
      return;
    }
    const modelDigest = await sha256(model);
    setModelHash(modelDigest);
    setSourceHash(await sha256(naturalLanguage));
    setIrHash(workflow?.artifact_bindings?.ir_sha256 || await sha256(JSON.stringify(generationInput())));
  }

  async function createAttempt() {
    setAttemptState("submitting");
    setAttemptError("");
    try {
      const value = await api.post<ObligationAttempt>("/api/obligation-attempts", {
        goal: attemptGoal,
        root_obligation: graph?.root_obligation ?? "C_sys",
        artifacts: { source_sha256: sourceHash, ir_sha256: irHash, model_sha256: modelHash },
      });
      setAttempt(value);
      setAttemptState("succeeded");
      setSelectedObligation(value.missing_leaf_obligations[0] || value.obligations.find((item) => !item.composite)?.id || "");
      addTask({ id: value.attempt_id, kind: "attempt", label: "义务证书", state: value.accepted ? "succeeded" : "running", createdAt: value.created_at });
    } catch (error) {
      setAttemptState("failed");
      setAttemptError(errorMessage(error));
    }
  }

  async function submitCandidate() {
    if (!attempt || !selectedObligation) return;
    setAttemptState("submitting");
    setAttemptError("");
    try {
      const value = await api.post<ObligationAttempt>(`/api/obligation-attempts/${attempt.attempt_id}/candidates`, {
        obligation_id: selectedObligation,
        summary: candidateSummary,
        content: candidateText || workflow?.model_spthy || candidateSummary,
      });
      setAttempt(value);
      setAttemptState("succeeded");
    } catch (error) {
      setAttemptState("failed");
      setAttemptError(errorMessage(error));
    }
  }

  async function restoreTask(task: RecentTask) {
    setDiagnosticError("");
    try {
      if (task.kind === "check" || task.kind === "benchmark") {
        const value = await api.getJob(task.id);
        setJob(value);
        setVerifyState(value.state);
        setView("verify");
      } else if (task.kind === "workflow" || task.kind === "search") {
        const value = await api.getWorkflow(task.id);
        setWorkflow(value);
        applyWorkflowOptions(value);
        setGenerationState(value.state);
        if (task.kind === "search") setSearchState(value.state);
        setView(task.kind === "search" ? "search" : "generate");
      } else if (task.kind === "capability") {
        const value = await api.getCapabilitySmoke(task.id);
        setCapabilitySmoke(value);
        setCapabilitySmokeState(value.state);
        setView("diagnostics");
      } else {
        const value = await api.getAttempt(task.id);
        setAttempt(value);
        setView("obligations");
      }
    } catch (error) {
      setDiagnosticError(errorMessage(error));
    }
  }

  async function importExternalTask() {
    const id = importTaskId.trim().replace(/:search$/, "");
    if (!/^[0-9a-f]{16}$|^[0-9a-f]{24}$/.test(id)) {
      setDiagnosticError("请输入 16 或 24 位小写十六进制任务 ID。");
      return;
    }
    setDiagnosticError("");
    if (id.length === 16) {
      await restoreTask({ id, kind: "benchmark", label: "外部验证任务", state: "unknown", createdAt: "" });
      return;
    }
    for (const kind of ["workflow", "attempt"] as const) {
      try {
        if (kind === "workflow") {
          const value = await api.getWorkflow(id);
          setWorkflow(value); applyWorkflowOptions(value); setGenerationState(value.state); setView("generate");
        } else {
          const value = await api.getAttempt(id);
          setAttempt(value); setView("obligations");
        }
        return;
      } catch {
        // Try the next persisted public resource type.
      }
    }
    setDiagnosticError("后端未找到该任务 ID。");
  }

  const ragCheck = health?.checks.rag;
  const ttsReadiness = health?.capabilities.status_matrix?.verifier_guided_test_time_search;
  const canonicalReadiness = health?.capabilities.status_matrix?.canonical_typed_dsl_workflow;
  const generatedModel = workflow?.model_spthy || "";
  const pipeline = workflow?.pipeline ?? null;
  const selectedRagHit = ragResult?.hits[selectedHit];
  const searchData = workflow?.search_dag ?? null;
  const repairData = workflow?.cegis ?? workflow?.repair_diagnosis ?? null;
  const searchAblationOptions = health?.generation_contract?.search_ablations?.length
    ? health.generation_contract.search_ablations
    : fallbackSearchAblations;
  const patchClassification = workflow?.patch_response_classification;
  const tamarinAttestation = workflow?.verification?.tamarin_frontend_attestation ?? null;

  return (
    <div className="app-shell">
      <LoadingBar active={active} />
      <aside className="sidebar">
        <button className="brand" type="button" onClick={() => setView("overview")}>
          <span className="brand-mark">S/TR</span>
          <span><strong>Sylph-TR</strong><small>Formal Protocol Workbench</small></span>
        </button>
        <nav aria-label="工作区导航">
          {navigation.map((item) => (
            <button
              type="button"
              key={item.id}
              className={view === item.id ? "active" : ""}
              onClick={() => setView(item.id)}
            >
              <span>{item.index}</span>
              <strong>{item.label}</strong>
              <small>{item.detail}</small>
            </button>
          ))}
        </nav>
        <div className="sidebar-runtime" role="status" aria-live="polite">
          <div><span className={`runtime-dot state-${connection}`} /><strong>{connection === "succeeded" ? "环境在线" : stateLabel(connection)}</strong></div>
          <p>{connectionMessage}</p>
          <button type="button" onClick={() => void connect()} disabled={connection === "checking"}>重新检测</button>
        </div>
      </aside>

      <main className="workspace">
        <div className="topbar">
          <div className="breadcrumb"><span>SYLPH-TR</span><b>/</b><strong>{navigation.find((item) => item.id === view)?.label}</strong></div>
          <div className="topbar-status">
            <span><i className={`state-${checkState(health?.checks.tamarin)}`} />Tamarin {health?.checks.tamarin?.ready ? "ready" : "unknown"}</span>
            <span><i className={`state-${checkState(ragCheck)}`} />RAG {ragCheck?.ready ? "ready" : "unknown"}</span>
            <span><i className={`state-${checkState(health?.checks.deepseek)}`} />DeepSeek {health?.checks.deepseek?.ready ? "ready" : "unknown"}</span>
          </div>
        </div>

        {view === "overview" && (
          <section className="view">
            <SectionTitle
              eyebrow="SYSTEM OVERVIEW"
              title="从协议需求到可信验证"
              description="一个工作台串联需求分析、混合检索、模型生成、Tamarin 验证和受约束修复。所有状态直接来自当前 VM 后端。"
              actions={<><button className="primary" type="button" onClick={() => setView("generate")}>开始生成协议</button><button type="button" onClick={() => setView("verify")}>验证已有模型</button></>}
            />
            <div className="system-banner">
              <div>
                <span className={`system-orb state-${connection}`} />
                <div><strong>{connection === "succeeded" ? "验证环境可用" : stateLabel(connection)}</strong><p>{connectionMessage}</p></div>
              </div>
              <dl>
                <div><dt>API CONTRACT</dt><dd>{health?.schema_version ?? "—"}</dd></div>
                <div><dt>SYLPH-TR</dt><dd>{health?.checks.sylph_tr?.version ?? "—"}</dd></div>
                <div><dt>TAMARIN</dt><dd>{health?.checks.tamarin?.version?.match(/\d+\.\d+\.\d+/)?.[0] ?? "—"}</dd></div>
                <div><dt>RECOVERY</dt><dd>{health?.recovery?.diagnostic_count ?? 0} diagnostics</dd></div>
              </dl>
            </div>
            <div className="metric-grid">
              <Metric label="参考案例" value={health?.checks.corpus?.reference_cases ?? "—"} note={`${health?.checks.corpus?.total_with_variants ?? "—"} 个含变体模型`} />
              <Metric label="RAG 模板" value={ragCheck?.property_templates ?? ragStats?.property_template_count ?? "—"} note={ragStats?.retriever ?? "等待检测"} />
              <Metric label="语料模型" value={(ragCheck?.models ?? ragStats?.source_count)?.toLocaleString?.() ?? "—"} note={`${(ragCheck?.chunks ?? ragStats?.chunk_count ?? 0).toLocaleString()} chunks`} />
              <Metric label="向量文档" value={(ragCheck?.vectors ?? 0).toLocaleString()} note={ragStats?.probe?.passed ? "实时查询探针通过" : "尚未完成探针"} />
              <Metric label="生成授权文档" value={(ragStats?.governance?.generation_document_count ?? 0).toLocaleString()} note={`泄漏 ${ragStats?.governance?.benchmark_generation_leakage_count ?? "—"}`} />
              <Metric label="跨协议图" value={(ragStats?.graphrag?.node_count ?? 0).toLocaleString()} note={`${(ragStats?.graphrag?.edge_count ?? 0).toLocaleString()} edges · ${ragStats?.graphrag?.isolated_nodes ?? "—"} isolates`} />
            </div>
            <div className="overview-grid">
              <article className="panel capability-panel">
                <div className="panel-heading"><div><span>RUNTIME READINESS</span><h2>核心能力</h2></div><StatusPill state={health?.status ?? "unknown"}>{stateLabel(health?.status ?? "unknown")}</StatusPill></div>
                <div className="check-list">
                  {Object.entries(health?.checks ?? {}).map(([name, check]) => (
                    <div className="check-row" key={name}>
                      <span className={`check-icon state-${checkState(check)}`} />
                      <div><strong>{name.replaceAll("_", " ")}</strong><p>{check.message}</p></div>
                      <StatusPill state={checkState(check)}>{stateLabel(checkState(check))}</StatusPill>
                    </div>
                  ))}
                  {!health && <EmptyState title="等待连接" detail="检测后端后显示真实能力状态。" />}
                </div>
              </article>
              <article className="panel flow-panel">
                <div className="panel-heading"><div><span>RECOMMENDED FLOW</span><h2>当前下一步</h2></div></div>
                <ol className="flow-list">
                  <li className="done"><span>01</span><div><strong>运行环境</strong><p>{connection === "succeeded" ? "后端与验证器已连接" : "先完成环境检测"}</p></div></li>
                  <li className={ragCheck?.ready ? "done" : ""}><span>02</span><div><strong>检索证据</strong><p>为安全义务选择模板与参考模型</p></div></li>
                  <li><span>03</span><div><strong>生成候选</strong><p>创建免费请求，确认后再执行付费生成</p></div></li>
                  <li><span>04</span><div><strong>真实验证</strong><p>Tamarin 区分 proof、timeout 与 unknown</p></div></li>
                </ol>
              </article>
            </div>
            <article className="panel recent-panel">
              <div className="panel-heading"><div><span>RECENT ACTIVITY</span><h2>最近真实任务</h2></div><button type="button" onClick={() => setView("history")}>查看全部</button></div>
              {recentTasks.length ? <div className="task-table compact">
                {recentTasks.slice(0, 5).map((task) => <button type="button" key={`${task.kind}-${task.id}`} onClick={() => void restoreTask(task)}><code>{task.id.slice(0, 10)}</code><span>{task.label}</span><small>{formatDate(task.createdAt)}</small><StatusPill state={task.state}>{stateLabel(task.state)}</StatusPill></button>)}
              </div> : <EmptyState title="还没有任务" detail="RAG 查询不会写入历史；生成、验证和义务任务会出现在这里。" />}
            </article>
          </section>
        )}

        {view === "generate" && (
          <section className="view">
            <SectionTitle eyebrow="GENERATION STUDIO" title="协议生成工作台" description="唯一生产链：ProtocolIntent → Typed DSL → 编译 → verifier-guided search → Tamarin → Paper A → 义务闭包。" actions={<StatusPill state={generationState}>{stateLabel(generationState)}</StatusPill>} />
            <div className="two-column wide-left">
              <article className="panel form-panel">
                <div className="panel-heading"><div><span>01 · REQUIREMENTS</span><h2>协议与威胁模型</h2></div></div>
                <label>自然语言协议描述<textarea rows={7} value={naturalLanguage} onChange={(event) => setNaturalLanguage(event.target.value)} maxLength={40000} /><small>{naturalLanguage.length.toLocaleString()} / 40,000</small></label>
                <div className="field-grid">
                  <label>威胁模型<textarea rows={4} value={threatModel} onChange={(event) => setThreatModel(event.target.value)} /></label>
                  <label>建模说明<textarea rows={4} value={modelingNotes} onChange={(event) => setModelingNotes(event.target.value)} /></label>
                </div>
                <label>安全目标（每行一项）<textarea rows={5} value={securityGoals} onChange={(event) => setSecurityGoals(event.target.value)} /></label>
                <div className="field-grid">
                  <label>最大轮次<input type="number" min={1} max={5} value={maxRounds} onChange={(event) => setMaxRounds(Number(event.target.value))} /></label>
                  <label>验证超时（秒）<input type="number" min={10} max={600} value={generationTimeout} onChange={(event) => setGenerationTimeout(Number(event.target.value))} /></label>
                </div>
                <details className="strategy-panel" open>
                  <summary><span>Verifier-guided search</span><small>唯一生产策略；参数由后端校验并回显</small></summary>
                  <div className="field-grid thirds">
                    <label>检索模式<select value={retrievalMode} onChange={(event) => setRetrievalMode(event.target.value)}>{retrievalOptions.map((option) => <option value={option.value} key={option.value}>{option.label}</option>)}</select></label>
                    <label>搜索策略<select value={searchAblation} onChange={(event) => setSearchAblation(event.target.value)}>{searchAblationOptions.map((option) => <option value={option} key={option}>{searchAblationLabels[option] ?? option}</option>)}</select></label>
                    <label>实验种子<input type="number" min={0} max={2147483647} value={experimentSeed} onChange={(event) => setExperimentSeed(Number(event.target.value))} /><small>用于成对实验与证据复现。</small></label>
                  </div>
                  <div className="field-grid thirds">
                    <label>模型调用上限<input type="number" min={1} max={health?.security?.max_model_calls_per_workflow ?? 24} value={maxModelCalls} onChange={(event) => setMaxModelCalls(Number(event.target.value))} /></label>
                    <label>Tamarin 调用上限<input type="number" min={1} max={24} value={maxTamarinCalls} onChange={(event) => setMaxTamarinCalls(Number(event.target.value))} /></label>
                    <label className="checkbox-field"><input type="checkbox" checked={obligationGuidance} onChange={(event) => setObligationGuidance(event.target.checked)} />启用义务引导</label>
                  </div>
                  <p className="helper">Prompt {health?.generation_contract?.prompt_version ?? "由后端选择"} · Ablation schema {health?.generation_contract?.search_ablation_schema_version ?? "—"}</p>
                </details>
                <details className="strategy-panel">
                  <summary><span>Paper A · 独立语义充分性</span><small>{semanticContractText.trim() ? "提交到候选盲认证门" : "未启用"}</small></summary>
                  <div className="field-grid">
                    <label>运行模式<select value={semanticAdequacyMode} disabled={!semanticContractText.trim()} onChange={(event) => setSemanticAdequacyMode(event.target.value as Exclude<SemanticAdequacyMode, "disabled">)}>
                      {(health?.generation_contract?.semantic_adequacy_modes ?? ["detect_only", "feedback"]).filter((mode) => mode !== "disabled").map((mode) => <option value={mode} key={mode}>{mode}</option>)}
                    </select><small>detect_only 只验收；feedback 可把不透明失败码交给 Paper B 修复。</small></label>
                    <label>独立语义合约 JSON<textarea rows={7} value={semanticContractText} onChange={(event) => setSemanticContractText(event.target.value)} placeholder='候选生成前完成的 requirement contract；requirement_text 必须与上方描述逐字一致。' /><small>合约不会进入模型提示词，后端会校验 requirement SHA-256 与候选盲 provenance。</small></label>
                  </div>
                  <label>双盲标注/裁决证据 JSON（可选）<textarea rows={5} value={semanticOracleEvidenceText} onChange={(event) => setSemanticOracleEvidenceText(event.target.value)} placeholder="publication-grade oracle evidence" /><small>若填写，后端会验证 packet、两份独立标注和裁决的哈希绑定。</small></label>
                </details>
                <label>额外约束<textarea rows={3} value={extraInstruction} onChange={(event) => setExtraInstruction(event.target.value)} placeholder="可选：只添加会改变生成行为的约束。" /></label>
                <label className="confirm-row"><input type="checkbox" checked={paidConfirmed} onChange={(event) => setPaidConfirmed(event.target.checked)} /><span><strong>我确认生成操作会调用后端配置的付费模型</strong><small>密钥始终留在 VM；前端不会读取或保存密钥。</small></span></label>
                {!canonicalReadiness?.dependency_ready ? <Notice>规范工作流依赖尚未就绪：{canonicalReadiness?.blockers.join("；") || "等待后端能力检测"}</Notice> : null}
                <ErrorNotice message={generationError} />
                <div className="button-row">
                  <button className="primary" type="button" onClick={() => void runWorkflow()} disabled={!paidConfirmed || !canonicalReadiness?.dependency_ready || ["running", "queued", "cancelling"].includes(generationState) || !naturalLanguage.trim()}>运行规范 Typed DSL 工作流</button>
                  <button type="button" onClick={() => void cancelWorkflow()} disabled={!workflow || !["running", "queued", "cancelling"].includes(generationState)}>取消后端任务</button>
                  <button type="button" onClick={() => void retryWorkflow()} disabled={!workflow || !["failed", "rejected", "cancelled", "interrupted"].includes(generationState)}>从原输入重试</button>
                </div>
                <p className="helper">生产生成只使用该 workflow；旧兼容生成接口已删除。</p>
              </article>
              <aside className="stack">
                <article className="panel status-card">
                  <div className="panel-heading"><div><span>02 · EXECUTION</span><h2>当前生成</h2></div></div>
                  <dl className="definition-list">
                    <div><dt>工作流</dt><dd><code>{workflow?.workflow_id ?? "尚未创建"}</code></dd></div>
                    <div><dt>节点</dt><dd>{workflow?.current_node ?? "—"}</dd></div>
                    <div><dt>路由</dt><dd>{workflow?.route ?? "—"}</dd></div>
                    <div><dt>轮次</dt><dd>{workflow?.round_index ?? 0} / {maxRounds}</dd></div>
                    <div><dt>已接收预算</dt><dd>{workflow?.options ? `模型 ${workflow.options.model_call_budget} / Tamarin ${workflow.options.tamarin_call_budget}` : "—"}</dd></div>
                    <div><dt>检索 / 搜索</dt><dd>{workflow?.options ? `${workflow.options.retrieval_mode} · ${searchAblationLabels[workflow.options.search_ablation] ?? workflow.options.search_ablation}` : "—"}</dd></div>
                    <div><dt>Beam / Seed</dt><dd>{workflow?.options ? `${workflow.options.beam_width} / ${workflow.options.experiment_seed}` : "—"}</dd></div>
                    <div><dt>耗时</dt><dd>{generationElapsed ? `${generationElapsed}s` : "—"}</dd></div>
                    <div><dt>验证结果</dt><dd>{pipeline?.verification_outcome ?? "—"}</dd></div>
                    <div><dt>Paper B</dt><dd><StatusPill state={pipeline?.state ?? generationState}>{pipeline?.accepted ? "生成、搜索与义务闭包通过" : stateLabel(pipeline?.state ?? generationState)}</StatusPill></dd></div>
                    <div><dt>Paper A</dt><dd><StatusPill state={workflow?.paper_a_certification?.accepted ? "accepted" : "open"}>{workflow?.paper_a_certification?.decision ?? "未运行"}</StatusPill></dd></div>
                    <div><dt>Tamarin 前端</dt><dd>{tamarinAttestation ? `${tamarinAttestation.parse_stage.outcome} / ${tamarinAttestation.wellformed_stage.outcome}` : "—"}</dd></div>
                    <div><dt>C_sys</dt><dd><StatusPill state={pipeline?.accepted ? "accepted" : "open"}>{pipeline?.accepted ? "已认证" : "未认证"}</StatusPill></dd></div>
                  </dl>
                  {workflow?.model_usage_summary ? <div className="metric-grid small">
                    <Metric label="模型调用" value={workflow.model_usage_summary.call_count} />
                    <Metric label="含 usage" value={workflow.model_usage_summary.usage_record_count} />
                    <Metric label="总 tokens" value={workflow.model_usage_summary.total_tokens.toLocaleString()} />
                    <Metric label="缓存 tokens" value={workflow.model_usage_summary.cached_tokens.toLocaleString()} />
                  </div> : null}
                  {workflow?.terminal_reason ? <Notice>{workflow.terminal_reason}</Notice> : null}
                </article>
                <article className="panel stage-card">
                  <div className="panel-heading"><div><span>CANONICAL PIPELINE</span><h2>后端实时阶段</h2></div>{pipeline ? <StatusPill state={pipeline.state}>{stateLabel(pipeline.state)}</StatusPill> : null}</div>
                  <WorkflowPipelineView pipeline={pipeline} />
                </article>
              </aside>
            </div>
            {workflow ? <div className="raw-grid generation-artifacts">
              <JsonViewer value={{ intent: workflow.protocol_intent ?? null, validation: workflow.protocol_intent_validation ?? null }} label="ProtocolIntent · 意图与歧义" />
              <JsonViewer value={{ schema_version: workflow.dsl_schema_version ?? null, dsl: workflow.protocol_dsl ?? null, validation: workflow.dsl_validation ?? null }} label="Typed DSL · 协议状态机" />
              <JsonViewer value={workflow.knowledge_flow ?? null} label="Knowledge Flow · 精确 def-use" />
              <JsonViewer value={workflow.state_lifecycle ?? null} label="State Lifecycle · producer-consumer" />
              <JsonViewer value={{ plan: workflow.tamarin_plan ?? null, compiler: workflow.compiler_report ?? null, rule_ast: workflow.rule_ast ?? null, property_ast: workflow.property_ast ?? null }} label="Deterministic Compiler" />
              <JsonViewer value={{ retrieval: workflow.retrieval ?? null, evidence: workflow.rag_evidence ?? null }} label="RAG / GraphRAG · 注入证据" />
              <JsonViewer value={{ verification: workflow.verification ?? null, targeted: workflow.targeted_verification ?? null }} label="Real Tamarin" />
              <JsonViewer value={tamarinAttestation} label="Tamarin front-end · parse / wellformed / transcript hashes" />
              <JsonViewer value={workflow.paper_a_certification ?? null} label="Paper A · Candidate-independent certification" />
              <JsonViewer value={{ cegis: workflow.cegis ?? null, history: workflow.repair_history ?? [] }} label="CEGIS Repair" />
              <JsonViewer value={{ certificate: workflow.attempt ?? null, semantics: workflow.certificate_semantics ?? null, bindings: workflow.artifact_bindings ?? null }} label="Certificate · proved / checked / assumed / not established" />
              <JsonViewer value={{ summary: workflow.model_usage_summary ?? null, calls: workflow.model_call_records ?? [] }} label="DeepSeek 调用与服务端 usage" />
              <JsonViewer value={{ generation_attempts: workflow.generation_attempt_events ?? [], candidate_verification: workflow.candidate_verification_events ?? [], patch_attempts: workflow.patch_attempt_events ?? [], patch_classification: workflow.patch_response_classification ?? null, patch_prompt_usage: workflow.patch_prompt_usage ?? null }} label="搜索与补丁遥测" />
            </div> : null}
            {generatedModel ? <article className="panel code-panel"><div className="panel-heading"><div><span>GENERATED ARTIFACT</span><h2>候选 Tamarin 模型</h2></div><div className="button-row"><button type="button" onClick={() => navigator.clipboard.writeText(generatedModel)}>复制</button><button type="button" onClick={() => downloadText("generated-model.spthy", generatedModel)}>下载 .spthy</button><button className="primary" type="button" onClick={() => { setCandidateText(generatedModel); setView("verify"); }}>送入验证</button></div></div><pre className="code-output">{generatedModel}</pre></article> : null}
            <JsonViewer value={workflow} label="生成完整响应" />
          </section>
        )}

        {view === "search" && (
          <section className="view">
            <SectionTitle eyebrow="VERIFIER-GUIDED TEST-TIME SEARCH" title="搜索能力审计" description="这里展示统一主链产生的搜索证据；生产提交只在“协议生成”页进行。" actions={<StatusPill state={ttsReadiness?.functionally_verified ? "succeeded" : ttsReadiness?.dependency_ready ? "degraded" : "disabled"}>{ttsReadiness?.functionally_verified ? "已真实验收" : ttsReadiness?.dependency_ready ? "依赖就绪，尚未验收" : "依赖不可用"}</StatusPill>} />
            <div className="search-layout">
              <article className="panel budget-panel">
                <div className="panel-heading"><div><span>SEARCH BUDGET</span><h2>边界与预算</h2></div></div>
                <div className="field-grid thirds">
                  <label>工作流修复轮次<input type="number" min={1} max={5} value={maxRounds} onChange={(event) => setMaxRounds(Number(event.target.value))} /></label>
                  <label>模型调用上限<input type="number" min={1} max={24} value={maxModelCalls} onChange={(event) => setMaxModelCalls(Number(event.target.value))} /></label>
                  <label>Tamarin 调用上限<input type="number" min={1} max={24} value={maxTamarinCalls} onChange={(event) => setMaxTamarinCalls(Number(event.target.value))} /></label>
                </div>
                <div className="field-grid thirds">
                  <label>检索模式<select value={retrievalMode} onChange={(event) => setRetrievalMode(event.target.value)}>{retrievalOptions.map((option) => <option value={option.value} key={option.value}>{option.label}</option>)}</select></label>
                  <label>搜索策略<select value={searchAblation} onChange={(event) => setSearchAblation(event.target.value)}>{searchAblationOptions.map((option) => <option value={option} key={option}>{searchAblationLabels[option] ?? option}</option>)}</select></label>
                  <label>实验种子<input type="number" min={0} max={2147483647} value={experimentSeed} onChange={(event) => setExperimentSeed(Number(event.target.value))} /></label>
                </div>
                <label>工作流超时（秒）<input type="number" min={30} max={900} value={generationTimeout} onChange={(event) => setGenerationTimeout(Number(event.target.value))} /></label>
                <label className="confirm-row"><input type="checkbox" checked={paidConfirmed} onChange={(event) => setPaidConfirmed(event.target.checked)} /><span><strong>我确认执行付费生成与真实 Tamarin 搜索</strong><small>搜索可能产生多次模型与验证器调用。</small></span></label>
                <ErrorNotice message={searchError} />
                <Notice>这些参数会随生产请求提交，并由后端校验、回显和强制执行；候选宽度仍由后端在预算内确定。</Notice>
                <button className="primary full" type="button" onClick={() => setView("generate")}>前往唯一生产入口</button>
              </article>
              <article className="panel search-monitor">
                <div className="panel-heading"><div><span>LIVE SEARCH</span><h2>搜索监视器</h2></div><StatusPill state={searchState}>{stateLabel(searchState)}</StatusPill></div>
                <div className="metric-grid small">
                  <Metric label="节点" value={workflow?.search_dag?.nodes?.length ?? 0} />
                  <Metric label="边" value={workflow?.search_dag?.edges?.length ?? 0} />
                  <Metric label="合并" value={workflow?.search_dag?.transposition_merges ?? 0} />
                  <Metric label="失败补丁" value={workflow?.failed_patch_signatures?.length ?? 0} />
                  <Metric label="补丁请求" value={workflow?.patch_request_count ?? 0} />
                  <Metric label="预验证拒绝" value={patchClassification?.pre_tamarin_rejection_count ?? 0} />
                  <Metric label="未分类" value={patchClassification?.unclassified_count ?? 0} />
                </div>
                {searchData ? <JsonViewer value={searchData} label="搜索轨迹" /> : <EmptyState title="等待搜索" detail="执行后显示候选、验证结果、缓存命中与最终选择。" />}
              </article>
            </div>
            <div className="guardrail-strip"><div><span>ACCEPT</span><strong>完整 Tamarin 证据</strong></div><div><span>RETRY</span><strong>failed / unknown / conflict</strong></div><div><span>REJECT</span><strong>预算耗尽且义务未闭包</strong></div></div>
          </section>
        )}

        {view === "rag" && (
          <section className="view">
            <SectionTitle eyebrow="GOVERNED HYBRID RETRIEVAL" title="RAG 证据检索" description="默认自动执行许可/来源治理、语义簇去重、混合召回与跨协议 GraphRAG 重排。" actions={<StatusPill state={ragState}>{stateLabel(ragState)}</StatusPill>} />
            <div className="rag-search panel">
              <label>检索问题<textarea rows={4} value={ragQuery} onChange={(event) => setRagQuery(event.target.value)} /></label>
              <div className="choice-grid"><fieldset><legend>目标义务</legend>{obligationOptions.map((item) => <label key={item}><input type="checkbox" checked={ragObligations.includes(item)} onChange={(event) => setRagObligations((current) => event.target.checked ? [...current, item] : current.filter((value) => value !== item))} />{item}</label>)}</fieldset><fieldset><legend>语料类别</legend>{categoryOptions.map((item) => <label key={item}><input type="checkbox" checked={ragCategories.includes(item)} onChange={(event) => setRagCategories((current) => event.target.checked ? [...current, item] : current.filter((value) => value !== item))} />{item.replaceAll("_", " ")}</label>)}</fieldset></div>
              <div className="inline-controls"><label>每义务 top-k<input type="number" min={1} max={8} value={ragTopK} onChange={(event) => setRagTopK(Number(event.target.value))} /></label><label>总命中上限<input type="number" min={1} max={30} value={ragMaxHits} onChange={(event) => setRagMaxHits(Number(event.target.value))} /></label><button className="primary" type="button" onClick={() => void runRag()} disabled={!ragQuery.trim() || ragState === "submitting"}>执行真实检索</button></div>
              <ErrorNotice message={ragError} />
            </div>
            {ragResult ? <>
              <div className="rag-graph-summary panel">
                <div><span>GOVERNANCE HASH</span><strong><code>{shortHash(ragResult.governance?.corpus_hash)}</code></strong></div>
                <div><span>GRAPH HASH</span><strong><code>{shortHash(ragResult.graph_hash ?? ragResult.graph?.graph_hash)}</code></strong></div>
                <div><span>图版本</span><strong>{ragResult.graph_version ?? ragResult.graph?.graph_version ?? "—"}</strong></div>
                <div><span>上下文 HASH</span><strong><code>{shortHash(ragResult.graph_context_hash ?? ragResult.graph?.context_hash)}</code></strong></div>
                <div><span>节点 / 边</span><strong>{ragResult.graph?.node_count?.toLocaleString() ?? "—"} / {ragResult.graph?.edge_count?.toLocaleString() ?? "—"}</strong></div>
                <div><span>跨协议相关文档</span><strong>{ragResult.graph?.cross_protocol_related_documents ?? 0}</strong></div>
                <div><span>解释路径</span><strong>{ragResult.graph?.path_count ?? 0}</strong></div>
                <div><span>图扩展 / 重排</span><strong>{ragResult.graph?.expansion_count ?? 0} / {ragResult.graph?.rerank_enabled ? "ON" : "OFF"}</strong></div>
                <div><span>泄漏 / 孤点</span><strong>{ragStats?.governance?.benchmark_generation_leakage_count ?? "—"} / {ragResult.graph?.isolated_nodes ?? "—"}</strong></div>
                <div><span>权威边界</span><strong>{ragResult.graph?.authority ?? "retrieval only"}</strong></div>
                <div><span>证明权威</span><strong>{ragResult.graph?.proof_authority ?? "none"}</strong></div>
              </div>
              <div className="rag-results">
                <div className="rag-result-list">
                  <div className="result-list-head"><span>{ragResult.hits.length} HITS</span><small>{ragResult.retriever}</small></div>
                  {ragResult.hits.map((hit, index) => <button type="button" key={`${hit.chunk_id}-${index}`} className={selectedHit === index ? "active" : ""} onClick={() => setSelectedHit(index)}><span className="result-rank">{String(index + 1).padStart(2, "0")}</span><div><strong>{hit.title}</strong><p>{hit.source_path}</p><small>{hit.kind} · fused {(hit.retrieval_score ?? hit.score ?? 0).toFixed(4)} · graph +{(hit.graph_rerank_contribution ?? 0).toFixed(4)} · {hit.graph_paths?.length ?? 0} paths</small></div></button>)}
                </div>
                <article className="panel hit-detail">{selectedRagHit ? <>
                  <div className="panel-heading"><div><span>{selectedRagHit.context_type ?? selectedRagHit.kind}</span><h2>{selectedRagHit.title}</h2></div><StatusPill state={selectedRagHit.validation_status === "verified_pair" ? "succeeded" : "unknown"}>{selectedRagHit.validation_status ?? "retrieved"}</StatusPill></div>
                  <dl className="definition-list"><div><dt>信任层 / 家族</dt><dd>{selectedRagHit.governance?.trust_tier ?? selectedRagHit.source_tier ?? "—"} · {selectedRagHit.governance?.protocol_family ?? selectedRagHit.source_family ?? "—"}</dd></div><div><dt>许可</dt><dd>{selectedRagHit.governance?.license_verified ? `已核验 · ${selectedRagHit.governance.license ?? "license recorded"}` : "未核验（默认生成通道应拒绝）"}</dd></div><div><dt>验证状态</dt><dd>{selectedRagHit.governance?.verification_status ?? selectedRagHit.validation_status ?? "—"}</dd></div><div><dt>义务</dt><dd>{selectedRagHit.obligation_id ?? "—"}</dd></div><div><dt>融合 / 图贡献</dt><dd>{selectedRagHit.fusion?.method ?? "—"} · {(selectedRagHit.graph_rerank_contribution ?? 0).toFixed(4)}</dd></div><div><dt>来源哈希</dt><dd><code>{shortHash(selectedRagHit.source_sha256)}</code></dd></div></dl>
                  <section className="graph-path-section"><h3>确定性图路径</h3><GraphPathList paths={selectedRagHit.graph_paths} /></section>
                  <pre className="evidence-text">{selectedRagHit.text}</pre>
                  <div className="button-row"><button type="button" onClick={() => navigator.clipboard.writeText(selectedRagHit.text)}>复制证据</button><button className="primary" type="button" onClick={() => { setExtraInstruction(`优先参考以下检索证据：\n${selectedRagHit.text.slice(0, 4000)}`); setView("generate"); }}>送入生成</button></div>
                </> : null}</article>
              </div>
            </> : <EmptyState title="还没有检索结果" detail="提交查询后，这里显示来自真实混合检索器的证据与结构路径。" />}
            <JsonViewer value={ragResult} label="RAG 完整响应" />
          </section>
        )}

        {view === "verify" && (
          <section className="view">
            <SectionTitle eyebrow="TAMARIN VERIFICATION" title="验证模型与基准语料" description="支持任意模型检查、指定案例评测和完整语料自检；所有结果由 VM 内 Tamarin 产生。" actions={<StatusPill state={verifyState}>{stateLabel(verifyState)}</StatusPill>} />
            <div className="verify-grid">
              <article className="panel verify-input">
                <div className="segmented" role="group" aria-label="验证模式"><button type="button" className={verifyMode === "generic" ? "active" : ""} onClick={() => setVerifyMode("generic")}>任意模型</button><button type="button" className={verifyMode === "candidate" ? "active" : ""} onClick={() => setVerifyMode("candidate")}>Benchmark 案例</button><button type="button" className={verifyMode === "self_test" ? "active" : ""} onClick={() => setVerifyMode("self_test")}>完整语料自检</button></div>
                {verifyMode !== "self_test" ? <><label className="file-drop">上传 .spthy 或 .zip<input type="file" accept=".spthy,.zip" onChange={(event) => setCandidateFile(event.target.files?.[0] ?? null)} /><span>{candidateFile ? `${candidateFile.name} · ${(candidateFile.size / 1024).toFixed(1)} KiB` : `最大 ${((health?.capabilities.max_candidate_bytes ?? 5242880) / 1024 / 1024).toFixed(0)} MiB`}</span></label><div className="divider"><span>或者粘贴模型</span></div><label>Tamarin 源码<textarea className="code-input" rows={18} value={candidateText} onChange={(event) => { setCandidateText(event.target.value); setCandidateFile(null); }} spellCheck={false} /></label></> : <Notice>将运行 {health?.checks.corpus?.reference_cases ?? "全部"} 个参考案例{includeVariants ? "及其漏洞变体" : "，不含变体"}。这可能需要较长时间。</Notice>}
                <div className="field-grid thirds">{verifyMode === "candidate" ? <label>案例 ID<input value={caseId} onChange={(event) => setCaseId(event.target.value)} /></label> : null}<label>单任务超时（秒）<input type="number" min={10} max={900} value={verifyTimeout} onChange={(event) => setVerifyTimeout(Number(event.target.value))} /></label>{verifyMode === "self_test" ? <label className="checkbox-field"><input type="checkbox" checked={includeVariants} onChange={(event) => setIncludeVariants(event.target.checked)} />包含漏洞变体</label> : null}</div>
                <ErrorNotice message={verifyError} />
                <div className="button-row"><button type="button" onClick={() => setCandidateText(smokeTheory)}>载入 smoke 示例</button><button className="primary" type="button" onClick={() => void runVerification()} disabled={["running", "queued", "submitting", "cancelling"].includes(verifyState)}>提交真实验证</button><button type="button" onClick={() => void cancelVerification()} disabled={!job || !["running", "queued", "cancelling"].includes(verifyState)}>取消后端任务</button></div>
              </article>
              <article className="panel verify-output">
                <div className="panel-heading"><div><span>VERIFICATION EVIDENCE</span><h2>任务结果</h2></div>{job ? <StatusPill state={job.state}>{stateLabel(job.state)}</StatusPill> : null}</div>
                {job ? <><dl className="definition-list"><div><dt>任务 ID</dt><dd><code>{job.job_id}</code></dd></div><div><dt>模式</dt><dd>{job.mode ?? verifyMode}</dd></div><div><dt>候选</dt><dd>{job.candidate_filename ?? "服务端语料"}</dd></div><div><dt>更新时间</dt><dd>{formatDate(job.updated_at)}</dd></div></dl>{job.error ? <ErrorNotice message={job.error} /> : null}<JsonViewer value={job.summary} label="验证摘要" /><JsonViewer value={job.results} label="逐案例证据" /></> : <EmptyState title="等待验证任务" detail="提交后显示 queued、running 和最终验证证据。" />}
              </article>
            </div>
          </section>
        )}

        {view === "obligations" && (
          <section className="view">
            <SectionTitle eyebrow="OBLIGATION HYPERGRAPH" title="义务图与证明闭包" description="查看 AND/OR 依赖、叶子义务和证据边界。缺少受信证据时，根义务保持未接受。" actions={<StatusPill state={graph?.load_errors.length ? "failed" : graph ? "succeeded" : "unknown"}>{graph ? `${graph.graph.nodes.length} nodes` : "未加载"}</StatusPill>} />
            <div className="obligation-layout">
              <article className="panel graph-panel">
                <div className="panel-heading"><div><span>GRAPH · {graph?.graph.normal_form ?? "—"}</span><h2>{graph?.root_obligation ?? "根义务"}</h2></div><code>{shortHash(graph?.graph_hash)}</code></div>
                {graph ? <div className="obligation-list">{graph.graph.nodes.map((node) => { const status = attempt?.obligations.find((item) => item.id === node.id)?.status ?? (graph.root_leaf_obligations.includes(node.id) ? "open" : "composite"); return <button type="button" key={node.id} className={selectedObligation === node.id ? "active" : ""} onClick={() => setSelectedObligation(node.id)}><span className={`node-dot state-${status}`} /><code>{node.id}</code><div><strong>{node.claim}</strong><p>{node.description}</p></div><StatusPill state={status}>{stateLabel(status)}</StatusPill></button>; })}</div> : <EmptyState title="义务图未加载" detail="重新检测后端以获取图结构。" />}
              </article>
              <aside className="stack">
                <article className="panel attempt-panel">
                  <div className="panel-heading"><div><span>CERTIFICATE</span><h2>创建绑定尝试</h2></div><StatusPill state={attemptState}>{stateLabel(attemptState)}</StatusPill></div>
                  <label>认证目标<textarea rows={3} value={attemptGoal} onChange={(event) => setAttemptGoal(event.target.value)} /></label>
                  <label>source SHA-256<input value={sourceHash} onChange={(event) => setSourceHash(event.target.value)} placeholder="64 位十六进制" /></label>
                  <label>IR SHA-256<input value={irHash} onChange={(event) => setIrHash(event.target.value)} placeholder="64 位十六进制" /></label>
                  <label>model SHA-256<input value={modelHash} onChange={(event) => setModelHash(event.target.value)} placeholder="64 位十六进制" /></label>
                  <ErrorNotice message={attemptError} />
                  <div className="button-row"><button type="button" onClick={() => void fillHashes()}>从当前输入计算</button><button className="primary" type="button" onClick={() => void createAttempt()} disabled={!/^[a-f0-9]{64}$/.test(sourceHash) || !/^[a-f0-9]{64}$/.test(irHash) || !/^[a-f0-9]{64}$/.test(modelHash)}>创建 attempt</button></div>
                </article>
                <article className="panel candidate-panel">
                  <div className="panel-heading"><div><span>LEAF CANDIDATE</span><h2>{selectedObligation || "选择叶子义务"}</h2></div></div>
                  <label>候选摘要<textarea rows={4} value={candidateSummary} onChange={(event) => setCandidateSummary(event.target.value)} /></label>
                  <button className="primary full" type="button" onClick={() => void submitCandidate()} disabled={!attempt || !selectedObligation}>记录候选</button>
                  <Notice>候选登记不会运行验证、不会产生证书，也不会改变 accepted；只有受信 checker evidence 能关闭叶子义务。</Notice>
                  <div className="locked-action"><strong>受信证据写入已锁定</strong><p>{health?.capabilities.trusted_evidence_endpoint ? "必须由持有 checker token 的服务写入。" : "后端未配置 checker token；浏览器不会请求或保存该密钥。"}</p></div>
                </article>
              </aside>
            </div>
            {attempt ? <article className="panel certification-panel"><div className="metric-grid small"><Metric label="候选" value={attempt.candidate_count} /><Metric label="证据" value={attempt.evidence_count} /><Metric label="缺失叶子" value={attempt.missing_leaf_obligations.length} /><Metric label="根接受" value={attempt.accepted ? "YES" : "NO"} /></div><JsonViewer value={attempt} label="义务证书" /></article> : null}
          </section>
        )}

        {view === "repair" && (
          <section className="view">
            <SectionTitle eyebrow="CONSTRAINED REPAIR AUDIT" title="有限 CEGIS 修复审计" description="本页只读：修复只能来自后端注册的有限模板，并必须经过完整重验；前端不会自由改写模型。" />
            {repairData ? <div className="repair-grid"><article className="panel"><div className="panel-heading"><div><span>DIAGNOSIS</span><h2>失败归一化</h2></div></div><JsonViewer value={repairData} label="修复诊断" /></article><article className="panel"><div className="panel-heading"><div><span>PROOF STATE</span><h2>证明状态</h2></div></div><JsonViewer value={workflow?.proof_state} label="证明状态" /></article><article className="panel full-span"><div className="panel-heading"><div><span>REPAIR HISTORY</span><h2>补丁与重新验证</h2></div></div><JsonViewer value={workflow?.repair_history ?? []} label="修复轨迹" /></article></div> : <div className="repair-empty"><div><span>FAIL CLOSED</span><h2>没有可审计的修复诊断</h2><p>先运行义务引导工作流。只有后端返回安全模板和动态槽位约束时，修复才会进入轨迹。</p><button className="primary" type="button" onClick={() => setView("generate")}>前往协议生成</button></div><ul><li><strong>no_safe_template</strong><span>不提供应用按钮</span></li><li><strong>upstream_regeneration_required</strong><span>返回上游阶段</span></li><li><strong>hash mismatch</strong><span>拒绝补丁</span></li><li><strong>lifecycle conflict</strong><span>阻断修复</span></li></ul></div>}
          </section>
        )}

        {view === "history" && (
          <section className="view">
            <SectionTitle eyebrow="PERSISTED BACKEND HISTORY" title="运行历史" description="历史来自后端持久化接口；localStorage 只缓存最近一次视图，不是事实来源。" actions={<button type="button" onClick={() => void connect()}>刷新后端历史</button>} />
            <article className="panel inline-controls">
              <label>导入外部任务 ID<input value={importTaskId} onChange={(event) => setImportTaskId(event.target.value)} placeholder="workflow / job / attempt id" /></label>
              <button className="primary" type="button" onClick={() => void importExternalTask()} disabled={!importTaskId.trim()}>从后端导入</button>
            </article>
            {recentTasks.length ? <div className="task-table"><div className="task-table-head"><span>ID</span><span>类型</span><span>创建时间</span><span>状态</span><span /></div>{recentTasks.map((task) => <div key={`${task.kind}-${task.id}`}><code>{task.id}</code><span>{task.label}</span><small>{formatDate(task.createdAt)}</small><StatusPill state={task.state}>{stateLabel(task.state)}</StatusPill><button type="button" onClick={() => void restoreTask(task)}>重新查询</button></div>)}</div> : <EmptyState title="没有会话任务" detail="创建工作流、验证任务或义务 attempt 后会自动记录真实 ID。" />}
            <ErrorNotice message={diagnosticError} />
          </section>
        )}

        {view === "diagnostics" && (
          <section className="view">
            <SectionTitle eyebrow="SETTINGS & DIAGNOSTICS" title="连接设置与能力诊断" description="密钥仅显示配置状态；前端永远不会读取 DeepSeek 或 checker token。" actions={<div className="button-row"><button type="button" onClick={() => void connect()}>刷新就绪状态</button><button className="primary" type="button" onClick={() => void runCapabilitySmoke()} disabled={capabilitySmokeState === "running"}>运行免费真实能力验收</button></div>} />
            <div className="diagnostic-grid">
              <article className="panel settings-card"><div className="panel-heading"><div><span>CONNECTION</span><h2>后端 API</h2></div><StatusPill state={connection}>{stateLabel(connection)}</StatusPill></div><label>API 地址<input value={apiUrl} onChange={(event) => setApiUrl(event.target.value)} placeholder="/api/sylph" /></label><p className="helper">默认通过同源服务端代理访问；Console token 不会进入浏览器。当前页面 Origin：{typeof window === "undefined" ? "—" : window.location.origin}</p><Notice>{connectionMessage}</Notice><ErrorNotice message={diagnosticError} /></article>
              <article className="panel secrets-card"><div className="panel-heading"><div><span>SECRET BOUNDARY</span><h2>后端密钥状态</h2></div></div><div className="secret-list"><div><span>Console API auth</span><StatusPill state={health?.security?.authentication_required ? "succeeded" : "degraded"}>{health?.security?.authentication_required ? "Bearer 已启用" : "仅本机开发模式"}</StatusPill></div><div><span>DeepSeek API Key</span><StatusPill state={health?.checks.deepseek?.configured ? "succeeded" : "disabled"}>{health?.checks.deepseek?.configured ? "已在后端配置" : "未配置"}</StatusPill></div><div><span>Checker token</span><StatusPill state={health?.capabilities.trusted_evidence_endpoint ? "succeeded" : "disabled"}>{health?.capabilities.trusted_evidence_endpoint ? "已配置" : "未配置"}</StatusPill></div></div></article>
              <article className="panel settings-card"><div className="panel-heading"><div><span>RELEASE & QUEUE</span><h2>发布身份与任务容量</h2></div><StatusPill state={health?.release?.verified ? "succeeded" : "degraded"}>{health?.release?.verified ? "哈希已核验" : "未绑定发布包"}</StatusPill></div><dl className="definition-list"><div><dt>Build ID</dt><dd><code>{health?.release?.build_id ?? "unbound"}</code></dd></div><div><dt>源码树</dt><dd><code>{shortHash(health?.release?.source_tree_sha256 ?? undefined)}</code></dd></div><div><dt>执行策略</dt><dd>{health?.task_runtime?.execution_policy ?? "—"}</dd></div><div><dt>运行 / 排队</dt><dd>{health?.task_runtime ? `${health.task_runtime.running} / ${health.task_runtime.queued}（上限 ${health.task_runtime.queue_capacity}）` : "—"}</dd></div><div><dt>重启策略</dt><dd>{health?.task_runtime?.restart_policy ?? "—"}</dd></div></dl>{health?.release?.blockers.length ? <Notice>{health.release.blockers.join("；")}</Notice> : null}</article>
            </div>
            <Notice>“免费真实能力验收”固定使用两个反事实 Typed DSL 候选，调用真实 RAG、LangGraph、闭包证书与 Tamarin；不会调用 DeepSeek，也不是模型准确率实验。</Notice>
            <article className="panel readiness-table"><div className="panel-heading"><div><span>CAPABILITY EVIDENCE MATRIX</span><h2>支持、依赖与真实验收</h2></div><StatusPill state={capabilitySmokeState}>{stateLabel(capabilitySmokeState)}</StatusPill></div><div>{Object.entries(health?.capabilities.status_matrix ?? {}).map(([name, capability]) => <div key={name}><code>{name}</code><span>{capability.supported ? "supported" : "unsupported"} · {capability.configured ? "configured" : "not configured"}</span><StatusPill state={!capability.supported ? "disabled" : capability.functionally_verified ? "succeeded" : capability.dependency_ready ? "degraded" : "disabled"}>{!capability.supported ? "不属于生产能力" : capability.functionally_verified ? (name === "deepseek_provider" ? "已真实调用（不代表端到端通过）" : "真实验收通过") : capability.dependency_ready ? "依赖就绪，尚未验收" : "依赖阻断"}</StatusPill><p>{capability.last_evidence_id ? `evidence ${capability.last_evidence_id} · ${formatDate(capability.last_verified_at ?? undefined)} · ${capability.evidence_scope ?? "scope unknown"}` : capability.reason || capability.blockers.join("；") || "尚无真实运行证据"}</p></div>)}</div></article>
            <Notice>当前生产 provider：{health?.generation_provider?.active ?? "unknown"}。生成页面只调用后端公布的规范 workflow。</Notice>
            <div className="raw-grid"><JsonViewer value={capabilitySmoke} label="Capability acceptance evidence" /><JsonViewer value={health} label="Health capability matrix" /><JsonViewer value={generationContract} label="Generation contract" /><JsonViewer value={ragStats} label="RAG stats" /><JsonViewer value={graph} label="Obligation graph" /></div>
          </section>
        )}
      </main>
    </div>
  );
}
