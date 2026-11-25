"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTaskPolling } from "./lib/useTaskPolling";
import { parseFidelityEnvelope, retrievalDeliveryLabel } from "./lib/workflowContract";
import { workflowResultDisplay, executionResultDisplay, invalidateCachedVerdict, type StrictVerdictCarrier } from "./lib/strictVerdict";
import { ApiError, fileToBase64, SylphApi, textToBase64 } from "./lib/api";
import { frozenDocumentModelRequest, parseFrozenDocumentModel, type FrozenDocumentModel } from "./lib/frozenDocumentModel";
import { clarifiedWorkflowInput, reviewedNaturalLanguageInput, type ClarificationRecord } from "./lib/requirementClarification";
import { RequirementClarification } from "./components/RequirementClarification";
import { ProtocolRequirementReview } from "./components/ProtocolRequirementReview";
import {LoraCandidateControl, LoraExecutionReport} from "./components/LoraCandidate";
import {loraCandidateInput} from "./lib/loraCandidate";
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
import { LegacyV3History } from "./components/LegacyV3History";
import { TaskStudio, resolveStudioPanel } from "./components/TaskStudio";
import {ProtocolWorkbenchProvider, WorkbenchNavigation, WorkbenchPane} from "./components/ProtocolWorkbench";
import { CompetitionEvidence } from "./components/CompetitionEvidence";
import { ConsoleModeNotice } from "./components/ConsoleModeNotice";
import { DemoProtocol } from "./components/DemoProtocol";
import demoProtocol from "./lib/demo-protocol.json";
import { NavigationIcon } from "./components/NavigationIcon";
import type {
  BackendHealth,
  CapabilitySmoke,
  DirectGenerationWorkflow,
  GenerationAgentContract,
  GenerationRequest,
  GenerationWorkflow,
  Job,
  ObligationAttempt,
  ObligationGraph,
  ProtocolSketch,
  RagRetrieval,
  RagStats,
  RecentTask,
  TaskState,
  SketchWorkflow,
  SemanticActionWorkflow,
  SemanticV3Workflow,
} from "./types";

type ViewId =
  | "overview"
  | "generate"
  | "direct"
  | "search"
  | "rag"
  | "verify"
  | "obligations"
  | "repair"
  | "history"
  | "diagnostics";

type GenerationLane = "semantic_action" | "semantic_v3" | "sketch" | "protocol" | "canonical";

const API_DEFAULT = process.env.NEXT_PUBLIC_BENCHMARK_API_URL ?? "/api/sylph";
const HISTORY_KEY = "sylph-tr:recent-tasks:v2";
const API_KEY = "sylph-tr:api-url:v2";

const navigation: Array<{ id: ViewId; index: string; label: string; detail: string }> = [
  { id: "overview", index: "01", label: "总览", detail: "环境与入口" },
  { id: "generate", index: "02", label: "协议任务", detail: "需求、运行与产物" },
  { id: "rag", index: "03", label: "RAG 证据库", detail: "模板、来源与隔离" },
  { id: "verify", index: "04", label: "Tamarin 验证", detail: "模型与基准" },
  { id: "obligations", index: "05", label: "义务图", detail: "闭包与证据" },
  { id: "repair", index: "06", label: "修复审计", detail: "因果切片与重验" },
  { id: "history", index: "07", label: "运行历史", detail: "全部真实任务" },
  { id: "diagnostics", index: "08", label: "连接设置", detail: "连接与原始响应" },
];

const obligationOptions = ["O_sim", "O_live_theta", "O_pres_snd", "O_proof"];
const categoryOptions = [
  "property_templates",
  "rule_templates",
  "syntax_grammar",
  "trace_witness_templates",
  "protocol_case_studies",
];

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

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString("zh-CN", { hour12: false });
}

function StrictResultPill({ value }: { value: unknown }) {
  const display = workflowResultDisplay(value);
  return <StatusPill state={display.status}>{display.label}</StatusPill>;
}

function ExecutionPill({ state }: { state: string }) {
  const display = executionResultDisplay(state);
  return <StatusPill state={display.state}>{display.label ?? stateLabel(display.state)}</StatusPill>;
}

function stateLabel(state: string) {
  const labels: Record<string, string> = {
    idle: "未运行",
    checking: "检测中",
    validating: "校验中",
    submitting: "提交中",
    queued: "排队中",
    running: "运行中",
    pausing: "正在暂停",
    paused: "已暂停，等待显式继续",
    needs_revalidation: "证据失效，待重新验证",
    cancelling: "取消中",
    cancelled: "已取消",
    succeeded: "已通过",
    awaiting_fidelity: "等待语义保真证据",
    rejected: "已拒绝",
    failed: "失败",
    timeout: "超时",
    budget_exhausted: "搜索预算已用尽（未得出结论）",
    unknown: "未知",
    interrupted: "已中断",
    active: "执行中",
    completed: "已产出",
    accept: "已接受",
    proposal_rejected: "候选拒绝",
    branch_rejected: "分支剪枝",
    finish_ready: "证明完成",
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

function directActionKind(value: unknown) {
  if (!value || typeof value !== "object") return "Invalid proposal";
  const kind = (value as { kind?: unknown }).kind;
  return typeof kind === "string" ? kind : "Invalid proposal";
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
  const selectionSerial = useRef(0);
  const sourceEditRevision = useRef(0);
  const fidelityPending = useRef(false);
  const [fidelityBusy, setFidelityBusy] = useState(false);
  const [view, setView] = useState<ViewId>("generate");
  const [apiUrl, setApiUrl] = useState(API_DEFAULT);
  const api = useMemo(() => new SylphApi(apiUrl), [apiUrl]);
  const [connection, setConnection] = useState<TaskState | "checking">("idle");
  const [connectionMessage, setConnectionMessage] = useState("等待环境检测");
  const [health, setHealth] = useState<BackendHealth | null>(null);
  const [agent, setAgent] = useState<GenerationAgentContract | null>(null);
  const [ragStats, setRagStats] = useState<RagStats | null>(null);
  const [graph, setGraph] = useState<ObligationGraph | null>(null);
  const [recentTasks, setRecentTasks] = useState<RecentTask[]>([]);
  const [historyStorageError, setHistoryStorageError] = useState("");
  const [diagnosticError, setDiagnosticError] = useState("");
  const [capabilitySmoke, setCapabilitySmoke] = useState<CapabilitySmoke | null>(null);
  const [capabilitySmokeState, setCapabilitySmokeState] = useState<TaskState>("idle");
  const [importTaskId, setImportTaskId] = useState("");

  const [ragQuery, setRagQuery] = useState("Tamarin 中如何构造非空的认证执行轨迹？");
  const [ragObligations, setRagObligations] = useState<string[]>(["O_proof"]);
  const [ragCategories, setRagCategories] = useState<string[]>([]);
  const [ragTopK, setRagTopK] = useState(3);
  const [ragMaxHits, setRagMaxHits] = useState(8);
  const [ragGraphEnabled, setRagGraphEnabled] = useState(false);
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
  const [generationMode, setGenerationMode] = useState("vost_cot");
  const [generationRequest, setGenerationRequest] = useState<GenerationRequest | null>(null);
  const [workflow, setWorkflow] = useState<GenerationWorkflow | null>(null);
  const [generationState, setGenerationState] = useState<TaskState>("idle");
  const [generationError, setGenerationError] = useState("");
  const [paidConfirmed, setPaidConfirmed] = useState(false);
  const [maxRounds, setMaxRounds] = useState(3);
  const [generationTimeout, setGenerationTimeout] = useState(180);
  const [extraInstruction, setExtraInstruction] = useState("");
  const [generationElapsed, setGenerationElapsed] = useState(0);
  const [generationLane, setGenerationLane] = useState<GenerationLane>("semantic_action");

  const [semanticActionEnvironment, setSemanticActionEnvironment] = useState<Record<string, unknown> | null>(null);
  const [semanticActionEnvironmentName, setSemanticActionEnvironmentName] = useState("");
  const [semanticActionRequirementMode, setSemanticActionRequirementMode] = useState<"signature_goal" | "derive" | "import" | "frozen">("signature_goal");
  const [frozenDocumentModel, setFrozenDocumentModel] = useState<FrozenDocumentModel | null>(null);
  const [clarifiedRequirements, setClarifiedRequirements] = useState<ClarificationRecord | null>(null);
  const [hostTaskId, setHostTaskId] = useState("");
  const [semanticActionProtocolId, setSemanticActionProtocolId] = useState("OpenProtocol");
  const [semanticActionProofTimeout, setSemanticActionProofTimeout] = useState(180);
  const [candidateProvider, setCandidateProvider] = useState<"compiler" | "v7_lora">("compiler");
  const [loraRequirementPlan, setLoraRequirementPlan] = useState<Record<string, unknown> | null>(null);
  const [loraMaxTokens, setLoraMaxTokens] = useState(2048);
  const [loraMaxRepairs, setLoraMaxRepairs] = useState(1);
  const [loraAvailable, setLoraAvailable] = useState(false);
  const [semanticActionRetrievalScope, setSemanticActionRetrievalScope] = useState<"public_and_atomic" | "atomic_only">("public_and_atomic");
  const [semanticActionWorkflow, setSemanticActionWorkflow] = useState<SemanticActionWorkflow | null>(null);
  const [semanticActionState, setSemanticActionState] = useState<TaskState>("idle");
  const [semanticActionError, setSemanticActionError] = useState("");
  const [semanticActionFidelityEvidence, setSemanticActionFidelityEvidence] = useState("");

  const [semanticWorkflow, setSemanticWorkflow] = useState<SemanticV3Workflow | null>(null);
  const [semanticState, setSemanticState] = useState<TaskState>("idle");

  const [protocolSketches, setProtocolSketches] = useState<ProtocolSketch[]>([]);
  const [selectedSketchId, setSelectedSketchId] = useState("signed_delivery/v1");
  const [sketchCompletion, setSketchCompletion] = useState<Record<string, string>>({});
  const [sketchTimeout, setSketchTimeout] = useState(180);
  const [sketchWorkflow, setSketchWorkflow] = useState<SketchWorkflow | null>(null);
  const [sketchState, setSketchState] = useState<TaskState>("idle");
  const [sketchError, setSketchError] = useState("");

  const [directTheoryName, setDirectTheoryName] = useState("OnlineProtocol");
  const [directRequirement, setDirectRequirement] = useState(
    "Alice 生成新鲜 nonce 发送给 Bob。Bob 使用长期签名密钥签名 nonce、双方身份与会话上下文并返回。Alice 验证签名后接受。",
  );
  const [directSecurityProperties, setDirectSecurityProperties] = useState("authentication");
  const directRequiredActions = useMemo(() => {
    const properties = new Set(
      directSecurityProperties.split("\n").map((item) => item.trim()).filter(Boolean),
    );
    const actions = ["ProtocolStart/3", "MessageSent/4", "ProtocolComplete/5"];
    if (properties.has("authentication")) actions.push("Running/5", "Commit/5");
    if (properties.has("secrecy") || properties.has("forward_secrecy")) actions.push("Secret/5");
    if (properties.has("forward_secrecy")) actions.push("RevealLTK/1");
    return actions.join("\n");
  }, [directSecurityProperties]);
  const [directMaxCalls, setDirectMaxCalls] = useState(24);
  const [directMaxRejected, setDirectMaxRejected] = useState(6);
  const [directTimeout, setDirectTimeout] = useState(180);
  const [directProvider, setDirectProvider] = useState<"codex_app_cli" | "deepseek">("codex_app_cli");
  const [directReasoningEffort, setDirectReasoningEffort] = useState<"low" | "medium" | "high" | "xhigh">("low");
  const directRagEnabled = true;
  const [directBenchmarkMode, setDirectBenchmarkMode] = useState(false);
  const [directEvaluationCaseId, setDirectEvaluationCaseId] = useState("");
  const [directExcludedSourceHashes, setDirectExcludedSourceHashes] = useState("");
  const [directPaidConfirmed, setDirectPaidConfirmed] = useState(false);
  const [directWorkflow, setDirectWorkflow] = useState<DirectGenerationWorkflow | null>(null);
  const [directState, setDirectState] = useState<TaskState>("idle");
  const [directError, setDirectError] = useState("");
  const [directFidelityEvidence, setDirectFidelityEvidence] = useState("");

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
    || [ragState, semanticActionState, sketchState, generationState, directState, searchState, verifyState, attemptState, capabilitySmokeState].some((state) =>
      ["submitting", "queued", "running", "pausing", "cancelling", "validating"].includes(state),
    );

  const addTask = useCallback((task: RecentTask, result?: StrictVerdictCarrier) => {
    const entry = result ? { ...task, unified_verdict: result.unified_verdict, execution_state: result.execution_state } : task;
    setRecentTasks((current) => {
      const next = [entry, ...current.filter((item) => item.id !== task.id)].slice(0, 30);
      try { localStorage.setItem(HISTORY_KEY, JSON.stringify(next)); }
      catch { /* A browser history index cannot interrupt current backend progress. */ }
      return next;
    });
  }, []);

  const refreshSemanticAction = useTaskPolling({api, id: semanticActionWorkflow?.workflow_id, state: semanticActionWorkflow?.state,
    load: (id, signal) => api.getSemanticActionWorkflow(id, signal), timeoutMs: 86_400_000,
    onUpdate: value => {setSemanticActionWorkflow(value); setSemanticActionState(value.state);
      addTask({id: value.workflow_id, kind: "semantic_action", label: "语义动作规范主链", state: value.state, createdAt: value.created_at}, value);}, onError: setSemanticActionError});
  const refreshSketch = useTaskPolling({api, id: sketchWorkflow?.workflow_id, state: sketchWorkflow?.state,
    load: (id, signal) => api.getSketchWorkflow(id, signal),
    onUpdate: value => {setSketchWorkflow(value); setSketchState(value.state);
      addTask({id: value.workflow_id, kind: "sketch", label: "协议草图证明", state: value.state, createdAt: value.created_at}, value);}, onError: setSketchError});
  const refreshDirect = useTaskPolling({api, id: directWorkflow?.workflow_id, state: directWorkflow?.state,
    load: (id, signal) => api.getDirectWorkflow(id, signal),
    onUpdate: value => {setDirectWorkflow(value); setDirectState(value.state);
      addTask({id: value.workflow_id, kind: "direct", label: "在线语义生成", state: value.state, createdAt: value.created_at}, value);}, onError: setDirectError});
  const refreshWorkflow = useTaskPolling({api, id: workflow?.workflow_id, state: workflow?.state,
    load: (id, signal) => api.getWorkflow(id, signal),
    onUpdate: value => {setWorkflow(value); setGenerationState(value.state);
      addTask({id: value.workflow_id, kind: "workflow", label: "义务引导工作流", state: value.state, createdAt: value.created_at}, value);}, onError: setGenerationError});
  const refreshVerification = useTaskPolling({api, id: job?.job_id, state: job?.state,
    load: (id, signal) => api.getJob(id, signal), timeoutMs: 930_000,
    onUpdate: value => {setJob(value); setVerifyState(value.state);}, onError: setVerifyError});

  useEffect(() => {
    queueMicrotask(() => {
      try {
        const savedUrl = localStorage.getItem(API_KEY);
        if (savedUrl) setApiUrl(savedUrl);
        const parsed = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]") as RecentTask[];
        if (Array.isArray(parsed)) setRecentTasks(parsed.slice(0, 30).map(invalidateCachedVerdict));
      } catch {
        setHistoryStorageError("本机历史缓存不可用；当前输入和后台任务仍保留，可从后端读取历史。");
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
      const offline = currentHealth.execution_mode === "offline_inspection";
      if (offline) { setAgent(null); setRagStats(null); setGraph(null); }
      const results = await Promise.allSettled([
        offline ? Promise.reject(new Error("offline inspection")) : api.getGenerationAgent(),
        offline ? Promise.reject(new Error("offline inspection")) : api.getRagStats(),
        offline ? Promise.reject(new Error("offline inspection")) : api.getObligationGraph(),
        api.getHistory({ limit: 50 }),
        api.getProtocolSketches(),
      ]);
      if (results[0].status === "fulfilled") setAgent(results[0].value);
      if (results[1].status === "fulfilled") setRagStats(results[1].value);
      if (results[2].status === "fulfilled") {
        const obligationGraph = results[2].value;
        setGraph(obligationGraph);
        setSelectedObligation((value) => value || obligationGraph.root_leaf_obligations[0] || "");
      }
      if (results[3].status === "fulfilled") {
        const kindMap: Record<string, RecentTask["kind"]> = {
          protocol_sketch_workflow: "sketch",
          semantic_action_workflow: "semantic_action",
          semantic_v3_workflow: "semantic_v3",
          generation_workflow: "workflow", generation_request: "generation",
          direct_generation_workflow: "direct",
          benchmark_job: "benchmark", obligation_attempt: "attempt", verifier_search: "search",
          capability_smoke: "capability",
        };
        const labelMap: Record<string, string> = {
          protocol_sketch_workflow: "协议草图证明",
          semantic_action_workflow: "语义动作规范主链",
          semantic_v3_workflow: "v3 历史记录（只读）",
          generation_workflow: "完整协议工作流",
          direct_generation_workflow: "严格在线工作流",
          generation_request: "生成请求",
          benchmark_job: "基准验证",
          obligation_attempt: "义务认证",
          verifier_search: "验证器引导搜索",
          capability_smoke: "能力验收",
        };
        const restored = results[3].value.items.map((item) => ({
          id: item.type === "verifier_search" ? item.id.replace(/:search$/, "") : item.id,
          kind: kindMap[item.type], label: labelMap[item.type] ?? item.type.replaceAll("_", " "),
          state: item.state, createdAt: item.created_at,
          unified_verdict: item.unified_verdict, execution_state: item.execution_state,
        })).filter((item) => Boolean(item.kind));
        setRecentTasks(restored);
        try { localStorage.setItem(HISTORY_KEY, JSON.stringify(restored.slice(0, 30))); }
        catch { setHistoryStorageError("本机历史缓存无法写入；当前输入和后台任务仍保留。"); }
      }
      if (results[4].status === "fulfilled") setProtocolSketches(results[4].value.items);
      const partialFailures = results.filter((result) => result.status === "rejected");
      setConnection(currentHealth.status === "ok" && !partialFailures.length ? "succeeded" : "degraded");
      setConnectionMessage(
        offline ? "离线展示模式：模型和证明任务禁用；可以查看公开准备与回放。" : partialFailures.length
          ? `API 已连接，但 ${partialFailures.length} 个模块接口未就绪。`
          : currentHealth.status === "degraded"
            ? `API 已连接；部分验证能力失败关闭 · schema ${currentHealth.schema_version}`
            : `验证环境可用 · schema ${currentHealth.schema_version}`,
      );
      try { localStorage.setItem(API_KEY, apiUrl.trim()); }
      catch { setHistoryStorageError("本机历史缓存无法写入；当前输入和后台任务仍保留。"); }
    } catch (error) {
      setConnection("failed");
      setConnectionMessage(errorMessage(error));
      setDiagnosticError(errorMessage(error));
    }
  }, [api, apiUrl, setSelectedObligation]);

  useEffect(() => {
    const timer = window.setTimeout(() => void connect(), 0);
    return () => window.clearTimeout(timer);
  }, [connect]);

  useEffect(() => {
    const providers = health?.capabilities.direct_generation_providers ?? [];
    const timer = window.setTimeout(() => {
      setDirectProvider((current) => {
        if (providers.includes(current)) return current;
        if (providers.includes("codex_app_cli")) return "codex_app_cli";
        return "deepseek";
      });
    }, 0);
    return () => window.clearTimeout(timer);
  }, [health]);

  const selectedSketch = useMemo(
    () => protocolSketches.find((item) => item.sketch_id === selectedSketchId)
      ?? (sketchWorkflow?.sketch?.sketch_id === selectedSketchId ? sketchWorkflow.sketch : null)
      ?? protocolSketches[0]
      ?? null,
    [protocolSketches, selectedSketchId, sketchWorkflow],
  );

  const effectiveSketchCompletion = useMemo(() => Object.fromEntries(
    (selectedSketch?.holes ?? []).map((hole) => [
      hole.id,
      sketchCompletion[hole.id] && (
        hole.kind !== "enum" || hole.allowed_values?.includes(sketchCompletion[hole.id])
      ) ? sketchCompletion[hole.id] : hole.default,
    ]),
  ), [selectedSketch, sketchCompletion]);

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
        graph_enabled: ragGraphEnabled,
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

  async function runSketchWorkflow() {
    const ticket = ++selectionSerial.current;
    if (!selectedSketch) {
      setSketchError("后端没有返回可用的协议草图。");
      return;
    }
    setSketchState("submitting");
    setSketchError("");
    setSketchWorkflow(null);

    try {
      const started = await api.startSketchWorkflow({
        sketch_id: selectedSketch.sketch_id,
        completion: effectiveSketchCompletion,
        timeout_seconds: sketchTimeout,
      });
      if (ticket !== selectionSerial.current) return;
      setSketchWorkflow(started);
      setSketchState(started.state);
      addTask({ id: started.workflow_id, kind: "sketch", label: "协议草图证明", state: started.state, createdAt: started.created_at }, started);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      if (error instanceof DOMException && error.name === "AbortError") return;
      setSketchState("failed");
      setSketchError(errorMessage(error));
    }
  }

  async function loadSemanticActionEnvironment(file?: File) {
    if (!file) return;
    setSemanticActionError("");
    try {
      const parsed = JSON.parse(await file.text()) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Requirement Environment 必须是 JSON object。");
      }
      const value = parsed as Record<string, unknown>;
      if (value.schema_version !== "sylph-tr.requirement-environment/1.0" || typeof value.protocol_id !== "string") {
        throw new Error("文件不是受支持的 Requirement Environment v1。");
      }
      setSemanticActionEnvironment(value);
      setSemanticActionEnvironmentName(file.name);
    } catch (error) {
      setSemanticActionEnvironment(null);
      setSemanticActionEnvironmentName("");
      setSemanticActionError(errorMessage(error));
    }
  }

  async function loadFrozenDocumentModel(file?: File) {
    if (!file) return;
    setSemanticActionError("");
    try {
      const value = parseFrozenDocumentModel(JSON.parse(await file.text()));
      setFrozenDocumentModel(value);
      setSemanticActionEnvironment(value.requirement_environment);
      setNaturalLanguage(value.natural_language);
    } catch (error) {
      setFrozenDocumentModel(null);
      setSemanticActionError(errorMessage(error));
    }
  }

  function restoreSemanticActionInput(value: SemanticActionWorkflow, editRevision: number) {
    if (editRevision !== sourceEditRevision.current) {setSemanticActionError("读取任务期间需求已修改，已保留当前输入；运行记录仍按后端显示。"); return;}
    const candidate = value.options.candidate_generation;
    setCandidateProvider(candidate?.provider ?? "compiler");
    setLoraRequirementPlan(value.input.candidate_requirement_plan ?? null);
    if (candidate?.provider === "v7_lora") {setLoraMaxTokens(candidate.max_new_tokens); setLoraMaxRepairs(candidate.max_repairs);}
    setSemanticActionEnvironment(value.input.requirement_environment);
    setNaturalLanguage(value.input.natural_language);
    if (value.input.fixed_semantic_action_plan) {
      setSemanticActionRequirementMode("frozen");
      setFrozenDocumentModel(parseFrozenDocumentModel({
        task_mode: value.options.task_mode, natural_language: value.input.natural_language,
        requirement_environment: value.input.requirement_environment,
        fixed_semantic_action_plan: value.input.fixed_semantic_action_plan,
        document_contract: value.input.document_contract,
      }));
    } else {
      setFrozenDocumentModel(null);
      setSemanticActionRequirementMode(value.options.signature_goal_mode || value.input.signature_goal ? "signature_goal" : "import");
    }
  }

  const requiresRequirementReview = !hostTaskId.trim() && ["signature_goal", "derive"].includes(semanticActionRequirementMode);
  let requirementReviewReady = !requiresRequirementReview;
  if (requiresRequirementReview) {
    try {
      reviewedNaturalLanguageInput(clarifiedRequirements, naturalLanguage, hostTaskId, semanticActionRequirementMode, semanticActionProtocolId);
      requirementReviewReady = true;
    } catch { requirementReviewReady = false; }
  }

  async function runSemanticActionWorkflow() {
    const ticket = ++selectionSerial.current;
    let clarifiedInput: Record<string, unknown> = {};
    let candidateInput: Record<string, unknown> = {};
    try {
      clarifiedInput = reviewedNaturalLanguageInput(clarifiedRequirements, naturalLanguage, hostTaskId, semanticActionRequirementMode, semanticActionProtocolId);
      if (clarifiedRequirements) {
        if (semanticActionRequirementMode !== "derive" && !(clarifiedRequirements.review_kind === "protocol_requirement_outline" && semanticActionRequirementMode === "signature_goal")) throw new Error("已应用澄清的需求须使用完整需求语义入口，或显式取消应用后开始其他任务。");
        clarifiedInput = clarifiedWorkflowInput(clarifiedRequirements, naturalLanguage, hostTaskId);
      }
      candidateInput = loraCandidateInput(candidateProvider, clarifiedRequirements?.semantic_plan ?? loraRequirementPlan,
        {maxNewTokens: loraMaxTokens, timeoutSeconds: 900, maxRepairs: loraMaxRepairs}, semanticActionRequirementMode);
      if (candidateProvider === "v7_lora" && !loraAvailable) throw new Error("本机 V7 模型尚未就绪，请查看模型状态。");
    } catch (error) {
      if (ticket !== selectionSerial.current) return; setSemanticActionError(errorMessage(error)); return; }
    if (semanticActionRequirementMode === "frozen" && !frozenDocumentModel) {
      setSemanticActionError("请先导入包含完整来源合同的固定模型文件。");
      return;
    }
    if (semanticActionRequirementMode === "import" && !semanticActionEnvironment) {
      setSemanticActionError("请先导入由需求阶段输出的 Requirement Environment JSON。");
      return;
    }
    if (semanticActionRequirementMode !== "import" && semanticActionRequirementMode !== "frozen" && !/^[A-Za-z][A-Za-z0-9_]*$/.test(semanticActionProtocolId)) {
      setSemanticActionError("协议 ID 必须是以英文字母开头的 ASCII 标识符。");
      return;
    }
    setSemanticActionState("submitting");
    setSemanticActionError("");
    setSemanticActionWorkflow(null);

    try {
      const started = await api.startSemanticActionWorkflow({ ...(semanticActionRequirementMode === "frozen" && frozenDocumentModel
        ? frozenDocumentModelRequest(frozenDocumentModel, semanticActionProofTimeout) : {
        natural_language: naturalLanguage,
        ...(semanticActionRequirementMode === "import"
          ? { requirement_environment: semanticActionEnvironment }
          : { protocol_id: semanticActionProtocolId,
              ...(semanticActionRequirementMode === "signature_goal" ? { signature_goal_mode: true } : {}) }),
        provider: directProvider,
        model: directProvider === "codex_app_cli" ? health?.capabilities.codex_app_model ?? "gpt-5.6-sol" : health?.capabilities.deepseek_model ?? "deepseek-chat",
        reasoning_effort: directReasoningEffort,
        proof_timeout_seconds: semanticActionProofTimeout,
        rule_seal_timeout_seconds: Math.min(semanticActionProofTimeout, 600),
        static_timeout_seconds: Math.min(semanticActionProofTimeout, 600),
        benchmark_mode: false,
        excluded_family_ids: [],
        executable_operator_mode: true,
        retrieval_scope: semanticActionRetrievalScope,
      }), ...clarifiedInput, ...candidateInput, ...(hostTaskId.trim() ? { host_task_id: hostTaskId.trim() } : {}) });
      if (ticket !== selectionSerial.current) return;
      setSemanticActionWorkflow(started);
      setSemanticActionState(started.state);
      addTask({ id: started.workflow_id, kind: "semantic_action", label: "语义动作规范主链", state: started.state, createdAt: started.created_at }, started);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      if (error instanceof DOMException && error.name === "AbortError") return;
      setSemanticActionState("failed");
      setSemanticActionError(errorMessage(error));
    }
  }

  async function cancelSemanticActionWorkflow() {
    const ticket = selectionSerial.current;
    if (!semanticActionWorkflow) return;
    try {
      const value = await api.cancelSemanticActionWorkflow(semanticActionWorkflow.workflow_id);
      if (ticket !== selectionSerial.current) return;
      refreshSemanticAction();

      setSemanticActionWorkflow(value);
      setSemanticActionState(value.state);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      setSemanticActionError(errorMessage(error));
    }
  }

  async function submitSemanticActionFidelityEvidence() {
    if (!semanticActionWorkflow || fidelityPending.current) return;
    fidelityPending.current = true;
    const ticket = selectionSerial.current;
    setSemanticActionError("");
    setFidelityBusy(true);
    try {
      const parsed = parseFidelityEnvelope(semanticActionFidelityEvidence);
      const value = await api.submitSemanticActionFidelity(semanticActionWorkflow.workflow_id, parsed);
      if (ticket !== selectionSerial.current) return;
      setSemanticActionWorkflow(value);
      setSemanticActionState(value.state);
    } catch (error) {
      if (ticket === selectionSerial.current) setSemanticActionError(errorMessage(error));
    } finally { fidelityPending.current = false; setFidelityBusy(false); }
  }

  async function cancelSketchWorkflow() {
    const ticket = selectionSerial.current;
    if (!sketchWorkflow) return;
    try {
      const value = await api.cancelSketchWorkflow(sketchWorkflow.workflow_id);
      if (ticket !== selectionSerial.current) return;
      refreshSketch();

      setSketchWorkflow(value);
      setSketchState(value.state);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      setSketchError(errorMessage(error));
    }
  }

  async function retrySketchWorkflow() {
    const ticket = ++selectionSerial.current;
    if (!sketchWorkflow) return;

    setSketchError("");
    try {
      const started = await api.retrySketchWorkflow(sketchWorkflow.workflow_id);
      if (ticket !== selectionSerial.current) return;
      setSketchWorkflow(started);
      setSketchState(started.state);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      if (error instanceof DOMException && error.name === "AbortError") return;
      setSketchState("failed");
      setSketchError(errorMessage(error));
    }
  }

  async function runWorkflow() {
    const ticket = ++selectionSerial.current;
    if (!paidConfirmed) {
      setGenerationError("请先确认工作流会调用后端配置的付费模型。");
      return;
    }
    setGenerationState("submitting");
    setGenerationError("");
    setGenerationRequest(null);
    setWorkflow(null);
    setGenerationElapsed(0);

    try {
      const started = await api.post<GenerationWorkflow>("/api/generation-workflows", {
        ...generationInput(),
        workflow_kind: "typed_dsl",
        max_rounds: maxRounds,
        timeout_seconds: generationTimeout,
        provider: directProvider,
        model: directProvider === "codex_app_cli"
          ? health?.capabilities.codex_app_model ?? "gpt-5.6-sol"
          : health?.capabilities.deepseek_model ?? agent?.deepseek_run?.model ?? "deepseek-chat",
        reasoning_effort: directReasoningEffort,
        reasoning_mode: generationMode,
        extra_instruction: extraInstruction,
        model_call_budget: maxModelCalls,
        tamarin_call_budget: maxTamarinCalls,
      });
      if (ticket !== selectionSerial.current) return;
      setWorkflow(started);
      setGenerationState(started.state);
      addTask({ id: started.workflow_id, kind: "workflow", label: "义务引导工作流", state: started.state, createdAt: started.created_at }, started);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      if (error instanceof DOMException && error.name === "AbortError") return;
      setGenerationState("failed");
      setGenerationError(errorMessage(error));
    }
  }

  async function cancelWorkflow() {
    const ticket = selectionSerial.current;
    if (!workflow) return;
    setGenerationError("");
    try {
      const value = await api.cancelWorkflow(workflow.workflow_id);
      if (ticket !== selectionSerial.current) return;
      refreshWorkflow();

      setWorkflow(value);
      setGenerationState(value.state);
      addTask({ id: value.workflow_id, kind: "workflow", label: "义务引导工作流", state: value.state, createdAt: value.created_at }, value);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      setGenerationError(errorMessage(error));
    }
  }

  async function retryWorkflow() {
    const ticket = ++selectionSerial.current;
    if (!workflow || !paidConfirmed) {
      setGenerationError("重试会重新调用付费模型，请先确认付费调用。");
      return;
    }

    setGenerationError("");
    try {
      const started = await api.retryWorkflow(workflow.workflow_id);
      if (ticket !== selectionSerial.current) return;
      setWorkflow(started);
      setGenerationState(started.state);
      addTask({ id: started.workflow_id, kind: "workflow", label: `重试 ${started.retry_of?.slice(0, 8) ?? "workflow"}`, state: started.state, createdAt: started.created_at }, started);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      if (error instanceof DOMException && error.name === "AbortError") return;
      setGenerationError(errorMessage(error));
    }
  }

  function parseDirectSecurityProperties() {
    const allowed = new Set(["authentication", "secrecy", "forward_secrecy"]);
    const rows = directSecurityProperties.split("\n").map((item) => item.trim()).filter(Boolean);
    if (!rows.length || rows.some((row) => !allowed.has(row))) {
      throw new Error("安全性质必须逐行填写 authentication、secrecy 或 forward_secrecy。");
    }
    return [...new Set(rows)];
  }

  function parseExcludedSourceHashes() {
    const rows = directExcludedSourceHashes.split("\n").map((item) => item.trim().toLowerCase()).filter(Boolean);
    if (rows.some((row) => !/^[0-9a-f]{64}$/.test(row))) {
      throw new Error("排除源哈希必须是每行一个 64 位 SHA-256。");
    }
    if (directBenchmarkMode && !rows.length) {
      throw new Error("正式 benchmark 必须提供同任务参考资料的精确源哈希。");
    }
    return [...new Set(rows)];
  }

  function openGenerationLane(lane: GenerationLane, copyRequirement = false) {
    if (copyRequirement && lane === "canonical") {
      const inferred: string[] = [];
      const goalText = securityGoals.toLowerCase();
      if (/认证|一致|agreement|auth/.test(goalText)) inferred.push("authentication");
      if (/保密|秘密|secrecy|secret/.test(goalText)) inferred.push("secrecy");
      if (/前向|forward|pfs/.test(goalText)) inferred.push("forward_secrecy");
      if (!inferred.length) inferred.push("authentication");
      const selected = [...new Set(inferred)];
      setDirectRequirement([
        naturalLanguage.trim(),
        `威胁模型：${threatModel.trim()}`,
        `安全目标：${securityGoals.trim()}`,
        modelingNotes.trim() ? `建模约束：${modelingNotes.trim()}` : "",
      ].filter(Boolean).join("\n\n"));
      setDirectSecurityProperties(selected.join("\n"));
    } else if (copyRequirement && lane === "protocol") {
      setNaturalLanguage(directRequirement.trim());
    }
    setGenerationLane(lane);
    setView("generate");
  }

  async function runDirectWorkflow() {
    const ticket = ++selectionSerial.current;
    if (!directPaidConfirmed) {
      setDirectError("请先确认循环会多次调用所选模型。");
      return;
    }
    setDirectState("submitting");
    setDirectError("");
    setDirectWorkflow(null);

    try {
      const started = await api.startDirectWorkflow({
        theory_name: directTheoryName.trim(),
        natural_language: directRequirement.trim(),
        security_properties: parseDirectSecurityProperties(),
        max_model_calls: directMaxCalls,
        max_rejected_proposals: directMaxRejected,
        timeout_seconds: directTimeout,
        provider: directProvider,
        model: directProvider === "codex_app_cli"
          ? health?.capabilities.codex_app_model ?? "gpt-5.6-sol"
          : health?.capabilities.deepseek_model ?? "deepseek-chat",
        reasoning_effort: directReasoningEffort,
        rag_enabled: directRagEnabled,
        benchmark_mode: directBenchmarkMode,
        evaluation_case_id: directEvaluationCaseId.trim(),
        retrieval_excluded_source_sha256: parseExcludedSourceHashes(),
        paid_provider_confirmed: true,
      });
      if (ticket !== selectionSerial.current) return;
      setDirectWorkflow(started);
      setDirectState(started.state);
      addTask({ id: started.workflow_id, kind: "direct", label: "在线语义生成", state: started.state, createdAt: started.created_at }, started);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      if (error instanceof DOMException && error.name === "AbortError") return;
      setDirectState("failed");
      setDirectError(errorMessage(error));
    }
  }

  async function cancelDirectWorkflow() {
    const ticket = selectionSerial.current;
    if (!directWorkflow) return;
    setDirectError("");
    try {
      const value = await api.cancelDirectWorkflow(directWorkflow.workflow_id);
      if (ticket !== selectionSerial.current) return;
      refreshDirect();

      setDirectWorkflow(value);
      setDirectState(value.state);
      addTask({ id: value.workflow_id, kind: "direct", label: "在线语义生成", state: value.state, createdAt: value.created_at }, value);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      setDirectError(errorMessage(error));
    }
  }

  async function submitDirectFidelityEvidence() {
    const ticket = selectionSerial.current;
    if (!directWorkflow) return;
    setDirectError("");
    try {
      const parsed: unknown = JSON.parse(directFidelityEvidence);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("语义保真证据必须是一个 JSON 对象。");
      }
      const value = await api.submitDirectSemanticFidelity(
        directWorkflow.workflow_id,
        parsed as Record<string, unknown>,
      );
      if (ticket !== selectionSerial.current) return;
      setDirectWorkflow(value);
      setDirectState(value.state);
      addTask({ id: value.workflow_id, kind: "direct", label: "在线语义生成", state: value.state, createdAt: value.created_at }, value);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      setDirectError(errorMessage(error));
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
    const ticket = ++selectionSerial.current;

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
        if (ticket !== selectionSerial.current) return;
      } else {
        const candidate = await candidatePayload();
        started = await api.post<Job>(verifyMode === "generic" ? "/api/checks" : "/api/candidate-runs", {
          candidate,
          timeout_seconds: verifyTimeout,
          ...(verifyMode === "candidate" ? { case_id: caseId, jobs: 1 } : {}),
        });
        if (ticket !== selectionSerial.current) return;
      }
      setJob(started);
      setVerifyState(started.state);
      addTask({ id: started.job_id, kind: verifyMode === "self_test" ? "benchmark" : "check", label: verifyMode, state: started.state, createdAt: started.created_at ?? new Date().toISOString() });
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      if (error instanceof DOMException && error.name === "AbortError") {
        return;
      } else {
        setVerifyState("failed");
        setVerifyError(errorMessage(error));
      }
    }
  }

  async function cancelVerification() {
    const ticket = selectionSerial.current;
    if (!job) return;
    setVerifyError("");
    try {
      const value = await api.cancelJob(job.job_id);
      if (ticket !== selectionSerial.current) return;
      refreshVerification();

      setJob(value);
      setVerifyState(value.state);
      addTask({ id: value.job_id, kind: value.mode === "self_test" ? "benchmark" : "check", label: value.mode ?? "verification", state: value.state, createdAt: value.created_at ?? new Date().toISOString() });
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      setVerifyError(errorMessage(error));
    }
  }

  async function fillHashes() {
    const model = candidateText.trim() || generationRequest?.agent_result?.model_spthy || workflow?.model_spthy || "";
    if (!model) {
      setAttemptError("请先提供候选模型。");
      return;
    }
    const modelDigest = await sha256(model);
    setModelHash(modelDigest);
    setSourceHash(await sha256(naturalLanguage));
    setIrHash(generationRequest?.agent_result?.ir_sha256 || await sha256(JSON.stringify(generationInput())));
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
        content: candidateText || generationRequest?.agent_result?.model_spthy || workflow?.model_spthy || candidateSummary,
      });
      setAttempt(value);
      setAttemptState("succeeded");
    } catch (error) {
      setAttemptState("failed");
      setAttemptError(errorMessage(error));
    }
  }

  async function restoreTask(task: RecentTask) {
    const editRevision = sourceEditRevision.current;
    const ticket = ++selectionSerial.current;
    setPaidConfirmed(false); setDirectPaidConfirmed(false); setClarifiedRequirements(null);
    setDiagnosticError("");
    try {
      if (task.kind === "check" || task.kind === "benchmark") {
        const value = await api.getJob(task.id);
        if (ticket !== selectionSerial.current) return;
        setJob(value);
        setVerifyState(value.state);
        setView("verify");
      } else if (task.kind === "workflow" || task.kind === "sketch" || task.kind === "semantic_action" || task.kind === "semantic_v3") {
        const value = await api.getCanonicalWorkflow(task.id);
        if (ticket !== selectionSerial.current) return;
        setGenerationRequest(null);
        if (value.workflow_kind === "semantic_v3") {
          setSemanticWorkflow(value);
          setSemanticState(value.state);
          setGenerationLane("semantic_v3");
        } else if (value.workflow_kind === "sketch") {
          setSketchWorkflow(value);
          setSketchState(value.state);
          setSelectedSketchId(value.input.sketch_id);
          setSketchCompletion(value.input.completion);
          setGenerationLane("sketch");
        } else if (value.workflow_kind === "online") {
          setDirectWorkflow(value);
          setDirectState(value.state);
          setGenerationLane("canonical");
        } else if (value.workflow_kind === "semantic_action") {
          setSemanticActionWorkflow(value);
          setSemanticActionState(value.state);
          restoreSemanticActionInput(value, editRevision);
          setGenerationLane("semantic_action");
        } else {
          setWorkflow(value as GenerationWorkflow);
          setGenerationState(value.state);
          setGenerationLane("protocol");
        }
        setView("generate");
      } else if (task.kind === "direct") {
        const value = await api.getDirectWorkflow(task.id);
        if (ticket !== selectionSerial.current) return;
        setDirectWorkflow(value);
        setDirectState(value.state);
        setGenerationLane("canonical");
        setView("generate");
      } else if (task.kind === "generation" || task.kind === "search") {
        const value = await api.getGenerationRequest(task.id);
        if (ticket !== selectionSerial.current) return;
        setWorkflow(null);
        setGenerationRequest(value);
        if (task.kind === "search") {
          setSearchState(value.agent_result ? "succeeded" : "unknown");
          setGenerationMode("verifier_guided_search");
        } else setGenerationState(value.agent_result ? "succeeded" : "idle");
        setGenerationLane("protocol");
        setView("generate");
      } else if (task.kind === "capability") {
        const value = await api.getCapabilitySmoke(task.id);
        if (ticket !== selectionSerial.current) return;
        setCapabilitySmoke(value);
        setCapabilitySmokeState(value.state);
        setView("diagnostics");
      } else {
        const value = await api.getAttempt(task.id);
        if (ticket !== selectionSerial.current) return;
        setAttempt(value);
        setView("obligations");
      }
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      setDiagnosticError(errorMessage(error));
    }
  }

  async function importExternalTask() {
    const editRevision = sourceEditRevision.current;
    const ticket = ++selectionSerial.current;
    const id = importTaskId.trim().replace(/:search$/, "");
    if (!/^[0-9a-f]{16}$|^[0-9a-f]{24}$/.test(id)) {
      setDiagnosticError("请输入 16 或 24 位小写十六进制任务 ID。");
      return;
    }
    setPaidConfirmed(false); setDirectPaidConfirmed(false); setClarifiedRequirements(null);
    setDiagnosticError("");
    if (id.length === 16) {
      await restoreTask({ id, kind: "benchmark", label: "外部验证任务", state: "unknown", createdAt: "" });
      return;
    }
    for (const kind of ["workflow", "generation", "attempt"] as const) {
      try {
        if (kind === "workflow") {
          const value = await api.getCanonicalWorkflow(id);
          if (ticket !== selectionSerial.current) return;
          setGenerationRequest(null);
          if (value.workflow_kind === "semantic_v3") {
            setSemanticWorkflow(value); setSemanticState(value.state); setGenerationLane("semantic_v3");
          } else if (value.workflow_kind === "sketch") {
            setSketchWorkflow(value); setSketchState(value.state); setSelectedSketchId(value.input.sketch_id); setSketchCompletion(value.input.completion); setGenerationLane("sketch");
          } else if (value.workflow_kind === "online") {
            setDirectWorkflow(value); setDirectState(value.state); setGenerationLane("canonical");
          } else if (value.workflow_kind === "semantic_action") {
            setSemanticActionWorkflow(value); setSemanticActionState(value.state); restoreSemanticActionInput(value, editRevision); setGenerationLane("semantic_action");
          } else {
            setWorkflow(value as GenerationWorkflow); setGenerationState(value.state); setGenerationLane("protocol");
          }
          setView("generate");
        } else if (kind === "generation") {
          const value = await api.getGenerationRequest(id);
          if (ticket !== selectionSerial.current) return;
          setGenerationRequest(value); setWorkflow(null); setGenerationLane("protocol"); setView("generate");
        } else {
          const value = await api.getAttempt(id);
          if (ticket !== selectionSerial.current) return;
          setAttempt(value); setView("obligations");
        }
        return;
      } catch (error) {
        if (ticket !== selectionSerial.current) return;
        if (!(error instanceof ApiError) || error.status !== 404) {setDiagnosticError(errorMessage(error)); return;}
        // Only an absent resource allows trying another public resource type.
      }
    }
    setDiagnosticError("后端未找到该任务 ID。");
  }

  const ragCheck = health?.checks.rag;
  const canonicalPublic = ragStats?.canonical_public ?? ragCheck?.canonical_public;
  const ttsReadiness = health?.capabilities.status_matrix?.verifier_guided_test_time_search;
  const canonicalReadiness = health?.capabilities.status_matrix?.canonical_typed_dsl_workflow;
  const directReadiness = health?.capabilities.readiness?.direct_tamarin_generation;
  const generatedModel = workflow?.model_spthy || generationRequest?.agent_result?.model_spthy || "";
  const directModel = directWorkflow?.rendered?.source ?? "";
  const pipeline = workflow?.pipeline ?? null;
  const semanticActionVerdict = workflowResultDisplay(semanticActionWorkflow);
  const sketchVerdict = workflowResultDisplay(sketchWorkflow);
  const directVerdict = workflowResultDisplay(directWorkflow);
  const selectedRagHit = ragResult?.hits[selectedHit];
  const searchData = generationRequest?.agent_result?.test_time_search ?? workflow?.search_dag ?? null;
  const repairData = workflow?.cegis ?? workflow?.repair_diagnosis ?? generationRequest?.agent_result?.repair_diagnosis ?? null;
  const generationLaneState = generationLane === "semantic_action"
    ? semanticActionState
    : generationLane === "semantic_v3"
      ? semanticState
      : generationLane === "sketch"
        ? sketchState
        : generationLane === "canonical"
          ? directState
    : generationState;
  const semanticActionDisplayEnvironment = (
    semanticActionEnvironment ?? semanticActionWorkflow?.input.requirement_environment ?? {}
  ) as Record<string, unknown>;
  const activeStrictWorkflow = generationLane === "semantic_action" ? semanticActionWorkflow
    : generationLane === "semantic_v3" ? null : generationLane === "sketch" ? sketchWorkflow
    : generationLane === "canonical" ? directWorkflow : workflow;
  async function downloadStrictModel(workflowId: string) {
    const ticket = selectionSerial.current;
    const showError = generationLane === "semantic_action" ? setSemanticActionError : generationLane === "sketch" ? setSketchError : generationLane === "canonical" ? setDirectError : setGenerationError;
    try {
      const {blob} = await api.downloadWorkflowModel(workflowId);
      if (ticket !== selectionSerial.current) return;
      const href = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = href; link.download = `${workflowId}-strict-model.spthy`;
      link.click(); window.setTimeout(() => URL.revokeObjectURL(href), 0);
    } catch (error) {
      if (ticket !== selectionSerial.current) return;
      showError(errorMessage(error));
      if (error instanceof ApiError && error.status === 409) {
        if (generationLane === "semantic_action") {setSemanticActionWorkflow(value => value && invalidateCachedVerdict(value)); refreshSemanticAction();}
        else if (generationLane === "sketch") {setSketchWorkflow(value => value && invalidateCachedVerdict(value)); refreshSketch();}
        else if (generationLane === "canonical") {setDirectWorkflow(value => value && invalidateCachedVerdict(value)); refreshDirect();}
        else {setWorkflow(value => value && invalidateCachedVerdict(value)); refreshWorkflow();}
      }
    }
  }
  const generationStudioHeader = <>
    {historyStorageError ? <p role="status" className="studio-cache-note">{historyStorageError}</p> : null}
    <SectionTitle eyebrow="PROTOCOL WORKSPACE" title="协议工作台"
      description="先写清需求，再确认草案、生成协议并核验结果。"
      actions={generationLane === "semantic_v3" ? <StatusPill state="needs_revalidation">历史记录 · 只读</StatusPill> : activeStrictWorkflow ? <><ExecutionPill state={activeStrictWorkflow.execution_state ?? generationLaneState} /><StrictResultPill value={activeStrictWorkflow} /></> : <span className="studio-draft-label">新任务 · 尚未运行</span>}
    />
    <div className="studio-lane-bar">
      <div className="studio-primary-lanes" role="group" aria-label="任务方式">
        <button type="button" aria-pressed={generationLane === "semantic_action"} onClick={() => openGenerationLane("semantic_action")}><NavigationIcon name="generate" /><span>描述需求</span></button>
        <button type="button" aria-pressed={generationLane === "sketch"} onClick={() => openGenerationLane("sketch")}><NavigationIcon name="obligations" /><span>使用协议草图</span></button>
      </div>
      <button type="button" className="studio-existing-model" onClick={() => setView("verify")}>验证已有模型</button>
      <details className="studio-other-lanes" open={["protocol", "canonical", "semantic_v3"].includes(generationLane)}>
        <summary>{generationLane === "protocol" ? "旧完整协议链" : generationLane === "canonical" ? "旧动作级链" : generationLane === "semantic_v3" ? "v3 历史记录" : "实验与历史路径"}</summary>
        <div><button type="button" onClick={() => openGenerationLane("protocol")}>旧完整协议链</button><button type="button" onClick={() => openGenerationLane("canonical", generationLane === "protocol")}>旧动作级链</button><button type="button" onClick={() => openGenerationLane("semantic_v3")}>v3 历史记录 · 只读</button></div>
      </details>
    </div>
  </>;

  const initialWorkbenchPanel = resolveStudioPanel(null, "", Boolean(semanticActionWorkflow?.workflow_id), semanticActionState);
  const focusedWorkbench = view === "generate" && generationLane === "semantic_action";
  return (
    <ProtocolWorkbenchProvider enabled={focusedWorkbench} sessionKey={`semantic_action:${semanticActionWorkflow?.workflow_id || "draft"}`} initialStage={initialWorkbenchPanel === "setup" ? "input" : initialWorkbenchPanel}>
    <div className={`app-shell ${focusedWorkbench ? "focused-workbench" : ""}`}>
      <LoadingBar active={active} />
      <aside className="sidebar">
        <button className="brand" type="button" onClick={() => setView("generate")}>
          <span className="brand-mark">S/TR</span>
          <span><strong>sylphtr</strong><small>协议研究工作台</small></span>
        </button>
        <div className="workbench-project">
          <span>CURRENT PROTOCOL</span>
          <strong>{semanticActionProtocolId || "未命名协议"}</strong>
          <small>{activeStrictWorkflow ? "已载入任务记录" : "本地需求草稿"}</small>
        </div>
        <WorkbenchNavigation />
        <nav aria-label="工作区导航">
          {navigation.filter(item => ["generate", "history", "diagnostics"].includes(item.id)).map(item => <button type="button" key={item.id} title={item.detail} aria-current={view === item.id ? "page" : undefined} className={view === item.id || item.id === "generate" && ["verify", "rag", "obligations", "repair"].includes(view) ? "active" : ""} onClick={() => setView(item.id)}><span><NavigationIcon name={item.id} /></span><strong>{item.label}</strong></button>)}
        </nav>
        <details className="workbench-tools">
          <summary>独立研究工具</summary>
          <div>{navigation.filter(item => ["rag", "verify", "obligations", "repair"].includes(item.id)).map(item => <button type="button" key={item.id} aria-current={view === item.id ? "page" : undefined} onClick={() => setView(item.id)}><NavigationIcon name={item.id} /><span>{item.label}</span></button>)}</div>
        </details>
        <div className="sidebar-runtime">
          <div><span className={`runtime-dot state-${connection}`} /><strong>{connection === "succeeded" ? "环境在线" : stateLabel(connection)}</strong></div>
          <p>{connectionMessage}</p>
          <button type="button" onClick={() => void connect()} disabled={connection === "checking"}>重新检测</button>
        </div>
      </aside>

      <main className="workspace">
        <ConsoleModeNotice mode={health?.execution_mode} />
        <div className="topbar">
          <div className="breadcrumb"><span>NL → TAMARIN</span><b>/</b><strong>{navigation.find((item) => item.id === view)?.label ?? "统一生成"}</strong></div>
          <div className="topbar-status"><span><i className={"state-" + connection} />{connection === "succeeded" ? "后端已连接" : stateLabel(connection)}</span><button type="button" onClick={() => setView("diagnostics")}>连接设置</button></div>
        </div>

        {["verify", "rag", "obligations", "repair", "overview", "search"].includes(view) ? <div className="studio-return"><button type="button" onClick={() => setView("generate")}>← 返回协议任务</button><span>{["rag", "obligations"].includes(view) ? "独立研究工具 · 此处结果不自动绑定当前任务" : ""}</span></div> : null}

        {view === "overview" && (
          <section className="view">
            <SectionTitle
              eyebrow="SYSTEM OVERVIEW"
              title="从协议需求到可信验证"
              description="一个工作台串联需求分析、混合检索、模型生成、Tamarin 验证和受约束修复。所有状态直接来自当前 VM 后端。"
              actions={<><button className="primary" type="button" onClick={() => openGenerationLane("semantic_action")}>语义动作规范主链</button><button type="button" onClick={() => setView("verify")}>验证已有模型</button></>}
            />
            <div className="system-banner">
              <div>
                <span className={`system-orb state-${connection}`} />
                <div><strong>{connection === "succeeded" ? "验证环境可用" : stateLabel(connection)}</strong><p>{connectionMessage}</p></div>
              </div>
              <dl>
                <div><dt>API CONTRACT</dt><dd>{health?.schema_version ?? "—"}</dd></div>
                <div><dt>sylphtr</dt><dd>{health?.checks.sylph_tr?.version ?? "—"}</dd></div>
                <div><dt>TAMARIN</dt><dd>{health?.checks.tamarin?.version?.match(/\d+\.\d+\.\d+/)?.[0] ?? "—"}</dd></div>
                <div><dt>RECOVERY</dt><dd>{health?.recovery?.diagnostic_count ?? 0} diagnostics</dd></div>
              </dl>
            </div>
            <div className="metric-grid">
              <Metric label="参考案例" value={health?.checks.corpus?.reference_cases ?? "—"} note={`${health?.checks.corpus?.total_with_variants ?? "—"} 个含变体模型`} />
              <Metric label="RAG 模板" value={ragCheck?.property_templates ?? ragStats?.property_template_count ?? "—"} note={ragStats?.retriever ?? "等待检测"} />
              <Metric label="语料模型" value={(ragCheck?.models ?? ragStats?.source_count)?.toLocaleString?.() ?? "—"} note={`${(ragCheck?.chunks ?? ragStats?.chunk_count ?? 0).toLocaleString()} chunks`} />
              <Metric label="神经向量" value={(ragCheck?.vectors ?? 0).toLocaleString()} note={ragStats?.probe?.passed ? "检索探针通过；实际交付按调用核对" : "尚未完成探针"} />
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
                  <li><span>03</span><div><strong>选择生成路径</strong><p>优先使用有限洞协议草图；复杂任务再进入完整 DSL</p></div></li>
                  <li><span>04</span><div><strong>闭合安全端点</strong><p>可执行性、安全目标与独立语义保真缺一不可</p></div></li>
                </ol>
              </article>
            </div>
            <article className="panel recent-panel">
              <div className="panel-heading"><div><span>RECENT ACTIVITY</span><h2>最近真实任务</h2></div><button type="button" onClick={() => setView("history")}>查看全部</button></div>
              {recentTasks.length ? <div className="task-table compact">
                {recentTasks.slice(0, 5).map((task) => <button type="button" key={`${task.kind}-${task.id}`} onClick={() => void restoreTask(task)}><code>{task.id.slice(0, 10)}</code><span>{task.label}</span><small>{formatDate(task.createdAt)}</small><span><ExecutionPill state={task.execution_state ?? task.state} /><StrictResultPill value={task} /></span></button>)}
              </div> : <EmptyState title="还没有任务" detail="RAG 查询不会写入历史；生成、验证和义务任务会出现在这里。" />}
            </article>
          </section>
        )}

        {generationLane === "semantic_action" && (
          <section className="view task-view focused-workspace-view" hidden={view !== "generate"}>
            <TaskStudio workflow={semanticActionWorkflow} lane="semantic_action" onRefresh={refreshSemanticAction} state={semanticActionState} error={semanticActionError}
              workbenchStatus={semanticActionWorkflow ? <><span aria-label="后端执行状态"><ExecutionPill state={semanticActionWorkflow.execution_state ?? semanticActionState} /></span><StrictResultPill value={semanticActionWorkflow} /></> : <span className="studio-draft-label">尚未运行</span>}
              onCancel={() => void cancelSemanticActionWorkflow()} onDownload={() => semanticActionWorkflow && void downloadStrictModel(semanticActionWorkflow.workflow_id)}
              setup={<>
                <WorkbenchPane stages={["input"]} className="workbench-input-sheet">
                  <article className="panel form-panel protocol-entry">
                    <DemoProtocol disabled={["running", "queued", "pausing", "cancelling", "submitting", "paused"].includes(semanticActionState)} onLoad={() => {
                      sourceEditRevision.current++;
                      setNaturalLanguage(demoProtocol.natural_language);
                      setSemanticActionProtocolId(demoProtocol.protocol_id);
                      setSemanticActionRequirementMode("import");
                      setSemanticActionEnvironment(structuredClone(demoProtocol.requirement_environment));
                      setSemanticActionEnvironmentName("公开演示 · SignedChallenge（人工整理需求）");
                      setClarifiedRequirements(null); setHostTaskId(""); setCandidateProvider("compiler");
                      setSemanticActionError("");
                    }} />
                    <label>协议名称 / ID<input value={semanticActionProtocolId} onChange={event => setSemanticActionProtocolId(event.target.value)} pattern="[A-Za-z][A-Za-z0-9_]*" /></label>
                <label>自然语言需求<textarea rows={8} value={semanticActionRequirementMode === "frozen" ? frozenDocumentModel?.natural_language ?? "" : naturalLanguage} readOnly={semanticActionRequirementMode === "frozen"} onChange={(event) => {sourceEditRevision.current++; setNaturalLanguage(event.target.value);}} maxLength={40000} /><small>例如：设备发送签名请求，服务器核验身份，并拒绝被篡改或重复发送的请求。</small></label>
                {semanticActionRequirementMode !== "frozen" && naturalLanguage !== naturalLanguage.trim() && <div role="status">
                  <p>原文首尾有空格或空行，请清理后再提取。正文中的分段会保留；修改原文后需要重新选择任务模式和授权。</p>
                  <button type="button" onClick={() => {sourceEditRevision.current++; setNaturalLanguage(naturalLanguage.trim());}}>清理首尾空白</button>
                </div>}

                  </article>
                </WorkbenchPane>
                <ProtocolRequirementReview key={JSON.stringify([naturalLanguage, semanticActionProtocolId, directProvider, semanticActionRequirementMode, hostTaskId])}
                  api={api} source={naturalLanguage} protocolId={semanticActionProtocolId} provider={directProvider}
                  model={directProvider === "codex_app_cli" ? health?.capabilities.codex_app_model ?? "gpt-5.6-sol" : health?.capabilities.deepseek_model ?? "deepseek-chat"}
                  reasoning={directReasoningEffort}
                  disabled={Boolean(hostTaskId.trim()) || ["import", "frozen"].includes(semanticActionRequirementMode) || ["running", "queued", "pausing", "cancelling", "submitting"].includes(semanticActionState)}
                  onApply={record => { setClarifiedRequirements(record); }} onInvalidate={() => setClarifiedRequirements(null)} />

                <WorkbenchPane stages={["configure"]} className="workbench-configuration">
                  <article className="panel form-panel">
                    <h2>运行配置</h2>
                <details className="studio-settings" open={["import", "frozen"].includes(semanticActionRequirementMode)}><summary>高级输入 · 导入已有协议或切换建模方式</summary><div className="studio-advanced-fields">
                <label>需求入口<select value={semanticActionRequirementMode} onChange={(event) => setSemanticActionRequirementMode(event.target.value as "signature_goal" | "derive" | "import" | "frozen")}><option value="signature_goal">签名认证协议（默认）</option><option value="derive">其他协议需求（兼容模式）</option><option value="import">导入论文 A / 专家 Requirement Environment</option><option value="frozen">已有协议：验证固定模型，不自动改写</option></select></label>
                {semanticActionRequirementMode === "frozen" ? <label key="frozen-model-file">固定模型与来源合同 JSON<input type="file" accept="application/json,.json" onChange={(event) => void loadFrozenDocumentModel(event.target.files?.[0])} /><small>文件包含原文、完整环境、固定动作计划和绑定两者的来源合同；不调用 LLM，不使用 RAG，也不自动修复。{frozenDocumentModel ? " 已加载。" : " 尚未加载。"}</small></label> : semanticActionRequirementMode !== "import" ? null : <label key="environment-file">Requirement Environment JSON<input type="file" accept="application/json,.json" onChange={(event) => void loadSemanticActionEnvironment(event.target.files?.[0])} /><small>{semanticActionEnvironmentName || "由论文 A / 受控需求阶段导出；浏览器不自行猜测隐藏 Property AST。"}</small></label>}
                </div></details>
                <details className="studio-settings"><summary>模型与验证设置 · {semanticActionRequirementMode === "frozen" ? "固定模型" : directProvider === "codex_app_cli" ? "App 内模型" : "DeepSeek"}</summary>
                <div className="field-grid">
                  <label>生成提供方<select disabled={semanticActionRequirementMode === "frozen"} value={directProvider} onChange={(event) => setDirectProvider(event.target.value as "codex_app_cli" | "deepseek")}><option value="codex_app_cli">App 内 5.6-sol</option><option value="deepseek">DeepSeek API</option></select>{semanticActionRequirementMode === "frozen" ? <small>本模式不调用生成提供方。</small> : null}</label>
                  <label>单引理时限（秒）<input type="number" min={10} max={86400} value={semanticActionProofTimeout} onChange={(event) => setSemanticActionProofTimeout(Number(event.target.value))} /></label>
                  <label>知识辅助范围<select disabled={semanticActionRequirementMode === "frozen"} value={semanticActionRetrievalScope} onChange={event => setSemanticActionRetrievalScope(event.target.value as "public_and_atomic" | "atomic_only")}><option value="public_and_atomic">受信公开知识与原子算子</option><option value="atomic_only">仅原子算子（消融）</option></select><small>公开知识须由后端配置受信目录和来源策略；检索建议不改变已确认需求。</small></label>
                </div>
                <Notice>算子接线先做确定性修复；若端口仍不闭合则回滚到算子选择层，不再让模型猜低层动作。Rule Seal、Tamarin 异常、timeout 和缺失语义保真签名都不会计为成功。</Notice>
                </details>
                <details className="studio-settings" open={candidateProvider === "v7_lora"}><summary>代码生成设置 · {candidateProvider === "v7_lora" ? "本机微调模型" : "规范编译器"}</summary><div>
                <LoraCandidateControl api={api} provider={candidateProvider} onProvider={setCandidateProvider}
                  maxTokens={loraMaxTokens} onMaxTokens={setLoraMaxTokens} maxRepairs={loraMaxRepairs} onMaxRepairs={setLoraMaxRepairs}
                  onPlan={setLoraRequirementPlan} onAvailability={setLoraAvailable}
                  disabled={["running", "queued", "pausing", "cancelling", "submitting"].includes(semanticActionState)} />
                </div></details>

                  <details className="studio-settings"><summary>正式验收的任务绑定</summary><div className="studio-advanced-fields">
                  <div className="panel-heading"><div><span>02 · REQUIREMENT SUMMARY</span><h2>任务绑定与输入详情</h2></div></div>
                  <label>主机任务 ID（严格验收必需）<input value={hostTaskId} onChange={(event) => setHostTaskId(event.target.value)} placeholder="由主机预登记；空值仅分析，不能严格认证" /></label>
                  <dl className="definition-list">
                    <div><dt>协议</dt><dd>{String(semanticActionDisplayEnvironment.protocol_id ?? semanticActionProtocolId ?? "—")}</dd></div>
                    <div><dt>角色</dt><dd>{Array.isArray(semanticActionDisplayEnvironment.roles) ? semanticActionDisplayEnvironment.roles.length : 0}</dd></div>
                    <div><dt>消息</dt><dd>{Array.isArray(semanticActionDisplayEnvironment.messages) ? semanticActionDisplayEnvironment.messages.length : 0}</dd></div>
                    <div><dt>状态</dt><dd>{Array.isArray(semanticActionDisplayEnvironment.states) ? semanticActionDisplayEnvironment.states.length : 0}</dd></div>
                    <div><dt>安全目标</dt><dd>{Array.isArray(semanticActionDisplayEnvironment.security_goals) ? semanticActionDisplayEnvironment.security_goals.length : 0}</dd></div>
                  </dl>
                  </div></details>

                <ErrorNotice message={semanticActionError || semanticActionWorkflow?.error || ""} />
                <div className="button-row studio-submit-actions">
                  <button className="primary" type="button" onClick={() => void runSemanticActionWorkflow()} disabled={!requirementReviewReady || (semanticActionRequirementMode === "import" && !semanticActionEnvironment) || (semanticActionRequirementMode === "frozen" && !frozenDocumentModel) || !naturalLanguage.trim() || ["running", "queued", "pausing", "cancelling", "submitting"].includes(semanticActionState)}>{semanticActionRequirementMode === "frozen" ? "验证固定模型" : "生成并验证"}</button>
                  {!requirementReviewReady && <p role="status">生成前需确认六类需求。修改原文或协议 ID 后，要重新确认。</p>}
                  <button type="button" onClick={() => void cancelSemanticActionWorkflow()} disabled={!semanticActionWorkflow || !["running", "queued", "pausing", "cancelling"].includes(semanticActionState)}>取消</button>
                </div>

                  </article>
                  <details className="workbench-secondary"><summary>其他输入与实验路径</summary>
                    <div className="button-row"><button type="button" onClick={() => openGenerationLane("sketch")}>使用协议草图</button><button type="button" onClick={() => setView("verify")}>验证已有模型</button></div>
                    <div className="button-row"><button type="button" onClick={() => openGenerationLane("protocol")}>旧完整协议链</button><button type="button" onClick={() => openGenerationLane("canonical")}>旧动作级链</button><button type="button" onClick={() => openGenerationLane("semantic_v3")}>v3 历史记录 · 只读</button></div>
                <RequirementClarification api={api} source={naturalLanguage}
                  disabled={Boolean(hostTaskId.trim()) || semanticActionRequirementMode === "frozen" || ["running", "queued", "pausing", "cancelling", "submitting"].includes(semanticActionState)}
                  onApply={record => {
                    if (!record.generation_input || hostTaskId.trim()) return;
                    setClarifiedRequirements(record);
                    setNaturalLanguage(record.generation_input.natural_language);
                    setSemanticActionProtocolId(record.generation_input.protocol_id);
                    setSemanticActionRequirementMode("derive");
                    setSemanticActionEnvironment(null);
                  }} />
                {clarifiedRequirements && <div><p>当前请求绑定需求记录 {clarifiedRequirements.clarification_id}。{requirementReviewReady ? "需求版本已固定。" : "原文、协议 ID 或入口已改变，请重新确认。"}确认不授予严格成功资格。</p>
                  <button type="button" onClick={() => setClarifiedRequirements(null)}>取消应用澄清，返回独立草稿</button></div>}

                  </details>
<details className="studio-method"><summary>查看本路径的适用范围与约束</summary>
            <div className="lane-context">
              <div><span>唯一论文主链</span><strong>模型只提取需求并选择有限语义</strong><p>RAG 只推荐版本化算子；消息、状态、transcript 别名、事件顺序与 Action IR 由主机确定性组合。模型不能提交任意变量、Tamarin 规则或证明结论。</p></div>
              <button type="button" onClick={() => setView("history")}>查看长时任务</button>
            </div>
            <div className="guardrail-strip four">
              <div><span>INPUT</span><strong>受控 Requirement Environment</strong></div>
              <div><span>OPERATORS</span><strong>类型端口闭合组合</strong></div>
              <div><span>ELABORATOR</span><strong>主机生成 Message/State/IR</strong></div>
              <div><span>STRICT ENDPOINT</span><strong>保真、可执行、安全全通过</strong></div>
            </div>
            </details>
                </WorkbenchPane>
              </>}
              audit={<><article className="panel status-card">
                  <div className="panel-heading"><div><span>03 · MODELING / SECURITY</span><h2>建模验收与安全认证</h2></div><StrictResultPill value={semanticActionWorkflow} /></div>
                  <Notice>{semanticActionVerdict.modeling_label}。安全认证仍单独要求以下三项全部通过。</Notice>
                  <div className="endpoint-gates" aria-label="Semantic Action 三项安全端点">
                    {([
                      ["语义保真", semanticActionVerdict.semantic_fidelity_passed, "Ed25519 候选绑定证据"],
                      ["可执行性", semanticActionVerdict.executability_proved, "Tamarin exists-trace"],
                      ["安全目标", semanticActionVerdict.security_goal_proved, "全部安全引理"],
                    ] as Array<[string, boolean | undefined, string]>).map(([label, passed, detail]) => <div key={label} className={passed === true ? "passed" : passed === false ? "failed" : "pending"}>
                      <i /><span><strong>{label}</strong><small>{passed === true ? "已通过" : passed === false ? "未通过" : "等待运行"} · {detail}</small></span>
                    </div>)}
                  </div>
                  <dl className="definition-list">
                    <div><dt>任务</dt><dd><code>{semanticActionWorkflow?.workflow_id ?? "尚未创建"}</code></dd></div>
                    <div><dt>当前阶段</dt><dd>{semanticActionWorkflow?.current_node ?? "—"}</dd></div>
                    <div><dt>局部修复</dt><dd>{semanticActionWorkflow?.semantic_action_repairs?.length ?? 0} 次</dd></div>
                    <div><dt>算子搜索轮次</dt><dd>{semanticActionWorkflow?.operator_cegis?.length ?? 0} 轮</dd></div>
                    <div><dt>原子算子</dt><dd>{Array.isArray(semanticActionWorkflow?.rag_isolation?.retrieved_atomic_operator_ids) ? semanticActionWorkflow.rag_isolation.retrieved_atomic_operator_ids.length : 0} 项</dd></div>
                    <div><dt>算子模式</dt><dd>{semanticActionWorkflow?.options.executable_operator_mode ? "已启用" : "兼容/消融"}</dd></div>
                    <div><dt>知识辅助范围</dt><dd>{semanticActionWorkflow?.options.retrieval_scope ?? "历史原子模式"}</dd></div>
                    <div><dt>模型哈希</dt><dd><code>{shortHash(semanticActionWorkflow?.model_sha256 ?? undefined)}</code></dd></div>
                  </dl>
                  {semanticActionWorkflow?.attack_found ? <Notice>发现安全反例。原模型和性质已保留；这不是安全成功，也不会自动改写已有协议。</Notice> : null}
                  {semanticActionWorkflow?.certification_blockers?.length ? <Notice>认证仍被阻断：{semanticActionWorkflow.certification_blockers.join("；")}。性质证明通过不能代替编译器语义证明。</Notice> : null}
                  {semanticActionWorkflow?.analysis_complete ? <Notice>声明的全部引理已得到证明或反例结论；这不代表原文保真或认证通过。</Notice> : null}
                  {semanticActionWorkflow?.terminal_reason ? <Notice>{semanticActionWorkflow.terminal_reason}</Notice> : null}
                  {semanticActionWorkflow?.retrieval_delivery?.map((row, index) => <div key={index}>
                    <p>{row.phase}：实际范围 {row.availability?.effective_scope} · 公开知识 {row.availability?.public_knowledge_status}</p>
                    <p>模型请求：{retrievalDeliveryLabel(row.delivery_state)} · 正确绑定的调用 {row.model_calls?.length ?? 0}</p>
                    {row.availability?.diagnostics?.length ? <Notice>{row.availability.diagnostics.join("；")}</Notice> : null}
                    {Object.entries(row.channels ?? {}).map(([name, channel]) => <p key={name}>{name}：{channel.enabled ? "启用" : "关闭"}，候选 {channel.candidate_count} / 命中 {channel.hit_count}</p>)}
                  </div>)}
                </article>

            {semanticActionWorkflow?.fidelity_review_available || semanticActionWorkflow?.state === "awaiting_fidelity" ? <article className="panel">
              <div className="panel-heading"><div><span>INDEPENDENT FIDELITY EVIDENCE</span><h2>提交独立评估者签名</h2></div></div>
              <Notice>签名必须绑定受信任务、需求、Action Plan、Typed IR、最终模型与本次证明报告。后端核验签名并重新核对已保存证据；审核通过不意味着协议安全。</Notice>
              <label>Ed25519 证据 JSON<textarea className="code-input" rows={10} value={semanticActionFidelityEvidence} onChange={(event) => setSemanticActionFidelityEvidence(event.target.value)} placeholder="粘贴独立审核者提供的完整 JSON，顶层包含 review 和 evidence。" /></label>
              <button className="primary" type="button" aria-busy={fidelityBusy} onClick={() => void submitSemanticActionFidelityEvidence()} disabled={fidelityBusy || !semanticActionFidelityEvidence.trim()}>验证独立审核与绑定证据</button>
            </article> : null}
            {semanticActionWorkflow ? <div className="raw-grid generation-artifacts">
              <JsonViewer value={semanticActionWorkflow.requirement_semantic_plan ?? null} label="LLM Requirement Semantic Plan" />
              <JsonViewer value={semanticActionWorkflow.requirement_elaboration ?? null} label="Host Requirement Elaboration" />
              <JsonViewer value={semanticActionWorkflow.retrieval ?? null} label="RAG Operator Recommendations" />
              <JsonViewer value={semanticActionWorkflow.operator_composition ?? null} label="Host Executable Operator Composition" />
              <JsonViewer value={semanticActionWorkflow.retrieval_delivery ?? []} label="检索准备、实际提供方请求与发送内容" />
              <JsonViewer value={semanticActionWorkflow.operator_cegis ?? []} label="Tamarin-Conditioned Operator CEGIS" />
              <JsonViewer value={semanticActionWorkflow.operator_repair_decision ?? null} label="Operator Repair / Sketch Rollback" />
              <JsonViewer value={semanticActionWorkflow.input.document_contract ?? null} label="Source-Bound Document Contract" />
              {semanticActionWorkflow.lora_generation && <LoraExecutionReport value={semanticActionWorkflow.lora_generation} />}
              <JsonViewer value={semanticActionWorkflow.semantic_action_plan ?? null} label={semanticActionWorkflow.input.fixed_semantic_action_plan ? "Frozen Existing Protocol — No LLM Rewrite" : semanticActionWorkflow.options.executable_operator_mode ? "Host-Generated Semantic Action Plan" : "Compatibility LLM Semantic Action Plan"} />
              <JsonViewer value={semanticActionWorkflow.semantic_action_repairs ?? []} label="Auditable Local Step Repairs" />
              <JsonViewer value={semanticActionWorkflow.typed_action_ir ?? null} label="Host-Elaborated Typed Action IR" />
              <JsonViewer value={semanticActionWorkflow.canonical_kernel_check ?? null} label="形式内核：静态与转换见证检查，不代替协议证明或保真审核" />
              {semanticActionWorkflow.source_compiler_lineage && <JsonViewer value={semanticActionWorkflow.source_compiler_lineage}
                label="原文 → 需求字段 → 动作 → 实际代码位置（未映射项保留待审）" />}
              <JsonViewer value={{ seals: semanticActionWorkflow.rule_seal_report, static: semanticActionWorkflow.static_check, proofs: semanticActionWorkflow.proofs }} label="Rule Seal + Tamarin Evidence" />
            </div> : null}
</>}
            />
          </section>
        )}

        {view === "generate" && generationLane === "semantic_v3" && (
          <section className="view">
            {generationStudioHeader}
            <LegacyV3History workflow={semanticWorkflow} onDownload={downloadText} />
          </section>
        )}

        {view === "generate" && generationLane === "sketch" && (
          <section className="view task-view">
            {generationStudioHeader}
            <TaskStudio workflow={sketchWorkflow} lane="sketch" onRefresh={refreshSketch} state={sketchState} error={sketchError}
              onCancel={() => void cancelSketchWorkflow()} onDownload={() => sketchWorkflow && void downloadStrictModel(sketchWorkflow.workflow_id)}
              setup={<><div className="two-column wide-left">
              <article className="panel form-panel">
                <div className="panel-heading"><div><span>01 · SKETCH CONTRACT</span><h2>选择骨架并填写有限洞</h2></div><StatusPill state={selectedSketch ? "succeeded" : "unknown"}>{selectedSketch ? "已加载" : "等待草图库"}</StatusPill></div>
                <label>协议草图<select value={selectedSketch?.sketch_id ?? selectedSketchId} onChange={(event) => setSelectedSketchId(event.target.value)}>
                  {protocolSketches.map((item) => <option value={item.sketch_id} key={item.sketch_id}>{item.title}</option>)}
                </select><small>{selectedSketch?.summary ?? "正在从后端加载草图库。"}</small></label>
                {selectedSketch?.holes.map((hole) => hole.kind === "enum" ? (
                  <label key={hole.id}>{hole.label}<select value={effectiveSketchCompletion[hole.id] ?? hole.default} onChange={(event) => setSketchCompletion((current) => ({ ...current, [hole.id]: event.target.value }))}>
                    {hole.allowed_values?.map((value) => <option value={value} key={value}>{value}</option>)}
                  </select><small>{hole.description}</small></label>
                ) : (
                  <label key={hole.id}>{hole.label}<input value={effectiveSketchCompletion[hole.id] ?? hole.default} pattern={hole.pattern} onChange={(event) => setSketchCompletion((current) => ({ ...current, [hole.id]: event.target.value }))} /><small>{hole.description}</small></label>
                ))}
                <label>单次 Tamarin 超时（秒）<input type="number" min={10} max={600} value={sketchTimeout} onChange={(event) => setSketchTimeout(Number(event.target.value))} /></label>
                <Notice>该路径不调用 LLM，因此无需付费确认。草图选择和洞值就是显式结构化需求；它不声称理解任意自然语言。</Notice>
                <ErrorNotice message={sketchError || sketchWorkflow?.error || ""} />
                <div className="button-row">
                  <button className="primary" type="button" onClick={() => void runSketchWorkflow()} disabled={!selectedSketch || ["running", "queued", "pausing", "cancelling", "submitting"].includes(sketchState)}>生成并运行 Tamarin</button>
                  <button type="button" onClick={() => void cancelSketchWorkflow()} disabled={!sketchWorkflow || !["running", "queued", "pausing", "cancelling"].includes(sketchState)}>取消任务</button>
                  <button type="button" onClick={() => void retrySketchWorkflow()} disabled={!sketchWorkflow || !["failed", "rejected", "cancelled", "interrupted"].includes(sketchState)}>原实例重试</button>
                </div>
              </article>
              <aside className="stack">
                <article className="panel status-card">
                  <div className="panel-heading"><div><span>02 · FROZEN SKELETON</span><h2>不可由调用方改写</h2></div></div>
                  <dl className="definition-list">
                    <div><dt>角色</dt><dd>{selectedSketch?.frozen_skeleton.roles.join(" · ") ?? "—"}</dd></div>
                    <div><dt>消息流</dt><dd>{selectedSketch?.frozen_skeleton.message_flow.join("；") ?? "—"}</dd></div>
                    <div><dt>密码原语</dt><dd>{selectedSketch?.frozen_skeleton.cryptography.join("；") ?? "—"}</dd></div>
                    <div><dt>绑定字段</dt><dd>{selectedSketch?.frozen_skeleton.bindings.join(" · ") ?? "—"}</dd></div>
                    <div><dt>安全契约</dt><dd>{selectedSketch?.frozen_skeleton.security_contract.join(" · ") ?? "—"}</dd></div>
                    <div><dt>草图哈希</dt><dd><code>{shortHash(selectedSketch?.sketch_sha256)}</code></dd></div>
                    <div><dt>实例哈希</dt><dd><code>{shortHash(sketchWorkflow?.instance_sha256 ?? undefined)}</code></dd></div>
                  </dl>
                </article>
                </aside>
            </div><details className="studio-method"><summary>查看本路径的适用范围与约束</summary>
            <div className="lane-context">
              <div><span>推荐主链</span><strong>先冻结协议骨架，再填写有限类型洞</strong><p>浏览器只能提交草图 ID 和已声明洞值；后端独占 DSL/Tamarin 生成权，并对每个实例重新运行 Tamarin。</p></div>
              <button type="button" onClick={() => openGenerationLane("protocol")}>需要自由拓扑？转入完整建模</button>
            </div>
            <div className="guardrail-strip four">
              <div><span>SKETCH</span><strong>角色、拓扑与密码骨架冻结</strong></div>
              <div><span>HOLES</span><strong>仅接受有限、带类型的参数</strong></div>
              <div><span>ELABORATOR</span><strong>生成带作用域与来源的类型化 IR</strong></div>
              <div><span>TAMARIN</span><strong>逐规则 Seal，再运行完整性质证明</strong></div>
            </div>
            </details></>}
              audit={<><article className="panel status-card">
                  <div className="panel-heading"><div><span>03 · ACCEPTANCE VECTOR</span><h2>真实证明端点</h2></div><StrictResultPill value={sketchWorkflow} /></div>
                  <div className="endpoint-gates" aria-label="Sketch 三项安全端点">
                    {([
                      ["可执行性", sketchVerdict.executability_proved, "Tamarin exists-trace"],
                      ["安全目标", sketchVerdict.security_goal_proved, "全部草图安全引理"],
                      ["结构化保真", sketchVerdict.semantic_fidelity_passed, "显式草图契约与实例哈希"],
                    ] as Array<[string, boolean | undefined, string]>).map(([label, passed, detail]) => <div key={label} className={passed === true ? "passed" : passed === false ? "failed" : "pending"}>
                      <i /><span><strong>{label}</strong><small>{passed === true ? "已通过" : passed === false ? "未通过" : "等待运行"} · {detail}</small></span>
                    </div>)}
                  </div>
                  <dl className="definition-list">
                    <div><dt>任务</dt><dd><code>{sketchWorkflow?.workflow_id ?? "尚未创建"}</code></dd></div>
                    <div><dt>当前节点</dt><dd>{sketchWorkflow?.current_node ?? "—"}</dd></div>
                    <div><dt>模型哈希</dt><dd><code>{shortHash(sketchWorkflow?.model_sha256 ?? undefined)}</code></dd></div>
                    <div><dt>规则 Seal</dt><dd>{sketchWorkflow?.rule_seal_report?.passed === true ? "全部通过" : sketchWorkflow?.rule_seal_report?.passed === false ? "存在拒绝" : "等待运行"}</dd></div>
                    <div><dt>边界</dt><dd>{sketchWorkflow?.acceptance_scope ?? "explicit_structured_sketch_contract"}</dd></div>
                  </dl>
                  {sketchWorkflow?.terminal_reason ? <Notice>{sketchWorkflow.terminal_reason}</Notice> : null}
                </article>

            {sketchWorkflow ? <div className="raw-grid generation-artifacts">
              <JsonViewer value={{ sketch: sketchWorkflow.sketch, completion: sketchWorkflow.completion_validation }} label="Sketch + Typed Holes" />
              <JsonViewer value={{ dsl: sketchWorkflow.protocol_dsl, validation: sketchWorkflow.dsl_validation }} label="Deterministic Typed DSL" />
              <JsonViewer value={{ scoped_ir: sketchWorkflow.scoped_ir, derivability: sketchWorkflow.local_derivability }} label="Scoped IR + Provenance" />
              <JsonViewer value={sketchWorkflow.rule_seal_report ?? null} label="Per-Rule Tamarin Seals" />
              <JsonViewer value={{ property_ast: sketchWorkflow.property_ast, compiler: sketchWorkflow.compiler_report }} label="Security Contract + Compiler" />
              <JsonViewer value={sketchWorkflow.verification ?? null} label="Real Tamarin Evidence" />
              <JsonViewer value={sketchWorkflow.certificate_semantics ?? null} label="Certificate Boundary" />
            </div> : null}
            {sketchWorkflow?.model_spthy ? <article className="panel code-panel"><div className="panel-heading"><div><span>DETERMINISTIC ARTIFACT</span><h2>当前候选 Tamarin 模型</h2></div><div className="button-row"><button type="button" onClick={() => navigator.clipboard.writeText(sketchWorkflow.model_spthy ?? "")}>复制</button><button type="button" onClick={() => downloadText(`${effectiveSketchCompletion.protocol_id || "protocol-sketch"}.spthy`, sketchWorkflow.model_spthy ?? "")}>下载当前候选（非证书）</button><button className="primary" type="button" onClick={() => { setCandidateText(sketchWorkflow.model_spthy ?? ""); setView("verify"); }}>独立重验</button></div></div><pre className="code-output">{sketchWorkflow.model_spthy}</pre></article> : null}
</>}
            />
          </section>
        )}

        {view === "generate" && generationLane === "protocol" && (
          <section className="view task-view">
            {generationStudioHeader}
            <TaskStudio workflow={workflow} lane="protocol" onRefresh={refreshWorkflow} state={generationState} error={generationError}
              onCancel={() => void cancelWorkflow()} onDownload={() => workflow && void downloadStrictModel(workflow.workflow_id)}
              setup={<><div className="two-column wide-left">
              <article className="panel form-panel">
                <div className="panel-heading"><div><span>01 · REQUIREMENTS</span><h2>协议与威胁模型</h2></div></div>
                <label>自然语言协议描述<textarea rows={7} value={naturalLanguage} onChange={(event) => {sourceEditRevision.current++; setNaturalLanguage(event.target.value);}} maxLength={40000} /><small>{naturalLanguage.length.toLocaleString()} / 40,000</small></label>
                <div className="field-grid">
                  <label>威胁模型<textarea rows={4} value={threatModel} onChange={(event) => setThreatModel(event.target.value)} /></label>
                  <label>建模说明<textarea rows={4} value={modelingNotes} onChange={(event) => setModelingNotes(event.target.value)} /></label>
                </div>
                <label>安全目标（每行一项）<textarea rows={5} value={securityGoals} onChange={(event) => setSecurityGoals(event.target.value)} /></label>
                <div className="field-grid">
                  <label>生成提供方<select value={directProvider} onChange={(event) => setDirectProvider(event.target.value as "codex_app_cli" | "deepseek")}><option value="codex_app_cli" disabled={!health?.capabilities.direct_generation_providers?.includes("codex_app_cli")}>App 内 5.6-sol</option><option value="deepseek" disabled={!health?.capabilities.direct_generation_providers?.includes("deepseek")}>DeepSeek API</option></select></label>
                  <label>模型<input value={String(directProvider === "codex_app_cli" ? health?.capabilities.codex_app_model ?? "gpt-5.6-sol" : health?.capabilities.deepseek_model ?? "deepseek-chat")} disabled /></label>
                </div>
                {directProvider === "codex_app_cli" ? <label>推理强度<select value={directReasoningEffort} onChange={(event) => setDirectReasoningEffort(event.target.value as "low" | "medium" | "high" | "xhigh")}><option value="low">low</option><option value="medium">medium</option><option value="high">high</option><option value="xhigh">xhigh</option></select></label> : null}
                <div className="field-grid thirds">
                  <label>主链策略<select value={generationMode} onChange={(event) => setGenerationMode(event.target.value)}>{(agent?.deepseek_run?.supported_modes ?? ["vost_cot", "structured_cot", "two_stage", "verifier_guided_search"]).map((mode) => <option value={mode} key={mode}>{mode}</option>)}</select><small>只改变调度策略，不切换生成体系。</small></label>
                  <label>最大轮次<input type="number" min={1} max={5} value={maxRounds} onChange={(event) => setMaxRounds(Number(event.target.value))} /></label>
                  <label>验证超时（秒）<input type="number" min={10} max={600} value={generationTimeout} onChange={(event) => setGenerationTimeout(Number(event.target.value))} /></label>
                </div>
                <label>额外约束<textarea rows={3} value={extraInstruction} onChange={(event) => setExtraInstruction(event.target.value)} placeholder="可选：只添加会改变生成行为的约束。" /></label>
                <label className="confirm-row"><input type="checkbox" checked={paidConfirmed} onChange={(event) => setPaidConfirmed(event.target.checked)} /><span><strong>我确认生成操作会调用后端配置的付费模型</strong><small>密钥始终留在 VM；前端不会读取或保存密钥。</small></span></label>
                {!canonicalReadiness?.dependency_ready ? <Notice>规范工作流依赖尚未就绪：{canonicalReadiness?.blockers.join("；") || "等待后端能力检测"}</Notice> : null}
                <ErrorNotice message={generationError} />
                <div className="button-row">
                  <button className="primary" type="button" onClick={() => void runWorkflow()} disabled={!paidConfirmed || !canonicalReadiness?.dependency_ready || ["running", "queued", "pausing", "cancelling"].includes(generationState) || !naturalLanguage.trim()}>运行规范 Typed DSL 工作流</button>
                  <button type="button" onClick={() => void cancelWorkflow()} disabled={!workflow || !["running", "queued", "pausing", "cancelling"].includes(generationState)}>取消后端任务</button>
                  <button type="button" onClick={() => void retryWorkflow()} disabled={!workflow || !["failed", "rejected", "cancelled", "interrupted"].includes(generationState)}>从原输入重试</button>
                </div>
                <p className="helper">旧兼容生成接口已废弃并只会转发到同一 workflow；本页不会调用该接口。</p>
              </article>

            </div><details className="studio-method"><summary>查看本路径的适用范围与约束</summary>
            <div className="lane-context">
              <div><span>完整语义层</span><strong>保留旧系统的复杂协议表达力</strong><p>适合多角色、状态生命周期、密码项、Property AST、测试时搜索与攻击修复。</p></div>
              <button type="button" onClick={() => openGenerationLane("canonical", true)}>沿用当前需求，转入严格在线链</button>
            </div>
            </details></>}
              audit={<>
                <article className="panel status-card">
                  <div className="panel-heading"><div><span>02 · EXECUTION</span><h2>当前生成</h2></div></div>
                  <dl className="definition-list">
                    <div><dt>请求</dt><dd><code>{generationRequest?.request_id ?? "尚未创建"}</code></dd></div>
                    <div><dt>工作流</dt><dd><code>{workflow?.workflow_id ?? "尚未创建"}</code></dd></div>
                    <div><dt>节点</dt><dd>{workflow?.current_node ?? "—"}</dd></div>
                    <div><dt>路由</dt><dd>{workflow?.route ?? "—"}</dd></div>
                    <div><dt>轮次</dt><dd>{workflow?.round_index ?? 0} / {maxRounds}</dd></div>
                    <div><dt>已接收预算</dt><dd>{workflow?.options ? `模型 ${workflow.options.model_call_budget} / Tamarin ${workflow.options.tamarin_call_budget}` : "—"}</dd></div>
                    <div><dt>耗时</dt><dd>{generationElapsed ? `${generationElapsed}s` : "—"}</dd></div>
                    <div><dt>验证结果</dt><dd>{pipeline?.verification_outcome ?? "—"}</dd></div>
                    <div><dt>C_sys</dt><dd><StrictResultPill value={workflow} /></dd></div>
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
                  <div className="panel-heading"><div><span>CANONICAL PIPELINE</span><h2>后端实时阶段</h2></div>{pipeline ? <ExecutionPill state={pipeline.execution_state ?? pipeline.state} /> : null}</div>
                  <WorkflowPipelineView pipeline={pipeline} result={workflow} />
                </article>

            {workflow ? <div className="raw-grid generation-artifacts">
              <JsonViewer value={{ intent: workflow.protocol_intent ?? null, validation: workflow.protocol_intent_validation ?? null }} label="ProtocolIntent · 意图与歧义" />
              <JsonViewer value={{ schema_version: workflow.dsl_schema_version ?? null, dsl: workflow.protocol_dsl ?? null, validation: workflow.dsl_validation ?? null }} label="Typed DSL · 协议状态机" />
              <JsonViewer value={workflow.knowledge_flow ?? null} label="Knowledge Flow · 精确 def-use" />
              <JsonViewer value={workflow.state_lifecycle ?? null} label="State Lifecycle · producer-consumer" />
              <JsonViewer value={{ scoped_ir: workflow.scoped_ir ?? null, derivability: workflow.local_derivability ?? null }} label="Scoped IR · 类型 / 作用域 / 来源" />
              <JsonViewer value={workflow.rule_seal_report ?? null} label="Rule Seal · 逐规则 Tamarin 良构证据" />
              <JsonViewer value={{ plan: workflow.tamarin_plan ?? null, compiler: workflow.compiler_report ?? null, rule_ast: workflow.rule_ast ?? null, property_ast: workflow.property_ast ?? null }} label="Deterministic Compiler" />
              <JsonViewer value={{ retrieval: workflow.retrieval ?? null, evidence: workflow.rag_evidence ?? null }} label="RAG / GraphRAG · 注入证据" />
              <JsonViewer value={{ verification: workflow.verification ?? null, targeted: workflow.targeted_verification ?? null }} label="Real Tamarin" />
              <JsonViewer value={{ cegis: workflow.cegis ?? null, history: workflow.repair_history ?? [] }} label="CEGIS Repair" />
              <JsonViewer value={{ certificate: workflow.attempt ?? null, semantics: workflow.certificate_semantics ?? null, bindings: workflow.artifact_bindings ?? null }} label="Certificate · proved / checked / assumed / not established" />
              <JsonViewer value={{ summary: workflow.model_usage_summary ?? null, calls: workflow.model_call_records ?? [] }} label="DeepSeek 调用与服务端 usage" />
            </div> : null}
            {generatedModel ? <article className="panel code-panel"><div className="panel-heading"><div><span>GENERATED ARTIFACT</span><h2>候选 Tamarin 模型</h2></div><div className="button-row"><button type="button" onClick={() => navigator.clipboard.writeText(generatedModel)}>复制</button><button type="button" onClick={() => downloadText("generated-model.spthy", generatedModel)}>下载当前候选（非证书）</button><button type="button" onClick={() => openGenerationLane("canonical", true)}>按严格在线链重建</button><button className="primary" type="button" onClick={() => { setCandidateText(generatedModel); setView("verify"); }}>送入验证</button></div></div><pre className="code-output">{generatedModel}</pre></article> : null}
            <JsonViewer value={workflow ?? generationRequest} label="审计原始响应（不是证书）" />
</>}
            />
          </section>
        )}

        {(view === "direct" || (view === "generate" && generationLane === "canonical")) && (
          <section className="view task-view">
            {generationStudioHeader}
            <TaskStudio workflow={directWorkflow} lane="canonical" onRefresh={refreshDirect} state={directState} error={directError}
              onCancel={() => void cancelDirectWorkflow()} onDownload={() => directWorkflow && void downloadStrictModel(directWorkflow.workflow_id)}
              setup={<><div className="two-column wide-left direct-workbench">
              <article className="panel form-panel">
                <div className="panel-heading"><div><span>01 · GENERATION CONTRACT</span><h2>需求与不可变边界</h2></div></div>
                <div className="field-grid">
                  <label>理论名称<input value={directTheoryName} onChange={(event) => setDirectTheoryName(event.target.value)} placeholder="OnlineProtocol" /></label>
                  <label>生成提供方<select value={directProvider} onChange={(event) => setDirectProvider(event.target.value as "codex_app_cli" | "deepseek")}><option value="codex_app_cli" disabled={!health?.capabilities.direct_generation_providers?.includes("codex_app_cli")}>App 内 5.6-sol</option><option value="deepseek" disabled={!health?.capabilities.direct_generation_providers?.includes("deepseek")}>DeepSeek API</option></select></label>
                  <label>模型<input value={String(directProvider === "codex_app_cli" ? health?.capabilities.codex_app_model ?? "gpt-5.6-sol" : health?.capabilities.deepseek_model ?? "deepseek-chat")} disabled /></label>
                </div>
                <label>自然语言需求<textarea rows={8} value={directRequirement} onChange={(event) => setDirectRequirement(event.target.value)} maxLength={32000} /><small>{directRequirement.length.toLocaleString()} / 32,000</small></label>
                <label>安全性质（每行一个）<textarea className="code-input" rows={3} value={directSecurityProperties} onChange={(event) => setDirectSecurityProperties(event.target.value)} placeholder={"authentication\nsecrecy"} /><small>后端据此冻结 Property AST；不能由模型修改。</small></label>
                <label>后端推导的动作事实（每行 Name/arity）<textarea className="code-input" rows={6} value={directRequiredActions} disabled /><small>由冻结的安全性质自动推导；浏览器和模型都不能修改 RequireAction。</small></label>
                <div className="field-grid thirds">
                  <label>模型调用上限<input type="number" min={1} max={64} value={directMaxCalls} onChange={(event) => setDirectMaxCalls(Number(event.target.value))} /></label>
                  <label>拒绝预算<input type="number" min={0} max={32} value={directMaxRejected} onChange={(event) => setDirectMaxRejected(Number(event.target.value))} /></label>
                  <label>单次调用超时<input type="number" min={10} max={600} value={directTimeout} onChange={(event) => setDirectTimeout(Number(event.target.value))} /></label>
                </div>
                {directProvider === "codex_app_cli" ? <label>推理强度<select value={directReasoningEffort} onChange={(event) => setDirectReasoningEffort(event.target.value as "low" | "medium" | "high" | "xhigh")}><option value="low">low</option><option value="medium">medium</option><option value="high">high</option><option value="xhigh">xhigh</option></select></label> : null}
                <label className="confirm-row"><input type="checkbox" checked={directRagEnabled} disabled /><span><strong>验证器条件化在线 RAG（canonical pipeline 强制启用）</strong><small>每轮按状态、约束编号和拒绝反馈重新检索；结果不能绕过检查器。</small></span></label>
                {directRagEnabled ? <>
                  <label className="confirm-row"><input type="checkbox" checked={directBenchmarkMode} onChange={(event) => setDirectBenchmarkMode(event.target.checked)} /><span><strong>正式 benchmark 模式</strong><small>启用后，任务 ID 和精确排除哈希都成为后端失败关闭条件。</small></span></label>
                  <label>评测任务 ID{directBenchmarkMode ? "（必填）" : "（可选）"}<input value={directEvaluationCaseId} onChange={(event) => setDirectEvaluationCaseId(event.target.value)} maxLength={240} placeholder="例如 autosm18-nsl-01；用于排除同任务资料" /></label>
                  {directBenchmarkMode ? <label>同任务资料 SHA-256（每行一个）<textarea className="code-input" rows={4} value={directExcludedSourceHashes} onChange={(event) => setDirectExcludedSourceHashes(event.target.value)} placeholder="64 位 source_sha256" /><small>缺失、格式错误或为空时，后端拒绝创建任务。</small></label> : null}
                  {directBenchmarkMode && !health?.capabilities.semantic_fidelity_trust_configured ? <Notice>后端尚未配置独立语义保真信任库；正式 benchmark 将失败关闭。</Notice> : null}
                </> : null}
                <label className="confirm-row"><input type="checkbox" checked={directPaidConfirmed} onChange={(event) => setDirectPaidConfirmed(event.target.checked)} /><span><strong>我确认此循环会多次调用所选模型</strong><small>App 内调用不读取 API 密钥；每次调用均记录证据与 usage。</small></span></label>
                {!directReadiness?.ready ? <Notice>当前依赖未就绪：{directReadiness?.blockers.map((item) => typeof item === "string" ? item : item.code).filter(Boolean).join("；") || "等待 Lean 4 与生成提供方检测"}</Notice> : null}
                <ErrorNotice message={directError || directWorkflow?.error || ""} />
                <div className="button-row">
                  <button className="primary" type="button" onClick={() => void runDirectWorkflow()} disabled={!directPaidConfirmed || !directReadiness?.ready || !health?.capabilities.direct_generation_providers?.includes(directProvider) || !directRequirement.trim() || (directBenchmarkMode && (!directEvaluationCaseId.trim() || !directExcludedSourceHashes.trim() || !health?.capabilities.semantic_fidelity_trust_configured)) || ["running", "queued", "pausing", "cancelling", "submitting"].includes(directState)}>启动自动生成循环</button>
                  <button type="button" onClick={() => void cancelDirectWorkflow()} disabled={!directWorkflow || !["running", "queued", "pausing", "cancelling"].includes(directState)}>取消任务</button>
                </div>
              </article>

            </div><details className="studio-method"><summary>查看本路径的适用范围与约束</summary>
            <div className="lane-context strict">
              <div><span>严格保证层</span><strong>sylphtr 在线检查与验证链路</strong><p>RAG 只建议动作；Online 检查器、Lean 和 Tamarin 拥有最终裁决权，三项端点全部通过才显示成功。</p></div>
              <button type="button" onClick={() => openGenerationLane("protocol", true)}>带回完整协议建模</button>
            </div>
            <div className="guardrail-strip four">
              <div><span>MODEL</span><strong>只提交单个 AST 动作</strong></div>
              <div><span>CAUSAL RAG</span><strong>约束/反例驱动，仅提供建议</strong></div>
              <div><span>HOST</span><strong>锁定动作事实契约</strong></div>
              <div><span>LEAN 4</span><strong>Seal / Finish 失败关闭</strong></div>
            </div>
            </details></>}
              audit={<>
                <article className="panel status-card">
                  <div className="panel-heading"><div><span>02 · LIVE BOUNDARY</span><h2>当前状态</h2></div><ExecutionPill state={directWorkflow?.execution_state ?? directState} /></div>
                  <div className="metric-grid small">
                    <Metric label="模型调用" value={directWorkflow?.metrics.model_calls ?? 0} note={`上限 ${directWorkflow?.options.max_model_calls ?? directMaxCalls}`} />
                    <Metric label="约束接受动作" value={directWorkflow?.metrics.accepted_proposals ?? 0} />
                    <Metric label="约束拒绝动作" value={directWorkflow?.metrics.rejected_proposals ?? 0} note={`预算 ${directWorkflow?.options.max_rejected_proposals ?? directMaxRejected}`} />
                    <Metric label="Lean 检查" value={directWorkflow?.metrics.lean_checks ?? 0} />
                    <Metric label="RAG 调用" value={directWorkflow?.metrics.retrieval_calls ?? 0} note={`${directWorkflow?.metrics.retrieval_units ?? 0} units`} />
                  </div>
                  <div className="endpoint-gates" aria-label="Direct 三项安全端点">
                    {([
                      ["可执行性", directVerdict.executability_proved, "Tamarin honest trace"],
                      ["安全目标", directVerdict.security_goal_proved, "全部冻结引理"],
                      ["语义保真", directVerdict.semantic_fidelity_passed, "受信独立签名"],
                    ] as Array<[string, boolean | undefined, string]>).map(([label, passed, detail]) => <div key={label} className={passed === true ? "passed" : passed === false ? "failed" : "pending"}>
                      <i />
                      <span><strong>{label}</strong><small>{passed === true ? "已通过" : passed === false ? "未通过" : "等待证据"} · {detail}</small></span>
                    </div>)}
                  </div>
                  <dl className="definition-list">
                    <div><dt>任务</dt><dd><code>{directWorkflow?.workflow_id ?? "尚未创建"}</code></dd></div>
                    <div><dt>状态版本</dt><dd>{String(directWorkflow?.current_state?.revision ?? 0)}</dd></div>
                    <div><dt>状态哈希</dt><dd><code>{shortHash(typeof directWorkflow?.current_state?.state_sha256 === "string" ? directWorkflow.current_state.state_sha256 : undefined)}</code></dd></div>
                    <div><dt>结果哈希</dt><dd><code>{shortHash(directWorkflow?.result_sha256 ?? undefined)}</code></dd></div>
                    <div><dt>最终接收</dt><dd><StrictResultPill value={directWorkflow} /></dd></div>
                    <div><dt>证明策略</dt><dd>{directWorkflow?.proof_policy.kernel ?? "Lean 4"}</dd></div>
                  </dl>
                </article>
                {directWorkflow?.status === "semantic_fidelity_required" || directWorkflow?.state === "awaiting_fidelity" ? <article className="panel">
                  <div className="panel-heading"><div><span>TRUSTED FIDELITY EVIDENCE</span><h2>提交独立语义保真签名</h2></div></div>
                  <Notice>只有信任库中的独立评估者密钥才能使第三项端点通过；候选生成器自签、篡改报告或复用其他候选证据都会被拒绝。</Notice>
                  <label>签名证据 JSON<textarea className="code-input" rows={10} value={directFidelityEvidence} onChange={(event) => setDirectFidelityEvidence(event.target.value)} placeholder='{"schema_version":"sylph-tr.semantic-fidelity-evidence/3.0", ...}' /></label>
                  <button className="primary full" type="button" onClick={() => void submitDirectFidelityEvidence()} disabled={!directFidelityEvidence.trim()}>验证签名并完成三项端点</button>
                </article> : null}
                <article className="panel">
                  <div className="panel-heading"><div><span>DYNAMIC CONSTRAINTS</span><h2>下一步允许范围</h2></div></div>
                  {directWorkflow?.trace.length ? <JsonViewer value={directWorkflow.trace.at(-1)?.constraints ?? null} label="当前动态约束" /> : <EmptyState title="等待第一步" detail="开始后显示当前可用操作、绑定变量、阻断义务和状态哈希。" />}
                  {directWorkflow?.trace.at(-1)?.retrieval ? <JsonViewer value={directWorkflow.trace.at(-1)?.retrieval ?? null} label="验证器条件化检索证据" /> : null}
                </article>

            <article className="panel direct-trace-panel">
              <div className="panel-heading"><div><span>03 · CHECKED TRACE</span><h2>生成与裁决轨迹</h2></div><small>{directWorkflow?.trace.length ?? 0} events</small></div>
              {directWorkflow?.trace.length ? <ol className="direct-trace">
                {directWorkflow.trace.map((event, index) => (
                  <li key={`${event.event}-${event.model_call}-${index}`} className={`trace-${event.status}`}>
                    <span className="trace-index">{String(index + 1).padStart(2, "0")}</span>
                    <div><div className="trace-head"><strong>{event.event === "host_contract_registration" ? "HOST · RequireAction" : directActionKind(event.action)}</strong><StatusPill state={event.status}>{stateLabel(event.status)}</StatusPill>{event.proof_boundary?.lean_checked ? <span className="lean-badge">LEAN CHECKED</span> : null}</div><p>{event.reason || "动作已满足当前动态约束"}</p><code>{shortHash(event.state_before_sha256)} → {shortHash(event.state_after_sha256)}</code></div>
                  </li>
                ))}
              </ol> : <EmptyState title="尚无动作" detail="模型提议、系统契约注册、拒绝反馈和证明边界都会按顺序出现。" />}
            </article>
            {directModel ? <article className="panel code-panel"><div className="panel-heading"><div><span>04 · CANONICAL OUTPUT</span><h2>后端规范渲染的 Tamarin 模型</h2></div><div className="button-row"><button type="button" onClick={() => navigator.clipboard.writeText(directModel)}>复制</button><button type="button" onClick={() => downloadText(`${directWorkflow?.input.theory_name ?? "generated"}.spthy`, directModel)}>下载当前候选（非证书）</button><button className="primary" type="button" onClick={() => { setCandidateText(directModel); setView("verify"); }}>送入 Tamarin 验证</button></div></div><pre className="code-output">{directModel}</pre></article> : null}
            {directWorkflow ? <div className="raw-grid"><JsonViewer value={directWorkflow.current_state} label="结构化状态" /><JsonViewer value={{ summary: directWorkflow.model_usage_summary, calls: directWorkflow.model_call_records, evidence_root: directWorkflow.model_call_evidence_root_sha256 }} label="模型调用证据" /></div> : null}
</>}
            />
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
                <label>工作流超时（秒）<input type="number" min={30} max={900} value={generationTimeout} onChange={(event) => setGenerationTimeout(Number(event.target.value))} /></label>
                <label className="confirm-row"><input type="checkbox" checked={paidConfirmed} onChange={(event) => setPaidConfirmed(event.target.checked)} /><span><strong>我确认执行付费生成与真实 Tamarin 搜索</strong><small>搜索可能产生多次模型与验证器调用。</small></span></label>
                <ErrorNotice message={searchError} />
                <Notice>这些预算会随生产请求提交，并由后端回显和强制执行；候选宽度等内部搜索策略由后端在预算内确定。</Notice>
                <button className="primary full" type="button" onClick={() => { setGenerationMode("verifier_guided_search"); setView("generate"); }}>前往唯一生产入口</button>
              </article>
              <article className="panel search-monitor">
                <div className="panel-heading"><div><span>LIVE SEARCH</span><h2>搜索监视器</h2></div><StatusPill state={searchState}>{stateLabel(searchState)}</StatusPill></div>
                <div className="metric-grid small">
                  <Metric label="节点" value={workflow?.search_dag?.nodes?.length ?? 0} />
                  <Metric label="边" value={workflow?.search_dag?.edges?.length ?? 0} />
                  <Metric label="合并" value={workflow?.search_dag?.transposition_merges ?? 0} />
                  <Metric label="失败补丁" value={workflow?.failed_patch_signatures?.length ?? 0} />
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
            <article className="panel">
              <div className="panel-heading"><div><h2>生成流程的公开参考</h2></div></div>
              <dl className="definition-list">
                <div><dt>公开目录</dt><dd>{canonicalPublic?.ready ? "可用" : canonicalPublic?.configured ? "需要检查" : "尚未配置"}</dd></div>
                <div><dt>参考条目</dt><dd>{canonicalPublic?.document_count ?? 0}</dd></div>
                <div><dt>实际发送</dt><dd>请核对每次模型调用的交付记录</dd></div>
              </dl>
              <Notice>下方检索展示全库结果。生成任务只使用其范围内通过来源检查的参考；参考的适用条件需要逐项核对，也不能替代协议证明。</Notice>
            </article>
            <div className="rag-search panel">
              <label>检索问题<textarea rows={4} value={ragQuery} onChange={(event) => setRagQuery(event.target.value)} /></label>
              <div className="choice-grid"><fieldset><legend>目标义务</legend>{obligationOptions.map((item) => <label key={item}><input type="checkbox" checked={ragObligations.includes(item)} onChange={(event) => setRagObligations((current) => event.target.checked ? [...current, item] : current.filter((value) => value !== item))} />{item}</label>)}</fieldset><fieldset><legend>语料类别</legend>{categoryOptions.map((item) => <label key={item}><input type="checkbox" checked={ragCategories.includes(item)} onChange={(event) => setRagCategories((current) => event.target.checked ? [...current, item] : current.filter((value) => value !== item))} />{item.replaceAll("_", " ")}</label>)}</fieldset></div>
              <div className="inline-controls"><label>每义务 top-k<input type="number" min={1} max={8} value={ragTopK} onChange={(event) => setRagTopK(Number(event.target.value))} /></label><label>总命中上限<input type="number" min={1} max={30} value={ragMaxHits} onChange={(event) => setRagMaxHits(Number(event.target.value))} /></label><button className="primary" type="button" onClick={() => void runRag()} disabled={!ragQuery.trim() || ragState === "submitting"}>执行真实检索</button></div>
              <label className="confirm-row"><input type="checkbox" checked={ragGraphEnabled} onChange={(event) => setRagGraphEnabled(event.target.checked)} /><span>启用图扩展</span></label>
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
            <SectionTitle eyebrow="TAMARIN VERIFICATION" title="验证模型与基准语料" description="支持任意模型检查、指定案例评测和完整语料自检；所有结果由 VM 内 Tamarin 产生。" actions={<ExecutionPill state={verifyState} />} />
            <div className="verify-grid">
              <article className="panel verify-input">
                <div className="segmented" role="group" aria-label="验证模式"><button type="button" className={verifyMode === "generic" ? "active" : ""} onClick={() => setVerifyMode("generic")}>任意模型</button><button type="button" className={verifyMode === "candidate" ? "active" : ""} onClick={() => setVerifyMode("candidate")}>Benchmark 案例</button><button type="button" className={verifyMode === "self_test" ? "active" : ""} onClick={() => setVerifyMode("self_test")}>完整语料自检</button></div>
                {verifyMode !== "self_test" ? <><label className="file-drop">上传 .spthy 或 .zip<input type="file" accept=".spthy,.zip" onChange={(event) => setCandidateFile(event.target.files?.[0] ?? null)} /><span>{candidateFile ? `${candidateFile.name} · ${(candidateFile.size / 1024).toFixed(1)} KiB` : `最大 ${((health?.capabilities.max_candidate_bytes ?? 5242880) / 1024 / 1024).toFixed(0)} MiB`}</span></label><div className="divider"><span>或者粘贴模型</span></div><label>Tamarin 源码<textarea className="code-input" rows={18} value={candidateText} onChange={(event) => { setCandidateText(event.target.value); setCandidateFile(null); }} spellCheck={false} /></label></> : <Notice>将运行 {health?.checks.corpus?.reference_cases ?? "全部"} 个参考案例{includeVariants ? "及其漏洞变体" : "，不含变体"}。这可能需要较长时间。</Notice>}
                <div className="field-grid thirds">{verifyMode === "candidate" ? <label>案例 ID<input value={caseId} onChange={(event) => setCaseId(event.target.value)} /></label> : null}<label>单任务超时（秒）<input type="number" min={10} max={900} value={verifyTimeout} onChange={(event) => setVerifyTimeout(Number(event.target.value))} /></label>{verifyMode === "self_test" ? <label className="checkbox-field"><input type="checkbox" checked={includeVariants} onChange={(event) => setIncludeVariants(event.target.checked)} />包含漏洞变体</label> : null}</div>
                <ErrorNotice message={verifyError} />
                <div className="button-row"><button type="button" onClick={() => setCandidateText(smokeTheory)}>载入 smoke 示例</button><button className="primary" type="button" onClick={() => void runVerification()} disabled={["running", "queued", "submitting", "cancelling"].includes(verifyState)}>提交真实验证</button><button type="button" onClick={refreshVerification} disabled={!job}>刷新进度</button>
                  <button type="button" onClick={() => void cancelVerification()} disabled={!job || !["running", "queued", "pausing", "cancelling"].includes(verifyState)}>取消后端任务</button></div>
              </article>
              <article className="panel verify-output">
                <div className="panel-heading"><div><span>VERIFICATION EVIDENCE</span><h2>任务结果</h2></div>{job ? <ExecutionPill state={job.execution_state ?? job.state} /> : null}</div>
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
            {repairData ? <div className="repair-grid"><article className="panel"><div className="panel-heading"><div><span>DIAGNOSIS</span><h2>失败归一化</h2></div></div><JsonViewer value={repairData} label="修复诊断" /></article><article className="panel"><div className="panel-heading"><div><span>PROOF STATE</span><h2>证明状态</h2></div></div><JsonViewer value={workflow?.proof_state ?? generationRequest?.agent_result?.proof_state} label="证明状态" /></article><article className="panel full-span"><div className="panel-heading"><div><span>REPAIR HISTORY</span><h2>补丁与重新验证</h2></div></div><JsonViewer value={workflow?.repair_history ?? []} label="修复轨迹" /></article></div> : <div className="repair-empty"><div><span>FAIL CLOSED</span><h2>没有可审计的修复诊断</h2><p>先运行义务引导工作流或 verifier-guided search。只有后端返回安全模板和动态槽位约束时，修复才会进入轨迹。</p><button className="primary" type="button" onClick={() => setView("generate")}>前往协议生成</button></div><ul><li><strong>no_safe_template</strong><span>不提供应用按钮</span></li><li><strong>upstream_regeneration_required</strong><span>返回上游阶段</span></li><li><strong>hash mismatch</strong><span>拒绝补丁</span></li><li><strong>lifecycle conflict</strong><span>阻断修复</span></li></ul></div>}
          </section>
        )}

        {view === "history" && (
          <section className="view">
            <SectionTitle eyebrow="PERSISTED BACKEND HISTORY" title="运行历史" description="打开以前的任务，继续查看进度、结果和生成内容。" actions={<button type="button" onClick={() => void connect()}>刷新后端历史</button>} />
            <CompetitionEvidence />
            <article className="panel inline-controls">
              <label>导入外部任务 ID<input value={importTaskId} onChange={(event) => setImportTaskId(event.target.value)} placeholder="workflow / request / job / attempt id" /></label>
              <button className="primary" type="button" onClick={() => void importExternalTask()} disabled={!importTaskId.trim()}>从后端导入</button>
            </article>
            {recentTasks.length ? <div className="task-table"><div className="task-table-head"><span>ID</span><span>类型</span><span>创建时间</span><span>状态</span><span /></div>{recentTasks.map((task) => <div key={`${task.kind}-${task.id}`}><code>{task.id}</code><span>{task.label}</span><small>{formatDate(task.createdAt)}</small><span><ExecutionPill state={task.execution_state ?? task.state} /><StrictResultPill value={task} /></span><button type="button" onClick={() => void restoreTask(task)}>打开任务</button></div>)}</div> : <EmptyState title="没有会话任务" detail="创建生成请求、验证任务或义务 attempt 后会自动记录真实 ID。" />}
            <ErrorNotice message={diagnosticError} />
          </section>
        )}

        {view === "diagnostics" && (
          <section className="view">
            <SectionTitle eyebrow="SETTINGS & DIAGNOSTICS" title="连接设置与能力诊断" description="密钥仅显示配置状态；前端永远不会读取 DeepSeek、checker 或 agent token。" actions={<div className="button-row"><button type="button" onClick={() => void connect()}>刷新就绪状态</button><button className="primary" type="button" onClick={() => void runCapabilitySmoke()} disabled={capabilitySmokeState === "running"}>运行免费真实能力验收</button></div>} />
            <details className="studio-review-details"><summary>高级研究工具</summary><p>用于独立查询和调试；本次任务实际使用的知识与修复过程请在任务结果中查看。</p><div className="button-row"><button type="button" onClick={() => setView("rag")}>独立知识检索</button><button type="button" onClick={() => setView("obligations")}>义务图与证书工具</button><button type="button" onClick={() => setView("repair")}>旧协议链修复审计</button><button type="button" onClick={() => setView("overview")}>环境总览</button></div></details>
            <div className="diagnostic-grid">
              <article className="panel settings-card"><div className="panel-heading"><div><span>CONNECTION</span><h2>后端 API</h2></div><StatusPill state={connection}>{stateLabel(connection)}</StatusPill></div><label>API 地址<input value={apiUrl} onChange={(event) => setApiUrl(event.target.value)} placeholder="/api/sylph" /></label><p className="helper">默认通过同源服务端代理访问；Console token 不会进入浏览器。当前页面 Origin：{typeof window === "undefined" ? "—" : window.location.origin}</p><Notice>{connectionMessage}</Notice><ErrorNotice message={diagnosticError} /></article>
              <article className="panel secrets-card"><div className="panel-heading"><div><span>SECRET BOUNDARY</span><h2>后端密钥状态</h2></div></div><div className="secret-list"><div><span>Console API auth</span><StatusPill state={health?.security?.authentication_required ? "succeeded" : "degraded"}>{health?.security?.authentication_required ? "Bearer 已启用" : "仅本机开发模式"}</StatusPill></div><div><span>DeepSeek API Key</span><StatusPill state={health?.checks.deepseek?.configured ? "succeeded" : "disabled"}>{health?.checks.deepseek?.configured ? "已在后端配置" : "未配置"}</StatusPill></div><div><span>Agent callback token</span><StatusPill state={agent?.agent_result_callback.enabled ? "succeeded" : "disabled"}>{agent?.agent_result_callback.enabled ? "已配置" : "未配置"}</StatusPill></div><div><span>Checker token</span><StatusPill state={health?.capabilities.trusted_evidence_endpoint ? "succeeded" : "disabled"}>{health?.capabilities.trusted_evidence_endpoint ? "已配置" : "未配置"}</StatusPill></div></div></article>
              <article className="panel settings-card"><div className="panel-heading"><div><span>RELEASE & QUEUE</span><h2>发布身份与任务容量</h2></div><StatusPill state={health?.release?.verified ? "succeeded" : "degraded"}>{health?.release?.verified ? "哈希已核验" : "未绑定发布包"}</StatusPill></div><dl className="definition-list"><div><dt>Build ID</dt><dd><code>{health?.release?.build_id ?? "unbound"}</code></dd></div><div><dt>源码树</dt><dd><code>{shortHash(health?.release?.source_tree_sha256 ?? undefined)}</code></dd></div><div><dt>执行策略</dt><dd>{health?.task_runtime?.execution_policy ?? "—"}</dd></div><div><dt>运行 / 排队</dt><dd>{health?.task_runtime ? `${health.task_runtime.running} / ${health.task_runtime.queued}（上限 ${health.task_runtime.queue_capacity}）` : "—"}</dd></div><div><dt>重启策略</dt><dd>{health?.task_runtime?.restart_policy ?? "—"}</dd></div></dl>{health?.release?.blockers.length ? <Notice>{health.release.blockers.join("；")}</Notice> : null}</article>
            </div>
            <Notice>“免费真实能力验收”固定使用两个反事实 Typed DSL 候选，调用真实 RAG、LangGraph、闭包证书与 Tamarin；不会调用 DeepSeek，也不是模型准确率实验。</Notice>
            <article className="panel readiness-table"><div className="panel-heading"><div><span>CAPABILITY EVIDENCE MATRIX</span><h2>支持、依赖与真实验收</h2></div><StatusPill state={capabilitySmokeState}>{stateLabel(capabilitySmokeState)}</StatusPill></div><div>{Object.entries(health?.capabilities.status_matrix ?? {}).map(([name, capability]) => <div key={name}><code>{name}</code><span>{capability.supported ? "supported" : "unsupported"} · {capability.configured ? "configured" : "not configured"}</span><StatusPill state={!capability.supported ? "disabled" : capability.functionally_verified ? "succeeded" : capability.dependency_ready ? "degraded" : "disabled"}>{!capability.supported ? "不属于生产能力" : capability.functionally_verified ? (name === "deepseek_provider" ? "已真实调用（不代表端到端通过）" : "真实验收通过") : capability.dependency_ready ? "依赖就绪，尚未验收" : "依赖阻断"}</StatusPill><p>{capability.last_evidence_id ? `evidence ${capability.last_evidence_id} · ${formatDate(capability.last_verified_at ?? undefined)} · ${capability.evidence_scope ?? "scope unknown"}` : capability.reason || capability.blockers.join("；") || "尚无真实运行证据"}</p></div>)}</div></article>
            <Notice>当前生产 provider：{health?.generation_provider?.active ?? "unknown"}；adapter_loaded={String(health?.generation_provider?.adapter_loaded ?? false)}。未验证 checkpoint、base revision、tokenizer 与推理 runtime 时，本系统不会宣称本地 adapter 生效。</Notice>
            <div className="raw-grid"><JsonViewer value={capabilitySmoke} label="Capability acceptance evidence" /><JsonViewer value={health} label="Health capability matrix" /><JsonViewer value={agent} label="Generation agent contract" /><JsonViewer value={ragStats} label="RAG stats" /><JsonViewer value={graph} label="Obligation graph" /></div>
          </section>
        )}
      </main>
    </div>
    </ProtocolWorkbenchProvider>
  );
}
