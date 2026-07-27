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

const DEFAULT_BACKEND_URL =
  process.env.NEXT_PUBLIC_BENCHMARK_API_URL ?? "http://127.0.0.1:8788";

const backendCheckLabels: Record<keyof BackendHealth["checks"], string> = {
  api: "API",
  sylph_tr: "Sylph-TR",
  tamarin: "Tamarin",
  corpus: "Benchmark 语料",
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

async function responseJson<T>(response: Response): Promise<T> {
  const payload = (await response.json()) as T & { message?: string };
  if (!response.ok) {
    throw new Error(payload.message || `HTTP ${response.status}`);
  }
  return payload;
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
  const [selectedId, setSelectedId] = useState(cases[0].id);
  const [activeFilter, setActiveFilter] = useState("全部");
  const [query, setQuery] = useState("");
  const [summary, setSummary] = useState<RunSummary>(baseline);
  const [importedResults, setImportedResults] = useState<ImportedResult[]>([]);
  const [importLabel, setImportLabel] = useState("Oracle VM 固定基线");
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
  const candidateFileInput = useRef<HTMLInputElement>(null);
  const reportFileInput = useRef<HTMLInputElement>(null);

  const filteredCases = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return cases.filter((item) => {
      const filterMatches =
        activeFilter === "全部" || item.properties.includes(activeFilter);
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
  const hasCurrentReport = importLabel !== "Oracle VM 固定基线";
  const isGenericResult = resultMode === "generic";
  const activeStageLabels = isGenericResult ? genericStageLabels : stageLabels;
  const reportPassed =
    summary.total_cases > 0 && summary.passed_cases === summary.total_cases;

  const command = [
    "sylph-tr benchmark run benchmark/cases",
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
      setImportError("无法识别这个文件。请选择 summary.json 或 per_case.jsonl。");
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
      setCandidateError("只支持单文件 .spthy 或模块化工程 .zip。");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setCandidateFile(null);
      setCandidateError("候选代码不能超过 5 MiB。");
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
      setConnectionMessage("请填写 Benchmark API 地址。");
      return false;
    }
    setConnectionState("checking");
    setConnectionMessage("正在检查验证环境……");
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
        setConnectionMessage("后端已连接，可以提交检查任务。");
        return true;
      }
      setConnectionState("degraded");
      const failed = Object.values(payload.checks ?? {})
        .filter((item) => !item.ok)
        .map((item) => item.message)
        .join("；");
      setConnectionMessage(failed || payload.message || "后端部分组件不可用。");
      return false;
    } catch (error) {
      setBackendHealth(null);
      setConnectionState("offline");
      setConnectionMessage(
        error instanceof Error
          ? `无法连接后端：${error.message}`
          : "无法连接后端。",
      );
      return false;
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
            }……`
          : `任务 ${job.job_id.slice(0, 8)} 正在等待执行……`,
      );
    }
    return job;
  }

  function applyRemoteResult(
    job: BackendJob,
    label: string,
    mode: Exclude<ResultMode, "baseline" | "imported">,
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
    window.setTimeout(() => scrollTo("results"), 0);
  }

  async function runCorpusSelfTest() {
    const ready =
      connectionState === "connected" ? true : await checkBackend();
    if (!ready) return;

    const endpoint = normalizeBackendUrl(backendUrl);
    setRemoteRunState("starting");
    setRemoteRunMessage("正在提交 Benchmark 基线自检……");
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
      `正在上传 ${candidateFile.name} 并创建隔离${
        evaluationMode === "generic" ? "检查" : "评测"
      }任务……`,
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
          aria-label="返回总览"
        >
          <span>SYLPH</span>
          <b>/</b>
          <span>TR</span>
        </button>
        <nav aria-label="主导航">
          <button onClick={() => scrollTo("overview")}>概览</button>
          <button onClick={() => scrollTo("runs")}>工作台</button>
          <button onClick={() => scrollTo("results")}>结果</button>
          <button onClick={() => scrollTo("corpus")}>案例</button>
        </nav>
        <div className="environment">
          <i aria-hidden="true" />
          Tamarin 1.12
        </div>
      </header>

      <main>
        <section className="hero" id="overview">
          <div className="hero-copy">
            <p className="eyebrow">SYLPH-TR · TAMARIN WORKBENCH</p>
            <h1>检查 Tamarin 协议</h1>
            <p className="hero-summary">
              上传协议代码，获得语法、良构、可达性与安全性质证据。
              支持任意协议检查，也支持按任务接口评测模型输出。
            </p>
            <div className="hero-actions">
              <button className="primary-action" onClick={() => scrollTo("runs")}>
                开始检查 <span aria-hidden="true">↓</span>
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
            <div className="filter-group" aria-label="性质筛选">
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
              <span>⌕</span>
              <input
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="搜索协议、原语或变体"
              />
            </label>
          </div>

          <div className="corpus-layout">
            <div className="case-table" role="list" aria-label="协议案例">
              <div className="case-table-head">
                <span>案例</span>
                <span>密码学原语</span>
                <span>验证性质</span>
                <span>状态</span>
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
                <div className="empty-state">没有匹配的协议案例。</div>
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
                <span>安全参考模型</span>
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
                  <dt>安全性质</dt>
                  <dd>{selected.properties.length}</dd>
                </div>
                <div>
                  <dt>导入记录</dt>
                  <dd>{selectedRuns.length || "—"}</dd>
                </div>
              </dl>
            </aside>
          </div>
        </section>

        <section className="run-section" id="runs">
          <div className="section-heading">
            <p className="eyebrow">01 · 检查工作台</p>
            <h2>上传代码，获得验证结果</h2>
            <p>
              通用检查不绑定案例；Benchmark 任务评测要求候选实现指定 Action
              接口。
            </p>
          </div>

          <div className={`backend-bridge bridge-${connectionState}`}>
            <div className="bridge-header">
              <div>
                <span>BACKEND BRIDGE</span>
                <h3>验证后端</h3>
              </div>
              <div className="bridge-status" role="status" aria-live="polite">
                <i aria-hidden="true" />
                {connectionState === "connected"
                  ? "已连接"
                  : connectionState === "checking"
                    ? "检测中"
                    : connectionState === "degraded"
                      ? "组件异常"
                      : connectionState === "offline"
                        ? "未连接"
                        : "待检测"}
              </div>
            </div>
            <div className="bridge-controls">
              <label>
                API 地址
                <input
                  value={backendUrl}
                  onChange={(event) => setBackendUrl(event.target.value)}
                  spellCheck={false}
                  aria-label="Benchmark API 地址"
                />
              </label>
              <button
                className="connection-button"
                type="button"
                onClick={() => void checkBackend()}
                disabled={connectionState === "checking"}
              >
                {connectionState === "checking" ? "正在检测…" : "检测连接"}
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
                  ? "基线运行中…"
                  : "运行基线自检"}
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
                    <i aria-hidden="true">{check.ok ? "✓" : "×"}</i>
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
              <div className="evaluation-mode" role="group" aria-label="检查模式">
                <button
                  type="button"
                  className={evaluationMode === "generic" ? "active" : ""}
                  onClick={() => setEvaluationMode("generic")}
                >
                  <strong>通用检查</strong>
                  <small>任意 Tamarin 协议 · 推荐</small>
                </button>
                <button
                  type="button"
                  className={evaluationMode === "benchmark" ? "active" : ""}
                  onClick={() => setEvaluationMode("benchmark")}
                >
                  <strong>Benchmark 任务评测</strong>
                  <small>需要匹配案例接口</small>
                </button>
              </div>
              <div className="drop-mark">↥</div>
              <span>CANDIDATE INPUT</span>
              <h3>
                {evaluationMode === "generic"
                  ? "上传待检查代码"
                  : "上传待评测代码"}
              </h3>
              <p>
                {evaluationMode === "generic"
                  ? "检查语法、良构和代码中自行声明的 lemma；不套用隐藏 Oracle"
                  : "按选定案例运行隐藏 Oracle 与第四层语义契约"}
              </p>
              <button
                className="file-picker"
                type="button"
                onClick={() => candidateFileInput.current?.click()}
              >
                {candidateFile ? "更换代码" : "选择代码"}
              </button>
              <small className={candidateError ? "import-error" : ""}>
                {candidateError ||
                  (candidateFile
                    ? `${candidateFile.name} · ${(candidateFile.size / 1024).toFixed(1)} KiB`
                    : "最大 5 MiB；任务完成后自动删除上传源码")}
              </small>
              {evaluationMode === "benchmark" ? (
                <>
                  <label className="candidate-case">
                    对应 benchmark 案例
                    <select
                      value={candidateCaseId}
                      onChange={(event) => setCandidateCaseId(event.target.value)}
                    >
                      {cases.map((item) => (
                        <option value={item.id} key={item.id}>
                          {item.id} · {item.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="action-contract">
                    <span>ACTION INTERFACE · 必须全部提供</span>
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
                      这些 Action fact 是案例契约，不是通用 Tamarin
                      正确性规则。接口不匹配时，隐藏 Oracle 无法评测。
                    </p>
                  </div>
                </>
              ) : (
                <div className="generic-scope-note">
                  <strong>通用模式不要求案例接口</strong>
                  <span>
                    未声明 `exists-trace` 或 `all-traces` lemma
                    时，对应性质显示“未声明”，不会替你推断安全性。
                  </span>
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
                  ? `正在${evaluationMode === "generic" ? "检查" : "评测"}…`
                  : `开始${evaluationMode === "generic" ? "通用检查" : "任务评测"}`}
              </button>
            </div>

            <details className="command-builder">
              <summary>
                <span>本地 / CI 命令</span>
                <small>展开高级设置</small>
              </summary>
              <div className="builder-header">
                <div>
                  <span>LOCAL COMMAND</span>
                  <h3>生成运行命令</h3>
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
                  包含漏洞变体
                </label>
                <label>
                  并发数
                  <select
                    value={jobs}
                    onChange={(event) => setJobs(Number(event.target.value))}
                  >
                    <option value={1}>1 · 稳定</option>
                    <option value={2}>2</option>
                    <option value={4}>4 · 快速</option>
                  </select>
                </label>
                <label>
                  超时
                  <select
                    value={timeout}
                    onChange={(event) =>
                      setTimeoutValue(Number(event.target.value))
                    }
                  >
                    <option value={60}>60 秒</option>
                    <option value={120}>120 秒</option>
                    <option value={180}>180 秒</option>
                    <option value={300}>300 秒</option>
                  </select>
                </label>
              </div>
              <pre>
                <span>$</span> {command}
              </pre>
              <div className="builder-note">
                <span>!</span>
                这里生成语料自检命令；批量评测模型输出时，请在 CLI 中使用
                `--candidates`。
              </div>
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
                <h3>检查 / 评测结果</h3>
                <p>
                  {hasCurrentReport
                    ? importLabel
                    : "完成通用检查、任务评测或导入报告后，这里会展示完整证据。"}
                </p>
              </div>
              {hasCurrentReport ? (
                <div
                  className={`report-verdict ${
                    reportPassed ? "verdict-pass" : "verdict-review"
                  }`}
                >
                  <i aria-hidden="true">{reportPassed ? "✓" : "!"}</i>
                  <span>
                    <small>FINAL VERDICT</small>
                    <strong>
                      {reportPassed
                        ? isGenericResult
                          ? "检查通过"
                          : "全部通过"
                        : "需要检查"}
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
                    <span>全链通过率</span>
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
                      {summary.passed_cases} / {summary.total_cases} 个评测目标通过
                    </small>
                  </article>
                  <article>
                    <span>语法与良构</span>
                    <strong>{percent(summary.wfr)}</strong>
                    <small>PR {percent(summary.pr)}</small>
                  </article>
                  <article>
                    <span>
                      {isGenericResult ? "自带可达性 Lemma" : "可执行性"}
                    </span>
                    <strong>{percent(summary.er)}</strong>
                    <small>
                      {summary.reachability_verified}/{summary.reachability_total}{" "}
                      可达
                    </small>
                  </article>
                  <article>
                    <span>
                      {isGenericResult ? "自带安全 Lemma" : "性质 Oracle"}
                    </span>
                    <strong>{percent(summary.vra)}</strong>
                    <small>
                      {summary.property_correct}/{summary.property_total}{" "}
                      {isGenericResult ? "证明" : "匹配"}
                    </small>
                  </article>
                  {!isGenericResult ? (
                    <article>
                      <span>语义契约</span>
                      <strong>{percent(summary.sc)}</strong>
                      <small>
                        {summary.semantic_correct}/{summary.semantic_total} 匹配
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
                                  {passed ? "✓" : "×"}
                                </i>
                                <span>
                                  <strong>{result.case_id}</strong>
                                  <small>
                                    {result.variant_id
                                      ? `变体 · ${result.variant_id}`
                                      : "参考 / 候选模型"}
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
                              ? `漏洞变体 · ${activeResult.variant_id}`
                              : isGenericResult
                                ? "候选模型 · 通用 Tamarin 检查证据"
                                : "候选模型 · 四层验证证据"}
                          </p>
                        </div>
                        <div className="evidence-meta">
                          <span>
                            <small>总耗时</small>
                            <b>{seconds(activeDuration)}</b>
                          </span>
                          <span>
                            <small>Obligations</small>
                            <b>{activeObligations.length}</b>
                          </span>
                          <span>
                            <small>结果</small>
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
                            label: stage.name ?? "未知阶段",
                          };
                          const passed = stagePassed(stage);
                          return (
                            <article
                              className={passed ? "stage-pass" : "stage-fail"}
                              key={`${stage.name ?? "stage"}-${index}`}
                            >
                              <div className="stage-result-top">
                                <span>{meta.index}</span>
                                <i aria-hidden="true">{passed ? "✓" : "×"}</i>
                              </div>
                              <code>{stage.name}</code>
                              <h5>{meta.label}</h5>
                              <p>{stage.diagnostic || "暂无阶段诊断。"}</p>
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
                              <h5>逐条证明与语义约束</h5>
                            </div>
                            <p>
                              {isGenericResult
                                ? "通用模式要求候选自带 lemma 得到 `verified`；未声明的性质不作安全结论。"
                                : "前三层核对证明 verdict；第四层核对原语、状态和数据流是否符合语义契约。"}
                            </p>
                          </div>
                          <div className="obligation-table">
                            <div className="obligation-table-head">
                              <span>性质</span>
                              <span>阶段 / 类别</span>
                              <span>预期</span>
                              <span>实际</span>
                              <span>证据</span>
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
                                    {obligation.id ?? obligation.lemma ?? "未命名性质"}
                                  </strong>
                                  <small>
                                    {obligation.steps !== null &&
                                    obligation.steps !== undefined
                                      ? `${obligation.steps} steps`
                                      : obligation.lemma ?? "—"}
                                  </small>
                                </span>
                                <span>
                                  <b>
                                    {activeStageLabels[obligation.stageName]
                                      ?.label ??
                                      obligation.stageName}
                                  </b>
                                  <small>{obligation.category ?? "—"}</small>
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
                                    {obligation.matched === false ? "×" : "✓"}
                                  </i>
                                  <b>
                                    {obligation.matched === false
                                      ? isGenericResult
                                        ? "未通过"
                                        : "不一致"
                                      : isGenericResult
                                        ? "已证明"
                                        : "一致"}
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
                            : "✓"}
                        </i>
                        <div>
                          <strong>
                            {failedStages.length || mismatchedObligations.length
                              ? "存在需要修复的证据"
                              : isGenericResult
                                ? "通用检查完成"
                                : "四层证据完整，Oracle 与语义契约均一致"}
                          </strong>
                          <p>
                            {failedStages.length || mismatchedObligations.length
                              ? `${failedStages.length} 个阶段未通过，${mismatchedObligations.length} 条 obligation 与预期不一致。优先查看上方红色阶段及其诊断。`
                              : isGenericResult
                                ? "语法与良构通过；候选代码中已声明的 lemma 均由 Tamarin 证明。未声明的性质仍不作结论。"
                                : "语法与良构、隐藏可达性和安全性质验证均达到该案例的评测要求。"}
                          </p>
                        </div>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="summary-only-note">
                    <i aria-hidden="true">i</i>
                    <p>
                      这个文件只有汇总指标。导入 `per_case.jsonl`
                      才能查看四层状态、逐条 obligation 和失败诊断。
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
                <p>等待语法、可执行性、安全性质与语义契约证据</p>
              </div>
            )}
          </div>

          <div className="report-fallback">
            <div>
              <span>OFFLINE FALLBACK</span>
              <p>已有结果仍可在浏览器本地解析，不会上传到后端。</p>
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
              导入已有报告（备用）
            </button>
            <small className={importError ? "import-error" : ""}>
              {importError || `当前结果：${importLabel}`}
            </small>
          </div>
        </section>
      </main>

      <footer className="site-footer">
        <div className="wordmark">
          <span>SYLPH</span>
          <b>/</b>
          <span>TR</span>
        </div>
        <p>LLM → Tamarin → Evidence</p>
        <span>Benchmark Console · v0.8</span>
      </footer>
    </div>
  );
}
