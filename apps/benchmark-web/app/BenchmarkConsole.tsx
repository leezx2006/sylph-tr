"use client";

import {
  ChangeEvent,
  DragEvent,
  KeyboardEvent,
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
  proofCount: number;
  actions: number;
  tone: "lime" | "blue" | "amber";
};

type ImportedResult = {
  case_id: string;
  variant_id?: string | null;
  overall_outcome?: string;
  stages?: Array<{
    name?: string;
    observed_status?: string;
    details?: {
      obligations?: Array<{
        id?: string;
        expected?: string;
        observed?: string;
        matched?: boolean;
      }>;
    };
  }>;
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
  pipeline_pass_rate: number | null;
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
  pr: 1,
  wfr: 1,
  er: 1,
  vra: 1,
  psr: 1,
  adr: 1,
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
    proofCount: 4,
    actions: 3,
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
    proofCount: 4,
    actions: 3,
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
    proofCount: 3,
    actions: 2,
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
    proofCount: 3,
    actions: 3,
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
    proofCount: 3,
    actions: 3,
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
    proofCount: 4,
    actions: 4,
    tone: "amber",
  },
];

const filters = ["全部", "机密性", "认证性", "抗重放", "密钥协商"];

function percent(value: number | null | undefined) {
  if (value === null || value === undefined) return "—";
  return `${Math.round(value * 100)}%`;
}

function summarizeResults(rows: ImportedResult[]): RunSummary {
  const valid = rows.filter((row) => typeof row.case_id === "string");
  const references = valid.filter((row) => !row.variant_id);
  const variants = valid.filter((row) => Boolean(row.variant_id));
  const passed = (row: ImportedResult) => row.overall_outcome === "passed";
  const obligations = valid.flatMap((row) =>
    (row.stages ?? []).flatMap((stage) => stage.details?.obligations ?? []),
  );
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
  const [importError, setImportError] = useState("");
  const [includeVariants, setIncludeVariants] = useState(true);
  const [timeout, setTimeoutValue] = useState(180);
  const [jobs, setJobs] = useState(1);
  const [copied, setCopied] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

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

  const selectedRuns = importedResults.filter(
    (row) =>
      row.case_id === selected.id ||
      row.case_id === `${selected.id}__${selected.variantId}`,
  );

  const command = [
    "sylph-tr benchmark run benchmark/cases",
    includeVariants ? "  --include-variants" : "",
    `  --timeout ${timeout}`,
    `  --jobs ${jobs}`,
    "  --output-dir artifacts/benchmark-console",
    "  --fail-on-case-failure",
    "  --fail-on-unknown",
  ]
    .filter(Boolean)
    .join(" \\\n");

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
        setSummary(summarizeResults(rows));
      } else {
        const payload = JSON.parse(text) as {
          summary?: RunSummary;
          results?: ImportedResult[];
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
        }
      }
      setImportLabel(file.name);
    } catch {
      setImportError("无法识别这个文件。请选择 summary.json 或 per_case.jsonl。");
    }
  }

  function onDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault();
    void parseFiles(event.dataTransfer.files);
  }

  function onFileChange(event: ChangeEvent<HTMLInputElement>) {
    void parseFiles(event.target.files ?? []);
  }

  function onDropKey(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      fileInput.current?.click();
    }
  }

  async function copyCommand() {
    await navigator.clipboard.writeText(command);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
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
          <button onClick={() => scrollTo("overview")}>总览</button>
          <button onClick={() => scrollTo("corpus")}>协议集</button>
          <button onClick={() => scrollTo("runs")}>运行台</button>
        </nav>
        <div className="environment">
          <i aria-hidden="true" />
          Tamarin 1.12
        </div>
      </header>

      <main>
        <section className="hero" id="overview">
          <div className="hero-copy">
            <p className="eyebrow">FORMAL VERIFICATION BENCHMARK</p>
            <h1>
              证明，
              <br />
              <em>不靠猜。</em>
            </h1>
            <p className="hero-summary">
              面向 Tamarin 代码生成模型的验证控制台。把语法、可执行性和安全性质
              放进一条可复现、可审计的证据链。
            </p>
            <div className="hero-actions">
              <button className="primary-action" onClick={() => scrollTo("corpus")}>
                检查协议集 <span aria-hidden="true">↘</span>
              </button>
              <button className="text-action" onClick={() => scrollTo("runs")}>
                导入新报告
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
              <span>全链通过</span>
            </div>
            <div className="board-footer">
              <span>{summary.passed_cases} PASSED</span>
              <span>{Math.max(0, summary.total_cases - summary.passed_cases)} OPEN</span>
            </div>
          </div>
        </section>

        <section className="metric-strip" aria-label="核心指标">
          <article>
            <span>验证目标</span>
            <strong>
              {summary.passed_cases}
              <small> / {summary.total_cases}</small>
            </strong>
            <p>参考模型 + 漏洞变体</p>
          </article>
          <article>
            <span>可达性</span>
            <strong>
              {summary.reachability_verified}
              <small> / {summary.reachability_total}</small>
            </strong>
            <p>exists-trace obligations</p>
          </article>
          <article>
            <span>性质裁决</span>
            <strong>
              {summary.property_correct}
              <small> / {summary.property_total}</small>
            </strong>
            <p>oracle verdict 匹配</p>
          </article>
          <article className="metric-accent">
            <span>攻击发现率</span>
            <strong>{percent(summary.adr)}</strong>
            <p>ADR · 负向能力</p>
          </article>
        </section>

        <section className="pipeline-section">
          <div className="section-heading">
            <p className="eyebrow">THE EVIDENCE CHAIN</p>
            <h2>每个通过，都有三层证据。</h2>
          </div>
          <div className="pipeline">
            <article>
              <div className="stage-number">01</div>
              <div>
                <span>syntax_wellformed</span>
                <h3>语法与良构</h3>
                <p>隔离 include 闭包，检查解析、绑定、元数与保留前缀。</p>
              </div>
              <b>{percent(summary.wfr)}</b>
            </article>
            <article>
              <div className="stage-number">02</div>
              <div>
                <span>executability</span>
                <h3>隐藏可达性</h3>
                <p>注入 evaluator 持有的 exists-trace，多目标验证协议能运行。</p>
              </div>
              <b>{percent(summary.er)}</b>
            </article>
            <article>
              <div className="stage-number">03</div>
              <div>
                <span>property_verification</span>
                <h3>安全性质 Oracle</h3>
                <p>逐条对照 all-traces verdict，同时衡量证明与攻击发现能力。</p>
              </div>
              <b>{percent(summary.vra)}</b>
            </article>
          </div>
        </section>

        <section className="corpus-section" id="corpus">
          <div className="section-heading light-heading">
            <p className="eyebrow">PROTOCOL CORPUS</p>
            <h2>六个协议家族，六种最小缺陷。</h2>
            <p>
              参考模型证明“会做对”，漏洞变体检验评测器是否真的“看得出错”。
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
                <span>{selected.proofCount} OBLIGATIONS</span>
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
            <p className="eyebrow">RUN DESK</p>
            <h2>带入一次真实运行。</h2>
            <p>
              报告只在当前浏览器解析，不会上传。导入后，页面指标和协议状态会立即更新。
            </p>
          </div>

          <div className="run-grid">
            <div
              className="drop-zone"
              role="button"
              tabIndex={0}
              onDrop={onDrop}
              onDragOver={(event) => event.preventDefault()}
              onClick={() => fileInput.current?.click()}
              onKeyDown={onDropKey}
            >
              <input
                ref={fileInput}
                type="file"
                accept=".json,.jsonl,application/json"
                onChange={onFileChange}
                tabIndex={-1}
              />
              <div className="drop-mark">↥</div>
              <span>IMPORT RESULT</span>
              <h3>拖入评测报告</h3>
              <p>`summary.json` 或 `per_case.jsonl`</p>
              <button type="button">选择文件</button>
              <small className={importError ? "import-error" : ""}>
                {importError || `当前：${importLabel}`}
              </small>
            </div>

            <div className="command-builder">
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
                在线控制台不执行 Tamarin；复制命令到本地或 Oracle VM 后运行。
              </div>
            </div>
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
        <span>Benchmark Console · v0.1</span>
      </footer>
    </div>
  );
}
