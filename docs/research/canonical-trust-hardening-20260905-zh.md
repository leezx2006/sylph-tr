# Canonical 严格验收与执行边界修复报告

日期：2026-09-05。项目：`C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b`。

## 1. 本轮结论与范围

本轮没有训练模型、扩库、调用 LLM、运行生成能力实验或重新部署证明工具链。
实现的是验收权威、受信上下文、证明运行时及 benchmark 检索隔离，不是“LLM 成功率提升”。

| 项目 | 完成判定 | 已验证范围与限制 |
| --- | --- | --- |
| 1. 唯一严格验收 | 已实现且完成真实集成验证 | 五种 canonical Job 的公共投影、详情、历史、恢复、当前统计和严格模型下载共享验收核心。旧类型不能因兼容字段获得认证。 |
| 2. 受信任务与审核上下文 | 已实现且完成真实集成验证 | 真实 Semantic Action 服务入口使用候选前冻结合同，真实 Ed25519 验签后正例被接受；临时审核者仅验证接口/签名，不是专家认证。 |
| 3. canonical 证明队列及版本切换 | 已实现且完成真实集成验证 | 真实 Rule Seal、良构、正反例证明、缓存/恢复、模型漂移和下载核对通过；本地前后端已受控切换。 |
| 4. benchmark RAG 隔离 | 已实现且完成真实服务适配与合成语料集成验证 | 正常、别名、派生、缓存、重试、修复、上下文均检查；未运行真实 benchmark 能力实验，未迁移整个旧协议库。 |

这些判定**不意味着所有旧生成路径都成为可认证路径**。目前完整受信证据适配是 Semantic Action。Typed DSL、Sketch、Semantic V3、Online 的旧证据仍可展示为诊断，但缺少当前合同、收据或绑定时是 `needs_revalidation`，不得严格接受。

主要修改文件（均位于本报告顶部项目目录；逐文件最终摘要见源码清单）：

- 验收/合同：新增 `benchmark/strict_verdict.py`、`benchmark/host_contracts.py`；适配 `benchmark/server.py`、`workflow_projection.py`。
- 执行链：`benchmark/semantic_action_pipeline.py`、`canonical_pipeline.py`、`semantic_v3_workflow.py`、`generic.py`。
- 证明层：`verification/checker.py`、`proofs.py`、`resumable_proofs.py`、新增 `bounded_process.py`；`generation/protocol_rule_sealer.py`；WSL 监督脚本。
- 检索层：新增 `generation/benchmark_rag_isolation.py`，修改 `generation/semantic_action_rag.py`。
- 前端：`apps/benchmark-web/app/BenchmarkConsole.tsx`、`components/WorkflowPipeline.tsx`、`types.ts`、`api/sylph/[...path]/route.ts`、新增 `lib/strictVerdict.ts` 与测试。
- 工具：新增 `tools/evaluation/strict_verdict_summary.py` 和独立真实验证 runner；适配三个当前统计脚本及旧 v3 CLI 早拒绝。

上面缩写的 benchmark/generation/verification 源码目录均在 `src/sylph_tr/` 下。没有重新定义认证公式或扩展协议库。

当前 8788 实例的 `host_task_count=0`：日常服务尚未配置经人工审核的任务注册表。本轮通过生产类/工作流入口构建了**隔离的已配置实例**，证明它不是“所有输入都拒绝”。未将测试密钥、测试审核者或测试任务装入日常信任根。

## 2. 根因与实现

### 2.1 唯一严格判定

新增 `src/sylph_tr/benchmark/strict_verdict.py`：

- 区分 `execution_state`、`proof_status`、`strict_acceptance`。
- 验收重建三端点，不相信候选、旧 JSON 或 UI 自报布尔值。
- 核对完整冻结 Property AST、唯一目标声明、量词、规范公式文本、实际模型字节、IR 及 Requirement AST 哈希。
- 验证 Rule Seal 覆盖实际规则序列、检查点摘要/原始输出、静态良构证据及认证队列。
- 保真签名绑定工作流、任务、候选、合同、模型、Property AST、**确切证明报告**。
- 对未知版本、空目标、删目标、矛盾结果、缺失证据、认证阻断项失败关闭。
- `workflow_acceptance` 只有特权主机上下文才可调用当前权威；旧验收函数明确改作历史诊断。
- standalone canonical/semantic-action/v3 的 finalizer 使用同一严格判定规则；无主机上下文时保留机器证明诊断但不严格成功。

前端使用 `strictVerdict.ts` 呈现服务器结果并检查传输结构一致性，不执行密码学验签，也不自行组合三端点。
浏览器缓存中的旧“成功”不能作为当前证据；执行完成显示“非安全判定”。严格下载从后端重新核对，原候选文本下载明确不是证书。

### 2.2 候选前冻结合同

新增 `src/sylph_tr/benchmark/host_contracts.py`。主机注册表独立提供：

原始自然语言、Requirement environment AST、威胁模型、完整 Property AST、性质类别/目标量词、审核范围、解释审核状态及策略版本。

冻结在 worker 提交前发生；不能根据候选生成出来的目标倒推合同。
请求只能引用 `host_task_id`，不能上传信任注册表、审核公钥或自报合同获得权限。
初始原文和 Requirement environment 必须与主机记录相同。

主机收据使用本地 HMAC；签发者/审核者白名单沿用主机 Ed25519 配置。保真审核请求要求 `review` 与 `evidence`，并通过 `strict_review_binding` 生成确切待审内容。
审核过程使用私有副本及结果哈希 compare-and-swap；不会暂时将尚未验过的结果写到共享 Job，也不重跑已经绑定的证明。

两个关键边界：

1. 注册表、主机进程、主机账户和 HMAC 密钥属于 TCB。摘要完整不等于来源可信，HMAC 不证明专家判断正确。
2. 任意新自然语言需求到独立 Property AST 的可靠转换尚未完成。没有受信任务或有效审核时保留 `needs_review/awaiting_fidelity`，不能自动签发保真结论。

### 2.3 证明执行及文件身份

Semantic Action 改用 `ResumableProofQueue`。身份覆盖实际模型字节、冻结性质/目标/量词、工具链、执行参数、运行适配器及证据版本。

- Rule Seal、静态检查、证明快照、发布和下载核对同一候选。
- 输出模型使用独占创建，恢复不会覆盖已变化的发布文件。
- 每个引理持久化；保持有效缓存和既有 verified，不把重新解析计成新证明。
- 暂停可恢复；取消是终态；并发恢复受执行器和队列租约约束。
- 恢复 API 不接受改预算的请求体；超时仍为超时，不能自动提高冻结预算。
- 修复快速 worker 完成后被 `running` 覆盖的竞态；`pausing` 重启后可转为 `interrupted`。
- 原始输出采集有硬上限，UI 摘要和证明原始证据分开；截断/资源耗尽不能继续成功。
- 锁定 WSL 适配器加入进程组监督、墙钟/CPU/地址空间与 RSS 限制，以及宿主断开清理。
- 原生 Windows fallback 明确不宣称具备 WSL 内存隔离，返回 `memory_limit_enforced=false`。

静态/证明解析器拒绝退出码 0 的真实 fatal/parser 错误，拒绝重复/矛盾目标摘要和注释伪造的 verified；普通注释出现错误单词不会导致误判。
未声明目标是 `unknown/not_declared`，不是安全通过。

### 2.4 benchmark RAG

新增 `src/sylph_tr/generation/benchmark_rag_isolation.py`：

- 冻结 task_id 决定必需排除项，客户端只能增加排除。
- 主机维护 family alias、document/source/content hash、derived-from 关系，计算排除闭包。
- 检查实际命中文档内容和来源；来源不明则 `isolation_unverified`。
- initial、cache、retry、repair、历史检索上下文均重新验证同一策略。
- 保存实际命中、内容摘要、策略摘要；不再固定返回 `retrieved_target_family=false`。
- “没有检索到目标资料”与“主机不存在目标骨架”分别记录，后者缺乏证据时为 unverified。

旧完整 v3 catalog 校验会读取隐藏 oracle，因此未调用、未放松该校验。
当前仅 source-defined atomic primitives 可不依赖完整 catalog 使用；非 atomic 需要独立审核的公开 snapshot 和主机 provenance manifest。
`/api/semantic-sketches-v3` 明确返回 503；health 的 v3 可用数量为 0，是**接口禁用状态，不是实际磁盘库规模**。
旧 v3 生成/评分路径没有新主机适配时不可被当作当前严格实验入口。

## 3. 入口覆盖

| 入口 | 直接验收路径 | 备注 |
| --- | --- | --- |
| Semantic Action 执行 | freeze → bound pipeline → host receipt → public_dict → evaluate_strict_verdict | 真实正反例覆盖 |
| 五类 Job 详情 | guarded_public_dict → _workflow_verdict → evaluate_strict_verdict | 非当前适配类型失败关闭 |
| 服务恢复 | restore 原结果/原收据 → 同一 public_dict | 不追认历史布尔，不自动运行模型 |
| 引理恢复/暂停/取消 | 队列认证读取/控制 → 同一 bound pipeline 和 verdict | 当前候选/冻结预算保持 |
| 历史/列表 | history_payload → 各 Job public_dict | 三端点和 accepted 同源 |
| Health 的 generation 成功证据 | 当前 Job public_dict | 独立能力探针不是安全证书 |
| 保真审核 | 原收据核验 → exact review binding → allowlist 验签 → verdict → CAS 写入 | 正例能从 awaiting_fidelity 进入 accepted |
| 严格模型导出 | 当前 verdict → verified_model_bytes → 返回同一次读取的字节 | 失配返回 409 |
| CLI / standalone | shared finalizer / HostAcceptanceContext | 缺上下文不严格接受，机器诊断保留 |
| 当前 CEGIS / LLM / fixed 统计 | 当前服务器严格投影 → 共用统计入口 | 离线统计器不是独立证明验签工具 |
| 前端列表/详情 | 服务器 unified_verdict → StrictResultPill | 旧浏览器状态不能晋级 |
| 旧 v3 score/execute | 明确缺少当前主机适配，失败关闭 | 不读取隐藏答案，不覆盖冻结结果 |

**范围说明：** 独立 obligation attempt 的 `accepted` 表示义务图根闭包；capability smoke 的旧 accepted 表示探针完成。它们不是本轮五类 canonical 严格认证。历史 UI 没有当前 unified verdict 就不显示严格通过；义务专页仍展示“根接受”，不能解释为三端点证书。旧历史报告编译器不是当前离线认证验证器，本轮没有修改其冻结输入和历史数字。

## 4. 修复前后证据

新产物根目录：`C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/artifacts/canonical-trust-hardening-20260905`。

| 缺陷 | 红证据 | 绿证据 |
| --- | --- | --- |
| 公共 accepted 转发、缺主机权威 | authority-red.xml；strict-independent-red-conclusive.xml | strict-independent-green-final.xml；final-scoped-regression.xml |
| 候选上下文/审核绑定/服务恢复 | server-boundary-red.xml | server-boundary-green-final.xml；final-scoped-regression.xml |
| fatal、缺目标、输出限制、取消 | proof-runtime-red.xml | proof-runtime-green.xml；final-scoped-regression.xml |
| 主链队列/发布漂移 | proof-pipeline-red.xml | proof-pipeline-green.xml；real-integration-02 |
| WSL 资源限制与断开清理 | proof-supervisor-red.xml | proof-supervisor-green.xml |
| 命令绑定与最终取消 | proof-last-binding-red.xml | proof-last-binding-green.xml |
| 注释伪造 proof summary | proof-comment-red.xml | proof-comment-green.xml |
| RAG 自报隔离/别名/上下文/修复 | rag-red.xml；rag-context-red.xml；rag-composite-red.xml | rag-regression.xml；final-scoped-regression.xml |
| UI 直接相信旧 pipeline accepted | ui-pipeline-red.txt | 真实组件 SSR 3 项通过 |
| 历史测试混淆执行与认证状态 | legacy-public-state-red.xml（2 失败） | final-legacy-state-regression.xml（3 通过） |
| 统计器用诊断三布尔重组成功 | cegis-summary-red.xml 及本轮补充统计回归 | 对应 green / 最终统计回归 XML |

最终合并去重专项：**421 tests passed，45 subtests passed，无排除**（`final-complete-scoped-regression.xml`，29 个相关测试文件，46.52 秒）。JUnit 的 466 条记录包含 45 个子测试，不能再另加一次。此前主链专项 291 项为中间验证记录。
历史状态另跑 **3 passed**。前端：11 项状态/冻结请求测试，4 项 rendered/proxy 测试，3 项真实 WorkflowPipeline SSR 测试；TypeScript 检查及 vinext build 退出 0。
不将重叠的多轮回归数量相加；早期失败材料全部保留。

最后补充的 CLI/统计完整九文件回归为 **145 passed，无排除**（`cli-statistics-final-all-green.xml`）；LLM/fixed/CEGIS 共用统计 helper。
旧 goal adapter 测试原本期待 `test_only` 审核成功，现要求未注册任务拒绝、不能重跑 pipeline、不能改原证据，仍保留无搜索/无模板/防弱化测试。该测试文件单独 **6 passed**。

## 5. 真实 Tamarin 与集成

最终 canonical 主入口轮：`real-integration-02/summary.json`，**26 项集成检查通过**：

| 实例 | 执行见证 | 注入认证 | 严格结果 |
| --- | --- | --- | --- |
| 固定签名挑战正例 | verified | verified | 审核前 awaiting_fidelity；临时 allowlisted 审核验签后 accepted |
| 可重用 PendingChallenge 的 replay 负例 | verified | falsified | rejected，禁止严格模型下载 |

正例与负例使用在候选前冻结的同一完整目标集合。没有通过删目标、弱化性质或关闭检查取得通过。
执行真实规则 Seal 和完整良构；产物记录命令、模型/输出哈希、退出码、工具链与执行身份。

本轮 final integration 的调用分类：

| 类型 | 次数 |
| --- | ---: |
| 新引理证明 | 4（正例 2、负例 2） |
| Rule Seal / 完整静态调用 | 10（两模型各 4 个 Rule Seal + 1 次完整检查） |
| 合法缓存复用 | 2 |
| 不变引理恢复保留 | 2 |
| 旧输出重解析 | 0 |
| LLM / 付费 LLM | 0 |

下载字节与证明模型一致；恢复 Runtime 后结果、历史和下载一致；修改队列模型或发布模型后撤销旧成功并拒绝下载。有效缓存不重新证明。
这里的 Runtime 恢复是同一 Python 进程内关闭/重建真实实例，不冒充真实操作系统断电实验。另完成了实际 8788 服务进程切换，但没有做数日长跑或断电恢复实验。

额外执行层验证：`real-proof-runtime-03/report.json`，独立书写的 replay 参考公式得到 Reach verified / Unique falsified；正例两个引理 verified。
其之后的 `output-reparse-receipts.json` 仅重解析 16 个既有本轮收据，**不是新证明**。
`real-proof-runtime-01` 为保留的失败尝试：默认 GHC 全核心启动触及有限地址空间；显式有限线程/堆策略后另起新轮验证。没有将失败尝试计成通过。

`isolated-http-01/report.json`：真实独立 HTTP 实例 **8 项通过**，覆盖认证 401、当前源码/工具链、伪造旧成功拒绝、列表详情一致、下载 409、自报信任输入 400、未调度模型调用。
HTTP 检查与 Runtime/Tamarin 正例互相补充，不声称完成了浏览器交互式端到端模型生成测试。

**故意失配证据警告：** real-integration 与 proof-runtime 目录末尾故意修改了新测试模型验证撤销行为；不能把这些最终目录作为仍有效的协议证书。原始调用收据及漂移前哈希用于审计，不应复制其中私钥作为发布签发者。

## 6. 本地运行与信任配置

本地前端：`http://127.0.0.1:3000/`；后端：`127.0.0.1:8788`。

2026-09-05 19:34（Asia/Shanghai）切换：
后端 21764 → **25356**；前端 41908 → **29860**。
代理认证使用同一新会话的 server-only token，不暴露给浏览器。
前端 HTTP 200、代理 runtime-identity 200、直接无认证 identity 401；health HTTP 200/status ok。
原历史唯一任务仍保留，记录表明它在 14:45 已 succeeded，无被中断用户任务。

检查过程有一个审计限制：切换前的筛选器检查了 status/execution_state，没有检查旧 benchmark 的 state；切换后保留的原始时间戳与 state 证实该唯一旧任务早已终结。该检查口径已如实保存在 deployment.json，不将空字段检查描述为完整调度锁。

源码身份：

- 实际导入：`C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src/sylph_tr/benchmark/server.py`
- server SHA-256：`9cc9d1f2bc393c8b72ea50a2fd398c4b3ab17048242980bca6cbf1209bec3b9f`
- 全 src Python 指纹：`06e4a4d8dc5ef63cbe33709c5ca20ba73d2690785fc2eb801fc0bb71ab7c42fc`
- loaded/repository 指纹相同；changed_source_files 为空。
- Git HEAD：`40542017b67da64916caa342f77213570c0f45e4`，**工作区非干净，HEAD 不代表完整运行版本**。
- 旧 release manifest 不匹配当前脏工作区，`release.verified=false`；未重签或冒充干净发布。

`baseline.json` 保存任务开始时 449 个源码文件摘要及原 Git 状态；`final-source-snapshot.json` 保存结束时扩大覆盖的 661 个源码/测试/工具文件摘要、Git 状态及整个工作区 diff 摘要。
其中 before=null 表示未被初始哈希清单覆盖，**不等于本轮新增文件**；不能将整个脏工作区差异归属本轮。未发现初始清单文件丢失。测试密钥及隐藏 oracle 不在源码清单内。

锁定工具：

- Tamarin 1.12.0：`9d3fcbaa65aeea244cff5b8074338d129427161cc8b02e5aee72d30ee072acc9`
- Maude 3.2.1：`9eded3b48756c9a38c130fdf9616d193a4e28e1f118e066f32908353adef7698`

完整启动、Python 位置、wrapper 哈希与工具链收据见 deployment.json 和真实验证报告。

主机配置（路径均由管理员提供，不从候选接收）：

| 环境变量 | 内容 |
| --- | --- |
| SYLPH_TR_HOST_TASK_REGISTRY | `sylph-tr.host-task-registry/1.0`，完整已登记需求/威胁/性质/审核范围 |
| SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE | 既有格式的受信 reviewer ID → Ed25519 公钥映射 |
| SYLPH_TR_BENCHMARK_RAG_MANIFEST | `sylph-tr.benchmark-rag-policy/1.0`，task/alias/source/derived closure |
| SYLPH_TR_PUBLIC_RAG_CATALOG | 独立审核公开资料的 JSON list；不能直接指向旧隐藏答案耦合 catalog |

本轮没有创建正式审核者，没有迁移历史证书，没有设置正式实验 registry。
严格认证前必须实际准备这些受信输入。临时 fixture 的完整 schema 示例由 `verify_canonical_trust_tamarin.py --prepare-only`（先查看该工具 --help）或其 `prepare_fixtures` 提供；不能将 fixture 当专家参考协议。

## 7. 可复现命令

必须显式使用工作区 src，避免误导入 D 盘安装副本。在新的独立输出目录执行，真实 runner 拒绝覆盖已有输出：

```powershell
Set-Location 'C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b'
$env:PYTHONPATH = 'C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/src'
$taskPython = 'C:/Users/Leezx/AppData/Local/Programs/Python/Python312/python.exe'
& $taskPython -B -m pytest tests/test_canonical_server_boundary.py tests/test_canonical_strict_authority.py tests/test_standalone_strict_finalization.py tests/test_property_ast.py tests/test_workflow_projection.py tests/test_resumable_proofs.py tests/test_proof_summary_uniqueness.py tests/test_semantic_action_pipeline.py tests/test_canonical_pipeline.py tests/test_semantic_action_queue.py tests/test_proof_runtime_limits.py tests/test_proof_evidence_binding.py tests/test_linux_proof_supervisor.py tests/test_checker.py tests/test_semantic_action_rag.py tests/test_benchmark_rag_isolation.py tests/test_signature_atomic_retrieval_isolation.py tests/test_signature_retrieval_contract_version.py tests/test_cegis_summary_strict_authority.py tests/test_canonical_trust_runner.py tests/test_workflow_legacy_public_status.py tests/test_cli_summary_strict_authority.py tests/test_semantic_v3_score_fail_closed.py tests/test_signature_cegis_cli_switch.py tests/test_signature_experiment_endpoints.py tests/test_signature_operator_ablation.py tests/test_signature_fixed_goal_baseline.py tests/test_signature_goal_llm_adapter.py tests/test_semantic_v3_blind_ablation.py -q
& $taskPython -B tools/evaluation/verify_canonical_trust_tamarin.py --execute --timeout 60 --output artifacts/canonical-trust-reproduce-new
& $taskPython -B tools/evaluation/verify_canonical_http_boundary.py --output artifacts/canonical-http-reproduce-new
```

上面的 60 秒是本轮小型开发 fixture 的预算，不是对任何冻结盲测 180 秒预算的修改。

前端在 `C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/apps/benchmark-web`：

```powershell
node --experimental-strip-types --test tests/strict-verdict.test.mjs tests/frozen-document-model.test.mjs
node node_modules/typescript/bin/tsc --noEmit
node node_modules/vinext/dist/cli.js build
node --test tests/rendered-html.test.mjs
```

应用 Sites 的本地构建/校验流程，没有执行云发布、修改 hosting 配置或自动提交 Git。
不应直接重跑启动脚本覆盖活动端口；该脚本会拒绝已有监听，应先核实真实 state 及调度运行/排队数量。

## 8. 不能声称及下一步依赖

- 不能声称通过了完整 Python → Tamarin refinement、自然语言语义 refinement、标准合规、计算安全或实现安全。
- 不能声称临时签名审核等于独立专家审核。
- 不能声称本轮增加了可覆盖的协议族或证明了 LLM 生成能力提升。
- 不能把 RAG 来源清单的完备性、语义同族识别、训练集无污染当成机器证明。
- 不能将隔离测试实例的严格正例解释为默认空任务配置已经具备无人审核认证能力。
- 旧 full-catalog 的独立公开快照/来源审核、所有旧工作流可认证迁移、任意新需求的可靠合同建立仍未完成。
- 暂停/取消/并发恢复有状态机和进程级测试；数日压力、真实断电及任意 native Windows 工具内存隔离未完成。

本轮故意没有在以上边界未处理前启动新的生成能力实验。
